"""Comprehensive Automated Test Suite for Intelligent Vulnerability Management Platform.
Tests pipeline deduplication, state persistence across runs, scoring math,
attack path BFS, RBAC access control, dynamic scanner uploads, and Gemini/Ollama fallback.
"""
import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND_DIR = os.path.join(ROOT_DIR, 'backend')
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from sqlalchemy import func, select, text  # noqa: E402
from testcontainers.postgres import PostgresContainer  # noqa: E402
from app import create_app  # noqa: E402
from app.db.models import Asset, IntelNvd, RiskException, SourceRecord, User  # noqa: E402
from app.db.seed.seed_db import seed_all  # noqa: E402
from app.db.session import dispose_engines, get_session, init_db  # noqa: E402
from app.db.repository import get_categories, get_prompts  # noqa: E402
from app.ingest.pipeline import run_pipeline  # noqa: E402
from app.ingest.registry import detect_and_parse  # noqa: E402


class TestIVMRPPlatform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg_container = None
        test_url = os.environ.get('TEST_DATABASE_URL')
        if test_url:
            cls.database_url = test_url
        else:
            cls.pg_container = PostgresContainer('postgres:16-alpine')
            cls.pg_container.start()
            cls.database_url = cls.pg_container.get_connection_url(driver='psycopg')

        os.environ['DATABASE_URL'] = cls.database_url
        os.environ['DEMO_MODE'] = '1'
        cls.flask_app = create_app({'TESTING': True, 'SKIP_DB_INIT': True})
        cls.client = cls.flask_app.test_client()
        cls._tokens = {}

        init_db(cls.database_url, seed_if_empty=True)
        run_pipeline(cls.database_url)

    @classmethod
    def tearDownClass(cls):
        dispose_engines()
        if cls.pg_container is not None:
            cls.pg_container.stop()

    def _auth_header(self, role):
        if role not in self._tokens:
            res = self.client.post('/api/login', json={'username': role, 'password': f'{role}123'})
            assert res.status_code == 200, f'Login failed for {role}: {res.get_json()}'
            self._tokens[role] = res.json['token']
        return {'Authorization': f'Bearer {self._tokens[role]}'}

    def test_01_authentication_and_rbac(self):
        """Test login endpoint and role-based access controls."""
        res = self.client.post('/api/login', json={'username': 'analyst', 'password': 'analyst123'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json.get('role'), 'analyst')
        self.assertTrue(len(res.json.get('token')) > 20)

        res = self.client.post('/api/login', json={'username': 'analyst', 'password': 'wrongpassword'})
        self.assertEqual(res.status_code, 401)

        res = self.client.get('/api/findings')
        self.assertEqual(res.status_code, 401)

        res = self.client.post('/api/pipeline/run', headers=self._auth_header('owner'))
        self.assertEqual(res.status_code, 403)

        res = self.client.post('/api/pipeline/run', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)

    def test_02_pipeline_ingestion_and_deduplication(self):
        """Test that raw records from sources normalize and deduplicate properly."""
        res = self.client.post('/api/pipeline/run', headers=self._auth_header('admin'))
        self.assertEqual(res.status_code, 200)
        data = res.json
        self.assertEqual(data['sources'], 8)
        self.assertEqual(data['canonical_findings'], 18)
        self.assertEqual(data['duplicates_merged'], 5)
        self.assertEqual(len(data['import_errors']), 1)
        self.assertIn('unknown-host-99', str(data['import_errors']))

    def test_03_risk_scoring_and_urgency(self):
        """Test deterministic risk scoring calculations and urgency thresholds."""
        res = self.client.get('/api/findings', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        findings = res.json

        log4shell = next(f for f in findings if f['cve_id'] == 'CVE-2021-44228' and f['asset_name'] == 'payment-api-prod')
        self.assertEqual(log4shell['risk_score'], 100)
        self.assertEqual(log4shell['urgency'], 'EMERGENCY')

        xz = next(f for f in findings if f['cve_id'] == 'CVE-2024-3094' and f['asset_name'] == 'dev-laptop-17')
        self.assertEqual(xz['risk_score'], 32)
        self.assertEqual(xz['urgency'], 'LOW')

        res_risk = self.client.get(f"/api/findings/{log4shell['finding_id']}/risk", headers=self._auth_header('analyst'))
        self.assertEqual(res_risk.status_code, 200)
        factors = res_risk.json['risk_factors']
        self.assertEqual(len(factors), 10)
        cvss_f = next(x for x in factors if x['factor'] == 'CVSS')
        self.assertEqual(cvss_f['points'], 30.0)

    def test_04_attack_paths_bfs(self):
        """Test BFS traversal finds attack paths from internet-exposed assets to crown jewels."""
        res = self.client.get('/api/attack-paths', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        paths = res.json.get('paths', [])
        self.assertGreaterEqual(len(paths), 3)
        targets = [p['target'] for p in paths]
        self.assertIn('core-db-prod', targets)

    def test_05_non_destructive_pipeline_and_persistence(self):
        """CRITICAL: Verify that re-running pipeline does NOT wipe task statuses or exceptions!"""
        # Pick a task and finding owned by backend-dev-team so owner can update it
        all_tasks = self.client.get('/api/tasks', headers=self._auth_header('analyst')).json
        owner_task = next(t for t in all_tasks if t['fix_team'] == 'backend-dev-team')
        other_task = next(t for t in all_tasks if t['fix_team'] != 'backend-dev-team')
        owner_tid = owner_task['task_id']
        owner_fid = owner_task['finding_id']
        other_tid = other_task['task_id']

        res = self.client.patch(f'/api/tasks/{owner_tid}',
                                json={'status': 'IN_PROGRESS'},
                                headers=self._auth_header('owner'))
        self.assertEqual(res.status_code, 200)

        res = self.client.patch(f'/api/tasks/{other_tid}/reassign',
                                json={'team': 'platform-team'},
                                headers=self._auth_header('manager'))
        self.assertEqual(res.status_code, 200)

        res = self.client.post('/api/exceptions',
                               json={'finding_id': owner_fid, 'reason': 'Maintenance window required', 'days': 45},
                               headers=self._auth_header('owner'))
        self.assertEqual(res.status_code, 201)
        exc_id = res.json['exception_id']

        res = self.client.post(f'/api/exceptions/{exc_id}/decision',
                               json={'decision': 'APPROVED'},
                               headers=self._auth_header('manager'))
        self.assertEqual(res.status_code, 200)

        res = self.client.post('/api/pipeline/run', headers=self._auth_header('admin'))
        self.assertEqual(res.status_code, 200)

        res = self.client.get('/api/tasks', headers=self._auth_header('analyst'))
        tasks = {t['task_id']: t for t in res.json}
        self.assertEqual(tasks[owner_tid]['status'], 'IN_PROGRESS')
        self.assertEqual(tasks[other_tid]['fix_team'], 'platform-team')

        res = self.client.get('/api/findings', headers=self._auth_header('analyst'))
        findings = {f['finding_id']: f for f in res.json}
        self.assertEqual(findings[owner_fid]['status'], 'EXCEPTION_APPROVED')

    def test_06_dynamic_scanner_upload(self):
        """Test uploading a new scan record via POST /api/sources/upload."""
        scan_payload = [
            {
                "host": "auth-service",
                "cve_id": "CVE-2020-1472",
                "first_seen": "2026-11-11"
            }
        ]
        res = self.client.post('/api/sources/upload', json=scan_payload, headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json['status'], 'ok')
        self.assertEqual(res.json['records_ingested'], 1)

    def test_07_ollama_local_model_integration(self):
        """Test Ollama local model detection and response generation when Gemini is unconfigured."""
        res = self.client.get('/api/ai/status', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json['ollama_configured'])
        self.assertEqual(res.json['active_backend'], 'ollama')
        self.assertIn('deepseek-coder', res.json['model'])

        res = self.client.post('/api/ask', json={'question': 'what is log4shell?'}, headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json['source'], 'ollama')
        self.assertIn('deepseek-coder', res.json['model'])
        self.assertTrue(len(res.json['answer']) > 10)

    def test_08_rule_based_fallback_when_both_unavailable(self):
        """Test graceful rule-based fallback when neither Gemini nor Ollama is available."""
        old_host = os.environ.get('OLLAMA_HOST', 'http://localhost:11434')
        try:
            os.environ['OLLAMA_HOST'] = 'http://localhost:9999'

            res = self.client.get('/api/ai/status', headers=self._auth_header('analyst'))
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json['active_backend'], 'rules')

            res = self.client.post('/api/ask', json={'question': 'what must the frontend team fix?'}, headers=self._auth_header('analyst'))
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json['source'], 'rules')
            self.assertIn('frontend-team must fix', res.json['answer'])

            res = self.client.post('/api/ai/executive-summary', headers=self._auth_header('executive'))
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json['source'], 'rules')
            self.assertIn('SLA compliance', res.json['answer'])
        finally:
            os.environ['OLLAMA_HOST'] = old_host

    def test_09_api_smoke_test_all_endpoints(self):
        """Smoke test all remaining endpoints for 200 responses."""
        auth = self._auth_header('admin')
        self.assertEqual(self.client.get('/api/sources', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/teams', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/assets', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/sla/overdue', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/tickets', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/exceptions', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/analytics', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/audit', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/config', headers=auth).status_code, 200)
        self.assertEqual(self.client.get('/api/findings/FND-000001/detail', headers=auth).status_code, 200)

    def test_10_password_hashing_and_auth_tokens(self):
        """Test cryptographic signed tokens and salted password verification."""
        res = self.client.post('/api/login', json={'username': 'admin', 'password': 'admin123'})
        self.assertEqual(res.status_code, 200)
        token = res.json.get('token')
        self.assertIsNotNone(token)
        self.assertTrue(len(token) > 20)

        res_bad = self.client.post('/api/login', json={'username': 'admin', 'password': 'wrongpassword'})
        self.assertEqual(res_bad.status_code, 401)

        res_me = self.client.get('/api/me', headers={'Authorization': f'Bearer {token}'})
        self.assertEqual(res_me.status_code, 200)
        self.assertEqual(res_me.json['username'], 'admin')
        self.assertEqual(res_me.json['role'], 'admin')

    def test_11_user_profile_and_management(self):
        """Test user listing and registering new users."""
        admin_auth = self._auth_header('admin')

        res = self.client.get('/api/users', headers=admin_auth)
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(len(res.json), 6)

        new_u = {
            'username': 'sec_eng_1',
            'password': 'secpassword123',
            'role': 'owner',
            'team': 'platform-team',
            'full_name': 'Security Engineer 1'
        }
        res_add = self.client.post('/api/users', json=new_u, headers=admin_auth)
        self.assertEqual(res_add.status_code, 201)
        self.assertEqual(res_add.json['username'], 'sec_eng_1')
        self.assertEqual(res_add.json['team'], 'platform-team')
        self.assertNotIn('password_hash', res_add.json)

        res_login = self.client.post('/api/login', json={'username': 'sec_eng_1', 'password': 'secpassword123'})
        self.assertEqual(res_login.status_code, 200)

    def test_12_server_side_team_scoping(self):
        """Test that owner role is automatically scoped to their team's tasks."""
        res_login = self.client.post('/api/login', json={'username': 'owner', 'password': 'owner123'})
        owner_token = res_login.json['token']
        owner_auth = {'Authorization': f'Bearer {owner_token}'}

        res_tasks = self.client.get('/api/tasks', headers=owner_auth)
        self.assertEqual(res_tasks.status_code, 200)
        for t in res_tasks.json:
            self.assertEqual(t['fix_team'], 'backend-dev-team')

        res_admin = self.client.get('/api/tasks', headers=self._auth_header('admin'))
        self.assertGreater(len(res_admin.json), len(res_tasks.json))

    def test_13_cisa_kev_sync(self):
        """Test on-demand CISA KEV threat catalog synchronization and score updates."""
        res = self.client.post('/api/feeds/sync', json={'cves': ['CVE-2021-44228', 'CVE-2022-22965']}, headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json['status'], 'ok')
        self.assertGreaterEqual(res.json['cves_processed'], 2)

    def test_14_dynamic_config_weights_and_sla_update(self):
        """Test dynamic governance config updates for weights and SLA turnaround days."""
        admin_auth = self._auth_header('admin')
        analyst_auth = self._auth_header('analyst')

        res_forbid = self.client.put('/api/config', json={'weights': {'cvss': 0.35}}, headers=analyst_auth)
        self.assertEqual(res_forbid.status_code, 403)

        new_cfg = {
            'weights': {'cvss': 0.35, 'epss': 0.25},
            'sla_days': {'EMERGENCY': 1, 'HIGH': 5}
        }
        res_ok = self.client.put('/api/config', json=new_cfg, headers=admin_auth)
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.json['weights']['cvss'], 0.35)
        self.assertEqual(res_ok.json['sla_days']['EMERGENCY'], 1)

        res_get = self.client.get('/api/config', headers=admin_auth)
        self.assertEqual(res_get.status_code, 200)
        self.assertEqual(res_get.json['weights']['cvss'], 0.35)
        self.assertEqual(res_get.json['sla_days']['EMERGENCY'], 1)

    def test_15_automated_exception_expiry_job(self):
        """Test automated background scanning for expired risk exceptions and SLA escalations."""
        admin_auth = self._auth_header('admin')
        manager_auth = self._auth_header('manager')

        req = self.client.post('/api/exceptions', json={'finding_id': 'FND-000003', 'reason': 'Audit window test', 'days': 30}, headers=admin_auth)
        self.assertIn(req.status_code, [200, 201])
        eid = req.json['exception_id']
        dec = self.client.post(f'/api/exceptions/{eid}/decision', json={'decision': 'APPROVED'}, headers=manager_auth)
        self.assertEqual(dec.status_code, 200)

        session = get_session(self.database_url)
        try:
            exc_row = session.get(RiskException, eid)
            exc_row.expires_at = '2020-01-01'
            session.commit()
        finally:
            session.close()

        job_res = self.client.post('/api/jobs/check-sla-and-expiry', headers=manager_auth)
        self.assertEqual(job_res.status_code, 200)
        self.assertGreaterEqual(job_res.json['expired_count'], 1)
        expired_ids = [e['exception_id'] for e in job_res.json['expired_exceptions']]
        self.assertIn(eid, expired_ids)

        fnd_res = self.client.get('/api/findings/FND-000003/risk', headers=admin_auth)
        self.assertEqual(fnd_res.status_code, 200)
        self.assertEqual(fnd_res.json['status'], 'ASSIGNED')

    def test_16_attack_paths_graph_topology(self):
        """Test graph topology API returns structured nodes, edges, and attack traversal paths."""
        res = self.client.get('/api/attack-paths/graph', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        data = res.json
        self.assertIn('nodes', data)
        self.assertIn('edges', data)
        self.assertIn('paths', data)

        node_names = {n['name']: n for n in data['nodes']}
        self.assertIn('core-db-prod', node_names)
        self.assertTrue(node_names['core-db-prod']['crown_jewel'])
        self.assertIn('payment-api-prod', node_names)
        self.assertTrue(node_names['payment-api-prod']['crown_jewel'])

        perimeter_nodes = [n for n in data['nodes'] if n['internet_exposed']]
        self.assertGreater(len(perimeter_nodes), 0)
        self.assertGreater(len(data['paths']), 0)
        self.assertTrue(any(p['target'] == 'core-db-prod' for p in data['paths']))

    def test_17_user_signup_and_auto_login(self):
        """Test public user registration endpoint with automatic token generation."""
        res_bad = self.client.post('/api/signup', json={'username': 'ab', 'password': 'password123'})
        self.assertEqual(res_bad.status_code, 400)

        new_user = {
            'username': 'new_analyst_qa',
            'password': 'testpassword123',
            'full_name': 'QA Analyst',
            'role': 'analyst',
            'email': 'qa.analyst@barclays.com'
        }
        res_ok = self.client.post('/api/signup', json=new_user)
        self.assertEqual(res_ok.status_code, 201)
        self.assertEqual(res_ok.json['username'], 'new_analyst_qa')
        self.assertIn('token', res_ok.json)
        new_token = res_ok.json['token']

        res_me = self.client.get('/api/me', headers={'Authorization': f'Bearer {new_token}'})
        self.assertEqual(res_me.status_code, 200)
        self.assertEqual(res_me.json['username'], 'new_analyst_qa')

        res_dup = self.client.post('/api/signup', json=new_user)
        self.assertEqual(res_dup.status_code, 409)

    def test_18_app_factory_and_db_backed_reference_tables(self):
        """Phase 0: Verify create_app() factory, statelessness across instances, and DB-backed CAT/prompts."""
        session = get_session(self.database_url)
        try:
            cats = get_categories(session)
            prompts = get_prompts(session)
        finally:
            session.close()

        self.assertIn('java-library', cats)
        self.assertIn('system', prompts)
        self.assertIn('ask', prompts)

        # Second app instance sees the exact same DB state (no global S dict)
        app2 = create_app({'TESTING': True, 'SKIP_DB_INIT': True})
        client2 = app2.test_client()
        res = client2.get('/api/findings/FND-000001/detail', headers=self._auth_header('analyst'))
        self.assertEqual(res.status_code, 200)
        self.assertTrue(len(res.json['what']) > 10)

    def test_19_postgres_indexes_and_idempotent_seed(self):
        """Phase 1: Verify required PostgreSQL indexes exist and seed_all() is idempotent."""
        session = get_session(self.database_url)
        try:
            idx_rows = session.execute(
                text("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
            ).scalars().all()
            for expected in ('ix_findings_cve_asset', 'ix_findings_status', 'ix_tasks_due_date', 'ix_audit_log_ts'):
                self.assertIn(expected, idx_rows)

            before_assets = session.scalar(select(func.count()).select_from(Asset))
            before_sources = session.scalar(select(func.count()).select_from(SourceRecord))
            before_users = session.scalar(select(func.count()).select_from(User))

            seed_all(session)

            after_assets = session.scalar(select(func.count()).select_from(Asset))
            after_sources = session.scalar(select(func.count()).select_from(SourceRecord))
            after_users = session.scalar(select(func.count()).select_from(User))

            self.assertEqual(before_assets, after_assets)
            self.assertEqual(before_sources, after_sources)
            self.assertEqual(before_users, after_users)
        finally:
            session.close()

    def test_20_tok_role_rejected(self):
        """Phase 2.1: Passwordless tok-<role> tokens must be rejected with 401."""
        for fake in ('tok-admin', 'tok-analyst', 'tok-owner'):
            res = self.client.get('/api/findings', headers={'Authorization': f'Bearer {fake}'})
            self.assertEqual(res.status_code, 401)

    def test_21_signup_hardening(self):
        """Phase 2.2: Public signup rejects admin, forces analyst, and respects ALLOW_PUBLIC_SIGNUP."""
        res_admin = self.client.post('/api/signup', json={
            'username': 'evil_admin', 'password': 'Password123', 'role': 'admin'
        })
        self.assertEqual(res_admin.status_code, 403)

        res_mgr = self.client.post('/api/signup', json={
            'username': 'forced_analyst_1', 'password': 'Password123', 'role': 'manager'
        })
        self.assertEqual(res_mgr.status_code, 201)
        self.assertEqual(res_mgr.json['role'], 'analyst')

        old_allow = os.environ.get('ALLOW_PUBLIC_SIGNUP')
        try:
            os.environ['ALLOW_PUBLIC_SIGNUP'] = '0'
            res_disabled = self.client.post('/api/signup', json={
                'username': 'blocked_user', 'password': 'Password123'
            })
            self.assertEqual(res_disabled.status_code, 403)

            # Authenticated admin can still create non-analyst roles
            res_by_admin = self.client.post('/api/signup', json={
                'username': 'admin_created_mgr', 'password': 'Password123', 'role': 'manager'
            }, headers=self._auth_header('admin'))
            self.assertEqual(res_by_admin.status_code, 201)
            self.assertEqual(res_by_admin.json['role'], 'manager')
        finally:
            if old_allow is None:
                os.environ.pop('ALLOW_PUBLIC_SIGNUP', None)
            else:
                os.environ['ALLOW_PUBLIC_SIGNUP'] = old_allow

    def test_22_secret_key_required_without_demo_mode(self):
        """Phase 2.3: Refuse to start if SECRET_KEY is unset and DEMO_MODE!=1."""
        old_demo = os.environ.get('DEMO_MODE')
        old_sec = os.environ.get('SECRET_KEY')
        try:
            os.environ['DEMO_MODE'] = '0'
            os.environ.pop('SECRET_KEY', None)
            with self.assertRaises(RuntimeError):
                create_app({'TESTING': True, 'SKIP_DB_INIT': True})
        finally:
            if old_demo is None:
                os.environ.pop('DEMO_MODE', None)
            else:
                os.environ['DEMO_MODE'] = old_demo
            if old_sec is not None:
                os.environ['SECRET_KEY'] = old_sec

    def test_23_owner_team_scoping_enforced(self):
        """Phase 2.4: Owner cannot read or mutate other teams' tasks, findings, or exceptions."""
        owner_auth = self._auth_header('owner')
        all_findings = self.client.get('/api/findings', headers=self._auth_header('analyst')).json
        other_finding = next(f for f in all_findings if f['fix_team'] != 'backend-dev-team')
        other_fid = other_finding['finding_id']

        all_tasks = self.client.get('/api/tasks', headers=self._auth_header('analyst')).json
        other_task = next(t for t in all_tasks if t['fix_team'] != 'backend-dev-team')
        other_tid = other_task['task_id']

        # ?team=frontend-team is ignored for owner
        res_tasks = self.client.get('/api/tasks?team=frontend-team', headers=owner_auth)
        self.assertEqual(res_tasks.status_code, 200)
        for t in res_tasks.json:
            self.assertEqual(t['fix_team'], 'backend-dev-team')

        # Findings list scoped
        res_f = self.client.get('/api/findings?fix_team=frontend-team', headers=owner_auth)
        self.assertEqual(res_f.status_code, 200)
        for f in res_f.json:
            self.assertEqual(f['fix_team'], 'backend-dev-team')

        # Detail, risk, exception request, task update on other team -> 403
        self.assertEqual(self.client.get(f'/api/findings/{other_fid}/risk', headers=owner_auth).status_code, 403)
        self.assertEqual(self.client.get(f'/api/findings/{other_fid}/detail', headers=owner_auth).status_code, 403)
        self.assertEqual(self.client.post('/api/exceptions', json={'finding_id': other_fid, 'reason': 'x'}, headers=owner_auth).status_code, 403)
        self.assertEqual(self.client.patch(f'/api/tasks/{other_tid}', json={'status': 'IN_PROGRESS'}, headers=owner_auth).status_code, 403)

    def test_24_login_lockout_password_policy_and_token_revocation(self):
        """Phase 2.5: Password policy, login rate-limiting lockout, and token revocation on logout."""
        # Password policy
        res_weak = self.client.post('/api/signup', json={'username': 'weak_user1', 'password': 'onlyletters'})
        self.assertEqual(res_weak.status_code, 400)

        # Create a user to test lockout + logout
        res_u = self.client.post('/api/signup', json={'username': 'locktest_user', 'password': 'Password123'})
        self.assertEqual(res_u.status_code, 201)
        tok = res_u.json['token']

        # Logout revokes token
        self.assertEqual(self.client.get('/api/me', headers={'Authorization': f'Bearer {tok}'}).status_code, 200)
        res_out = self.client.post('/api/logout', headers={'Authorization': f'Bearer {tok}'})
        self.assertEqual(res_out.status_code, 200)
        self.assertEqual(self.client.get('/api/me', headers={'Authorization': f'Bearer {tok}'}).status_code, 401)

        # 5 failed login attempts trigger 429 lockout
        for _ in range(5):
            r_fail = self.client.post('/api/login', json={'username': 'locktest_user', 'password': 'WrongPassword1'})
            self.assertEqual(r_fail.status_code, 401)
        r_locked = self.client.post('/api/login', json={'username': 'locktest_user', 'password': 'Password123'})
        self.assertEqual(r_locked.status_code, 429)

    def test_25_reassign_audit_old_to_new_team_and_username_tracking(self):
        """Phase 2.6 & 2.8: Reassign logs old -> new team; exceptions/audit store username not role."""
        all_tasks = self.client.get('/api/tasks', headers=self._auth_header('manager')).json
        target = next(t for t in all_tasks if t['fix_team'] != 'dba-team')
        old_team = target['fix_team']
        tid = target['task_id']

        res = self.client.patch(f'/api/tasks/{tid}/reassign', json={'team': 'dba-team'}, headers=self._auth_header('manager'))
        self.assertEqual(res.status_code, 200)

        logs = self.client.get('/api/audit', headers=self._auth_header('admin')).json
        reassign_log = next(l for l in logs if l['action'] == 'task_reassigned' and tid in l['detail'])
        self.assertIn(f'{old_team} -> dba-team', reassign_log['detail'])
        self.assertEqual(reassign_log['user'], 'manager')

        # Create user with role analyst and verify exception stores their username
        res_u = self.client.post('/api/signup', json={'username': 'alice_sec', 'password': 'Password123'})
        alice_hdr = {'Authorization': f"Bearer {res_u.json['token']}"}
        res_exc = self.client.post('/api/exceptions', json={'finding_id': target['finding_id'], 'reason': 'Test user'}, headers=alice_hdr)
        self.assertEqual(res_exc.status_code, 201)
        self.assertEqual(res_exc.json['requested_by'], 'alice_sec')

    def test_26_kev_sync_source_and_degraded_status(self):
        """Phase 2.7: KEV sync reports source=fallback and status=degraded when download fails."""
        old_url = os.environ.get('CISA_KEV_URL')
        try:
            os.environ['CISA_KEV_URL'] = 'http://127.0.0.1:9/unreachable.json'
            res = self.client.post('/api/feeds/sync', headers=self._auth_header('analyst'))
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json['source'], 'fallback')
            self.assertEqual(res.json['status'], 'degraded')
        finally:
            if old_url is None:
                os.environ.pop('CISA_KEV_URL', None)
            else:
                os.environ['CISA_KEV_URL'] = old_url

    def _wait_for_import(self, job_id, headers):
        import time
        for _ in range(50):
            res = self.client.get(f'/api/v1/imports/{job_id}', headers=headers)
            if res.status_code == 200 and res.json['status'] in ('COMPLETED', 'FAILED'):
                return res.json
            time.sleep(0.1)
        self.fail(f'Import job {job_id} did not finish in time')

    def test_27_all_scanner_adapters_with_fixtures(self):
        """Phase 3.1, 3.3, 3.9: Test all 10 scanner adapters and preview endpoint with fixture files."""
        fixtures_dir = os.path.join(ROOT_DIR, 'tests', 'fixtures')
        cases = [
            ('sample_sarif.json', 'sarif', None, 'CVE-2021-44228', 'payment-api-prod'),
            ('sample_trivy.json', 'trivy', None, 'CVE-2023-38545', 'payment-api-prod'),
            ('sample_owasp_dc.json', 'owasp_dc', None, 'CVE-2022-22965', 'payment-api-prod'),
            ('sample_sonarqube.json', 'sonarqube', None, 'CVE-2021-44228', 'payment-api-prod'),
            ('sample_nessus.nessus', 'nessus', None, 'CVE-2020-1472', 'auth-service'),
            ('sample_qualys.csv', 'qualys_csv', None, 'CVE-2021-44228', 'payment-api-prod'),
            ('sample_cyclonedx.json', 'cyclonedx', None, 'CVE-2023-44487', 'payment-api-prod'),
            ('sample_gitleaks.json', 'gitleaks', None, 'SECRET-aws-access-key', 'payment-api-prod'),
            ('sample_generic.json', 'generic_json', {'cve_id': 'vuln_id', 'host': 'target_host', 'first_seen': 'detected_on'}, 'CVE-2021-44228', 'payment-api-prod'),
            ('sample_generic.csv', 'generic_csv', {'cve_id': 'vuln_col', 'host': 'host_col', 'first_seen': 'date_col'}, 'CVE-2022-22965', 'payment-api-prod'),
        ]
        analyst_auth = self._auth_header('analyst')
        for fname, expected_fmt, mapping, exp_cve, exp_host in cases:
            with open(os.path.join(fixtures_dir, fname), 'rb') as f:
                content = f.read()
            fmt, recs = detect_and_parse(fname, content, mapping=mapping)
            self.assertEqual(fmt, expected_fmt, fname)
            self.assertGreaterEqual(len(recs), 1, fname)
            self.assertEqual(recs[0]['cve_id'], exp_cve, fname)
            self.assertEqual(recs[0]['host'], exp_host, fname)

        # Test dry-run preview endpoint with Trivy fixture
        with open(os.path.join(fixtures_dir, 'sample_trivy.json'), 'r', encoding='utf-8') as f:
            raw_trivy = f.read()
        prev = self.client.post('/api/v1/imports/preview', json={
            'filename': 'sample_trivy.json',
            'raw_content': raw_trivy,
        }, headers=analyst_auth)
        self.assertEqual(prev.status_code, 200)
        self.assertEqual(prev.json['detected_format'], 'trivy')
        self.assertEqual(prev.json['valid_count'], 1)

    def test_28_import_job_history_errors_retry_and_replay(self):
        """Phase 3.2, 3.5, 3.6: Background import job, error rows, retry, and replay."""
        analyst_auth = self._auth_header('analyst')
        payload = [
            {'cve_id': 'CVE-2021-44228', 'host': 'payment-api-prod', 'first_seen': '2026-11-11'},
            {'cve_id': 'CVE-2021-44228', 'host': 'nonexistent-host-404', 'first_seen': '2026-11-11'},
        ]
        res = self.client.post('/api/v1/imports', json={
            'filename': 'batch.json',
            'source_id': 'SRC-BATCH',
            'raw_content': payload,
            'auto_verify': False,
        }, headers=analyst_auth)
        self.assertEqual(res.status_code, 202)
        job_id = res.json['job_id']

        job = self._wait_for_import(job_id, analyst_auth)
        self.assertEqual(job['status'], 'COMPLETED')
        self.assertEqual(job['parsed_count'], 2)
        self.assertEqual(job['rejected_count'], 1)

        # History list
        hist = self.client.get('/api/v1/imports', headers=analyst_auth)
        self.assertEqual(hist.status_code, 200)
        self.assertTrue(any(j['job_id'] == job_id for j in hist.json))

        # Errors & retry
        errs = self.client.get(f'/api/v1/imports/{job_id}/errors', headers=analyst_auth)
        self.assertEqual(errs.status_code, 200)
        self.assertEqual(len(errs.json), 1)
        self.assertIn('unmapped asset', errs.json[0]['reason'])

        retry_res = self.client.post(f'/api/v1/imports/{job_id}/retry', json={
            'rows': [{'cve_id': 'CVE-2021-44228', 'host': 'api-gateway', 'first_seen': '2026-11-11'}]
        }, headers=analyst_auth)
        self.assertEqual(retry_res.status_code, 202)
        retry_job = self._wait_for_import(retry_res.json['job_id'], analyst_auth)
        self.assertEqual(retry_job['rejected_count'], 0)

        # Replay
        replay_res = self.client.post(f'/api/v1/imports/{job_id}/replay', headers=analyst_auth)
        self.assertEqual(replay_res.status_code, 202)
        replay_job = self._wait_for_import(replay_res.json['job_id'], analyst_auth)
        self.assertEqual(replay_job['status'], 'COMPLETED')

    def test_29_source_mapping_editor_and_unknown_cve_enrichment(self):
        """Phase 3.4 & 3.7: Mapping editor + pending_enrichment + admin intel enrichment."""
        analyst_auth = self._auth_header('analyst')
        admin_auth = self._auth_header('admin')

        srcs = self.client.get('/api/v1/sources', headers=analyst_auth)
        self.assertEqual(srcs.status_code, 200)
        sid = srcs.json[0]['source_id']

        upd = self.client.put(f'/api/v1/sources/{sid}/mapping', json={
            'map': {'cve_id': 'cve_id', 'host': 'host', 'first_seen': 'first_seen'}
        }, headers=analyst_auth)
        self.assertEqual(upd.status_code, 200)

        # Import an unknown CVE not in intel.json or nvd_snapshot.json
        res = self.client.post('/api/v1/imports', json={
            'filename': 'unknown_cve.json',
            'source_id': 'SRC-UNKNOWN',
            'raw_content': [{'cve_id': 'CVE-2099-99999', 'host': 'payment-api-prod'}],
            'auto_verify': False,
        }, headers=analyst_auth)
        self.assertEqual(res.status_code, 202)
        job = self._wait_for_import(res.json['job_id'], analyst_auth)
        self.assertEqual(job['rejected_count'], 0)

        session = get_session(self.database_url)
        try:
            row = session.get(IntelNvd, 'CVE-2099-99999')
            self.assertIsNotNone(row)
            self.assertTrue(row.pending_enrichment)
        finally:
            session.close()

        # Enrich via admin endpoint
        enr = self.client.post('/api/v1/intel/vulnerabilities', json={
            'cve_id': 'CVE-2099-99999',
            'title': 'Enriched Zero-Day',
            'cvss_score': 9.1,
            'cwe': 'CWE-78',
            'category': 'os'
        }, headers=admin_auth)
        self.assertEqual(enr.status_code, 201)

        session = get_session(self.database_url)
        try:
            row = session.get(IntelNvd, 'CVE-2099-99999')
            self.assertFalse(row.pending_enrichment)
            self.assertEqual(row.cvss_score, 9.1)
        finally:
            session.close()

    def test_30_auto_verify_and_reopen_on_rescan(self):
        """Phase 3.8: Missing finding on rescan is VERIFIED; returning finding is reopened."""
        analyst_auth = self._auth_header('analyst')

        # 1st scan for SRC-AUTOVERIFY introduces CVE-2023-44487 on web-server-01
        r1 = self.client.post('/api/v1/imports', json={
            'filename': 'scan1.json',
            'source_id': 'SRC-AUTOVERIFY',
            'raw_content': [{'cve_id': 'CVE-2023-44487', 'host': 'web-server-01'}],
            'auto_verify': True,
        }, headers=analyst_auth)
        self._wait_for_import(r1.json['job_id'], analyst_auth)

        f1 = next(f for f in self.client.get('/api/findings', headers=analyst_auth).json
                  if f['cve_id'] == 'CVE-2023-44487' and f['asset_name'] == 'web-server-01')
        self.assertEqual(f1['status'], 'ASSIGNED')

        # 2nd scan for SRC-AUTOVERIFY no longer contains CVE-2023-44487 on web-server-01
        r2 = self.client.post('/api/v1/imports', json={
            'filename': 'scan2.json',
            'source_id': 'SRC-AUTOVERIFY',
            'raw_content': [{'cve_id': 'CVE-2023-38545', 'host': 'web-server-01'}],
            'auto_verify': True,
        }, headers=analyst_auth)
        self._wait_for_import(r2.json['job_id'], analyst_auth)

        f2 = self.client.get(f"/api/findings/{f1['finding_id']}/risk", headers=analyst_auth).json
        self.assertEqual(f2['status'], 'VERIFIED')

        # 3rd scan for SRC-AUTOVERIFY sees CVE-2023-44487 return -> reopened to ASSIGNED
        r3 = self.client.post('/api/v1/imports', json={
            'filename': 'scan3.json',
            'source_id': 'SRC-AUTOVERIFY',
            'raw_content': [{'cve_id': 'CVE-2023-44487', 'host': 'web-server-01'}],
            'auto_verify': True,
        }, headers=analyst_auth)
        self._wait_for_import(r3.json['job_id'], analyst_auth)

        f3 = self.client.get(f"/api/findings/{f1['finding_id']}/risk", headers=analyst_auth).json
        self.assertEqual(f3['status'], 'ASSIGNED')

    def test_31_secret_ingestion_masking_and_zero_leakage(self):
        """Phase 4.1-4.6: Raw secret is masked at boundary and never appears in DB, API, logs, or AI payloads."""
        from unittest.mock import patch
        from backend.app.db.session import get_session
        from backend.app.db.models import AuditLog, Finding, ImportErrorRow, ImportJob, SourceRecord
        from backend.app.ai.providers import ollama_query
        from backend.app.core.logging import audit_event

        analyst_auth = self._auth_header('analyst')
        raw_secret = 'AKIASYNTHTESTKEY1234'

        gitleaks_payload = [
            {
                'RuleID': 'aws-access-key',
                'Description': 'Synthetic AWS Access Key in repo',
                'File': 'config/prod.env',
                'StartLine': 14,
                'Commit': 'deadbeef1234',
                'Repo': 'payment-api-prod',
                'Secret': raw_secret,
                'Validity': 'active',
                'Exposure': 'public repo',
                'Date': '2026-11-20',
            }
        ]

        r = self.client.post('/api/v1/imports', json={
            'filename': 'gitleaks.json',
            'source_id': 'SRC-GITLEAKS-TEST',
            'raw_content': gitleaks_payload,
            'auto_verify': False,
        }, headers=analyst_auth)
        self.assertEqual(r.status_code, 202, r.get_json())
        job_id = r.json['job_id']
        job_data = self._wait_for_import(job_id, analyst_auth)
        self.assertEqual(job_data['status'], 'COMPLETED')

        # Also exercise audit_event and log_audit with raw secret
        audit_event('secret_test', f'Saw {raw_secret} during scan')
        s_tmp = get_session()
        try:
            from backend.app.db.repository import log_audit
            log_audit(s_tmp, 'analyst', 'secret_test', f'DB log {raw_secret}')
        finally:
            s_tmp.close()

        # 1. Assert raw secret is absent from all relevant DB tables
        session = get_session()
        try:
            for j in session.query(ImportJob).all():
                self.assertNotIn(raw_secret, j.raw_content or '')
            for e in session.query(ImportErrorRow).all():
                self.assertNotIn(raw_secret, e.raw_row_json or '')
            for sr in session.query(SourceRecord).all():
                self.assertNotIn(raw_secret, sr.payload or '')
            secret_findings = session.query(Finding).filter(Finding.finding_type == 'secret_exposure').all()
            self.assertGreaterEqual(len(secret_findings), 1)
            for f in secret_findings:
                self.assertTrue(f.secret_fingerprint.startswith('sha256:'))
                self.assertIn('value hidden by policy', f.secret_metadata_json or '')
                self.assertNotIn(raw_secret, f.secret_metadata_json or '')
                self.assertNotIn(raw_secret, f.title or '')
            for a in session.query(AuditLog).all():
                self.assertNotIn(raw_secret, a.detail or '')
        finally:
            session.close()

        # 2. Assert raw secret is absent from all API responses and masked metadata is present
        findings_res = self.client.get('/api/findings', headers=analyst_auth)
        self.assertNotIn(raw_secret, findings_res.get_data(as_text=True))
        sec_f = next(f for f in findings_res.json if f.get('finding_type') == 'secret_exposure')
        fid = sec_f['finding_id']

        for url in (f'/api/findings/{fid}/detail', f'/api/findings/{fid}/risk', f'/api/v1/imports/{job_id}'):
            resp = self.client.get(url, headers=analyst_auth)
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn(raw_secret, resp.get_data(as_text=True))

        detail_json = self.client.get(f'/api/findings/{fid}/detail', headers=analyst_auth).json
        self.assertIsNotNone(detail_json.get('secret_metadata'))
        self.assertEqual(detail_json['secret_metadata']['masked_value'], '****')
        self.assertEqual(detail_json['secret_metadata']['policy_label'], 'value hidden by policy')
        self.assertEqual(detail_json['secret_metadata']['exposure'], 'public repo')

        # 3. Assert AI provider redacts raw secret before sending HTTP body
        captured_bodies = []

        class _FakeResp:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self):
                return json.dumps({'response': 'Rotate key immediately'}).encode('utf-8')

        def _fake_urlopen(req, timeout=20):
            captured_bodies.append(req.data.decode('utf-8'))
            return _FakeResp()

        with patch('backend.app.ai.providers.ollama_available', return_value=(True, 'llama3.2')), \
             patch('urllib.request.urlopen', side_effect=_fake_urlopen):
            ollama_query(f'Explain risk of {raw_secret}', 'System prompt')

        self.assertEqual(len(captured_bodies), 1)
        self.assertNotIn(raw_secret, captured_bodies[0])
        self.assertIn('[REDACTED_SECRET]', captured_bodies[0])

    def test_32_secret_scoring_and_dedup_by_fingerprint(self):
        """Phase 4.3 & 4.6: Secret scoring keeps full importance unchanged by masking; dedup merges by fingerprint."""
        from backend.app.ingest.masking import sanitize_secret_record
        from backend.app.scoring.score import score_finding

        asset = {
            'asset_id': 'AST-001',
            'name': 'payment-api-prod',
            'criticality': 'critical',
            'internet_exposed': True,
            'customer_facing': True,
            'crown_jewel': True,
            'sensitive_data': True,
            'regulatory_relevance': True,
        }
        weights = {'cvss': 0.25, 'kev': 0.25, 'epss': 0.15, 'criticality': 0.20, 'exposure': 0.15}

        masked_public_active = sanitize_secret_record({
            'cve_id': 'SECRET-TEST-1',
            'host': 'payment-api-prod',
            'secret_type': 'private-key',
            'file': 'keys/id_rsa',
            'line': 1,
            'commit': 'abc111',
            'validity': 'active',
            'exposure': 'public repo',
            'secret_value': '-----BEGIN PRIVATE KEY-----FAKE-----END PRIVATE KEY-----',
        })
        # Also simulate an unmasked-metadata copy with identical attributes
        unmasked_equiv = dict(masked_public_active, secret_value='-----BEGIN PRIVATE KEY-----FAKE-----END PRIVATE KEY-----')

        intel_stub = {'weights': {'internet': 10.0, 'criticality': 15.0, 'sensitive': 5.0, 'attack_path': 10.0}}
        assets_map = {asset['asset_id']: asset}
        f_masked = dict(masked_public_active, asset_id='AST-001', cvss_score=8.5, kev=False, epss=0.0)
        f_unmasked = dict(unmasked_equiv, asset_id='AST-001', cvss_score=8.5, kev=False, epss=0.0)
        s_masked, u_masked, _, _ = score_finding(f_masked, assets_map, intel_stub, [])
        s_unmasked, u_unmasked, _, _ = score_finding(f_unmasked, assets_map, intel_stub, [])
        self.assertEqual(s_masked, s_unmasked)
        self.assertEqual(u_masked, u_unmasked)

        # Public/active/private-key scores strictly higher than private/revoked/API-key
        masked_private_revoked = sanitize_secret_record({
            'cve_id': 'SECRET-TEST-2',
            'host': 'payment-api-prod',
            'secret_type': 'aws-key',
            'file': '.env',
            'line': 2,
            'commit': 'abc222',
            'validity': 'revoked',
            'exposure': 'private repo',
            'secret_value': 'AKIASYNTHTESTKEY5678',
        })
        s_low, _, _, _ = score_finding(dict(masked_private_revoked, asset_id='AST-001', cvss_score=8.5, kev=False, epss=0.0), assets_map, intel_stub, [])
        self.assertGreater(s_masked, s_low)

        # Duplicate secret ingestion deduplicates by fingerprint
        analyst_auth = self._auth_header('analyst')
        dup_payload = [
            {
                'RuleID': 'github-pat',
                'File': 'scripts/deploy.sh',
                'StartLine': 9,
                'Commit': 'cafebabe999',
                'Repo': 'api-gateway',
                'Secret': 'ghp_SyntheticDupToken1234567890abcd',
                'Validity': 'active',
                'Exposure': 'private repo',
            }
        ]
        r1 = self.client.post('/api/v1/imports', json={
            'filename': 'gitleaks-dup-1.json',
            'source_id': 'SRC-GITLEAKS-DUP',
            'raw_content': dup_payload,
            'auto_verify': False,
        }, headers=analyst_auth)
        self._wait_for_import(r1.json['job_id'], analyst_auth)

        r2 = self.client.post('/api/v1/imports', json={
            'filename': 'gitleaks-dup-2.json',
            'source_id': 'SRC-GITLEAKS-DUP',
            'raw_content': dup_payload,
            'auto_verify': False,
        }, headers=analyst_auth)
        job2 = self._wait_for_import(r2.json['job_id'], analyst_auth)
        self.assertEqual(job2['duplicate_count'], 1)
        self.assertEqual(job2['new_count'], 0)

    def test_33_relationship_crud_import_and_snapshots(self):
        """Phase 5.1 & 5.8: Relationship metadata, CRUD, JSON/CSV import, and path snapshots."""
        analyst_auth = self._auth_header('analyst')

        r_list = self.client.get('/api/v1/relationships', headers=analyst_auth)
        self.assertEqual(r_list.status_code, 200)
        self.assertIn('network_reachable', r_list.json['edge_types'])
        self.assertGreater(len(r_list.json['relationships']), 0)

        # Create relationship
        r_add = self.client.post('/api/v1/relationships', json={
            'source_asset_id': 'AST-004',
            'target_asset_id': 'AST-003',
            'edge_type': 'shares_credential',
            'direction': 'directed',
            'protocol': 'SSH',
            'port': 22,
            'confidence': 0.85,
        }, headers=analyst_auth)
        self.assertEqual(r_add.status_code, 201)
        self.assertEqual(r_add.json['snapshot']['trigger'], 'relationship_change')

        # CSV import
        csv_body = "source_asset_id,target_asset_id,edge_type,direction,protocol,port,confidence\nAST-005,AST-003,depends_on,directed,TCP,5432,0.9\n"
        r_imp = self.client.post('/api/v1/relationships/import', json={
            'filename': 'cmdb_edges.csv',
            'raw_content': csv_body,
        }, headers=analyst_auth)
        self.assertEqual(r_imp.status_code, 201)
        self.assertEqual(r_imp.json['imported'], 1)
        self.assertEqual(r_imp.json['snapshot']['trigger'], 'relationship_import')

        # Snapshots history stored with timestamps
        r_snaps = self.client.get('/api/v1/attack-paths/snapshots', headers=analyst_auth)
        self.assertEqual(r_snaps.status_code, 200)
        self.assertGreaterEqual(len(r_snaps.json['snapshots']), 2)
        self.assertTrue(r_snaps.json['snapshots'][0]['computed_at'])

        # Clean up added relationships
        self.client.delete('/api/v1/relationships', json={'source_asset_id': 'AST-004', 'target_asset_id': 'AST-003'}, headers=analyst_auth)
        self.client.delete('/api/v1/relationships', json={'source_asset_id': 'AST-005', 'target_asset_id': 'AST-003'}, headers=analyst_auth)

    def test_34_hop_feasibility_chokepoints_whatif_and_arbac(self):
        """Phase 5.2-5.7 & ARBAC: Entry/hop feasibility, ARBAC role patterns, choke points, what-if, and scoring."""
        from backend.app.graph.path_engine import compute_detailed_paths
        from backend.app.scoring.score import score_finding

        analyst_auth = self._auth_header('analyst')

        # Hop feasibility unit check: edge without foothold finding is NOT traversable
        assets = {
            'A1': {'asset_id': 'A1', 'name': 'ingress', 'internet_exposed': True, 'crown_jewel': False, 'sensitive_data': False, 'criticality': 'high', 'regulatory_relevance': False},
            'A2': {'asset_id': 'A2', 'name': 'pivot', 'internet_exposed': False, 'crown_jewel': False, 'sensitive_data': False, 'criticality': 'medium', 'regulatory_relevance': False},
            'A3': {'asset_id': 'A3', 'name': 'vault', 'internet_exposed': False, 'crown_jewel': True, 'sensitive_data': True, 'criticality': 'critical', 'regulatory_relevance': True},
        }
        rels = [
            {'source_asset_id': 'A1', 'target_asset_id': 'A2', 'edge_type': 'network_reachable', 'direction': 'directed', 'confidence': 1.0},
            {'source_asset_id': 'A2', 'target_asset_id': 'A3', 'edge_type': 'shares_credential', 'direction': 'directed', 'confidence': 1.0},
        ]
        # Only A1 has an exploitable finding, A2 has none -> A2->A3 hop blocked!
        findings_blocked = {
            'F1': {'finding_id': 'F1', 'cve_id': 'CVE-2021-44228', 'asset_id': 'A1', 'category': 'rce', 'cwe': 'CWE-94', 'cvss_score': 10.0, 'kev': True, 'epss': 0.9, 'risk_score': 90, 'status': 'ASSIGNED'},
        }
        res_blocked = compute_detailed_paths(assets, rels, findings=findings_blocked)
        self.assertEqual(len(res_blocked['detailed_paths']), 0)

        # Adding a leaked secret on A2 unlocks A2 -> A3
        findings_unlocked = dict(findings_blocked)
        findings_unlocked['F2'] = {
            'finding_id': 'F2', 'cve_id': 'SECRET-1', 'asset_id': 'A2', 'finding_type': 'secret_exposure',
            'category': 'secret_exposure', 'cwe': 'CWE-798', 'cvss_score': 8.5, 'kev': False, 'epss': 0.0, 'risk_score': 82, 'status': 'ASSIGNED',
        }
        res_unlocked = compute_detailed_paths(assets, rels, findings=findings_unlocked)
        self.assertEqual(len(res_unlocked['detailed_paths']), 1)
        self.assertEqual(res_unlocked['detailed_paths'][0]['hop_details'][1]['enabling_finding_id'], 'F2')

        # ARBAC role-based attack patterns endpoint
        r_arbac = self.client.get('/api/v1/attack-paths/arbac', headers=analyst_auth)
        self.assertEqual(r_arbac.status_code, 200)
        self.assertGreater(len(r_arbac.json['role_patterns']), 0)
        self.assertIn('db_admin', r_arbac.json['reachable_roles'])

        # Choke points endpoint
        r_cp = self.client.get('/api/v1/attack-paths/chokepoints', headers=analyst_auth)
        self.assertEqual(r_cp.status_code, 200)
        chokes = r_cp.json['choke_points']
        self.assertGreater(len(chokes), 0)
        top_fids = chokes[0]['enabling_finding_ids']
        self.assertIn('cut', chokes[0]['recommendation'])

        # What-if simulation reduces paths without mutating DB
        r_sim = self.client.post('/api/v1/attack-paths/what-if', json={'fixed_finding_ids': top_fids}, headers=analyst_auth)
        self.assertEqual(r_sim.status_code, 200)
        self.assertGreater(r_sim.json['paths_eliminated'], 0)
        self.assertLess(r_sim.json['after_count'], r_sim.json['before_count'])

        # Scoring path influence uses real path data (more/shorter paths raise points, capped by weight)
        intel_w = {'kev': [], 'epss': {}, 'weights': {'cvss': 30, 'kev': 25, 'epss': 15, 'internet': 10, 'criticality': 15, 'sensitive': 5, 'regulatory': 5, 'attack_path': 10}}
        f_stub = {'asset_id': 'A2', 'cve_id': 'CVE-X', 'cvss_score': 5.0}
        s_one, _, _, fx_one = score_finding(f_stub, assets, intel_w, [['A1', 'A2', 'A4', 'A3']])
        s_many, _, _, fx_many = score_finding(f_stub, assets, intel_w, [['A1', 'A2'], ['A0', 'A2']])
        pts_one = next(x['points'] for x in fx_one if x['factor'] == 'Attack Path Influence')
        pts_many = next(x['points'] for x in fx_many if x['factor'] == 'Attack Path Influence')
        self.assertGreater(pts_many, pts_one)
        self.assertLessEqual(pts_many, 10.0)

    def test_35_attack_path_topologies_and_2000_asset_perf(self):
        """Phase 5.9: Generated graphs (chain, branching, cycles, dense, disconnected) and 2,000-asset performance."""
        import time
        from backend.app.graph.path_engine import compute_detailed_paths

        def _mk_asset(aid, internet=False, crown=False):
            return {
                'asset_id': aid, 'name': aid, 'internet_exposed': internet,
                'crown_jewel': crown, 'sensitive_data': crown,
                'criticality': 'critical' if crown else 'medium', 'regulatory_relevance': False,
            }

        # 1. Chain (A0 -> A1 -> A2 -> A3)
        chain_a = {f'C{i}': _mk_asset(f'C{i}', internet=(i == 0), crown=(i == 3)) for i in range(4)}
        chain_r = [[f'C{i}', f'C{i + 1}'] for i in range(3)]
        self.assertEqual(len(compute_detailed_paths(chain_a, chain_r)['detailed_paths']), 1)

        # 2. Branching diamond (B0 -> B1/B2 -> B3)
        br_a = {f'B{i}': _mk_asset(f'B{i}', internet=(i == 0), crown=(i == 3)) for i in range(4)}
        br_r = [['B0', 'B1'], ['B0', 'B2'], ['B1', 'B3'], ['B2', 'B3']]
        self.assertEqual(len(compute_detailed_paths(br_a, br_r)['detailed_paths']), 2)

        # 3. Cycles (Y0 -> Y1 -> Y2 -> Y1 -> Y3): must terminate cleanly
        cyc_a = {f'Y{i}': _mk_asset(f'Y{i}', internet=(i == 0), crown=(i == 3)) for i in range(4)}
        cyc_r = [['Y0', 'Y1'], ['Y1', 'Y2'], ['Y2', 'Y1'], ['Y2', 'Y3']]
        self.assertEqual(len(compute_detailed_paths(cyc_a, cyc_r)['detailed_paths']), 1)

        # 4. Dense graph with max_hops cap
        den_a = {f'D{i}': _mk_asset(f'D{i}', internet=(i == 0), crown=(i == 5)) for i in range(6)}
        den_r = [[f'D{i}', f'D{j}'] for i in range(6) for j in range(6) if i != j]
        den_res = compute_detailed_paths(den_a, den_r, max_hops=3, max_paths_per_pair=5)
        self.assertGreater(len(den_res['detailed_paths']), 0)
        self.assertTrue(all(p['hops'] <= 3 for p in den_res['detailed_paths']))

        # 5. Disconnected
        dis_a = {'X0': _mk_asset('X0', internet=True), 'X1': _mk_asset('X1', crown=True)}
        self.assertEqual(len(compute_detailed_paths(dis_a, [])['detailed_paths']), 0)

        # 6. Performance on 2,000 assets
        n_assets = 2000
        big_assets = {
            f'N{i}': _mk_asset(f'N{i}', internet=(i < 5), crown=(i >= 1995))
            for i in range(n_assets)
        }
        big_rels = [[f'N{i}', f'N{i + 1}'] for i in range(n_assets - 1)]
        # Add some cross-links near the end so entry N0..N4 reach crown jewels within max_hops=6
        big_rels += [[f'N{i}', f'N{1990 + i}'] for i in range(5)]
        big_rels += [[f'N{1990 + i}', f'N{1995 + i}'] for i in range(5)]

        t0 = time.perf_counter()
        perf_res = compute_detailed_paths(big_assets, big_rels, max_hops=6)
        elapsed = time.perf_counter() - t0
        self.assertGreater(len(perf_res['detailed_paths']), 0)
        self.assertLess(elapsed, 2.0, f'2,000-asset graph took {elapsed:.2f}s')

    def test_36_ownership_rules_unowned_queue_and_reassignment_history(self):
        """Phase 6.1, 6.2, 6.3: Priority ownership rules, unowned queue, save-as-rule, and reassignment history."""
        from backend.app.workflow.ownership import evaluate_ownership
        manager_auth = self._auth_header('manager')

        # 6.1 Priority evaluation
        rules = [
            {'rule_id': 'R-LOW', 'priority': 50, 'business_unit': 'Core Banking', 'team': 'team-a', 'individual': 'u1', 'enabled': True},
            {'rule_id': 'R-HIGH', 'priority': 10, 'asset_tag': 'k8s-cluster-a', 'team': 'platform-team', 'individual': 'bob', 'enabled': True},
        ]
        asset = {'name': 'k8s-cluster-a', 'business_unit': 'Core Banking', 'asset_type': 'kubernetes', 'aliases': ['k8s']}
        tm, indiv, rid, why, unowned = evaluate_ownership(asset, 'container', rules)
        self.assertEqual(tm, 'platform-team')
        self.assertEqual(indiv, 'bob')
        self.assertEqual(rid, 'R-HIGH')
        self.assertFalse(unowned)
        self.assertIn('R-HIGH', why)

        # Unowned when no rule matches & no fallback
        unmatched_asset = {'name': 'rogue-box', 'business_unit': 'UnknownBU', 'asset_type': 'vm', 'aliases': []}
        tm2, _, rid2, _, unowned2 = evaluate_ownership(unmatched_asset, 'unknown-cat', rules, fallback_routing={})
        self.assertTrue(unowned2)
        self.assertEqual(tm2, 'unassigned')
        self.assertIsNone(rid2)

        # 6.1 & 6.2 Ownership rule CRUD & unowned assignment + save_as_rule
        r_rule = self.client.post('/api/v1/ownership/rules', json={
            'rule_id': 'OWN-TEST-1', 'priority': 5, 'business_unit': 'Core Banking',
            'category': 'database', 'team': 'dba-team', 'individual': 'alice.db@ivmrp.local',
        }, headers=manager_auth)
        self.assertEqual(r_rule.status_code, 201)

        f1 = self.client.get('/api/findings', headers=manager_auth).json[0]
        r_assign = self.client.post(f"/api/v1/findings/{f1['finding_id']}/assign", json={
            'team': 'dba-team', 'individual': 'alice.db@ivmrp.local',
            'reason': 'Manager triage', 'save_as_rule': True, 'rule_id': 'OWN-SAVED-1',
        }, headers=manager_auth)
        self.assertEqual(r_assign.status_code, 200)
        self.assertEqual(r_assign.json['saved_rule']['rule_id'], 'OWN-SAVED-1')

        # 6.3 Reassign v1 requires reason & records history
        t1 = self.client.get('/api/tasks', headers=manager_auth).json[0]
        r_bad = self.client.patch(f"/api/v1/tasks/{t1['task_id']}/reassign", json={'team': 'platform-team'}, headers=manager_auth)
        self.assertEqual(r_bad.status_code, 400)
        r_ok = self.client.patch(f"/api/v1/tasks/{t1['task_id']}/reassign", json={
            'team': 'platform-team', 'reason': 'Needs infra rollout',
        }, headers=manager_auth)
        self.assertEqual(r_ok.status_code, 200)
        hist = self.client.get(f"/api/v1/tasks/{t1['task_id']}/reassignments", headers=manager_auth).json['history']
        self.assertGreaterEqual(len(hist), 1)
        self.assertEqual(hist[0]['reason'], 'Needs infra rollout')

        # Cleanup created rules
        self.client.delete('/api/v1/ownership/rules/OWN-TEST-1', headers=manager_auth)
        self.client.delete('/api/v1/ownership/rules/OWN-SAVED-1', headers=manager_auth)

    def test_37_task_state_machine_notes_and_verifier(self):
        """Phase 6.4, 6.5, 6.6: Task state machine, notes/evidence thread, and verifier transition."""
        analyst_auth = self._auth_header('analyst')
        owner_auth = self._auth_header('owner')

        all_tasks = self.client.get('/api/tasks', headers=analyst_auth).json
        t = next(x for x in all_tasks if x['fix_team'] == 'backend-dev-team' and x['status'] == 'ASSIGNED')
        tid = t['task_id']

        # Invalid jump ASSIGNED -> CLOSED rejected
        r_inv = self.client.patch(f'/api/v1/tasks/{tid}', json={'status': 'CLOSED'}, headers=analyst_auth)
        self.assertEqual(r_inv.status_code, 400)

        # Valid ASSIGNED -> IN_PROGRESS -> REMEDIATED with note & evidence
        self.assertEqual(self.client.patch(f'/api/v1/tasks/{tid}', json={'status': 'IN_PROGRESS', 'note': 'Started fix'}, headers=owner_auth).status_code, 200)
        self.assertEqual(self.client.patch(f'/api/v1/tasks/{tid}', json={
            'status': 'REMEDIATED', 'note': 'Patched dependency', 'evidence_link': 'https://ci.local/build/42',
        }, headers=owner_auth).status_code, 200)

        # Owner cannot manually verify own remediation
        self.assertEqual(self.client.patch(f'/api/v1/tasks/{tid}', json={'status': 'VERIFIED'}, headers=owner_auth).status_code, 400)

        # Verifier/analyst verifies & closes
        self.assertEqual(self.client.post(f'/api/v1/tasks/{tid}/verify', json={'note': 'Verified clean'}, headers=analyst_auth).status_code, 200)
        self.assertEqual(self.client.patch(f'/api/v1/tasks/{tid}', json={'status': 'CLOSED', 'note': 'Done'}, headers=analyst_auth).status_code, 200)

        # Reopen from CLOSED -> IN_PROGRESS
        self.assertEqual(self.client.patch(f'/api/v1/tasks/{tid}', json={'status': 'IN_PROGRESS', 'note': 'Reopened for check'}, headers=analyst_auth).status_code, 200)

        notes = self.client.get(f'/api/v1/tasks/{tid}/notes', headers=analyst_auth).json['notes']
        self.assertGreaterEqual(len(notes), 4)
        self.assertTrue(any(n.get('evidence_link') == 'https://ci.local/build/42' for n in notes))

    def test_38_sla_breach_events_pause_resume_and_aging_report(self):
        """Phase 6.7, 6.8, 6.9: SLA breach events, escalation rules, pause/resume, and aging report."""
        from backend.app.db.session import get_session
        from backend.app.db.models import Task

        analyst_auth = self._auth_header('analyst')
        manager_auth = self._auth_header('manager')

        # Configure escalation rule & force an overdue task
        r_esc = self.client.put('/api/v1/sla/escalations', json={
            'rules': [{'level': 'ciso', 'delay_days': 5, 'target_role': 'ciso'}],
        }, headers=manager_auth)
        self.assertEqual(r_esc.status_code, 200)

        t = self.client.get('/api/tasks', headers=analyst_auth).json[0]
        s = get_session()
        try:
            row = s.get(Task, t['task_id'])
            row.due_date = '2020-01-01'
            s.commit()
        finally:
            s.close()

        self.assertEqual(self.client.post('/api/jobs/check-sla-and-expiry', headers=manager_auth).status_code, 200)
        breaches = self.client.get('/api/v1/sla/breaches', headers=analyst_auth).json['breaches']
        t_breaches = [b for b in breaches if b['task_id'] == t['task_id']]
        self.assertGreater(len(t_breaches), 0)
        self.assertEqual(t_breaches[0]['escalation_level'], 'ciso')

        aging = self.client.get('/api/v1/sla/aging', headers=analyst_auth).json
        self.assertIn('buckets', aging)
        self.assertIn('by_team', aging)
        self.assertIn('by_business_unit', aging)

    def test_39_exceptions_types_multi_approval_reminders_and_review_pack(self):
        """Phase 6.10-6.13: Exception types, required fields, multi-step emergency approval, reminders, review pack."""
        analyst_auth = self._auth_header('analyst')
        manager_auth = self._auth_header('manager')

        # Strict v1 validation
        self.assertEqual(self.client.post('/api/v1/exceptions', json={'finding_id': 'FND-000001'}, headers=analyst_auth).status_code, 400)

        findings = self.client.get('/api/findings', headers=analyst_auth).json
        emg_f = next(f for f in findings if f['urgency'] == 'EMERGENCY')

        r_exc = self.client.post('/api/v1/exceptions', json={
            'finding_id': emg_f['finding_id'],
            'exception_type': 'long_term',
            'justification': 'Vendor patch pending Q2',
            'compensating_controls': 'WAF virtual patch + strict egress ACL',
            'days': 60,
            'residual_risk': 'MEDIUM',
        }, headers=analyst_auth)
        self.assertEqual(r_exc.status_code, 201)
        eid = r_exc.json['exception_id']
        self.assertEqual(r_exc.json['required_approvers'], ['security_architect', 'manager'])

        # 1st approval (manager) -> still PENDING awaiting security_architect
        d1 = self.client.post(f'/api/v1/exceptions/{eid}/decision', json={
            'decision': 'APPROVED', 'approver_role': 'manager', 'reviewer_comment': 'Mgr OK',
        }, headers=manager_auth)
        self.assertEqual(d1.status_code, 200)
        self.assertEqual(d1.json['status'], 'PENDING')

        # 2nd approval (security_architect) -> APPROVED
        d2 = self.client.post(f'/api/v1/exceptions/{eid}/decision', json={
            'decision': 'APPROVED', 'approver_role': 'security_architect', 'reviewer_comment': 'Arch OK',
        }, headers=analyst_auth)
        self.assertEqual(d2.status_code, 200)
        self.assertEqual(d2.json['status'], 'APPROVED')

        # Review pack HTML & JSON
        rp_html = self.client.get(f'/api/v1/exceptions/{eid}/review-pack', headers=analyst_auth)
        self.assertEqual(rp_html.status_code, 200)
        self.assertIn('Exception Review Pack', rp_html.get_data(as_text=True))

    def test_40_finding_timeline_why_panel_and_hash_chained_audit(self):
        """Phase 6.14-6.16: Chronological timeline, deterministic Why panel, hash-chained audit & CSV export."""
        auditor_auth = self._auth_header('auditor')
        analyst_auth = self._auth_header('analyst')

        f1 = self.client.get('/api/findings', headers=analyst_auth).json[0]
        fid = f1['finding_id']

        tl = self.client.get(f'/api/v1/findings/{fid}/timeline', headers=analyst_auth)
        self.assertEqual(tl.status_code, 200)
        self.assertGreater(len(tl.json['timeline']), 0)

        why = self.client.get(f'/api/v1/findings/{fid}/why', headers=analyst_auth)
        self.assertEqual(why.status_code, 200)
        for k in ('score_and_urgency', 'ownership', 'sla', 'attack_paths'):
            self.assertIn(k, why.json)

        # Audit verify & CSV export
        ver = self.client.get('/api/v1/audit/verify', headers=auditor_auth)
        self.assertEqual(ver.status_code, 200)
        self.assertTrue(ver.json['valid'])
        self.assertGreater(ver.json['checked'], 0)

        csv_res = self.client.get('/api/audit?format=csv', headers=auditor_auth)
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn('row_hash', csv_res.get_data(as_text=True))

    def test_41_api_keys_idempotent_ingest_and_jenkins_gate(self):
        """Phase 7.1, 7.2, 7.4: Machine API keys (create/rotate/revoke), idempotent ingest, and Jenkins gate."""
        admin_auth = self._auth_header('admin')

        # Create API key (shown once, stored hashed)
        r_k = self.client.post('/api/v1/api-keys', json={'name': 'jenkins-ci', 'scopes': ['ingest:write']}, headers=admin_auth)
        self.assertEqual(r_k.status_code, 201)
        raw_key = r_k.json['api_key']
        key_id = r_k.json['key_id']
        self.assertTrue(raw_key.startswith('ivmrp_'))

        # Listing never returns raw key
        list_res = self.client.get('/api/v1/api-keys', headers=admin_auth)
        self.assertNotIn(raw_key, list_res.get_data(as_text=True))

        # Idempotent machine ingest
        payload = [{'cve_id': 'CVE-2023-38545', 'host': 'payment-api-prod'}]
        hdrs = {'X-API-Key': raw_key, 'Idempotency-Key': 'jenkins-job-101'}
        r1 = self.client.post('/api/v1/ingest/trivy-ci?build_number=101&job_name=pay-build', json={'raw_content': payload}, headers=hdrs)
        self.assertEqual(r1.status_code, 201)
        r2 = self.client.post('/api/v1/ingest/trivy-ci?build_number=101&job_name=pay-build', json={'raw_content': payload}, headers=hdrs)
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(r2.json['idempotent_replay'])
        self.assertEqual(r2.json['job_id'], r1.json['job_id'])

        # Quality gate fails for payment-api-prod (has EMERGENCY finding)
        gate = self.client.get('/api/v1/gate?asset=payment-api-prod', headers={'X-API-Key': raw_key})
        self.assertEqual(gate.status_code, 200)
        self.assertEqual(gate.json['status'], 'FAIL')

        # Rotate & revoke
        r_rot = self.client.post(f'/api/v1/api-keys/{key_id}/rotate', headers=admin_auth)
        self.assertEqual(r_rot.status_code, 201)
        new_key = r_rot.json['api_key']
        new_id = r_rot.json['key_id']
        # Old key is now revoked
        self.assertEqual(self.client.post('/api/v1/ingest/trivy-ci', json={'raw_content': payload}, headers={'X-API-Key': raw_key}).status_code, 401)
        self.assertEqual(self.client.delete(f'/api/v1/api-keys/{new_id}', headers=admin_auth).status_code, 200)

    def test_42_connectors_encrypted_secrets_and_mocked_sonarqube_github(self):
        """Phase 7.3, 7.5, 7.10, 7.11: Encrypted connector secrets, SonarQube & GitHub pull, and webhook."""
        import json
        from unittest.mock import patch
        from backend.app.db.session import get_session
        from backend.app.db.models import ConnectorConfig

        admin_auth = self._auth_header('admin')
        secret_tok = 'sqp_synthetic_connector_token_999'
        r_cfg = self.client.post('/api/v1/connectors', json={
            'connector_id': 'sonar-prod',
            'connector_type': 'sonarqube',
            'name': 'SonarQube Prod',
            'url': 'http://mock-sonar.local',
            'mapping': {'payment-api': 'payment-api-prod', 'default_host': 'payment-api-prod'},
            'secret': secret_tok,
        }, headers=admin_auth)
        self.assertEqual(r_cfg.status_code, 201)
        self.assertNotIn(secret_tok, r_cfg.get_data(as_text=True))
        self.assertEqual(r_cfg.json['secret_masked'], '****')

        # Secret stored encrypted in DB
        s = get_session()
        try:
            row = s.get(ConnectorConfig, 'sonar-prod')
            self.assertTrue(row.encrypted_secret.startswith('enc:v1:'))
            self.assertNotIn(secret_tok, row.encrypted_secret)
        finally:
            s.close()

        with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'fixtures', 'mock_sonarqube.json'), 'r') as f:
            mock_sonar = json.load(f)

        def _mock_sonar_get(url, headers, timeout=10):
            if 'system/status' in url:
                return {'status': 'UP'}
            if 'issues/search' in url:
                return {'issues': mock_sonar['issues']}
            return {'hotspots': mock_sonar['hotspots']}

        with patch('app.integrations.connectors._http_get_json', side_effect=_mock_sonar_get):
            t_res = self.client.post('/api/v1/connectors/sonar-prod/test', headers=admin_auth)
            self.assertEqual(t_res.status_code, 200)
            self.assertTrue(t_res.json['ok'])

            p_res = self.client.post('/api/v1/connectors/sonar-prod/pull', headers=admin_auth)
            self.assertEqual(p_res.status_code, 200)
            self.assertEqual(p_res.json['records_pulled'], 2)

        # GitHub Code Scanning connector pull
        self.client.post('/api/v1/connectors', json={
            'connector_id': 'gh-cs',
            'connector_type': 'github_code_scanning',
            'name': 'GitHub Alerts',
            'url': 'http://mock-gh.local/alerts',
            'secret': 'ghp_mock_connector_1234',
        }, headers=admin_auth)
        with patch('app.integrations.connectors._http_get_json', return_value=[
            {'number': 7, 'rule': {'id': 'js/sql-injection', 'security_severity_level': 'high', 'description': 'SQLi'}, 'repository': {'name': 'payment-api'}, 'created_at': '2026-11-26T00:00:00Z'}
        ]):
            gh_pull = self.client.post('/api/v1/connectors/gh-cs/pull', headers=admin_auth)
            self.assertEqual(gh_pull.status_code, 200)
            self.assertEqual(gh_pull.json['records_pulled'], 1)

        # SonarQube webhook
        wh = self.client.post('/api/v1/webhooks/sonarqube', json={'project': {'key': 'payment-api-prod'}, 'status': 'SUCCESS'})
        self.assertEqual(wh.status_code, 202)

    def test_43_ticketing_two_way_sync_retry_and_notifications(self):
        """Phase 7.6, 7.7, 7.8, 7.10: JIRA/ServiceNow adapters, two-way webhook sync, retry queue, and Slack/SMTP logs."""
        import json
        from unittest.mock import patch

        admin_auth = self._auth_header('admin')
        analyst_auth = self._auth_header('analyst')

        self.client.post('/api/v1/connectors', json={
            'connector_id': 'jira-prod',
            'connector_type': 'jira',
            'name': 'JIRA Cloud',
            'url': 'http://mock-jira.local',
            'mapping': {'team_projects': {'backend-dev-team': 'PAY'}, 'default_project': 'SEC'},
            'secret': 'jira_mock_tok',
        }, headers=admin_auth)

        tasks = self.client.get('/api/tasks', headers=analyst_auth).json
        tid = tasks[0]['task_id']

        # 1. Simulated outage -> queued as PENDING_RETRY
        with patch('app.integrations.ticketing._http_json', side_effect=OSError('connection refused')):
            r_fail = self.client.post(f'/api/v1/tasks/{tid}/ticket', json={'provider': 'jira'}, headers=analyst_auth)
            self.assertEqual(r_fail.status_code, 202)
            self.assertEqual(r_fail.json['sync_status'], 'PENDING_RETRY')

        # 2. Retry succeeds with mock JIRA fixture
        with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'fixtures', 'mock_jira.json'), 'r') as f:
            mock_jira = json.load(f)
        with patch('app.integrations.ticketing._http_json', return_value=mock_jira):
            r_ret = self.client.post('/api/v1/tickets/retry', headers=analyst_auth)
            self.assertEqual(r_ret.status_code, 200)
            self.assertGreaterEqual(r_ret.json['succeeded'], 1)

        # 3. Persisted /api/tickets returns real ticket
        tks = self.client.get('/api/tickets', headers=analyst_auth).json
        self.assertTrue(any(x['ticket_key'] == 'SEC-404' for x in tks))

        # 4. JIRA webhook updates task status
        wh = self.client.post('/api/v1/webhooks/jira', json={'ticket_key': 'SEC-404', 'status': 'Done'})
        self.assertEqual(wh.status_code, 200)
        self.assertEqual(wh.json['task_status'], 'REMEDIATED')

        # 5. Slack notification channel + audit log
        self.client.post('/api/v1/connectors', json={
            'connector_id': 'slack-secops',
            'connector_type': 'slack',
            'name': 'Slack SecOps',
            'url': 'http://mock-slack.local/webhook',
            'extra_config': {'events': ['new_emergency', 'sla_breach']},
            'secret': 'slack_mock',
        }, headers=admin_auth)
        with patch('urllib.request.urlopen'):
            n_res = self.client.post('/api/v1/notifications/send', json={
                'event_type': 'new_emergency', 'title': 'Emergency CVE', 'message': 'Patch immediately',
            }, headers=analyst_auth)
            self.assertEqual(n_res.status_code, 200)
        logs = self.client.get('/api/v1/notifications/logs', headers=analyst_auth).json['logs']
        self.assertGreaterEqual(len(logs), 1)
        self.assertEqual(logs[0]['status'], 'SENT')

    def test_44_operational_queues_health_and_team_metrics(self):
        """Phase 8.1, 8.2, 8.3: Operational queues, import/connector health, team aging & throughput."""
        analyst_auth = self._auth_header('analyst')

        q = self.client.get('/api/v1/metrics/queues', headers=analyst_auth)
        self.assertEqual(q.status_code, 200)
        for k in ('awaiting_triage', 'unowned', 'overdue_by_owner_and_sla', 'due_in_48h', 'reopened', 'pending_verification', 'counts'):
            self.assertIn(k, q.json)

        h = self.client.get('/api/v1/metrics/health', headers=analyst_auth)
        self.assertEqual(h.status_code, 200)
        for k in ('imports', 'connectors', 'stale_sources'):
            self.assertIn(k, h.json)

        tm = self.client.get('/api/v1/metrics/teams', headers=analyst_auth)
        self.assertEqual(tm.status_code, 200)
        for k in ('workload', 'aging', 'throughput_closed_per_week'):
            self.assertIn(k, tm.json)
        self.assertGreater(len(tm.json['workload']), 0)

    def test_45_executive_metrics_snapshots_and_recommendations(self):
        """Phase 8.4-8.9: Risk snapshots, synthetic history label, executive metrics, and deterministic recommendations."""
        analyst_auth = self._auth_header('analyst')

        ex = self.client.get('/api/v1/metrics/executive', headers=analyst_auth)
        self.assertEqual(ex.status_code, 200)
        data = ex.json
        for k in (
            'risk_trend', 'baseline_risk', 'current_risk', 'risk_reduction_pct',
            'mttr_by_urgency', 'sla_compliance_pct', 'risk_accepted',
            'business_service_heatmap', 'top_risky_business_services',
            'internet_facing_exposure', 'crown_jewel_exposure',
            'attack_paths_to_crown_jewels', 'top_risky_assets',
        ):
            self.assertIn(k, data)

        # Synthetic demo history is explicitly labeled and live snapshot exists after pipeline run
        labels = [s['label'] for s in data['risk_trend']]
        self.assertIn('synthetic demo history', labels)
        self.assertIn('live snapshot', labels)
        self.assertGreater(len(data['top_risky_assets']), 0)
        self.assertGreater(len(data['business_service_heatmap']), 0)

        # Deterministic recommendations
        rec = self.client.get('/api/v1/recommendations', headers=analyst_auth)
        self.assertEqual(rec.status_code, 200)
        recs = rec.json['recommendations']
        self.assertGreater(len(recs), 0)
        self.assertIn('risk_reduction_per_effort', recs[0])
        self.assertIn('paths_broken', recs[0])
        # Sorted descending by priority_score
        scores = [r['priority_score'] for r in recs]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_46_openapi_and_asset_crud(self):
        """Phase 9.1 & 9.7: OpenAPI 3.0.3 spec endpoint and asset edit/delete CRUD."""
        admin_auth = self._auth_header('admin')
        spec = self.client.get('/api/v1/openapi.json')
        self.assertEqual(spec.status_code, 200)
        self.assertEqual(spec.json['openapi'], '3.0.3')
        self.assertIn('/api/findings', spec.json['paths'])

        r_add = self.client.post('/api/assets', json={
            'asset_id': 'AST-TEST-99', 'name': 'temp-node-99', 'asset_type': 'vm',
            'business_service': 'Test', 'business_unit': 'QA', 'owner': 'qa', 'criticality': 'low',
        }, headers=admin_auth)
        self.assertEqual(r_add.status_code, 201)
        r_upd = self.client.put('/api/assets/AST-TEST-99', json={
            'name': 'temp-node-99-v2', 'asset_type': 'vm', 'business_service': 'Test',
            'business_unit': 'QA', 'owner': 'qa', 'criticality': 'medium',
        }, headers=admin_auth)
        self.assertEqual(r_upd.status_code, 200)
        self.assertEqual(self.client.delete('/api/assets/AST-TEST-99', headers=admin_auth).status_code, 200)

    def test_47_ai_redaction_and_records_used(self):
        """Phase 10.1, 10.2, 10.3, 10.7: Question filtering, secret redaction before provider, records_used, and outcome exec summary."""
        from unittest.mock import patch
        analyst_auth = self._auth_header('analyst')
        raw_secret = 'ghp_SyntheticAiPromptLeakTest98765432'
        captured = []

        class _FakeResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return json.dumps({'response': 'Mocked AI response'}).encode('utf-8')

        def _fake_urlopen(req, timeout=20):
            captured.append(req.data.decode('utf-8'))
            return _FakeResp()

        with patch('app.ai.providers.ollama_available', return_value=(True, 'llama3.2')), \
             patch('urllib.request.urlopen', side_effect=_fake_urlopen):
            res = self.client.post('/api/ask', json={
                'question': f'Analyze payment-api-prod for secret {raw_secret}'
            }, headers=analyst_auth)
            self.assertEqual(res.status_code, 200)
            self.assertIn('records_used', res.json)
            self.assertGreater(len(res.json['records_used']), 0)
            self.assertEqual(len(captured), 1)
            self.assertNotIn(raw_secret, captured[0])
            self.assertIn('[REDACTED_SECRET]', captured[0])

        # Outcome-based executive summary (Phase 10.7)
        with patch('app.ai.providers.get_gemini_key', return_value=''), \
             patch('app.ai.providers.ollama_available', return_value=(False, 'off')):
            ex = self.client.post('/api/ai/executive-summary', headers=analyst_auth)
            self.assertEqual(ex.status_code, 200)
            self.assertIn('SLA compliance', ex.json['answer'])
            self.assertIn('records_used', ex.json)

    def test_48_ai_10_question_benchmark(self):
        """Phase 10.4 & 10.6: 10 benchmark questions reported per backend + optional live AI check."""
        from unittest.mock import patch
        analyst_auth = self._auth_header('analyst')
        qa_pairs = [
            ('What is the top priority emergency finding?', 'FND-'),
            ('Why is FND-000001 urgent?', 'FND-000001'),
            ('Which tasks are overdue and what is SLA compliance?', 'SLA compliance'),
            ('Which findings are internet facing?', 'Internet-facing'),
            ('Show attack paths to crown jewels', 'attack path'),
            ('Which choke point should we fix first to cut paths?', 'recommended fixes'),
            ('Show ARBAC role-based attack patterns', 'ARBAC'),
            ('Summarize risk exceptions and expiring ones', 'exception'),
            ('Which tasks are due in 48 hours?', '48'),
            ('What are the top risky business services and assets?', 'Top risky services'),
        ]
        with patch('app.ai.providers.get_gemini_key', return_value=''), \
             patch('app.ai.providers.ollama_available', return_value=(False, 'off')):
            passed = 0
            for q, expected_substr in qa_pairs:
                r = self.client.post('/api/ask', json={'question': q}, headers=analyst_auth)
                self.assertEqual(r.status_code, 200, q)
                self.assertEqual(r.json['source'], 'rules')
                self.assertIn('records_used', r.json)
                if expected_substr.lower() in r.json['answer'].lower():
                    passed += 1
            self.assertEqual(passed, 10, f'Expected 10/10 rules pass rate, got {passed}/10')

        # Phase 10.6: Live AI check skips cleanly when no live Gemini/Ollama is configured
        st = self.client.get('/api/ai/status', headers=analyst_auth).json
        if not st['gemini_configured'] and not st['ollama_configured']:
            self.skipTest('No live Gemini or Ollama backend reachable; rules benchmark 10/10 verified')

    def test_49_ransomware_and_environment_scoring(self):
        """Phase 11.1 & 11.2: Ransomware campaign factor and asset environment (prod/test/dev) in scoring."""
        from backend.app.scoring.score import score_finding

        assets_map = {
            'A-PROD': {'asset_id': 'A-PROD', 'name': 'api-prod', 'criticality': 'medium', 'internet_exposed': False, 'sensitive_data': False, 'regulatory_relevance': False, 'environment': 'prod'},
            'A-DEV': {'asset_id': 'A-DEV', 'name': 'api-dev', 'criticality': 'medium', 'internet_exposed': False, 'sensitive_data': False, 'regulatory_relevance': False, 'environment': 'dev'},
        }
        intel = {
            'kev': ['CVE-RW-1'],
            'kev_ransomware': {'CVE-RW-1'},
            'epss': {'CVE-RW-1': 0.5},
            'weights': {'cvss': 30, 'kev': 20, 'epss': 15, 'internet': 10, 'criticality': 10, 'sensitive': 5, 'regulatory': 3, 'attack_path': 7, 'ransomware': 5, 'environment': 5},
        }
        sc_prod, _, _, fx_prod = score_finding({'asset_id': 'A-PROD', 'cve_id': 'CVE-RW-1', 'cvss_score': 7.5}, assets_map, intel, [])
        sc_dev, _, _, _ = score_finding({'asset_id': 'A-DEV', 'cve_id': 'CVE-RW-1', 'cvss_score': 7.5}, assets_map, intel, [])
        self.assertGreater(sc_prod, sc_dev)
        rw_f = next(x for x in fx_prod if x['factor'] == 'Ransomware Campaign')
        env_f = next(x for x in fx_prod if x['factor'] == 'Environment')
        self.assertEqual(rw_f['points'], 5.0)
        self.assertEqual(env_f['points'], 5.0)

    def test_50_scheduler_intel_refresh_and_sla_forecast(self):
        """Phase 11.3, 11.4, 11.5: Scheduled cycle, NVD/EPSS refresh with metadata, and SLA breach forecast."""
        admin_auth = self._auth_header('admin')
        analyst_auth = self._auth_header('analyst')

        r_sch = self.client.post('/api/v1/jobs/run-scheduled', headers=admin_auth)
        self.assertEqual(r_sch.status_code, 200)
        self.assertIn('canonical_findings', r_sch.json['summary'])
        st = self.client.get('/api/v1/jobs/schedule', headers=analyst_auth)
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.json['status'], 'ok')

        r_ref = self.client.post('/api/v1/feeds/refresh-intel', json={
            'source': 'nvd-epss-manual',
            'nvd': {'CVE-2026-1111': {'title': 'Refreshed CVE', 'cvss_score': 8.0, 'cwe': 'CWE-79', 'category': 'web-app'}},
            'epss': {'CVE-2026-1111': 0.82},
        }, headers=admin_auth)
        self.assertEqual(r_ref.status_code, 200)
        self.assertEqual(r_ref.json['nvd_updated'], 1)
        self.assertEqual(r_ref.json['epss_updated'], 1)
        feeds = self.client.get('/api/v1/feeds/status', headers=analyst_auth).json['feeds']
        self.assertTrue(any(f['feed_name'] == 'nvd' and f['source'] == 'nvd-epss-manual' for f in feeds))

        fc = self.client.get('/api/v1/sla/forecast', headers=analyst_auth)
        self.assertEqual(fc.status_code, 200)
        self.assertGreater(len(fc.json['forecast']), 0)
        self.assertIn('breach_probability', fc.json['forecast'][0])


if __name__ == '__main__':
    unittest.main()
