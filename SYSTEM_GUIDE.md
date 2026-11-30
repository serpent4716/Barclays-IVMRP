# System Guide: What Was Built, How It Works, and How Well

This explains the whole platform: what exists, what is connected to what, how a new CVE flows through, who sees what, and how efficient it is. For setup and the task list see `PROJECT_REPORT.md`.

## 1. What has been done so far
| Round | Delivered |
|---|---|
| 1 | Flask backend, 6 role dashboards, one HTML page per API, risk engine, dedup, attack path, tasks/SLA, exceptions, audit log, rule-based assistant |
| 2 | 8 finding sources, real CVEs with fake assets, team routing and urgency, reassign, team-filtered queues, Gemini AI layer with `.env.example` and safe fallback |
| 3 | Measured speed, simulated a new-CVE flow, this guide, future-work section |
| 4 | Cleaner dashboard UI: user menu, first-visit welcome guide, glossary, clickable risks that open an explanation panel, new `/api/findings/<id>/detail` endpoint |
| 5 | **SQLite persistence layer (`data/ivmrp.db`)**, non-destructive pipeline re-runs (preserving task progress, custom routing, and approved exceptions), dynamic scanner upload API & UI (`/api/sources/upload`), and 8 automated test suites (`tests/test_platform.py`) |
| 6 | **Tiered AI layer**: Google Gemini API → Ollama local models (e.g. `deepseek-coder:latest`) → deterministic rules fallback. Automatic local model detection and zero-dependency HTTP communication |
| 7 | **Docker containerization & shared persistence**: `Dockerfile`, `docker-compose.yml` with persistent volume mount (`./data`), enterprise authentication (salted password hashes, signed cryptographic tokens, `/api/me`, `/api/users`), server-side team scoping, and live CISA KEV threat feed sync (`/api/feeds/sync`) |
| 8 | **Visual Analytics, Topology Canvas & Governance Automation**: Interactive Chart.js charts (doughnut, BU bar, team workload), interactive SVG network attack path topology diagram (`/api/attack-paths/graph`), real-time search & multi-filter bar, automated exception expiry & SLA escalation engine (`POST /api/jobs/check-sla-and-expiry`), dynamic governance config API & UI (`PUT /api/config`), and 17 automated test suites |
| 11 | **Product Completeness & Scheduling**: 10-factor risk scoring adding `known_ransomware_campaign_use` (`ransomware` weight) and asset `environment` (`prod`/`test`/`dev` with `environment` weight & routing); background scheduler (`backend/app/workflow/scheduler.py`) for SLA scans, exception expiry, connector pulls, KEV sync, and risk snapshots (`/api/v1/jobs/run-scheduled`, `/api/v1/jobs/schedule`); NVD & EPSS feed refresh with `feed_metadata` tracking shown in Governance UI (`/api/v1/feeds/refresh-intel`, `/api/v1/feeds/status`); and SLA breach likelihood forecast (`/api/v1/sla/forecast`) |

## 2. What we use
| Piece | Technology | Why |
|---|---|---|
| Backend | Python 3 + Flask + Gunicorn WSGI | Lightweight, production-ready, API-first |
| Deployment | Docker + Docker Compose | One-command setup (`docker compose up -d`) with `postgres:16-alpine` + Gunicorn (`--workers 2`); host networking bridges to local Ollama; `pgdata` volume persists state |
| Data store | PostgreSQL 16 + SQLAlchemy 2.0 + Alembic migrations | Multi-worker safe, zero in-memory cache; persists tasks, exceptions, assets, users, and audit logs permanently; backup/restore via `deploy/backup_db.sh` & `deploy/restore_db.sh` |
| Auth & Users | Salted password hashing (scrypt) + cryptographically signed tokens + `users` table | Real authentication with user management; automatically scopes task queues to a member's team (e.g. `backend-dev-team`) |
| Ingestion & Feeds | Parser registry (10 adapters) + `/api/v1/imports` + Live CISA KEV sync (`/api/feeds/sync`) | Auto-detects SARIF, Trivy, OWASP DC, SonarQube, Nessus XML, Qualys CSV, CycloneDX, Gitleaks, generic JSON/CSV; dry-run preview, background jobs, row error retry, replay, NVD snapshot enrichment, and auto-verification |
| Frontend | React 18 + TypeScript + Vite + React Query + Chart.js + ReactFlow | Role-differentiated SPA with Landing Page (`/`), OS/browser theme detection, interactive Chart.js analytics, ReactFlow attack-path & choke-point What-If decoder, and 2-minute live CVE stream simulator |
| AI | Multi-tier: Google Gemini REST API → Ollama Local Models → Deterministic Rules (`urllib`, no SDK) | Cloud AI (Gemini) when key is configured, offline on-prem LLM (Ollama) when available, and automatic rules fallback |
| Config | `.env` + Dynamic Governance API (`PUT /api/config`) | Keeps secrets safe while enabling dynamic tuning of scoring weights and SLA turnaround days |
| Quality | Automated test suite (`tests/test_platform.py` via `unittest`, 17 test suites) | Verifies RBAC, password security, team scoping, persistence, feed sync, attack paths graph, dynamic config, automated expiry jobs, and AI backends |

## 2b. UI guide (how to use the screens)
- **Home & Auth Portal (`index.html`):** The secure authentication portal with tabbed Sign In and Account Creation forms, input validation, and a quick-fill demo profile drawer for rapid testing across all organizational roles.
- **Top bar:** shows the brand logo with vector shield icon, page title, current user role and team chip, and a single, unified hamburger menu button.
- **Unified Hamburger Menu:** replaces separate scattered buttons with a consolidated dropdown containing the user profile chip, 1-click Light/Dark theme toggle, role switcher, Guide & Glossary, API Catalog, and a single, direct Sign Out action. Dark/Light preference instantly adapts the UI and persists across sessions.
- **Welcome banner:** shown on your first visit to each dashboard with a one-line purpose and tips. Click "Got it" to hide it.
- **Cards:** every card has a title and a one-line explanation of what it shows. Charts and badges use colors: red = emergency, orange = high, yellow = medium, green = low or on track.
- **Click any risk row** (top risks, all findings, task queue, overdue list, exceptions) to open the side panel: *What is this risk?*, *Why is it in our system?* (sources, asset, business context, KEV/EPSS, attack paths), *Why this score and urgency* (factor bars), *Who fixes it and by when*, *How to fix it*, an AI explanation button, and a request-exception box for roles allowed to raise exceptions.
- **Plain-English text** in the panel comes from the platform's own data and category rules (`CAT` in `app.py`); Gemini is only used when you press the AI button.
- **Quick Scan Upload:** in Admin and Analyst dashboards under the "Import and scoring pipeline" card, submit scan records dynamically without editing raw JSON files.
- **Sync CISA KEV:** click "Sync CISA KEV" to fetch the live CISA threat catalog and escalate affected findings to emergency in real time.
- **Interactive Visual Analytics (Round 8):** Executive, Analyst, and Manager views feature interactive Chart.js doughnut and bar charts for urgency breakdowns, BU risk, and team workloads with automatic theme contrast adjustments.
- **Attack Path Topology Canvas (Round 8):** Visual SVG rendering of internet ingress perimeter nodes, intermediate application hops, and crown jewel targets with active attack traversal highlighting. Clicking any node inspects asset criticality, IP, and open vulnerabilities.
- **Real-Time Client-Side Search (Round 8):** Instantaneous search and multi-urgency filter bar above findings and task tables.
- **Alert Center & Automated Expiry Job (Round 8):** "Run SLA & Expiry Scan" button triggers `/api/jobs/check-sla-and-expiry` to automatically expire outdated exceptions and escalate overdue tasks.
- **Dynamic Governance Config (Round 8):** Admins can dynamically adjust intel scoring weights and SLA turnaround days directly in the UI via `PUT /api/config`.

## 3. File map
| Path | Role |
|---|---|
| `deploy/Dockerfile` | Multi-stage, non-root container image running Gunicorn production server (`app:create_app()`) |
| `docker-compose.yml` / `deploy/docker-compose.yml` | Container orchestration with `./data` volume persistence and host networking |
| `README.md` | Standard GitHub project overview, quickstart, role logins, testing, and API guide |
| `backend/app/` | Modular Flask application factory (`create_app()`), blueprints (`api/`), `core/`, `auth/`, `ingest/`, `scoring/`, `graph/`, `workflow/`, `ai/`, `db/`, `integrations/` |
| `data/ivmrp.db` | Persistent SQLite database (WAL mode; git-ignored) storing findings, tasks, exceptions, users, categories, prompts, and audit log |
| `data/seed/` | Seed JSON data (`assets.json`, `intel.json`, `sources.json`, `teams.json`, `categories.json`, `prompts.json`) |
| `static/` | Login & signup portal, 6 dashboards, 34 API pages (`static/api_*.html`, index: `api_index.html`), `app.js`, `style.css` |
| `tests/backend/test_platform.py` | 18 automated test suites verifying app factory, auth, team scoping, pipeline, persistence, scoring, RBAC, feeds, topology graph, dynamic config, automated jobs, and AI |
| `.env.example` / `.env` | Environment configuration (Gemini keys, Ollama host, port, secrets) |

## 4. How everything is connected

```mermaid
flowchart TD
    subgraph S1["1. Ingestion Layer"]
        SRC["Sources: 8 Scanner Feeds & Dynamic Uploads (/api/sources/upload)"]
        KEV["Live Threat Feeds: CISA KEV Sync (/api/feeds/sync)"]
        INTEL["Threat Intel: NVD CVSS/CWE, EPSS Probability"]
        AST["Asset Inventory: 12 Systems, Criticality & Topology"]
    end

    subgraph S2["2. Normalization & Deduplication"]
        NORM["1. Normalize: Field-Mapping Engine to Canonical Schema"]
        RESOLV["2. Resolve Asset: IP / Hostname / Aliases to Asset ID"]
        DEDUP["3. Deduplicate: Merge (Vulnerability, Asset), Earliest Timestamp"]
    end

    subgraph S3["3. Enrichment & Attack Path Finding"]
        ENRICH["4. Threat Enrichment: Attach CVSS, CISA KEV Flag & EPSS Score"]
        PATH["5. Graph Pathfinding: BFS Traversal from Ingress to Crown Jewels"]
    end

    subgraph S4["4. Risk Scoring & SLA Routing"]
        SCORE["6. Deterministic 0–100 Scoring: 8 Dynamic Weighted Intel Factors"]
        URG["7. SLA Urgency Assignment: EMERGENCY (2d), HIGH (7d), MED (30d), LOW (90d)"]
        ROUTE["8. Automated Routing: Weakness Category to Assigned Engineering Team"]
    end

    subgraph S5["5. Non-Destructive Persistence"]
        DB[("SQLite WAL: data/ivmrp.db<br>• Preserves in-progress statuses<br>• Preserves team reassignments<br>• Preserves approved exceptions<br>• Permanent immutable audit trail")]
    end

    subgraph S6["6. Presentation, Governance & AI"]
        API["REST API & RBAC (6 Roles, Token Authentication & Team Scoping)"]
        DASH["6 Role Dashboards & Visual Analytics (Chart.js, SVG Topology, KPI Cards)"]
        AI["Multi-Tier AI Engine: Gemini API → Ollama Local → Rules Fallback"]
        JOBS["Automated SLA & Exception Expiry Engine (/api/jobs/check-sla-and-expiry)"]
    end

    SRC --> NORM
    NORM --> RESOLV
    AST -.-> RESOLV
    RESOLV --> DEDUP
    INTEL -.-> ENRICH
    KEV -.-> ENRICH
    DEDUP --> ENRICH
    AST -.-> PATH
    ENRICH --> PATH
    PATH --> SCORE
    SCORE --> URG
    URG --> ROUTE
    ROUTE --> DB
    DB <--> API
    API --> DASH
    API --> AI
    API <--> JOBS
```

```
 Sources (8 pre-configured JSON feeds + dynamic uploads via API/UI)   Intel: CVSS/CWE (NVD), KEV, EPSS     Assets + relationships
                            |                                                         |                                    |
                            v                                                         |                                    |
                 1 NORMALIZE (field-mapping config) -> common schema                  |                                    |
                            v                                                         |                                    |
                 2 RESOLVE ASSET (IP / hostname / alias -> asset_id) <---------------------------------------------+
                            v    (unmapped -> import-error list)
                 3 DEDUPLICATE on (vulnerability, asset): merge sources, keep earliest first_seen
                            v
                 4 ENRICH: CVSS/CWE/category from NVD data, KEV flag, EPSS            <-----+
                            v
                 5 ATTACK PATH: internet-exposed asset -> ... -> crown jewel (BFS)     <-----+ relationships
                            v
                 6 SCORE 0-100 (8 weighted factors, explainable)   -> risk level
                            v
                 7 URGENCY: EMERGENCY / HIGH / MEDIUM / LOW  (+ SLA days)
                            v
                 8 ROUTE to fixing team by vulnerability category (business owner kept separately)
                            v
                 9 PERSIST NON-DESTRUCTIVELY (SQLite: data/ivmrp.db)
                   * Inserts new findings & tasks
                   * PRESERVES user status (IN_PROGRESS/REMEDIATED/CLOSED)
                   * PRESERVES reassignments & approved exceptions
                   * Permanently records audit trail
                            v
 REST API (RBAC)  ->  Dashboards / API pages / AI assistant (Gemini explains, never decides)
```

## 5. A new CVE appears: the flow
I simulated this with a made-up `CVE-2026-9999` (CVSS 9.8) found by the Agent Scanner on `api-gateway`.
1. **Dynamic Ingestion:** Scanners submit findings via `POST /api/sources/upload` (JSON or CSV), or catalogue records are added to intel.
2. **Pipeline run** (`POST /api/pipeline/run` or upload trigger): the record is normalized, matched to `api-gateway`, deduplicated, and enriched.
3. **Result without KEV:** score **52, MEDIUM**, routed to **backend-dev-team** (category java-library), due in 30 days.
4. **When CISA adds it to KEV** (we add the KEV flag and rerun): score **72**, urgency **EMERGENCY** because it is now known-exploited and `api-gateway` is internet-facing, due in 2 days.
5. A task appears in the backend-dev-team queue and on the manager's overdue/workload views once late; every step is recorded in the permanent SQLite audit log.
6. **State Preservation (Round 5):** When developers update status (`IN_PROGRESS`), managers reassign teams, or exceptions are granted, subsequent pipeline runs or new scan uploads **never reset these changes**.

## 6. Who sees and can do what
| Role | Dashboard shows | Can change things? |
|---|---|---|
| Executive / CISO | KPIs, findings by urgency, risk trend & history, risk by business unit, top risks with CVE and fixing team, top risky assets, attack paths, expiring exceptions, AI summary | Read-only |
| Security Analyst | KPIs, urgency, risk trend, pipeline & CISA sync, all findings, top risky assets, sources, attack paths, expiring exceptions, AI assistant, exceptions | Run pipeline, sync feeds, upload scans, update/reassign tasks, request exceptions |
| Vulnerability / BU Manager | KPIs, team workload, overdue and escalated tasks, task queue, top risky assets, expiring exceptions, exceptions, tickets | Update/reassign tasks, approve/reject exceptions, run SLA scan |
| Fix team / Asset owner | Scoped team task queue (backend, frontend, infra, network, DBA, platform, cloud, IAM), exceptions, AI assistant | Update task status, request exceptions |
| Auditor | Expiring exceptions, exceptions, audit trail, routing rules, scoring config | Read-only |
| Platform Admin | KPIs, risk trend, AI status, pipeline & feeds, sources, routing, assets, top risky assets, expiring exceptions, dynamic config, audit, tickets | Everything, including adding assets, tuning weights/SLAs, and running pipeline |

**Access Control & Server-Side Team Scoping (Implemented in Round 7):**
- Authentication & permissions are strictly verified server-side on every API endpoint (HTTP 401 for missing/invalid bearer tokens, HTTP 403 for unauthorized roles).
- **Server-Side Team Scoping**: For users authenticated under the `owner` role, the server enforces team isolation directly at the database query level (`/api/tasks` automatically resolves the user's registered team, e.g. `backend-dev-team`, and returns only tasks belonging to their assigned team).
- **Cross-Team Governance Visibility**: Higher governance and triage roles (`admin`, `manager`, `analyst`, `executive`, and `auditor`) retain system-wide visibility across all teams by architectural design, enabling managerial workload balancing, cross-team escalations, and executive risk rollups. Non-owner roles can use the team selector as a triage filter.

## 7. How the score and urgency work
- **Score (0-100):** CVSS x30, known exploited 20, EPSS x15, internet exposure 10, asset criticality up to 10, sensitive data 5, regulatory 3, attack path 7. Every finding returns the per-factor breakdown (`/api/findings/<id>/risk`).
- **Urgency:** EMERGENCY (score >= 80, or known-exploited and internet-facing; 2 days), HIGH (>= 60; 7 days), MEDIUM (>= 40; 30 days), LOW (90 days).
- **Proof from the data:** the xz backdoor (CVSS 10.0) on a dev laptop scores 32 and can wait; Log4Shell on the payment API scores 100 and is an emergency.

## 8. How efficient is it? (measured)
Measured with Flask WSGI / Gunicorn and SQLite WAL mode on the demonstration environment:
| Benchmark / Metric | Verified Result | Notes |
|---|---|---|
| Ingestion & scoring pipeline (demo data: 24 raw records, 12 assets) | **6.3 ms** | Deduplicates, enriches KEV/EPSS, resolves assets, calculates attack paths, and upserts tasks non-destructively |
| Authenticated API latency (`/api/findings`, `/api/tasks`, `/api/analytics`) | **0.3 to 0.5 ms** | Sub-millisecond response time with server-side token validation |
| Automated integration test suite (`tests/test_platform.py`, 17 test suites) | **3.9 to 5.0 seconds** | 17 comprehensive unit/integration test suites executing end-to-end against live SQLite DB |
| Local AI inference latency (Ollama `deepseek-coder:latest`) | **~1.2 to 2.4 seconds** | Completely offline, on-premise local model inference via HTTP |
| CISA KEV live catalog sync (`POST /api/feeds/sync`) | **~1.8 seconds** | Streams and parses 1,770+ live CVEs from official CISA JSON feed and recalculates urgency |

Automation value on the demo data: 24 raw records from 8 tools became 18 findings (5 duplicates merged, 1 unmatched record logged), each already scored, prioritised, routed to a team and given a due date, which is the manual triage work the project aims to remove.

Resolved Inefficiencies:
- **Persistence Solved (Round 5):** Replaced volatile in-memory storage with SQLite (`data/ivmrp.db`). Pipeline re-runs and server restarts now preserve tasks, assignments, exceptions, and audit records permanently.
- **Dynamic Ingestion (Round 5):** Added `POST /api/sources/upload` and UI component for ingesting scans without manual configuration file edits.
- **Verification Solved (Round 5):** Added automated test suite covering RBAC, deduplication, scoring math, BFS attack paths, persistence, and AI fallback.

Resolved Inefficiencies & Security:
- **Enterprise Authentication (Round 7):** Replaced mock tokens with cryptographically signed tokens (`itsdangerous.URLSafeTimedSerializer`) and salted password hashes (`scrypt`/`pbkdf2`).
- **Server-Side Team Scoping (Round 7):** When a fix team member (`owner` role) accesses `/api/tasks`, their queue is automatically scoped to their assigned team (e.g. `backend-dev-team`).
- **Docker Portability (Round 7):** Containerized using multi-stage Docker and Gunicorn WSGI. Persistent `./data` volume guarantees shared state across team members.
- **Threat Intelligence Sync (Round 7):** Automated CISA KEV sync (`POST /api/feeds/sync`) pulls 1,700+ live CVEs and recalculates urgency in real time.
- **Visual Analytics & Topology (Round 8):** Replaced static tables and text bars with interactive Chart.js charts and an SVG network attack path topology diagram.
- **Automated Governance Housekeeping (Round 8):** Automated exception expiry and SLA escalation scan (`POST /api/jobs/check-sla-and-expiry`) eliminates risk rotting and manually tracking deadlines.
- **Dynamic Governance Tuning (Round 8):** Allowed administrators to tune scoring weights and SLA turnaround days via `PUT /api/config` and UI controls without editing database rows or code.

Remaining Inefficiencies and Risks:
- The attack-path search lists every path with no length limit; on a large, densely connected graph it could become slow.
- Production HTTPS/TLS termination should be handled via Nginx reverse proxy or cloud ingress.

## 9. Security notes
- API key stays server-side, is never returned by any endpoint, and `.env` is git-ignored.
- Passwords are securely hashed with salted cryptographic algorithms and verified via `check_password_hash`.
- Session tokens are cryptographically signed with server secrets and time-limited.
- The audit log is stored in the PostgreSQL database permanently, surviving re-runs and restarts.
- Secret-leak findings (`secret_exposure`) are masked at the ingestion boundary (`****` + salted SHA-256 fingerprint) and redacted by `backend/app/ai/redaction.py` before any database write, log entry, API response, or outbound AI prompt.

## 10. Delivery history
| Round | Focus | Deliverables |
|---|---|---|
| 1 | Prototype foundation | Flask backend, 6 role dashboards, 24 API pages, scoring engine, deduplication, BFS attack path, SLA tasks, exceptions, in-memory audit log, rules assistant |
| 2 | Threat intel & AI | 8 finding sources, real CVE catalog, team routing, urgency SLAs, reassignments, Gemini AI layer with rules fallback |
| 3 | Performance & flow | Benchmarking, new-CVE simulation walkthrough, initial system guide |
| 4 | UI Redesign | Navigation menu, welcome guide, glossary, clickable risk explanation side drawer, `/api/findings/<id>/detail` endpoint |
| 5 | Persistence & Robustness | SQLite database layer (`db.py`), non-destructive pipeline upserts, dynamic scan file upload (`/api/sources/upload`), automated test suite (`tests/test_platform.py`), updated system guide |
| 6 | Multi-Tier AI Engine | Tiered AI fallback: Google Gemini API → Ollama Local Models (`deepseek-coder:latest`) → deterministic rules. Automatic local model detection and UI backend indicator |
| 7 | Enterprise Portability & Auth | Docker containerization (`Dockerfile`, `docker-compose.yml`), persistent shared `./data` volume, salted password hashing, signed sessions, team scoping, user management (`/api/me`, `/api/users`), and live CISA KEV feed sync (`/api/feeds/sync`) |
| 8 | **Visual Analytics, Topology Canvas & Automation** | **Interactive Chart.js visualizations (urgency doughnut, BU bar, team workload), interactive SVG network topology diagram (`/api/attack-paths/graph`), real-time search & multi-filter bar, automated exception expiry & SLA escalation engine (`POST /api/jobs/check-sla-and-expiry`), dynamic governance config API (`PUT /api/config`), and 17 automated test suites** |

| Phase 0 | **Repository Reorganisation & App Factory** | **Moved backend into `backend/app/` (`api/`, `core/`, `auth/`, `ingest/`, `scoring/`, `graph/`, `workflow/`, `ai/`, `db/`, `integrations/`), split routes into Flask blueprints + `create_app()`, removed global `S`/`AUDIT` dicts, moved `CAT` and AI prompts into DB tables (`category_guidance`, `ai_prompts`) seeded from `data/seed/`, updated `deploy/` & `tests/backend/` (18 passing tests)** |
| Phase 1 | **PostgreSQL Migration & Multi-Worker Persistence** | **Replaced SQLite with PostgreSQL 16 + SQLAlchemy 2.0 ORM (`models.py`) + Alembic migrations (`0001_initial_schema`), added `postgres` service with `pgdata` volume & healthcheck to `docker-compose.yml`, idempotent seed script (`seed_db.py`), required DB indexes, `pg_dump`/`pg_restore` backup scripts (`deploy/backup_db.sh`, `deploy/restore_db.sh`), and `testcontainers` PostgreSQL test suite (19/19 passing)** |
| Phase 2 | **Security Hardening & Bug Fixes** | **Removed passwordless `tok-<role>` tokens, hardened `/api/signup` (forces `analyst`, rejects public `admin`, `ALLOW_PUBLIC_SIGNUP`), enforced `SECRET_KEY` & non-demo passwords when `DEMO_MODE!=1`, enforced strict server-side `owner` team scoping across all endpoints, added login lockout (`429`), password policy, token `jti` revocation (`POST /api/logout`), fixed reassign audit `old -> new` & username attribution, and surfaced KEV sync `source` (`live`/`fallback`) + `degraded` status (26/26 tests passing)** |
| Phase 3 | **Ingestion Framework & Scanner Adapters** | **Built parser registry (`registry.py`) with 10 adapters (`sarif`, `trivy`, `owasp_dc`, `sonarqube`, `nessus`, `qualys_csv`, `cyclonedx`, `gitleaks`, `generic_json`, `generic_csv`), background import jobs (`/api/v1/imports`), dry-run preview (`/api/v1/imports/preview`), import history/replay/error-retry, editable source mappings (`/api/v1/sources/<id>/mapping`), unknown CVE `pending_enrichment` + `nvd_snapshot.json` + `/api/v1/intel/vulnerabilities`, auto-verification & reopen on rescan, and 10 fixture files in `tests/fixtures/` (30/30 tests passing)** |
| Phase 4 | **Secret-Leak Findings & Boundary Masking** | **Added `secret_exposure` findings (`0004_phase4_secrets` Alembic migration, `finding_type`, `secret_fingerprint`, `secret_metadata_json`), boundary masking & salted SHA-256 fingerprinting (`backend/app/ingest/masking.py`), fingerprint deduplication (`dedup.py`, `jobs.py`), secret-exposure risk scoring (`_score_secret_exposure()`), regex redaction filter (`backend/app/ai/redaction.py`) applied to AI prompts, `audit_event`, and `log_audit`, UI `"value hidden by policy"` masked drawer card + rotate/revoke/purge guidance (`categories.json`, `static/app.js`), and zero-leakage/scoring tests (32/32 tests passing)** |
| Phase 5 | **Real Attack Path Engine & ARBAC Role Patterns** | **Replaced static BFS with NetworkX `DiGraph` engine (`path_engine.py`, `max_hops=6` cap, `O(V+E)` reachability pre-filter), extended `asset_relationships` (`edge_type`, `direction`, `protocol`, `port`, `source`, `confidence`) + `0005_phase5_attack_paths` Alembic migration, added ARBAC97 role-based attack pattern engine (`arbac.py`, `arbac_rules` table, `UA`/`CR`/`PA` escalation + derived trust edges), relationship CRUD & JSON/CSV CMDB import adapter (`relationships.py`), hop-feasibility gating (`foothold_findings_for_asset` & leaked secrets), ranked path risk, choke points (`"Fix ... first to cut N path(s)"`), non-destructive what-if simulator (`/api/v1/attack-paths/what-if`), timestamped `attack_path_snapshots`, path-count/hop-length scoring influence, and 2,000-asset topology/perf tests (35/35 tests passing)** |
| Phase 6 | **Operational Workflows, SLA, Exceptions & Traceability** | **Added `0006_phase6_workflows` Alembic migration (`ownership_rules`, `reassignment_history`, `task_notes`, `sla_breach_events`, `sla_escalation_rules`, `finding_timeline`), priority ownership evaluation (`ownership.py`) + unowned queue & save-as-rule, mandatory reassignment reason + history (`/api/v1/tasks/<id>/reassign`), strict remediation state machine (`state_machine.py`) + notes/evidence & verifier role, SLA breach escalation & pause/resume on exception + aging report (`/api/v1/sla/aging`), exception types/required fields/multi-approver emergency routing/14-7-1d reminders/HTML review pack (`/api/v1/exceptions/<id>/review-pack`), chronological finding timeline with score factor diffs (`/api/v1/findings/<id>/timeline`), deterministic Why panel (`/api/v1/findings/<id>/why`), and SHA-256 hash-chained audit log with CSV export & `/api/v1/audit/verify` (40/40 tests passing)** |
| Phase 7 | **Integrations & Plug-and-Play Connectivity** | **Added `0007_phase7_integrations` Alembic migration (`api_keys`, `ingest_idempotency`, `connector_configs`, `external_tickets`, `notification_logs`), hashed machine API keys (`/api/v1/api-keys` create/rotate/revoke), idempotent machine ingest (`/api/v1/ingest/<source_slug>`), Jenkins snippet (`deploy/Jenkinsfile.snippet`) + quality gate (`/api/v1/gate`), authenticated connector secret encryption (`crypto.py`), pull connectors (`SonarQubeConnector`, `GitHubCodeScanningConnector`) + webhooks, JIRA REST v3 & ServiceNow Table API ticketing adapters with two-way webhook sync & retry queue (replacing fake `/api/tickets`), Slack/Teams/SMTP notification channels with send logs, UI `integrations` widget with Test Connection, and mocked integration tests (43/43 tests passing)** |
| Phase 8 | **Metrics & Reporting Backend** | **Added `0008_phase8_metrics` Alembic migration (`risk_snapshots` table written on every pipeline run + 4 weeks of seeded `"synthetic demo history"`), operational queue views (`/api/v1/metrics/queues`), import & connector health (`/api/v1/metrics/health`), per-team workload/aging/throughput (`/api/v1/metrics/teams`), executive outcome metrics (`/api/v1/metrics/executive`: risk trend, baseline reduction %, MTTR by urgency, SLA compliance %, accepted/expiring exceptions, business-service heatmap, top risky assets, internet/crown-jewel exposure, attack path trend), and deterministic effort/path-breaking recommendations (`/api/v1/recommendations`) (45/45 tests passing)** |
| Phase 9 | **Enterprise React + TypeScript Frontend** | **Built `frontend/` with Vite, React 18, TypeScript, React Router, TanStack Query, Chart.js, `@xyflow/react`, and typed API client (`client.ts`) backed by `/api/v1/openapi.json`; added Barclays-inspired light/dark design system (`theme.css`), role-guarded sidebar (`AppShell.tsx`, `roles.ts`), shared `DataTable` / `DetailDrawer` / badges, 12 dedicated role-scoped screens (`Executive`, `Overview`, `Findings`, `Assets`, `Attack Paths`, `Remediation`, `Exceptions`, `Imports`, `Integrations & API`, `Audit`, `Governance`, `Assistant`), plus Vitest + Testing Library + `axe-core` (4/4 passing) and Playwright E2E spec (`46/46` backend tests passing)** |
| Phase 10 | **Context-Aware AI Layer & Outcome Summaries** | **Replaced static top-15 context in `prompts.py` with question-aware filtering (`filter_findings_for_question`: CVE, finding ID, asset, team, BU, urgency, secret, KEV) + rich executive, queue, choke-point, ARBAC, exception, and connector telemetry; added comprehensive deterministic `answer_with_rules()`; applied Phase 4 redaction before every provider; preferred general chat models in `ollama_available()`; returned and rendered `records_used` in `AiAssistantOverlay` / `AssistantPage`; switched `/api/ai/executive-summary` to Phase 8 outcome metrics; and added 10-question benchmark + redaction tests (48/48 backend tests passing)** |

## 11. What is still pending
Live Gemini check with a real key; automated live NVD/EPSS scheduled cron feeds; graph database (Neo4j) for billion-edge traversal; notifications (Slack/email); CI/CD pipeline. The full table of what to add and which technology to use is in section 11 of `PROJECT_REPORT.md`.
