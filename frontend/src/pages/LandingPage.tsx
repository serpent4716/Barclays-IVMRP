import { Link, useNavigate } from 'react-router-dom';
import {
  ShieldCheck,
  Network,
  Radar,
  Clock,
  RefreshCw,
  Sparkles,
  Moon,
  Sun,
  ArrowRight,
  LogOut,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { defaultPathForRole } from '../auth/roles';

const CAPABILITIES = [
  {
    icon: ShieldCheck,
    title: '10-Factor Risk Scoring',
    desc: 'Deterministic 0–100 scoring combining CVSS, CISA KEV, ransomware campaign usage, EPSS probability, internet exposure, and asset environment.',
  },
  {
    icon: Network,
    title: 'Attack Path Topology',
    desc: 'Graph traversal from internet-facing ingress nodes through lateral hops to crown-jewel banking assets with choke-point detection.',
  },
  {
    icon: Radar,
    title: 'Unified Scanner Ingestion',
    desc: '10+ auto-detected adapters (SARIF, Trivy, SonarQube, Nessus, Qualys, CycloneDX, Gitleaks) with deduplication and secret masking.',
  },
  {
    icon: Clock,
    title: 'SLA & Exception Governance',
    desc: 'Priority ownership routing, SLA breach likelihood forecasting, multi-step emergency exception approvals, and hash-chained audit logs.',
  },
  {
    icon: RefreshCw,
    title: 'Scheduled Feeds & Ticketing',
    desc: 'Automated NVD, EPSS, and CISA KEV feed refreshes alongside background SLA scans and two-way JIRA/ServiceNow sync.',
  },
  {
    icon: Sparkles,
    title: 'Context-Aware AI Copilot',
    desc: 'Tiered Gemini, local Ollama, and deterministic rules assistant with automatic secret redaction and live workspace context.',
  },
];

const ROLES = [
  { name: 'Executive', desc: 'Risk posture trends, business-unit exposure, and remediation outcomes' },
  { name: 'Security Analyst', desc: 'Triage queues, factor breakdowns, attack paths, and scanner imports' },
  { name: 'Remediation Owner', desc: 'Team-scoped fix queues, SLA deadlines, and exception requests' },
  { name: 'Verifier', desc: 'Independent fix validation and closure verification workflows' },
  { name: 'Auditor', desc: 'Tamper-evident hash-chained audit logs and compliance review packs' },
  { name: 'Platform Admin', desc: 'Scoring weights, SLA thresholds, connectors, API keys, and users' },
];

export function LandingPage() {
  const { user, theme, toggleTheme, logout } = useAuth();
  const nav = useNavigate();

  const handleLogout = async () => {
    await logout();
    nav('/', { replace: true });
  };

  return (
    <div className="auth-page obsidian-grid" style={{ justifyContent: 'flex-start' }}>
      <header className="auth-topbar" style={{ maxWidth: 1200, width: '100%', margin: '0 auto' }}>
        <Link to="/" className="brand" style={{ color: 'inherit' }}>
          <div className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinejoin="round"
              />
              <path d="M9 12L11 14L15 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <span className="brand-title">IVMRP</span>
        </Link>

        <div className="row-gap">
          <button
            type="button"
            className="icon-btn"
            aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
            onClick={toggleTheme}
          >
            {theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}
          </button>

          {user ? (
            <>
              <Link to={defaultPathForRole(user.role)} className="btn btn-primary">
                Open Workspace
                <ArrowRight size={15} />
              </Link>
              <button type="button" className="btn" onClick={handleLogout}>
                <LogOut size={15} />
                Sign Out
              </button>
            </>
          ) : (
            <>
              <Link to="/login" className="btn">
                Sign In
              </Link>
              <Link to="/login?mode=signup" className="btn btn-primary">
                Sign Up
              </Link>
            </>
          )}
        </div>
      </header>

      <main
        style={{
          maxWidth: 1200,
          width: '100%',
          margin: '0 auto',
          padding: '32px 24px 56px',
          display: 'flex',
          flexDirection: 'column',
          gap: 32,
        }}
      >
        <section className="card" style={{ padding: '36px 32px' }}>
          <span className="page-eyebrow">Enterprise Banking Security Command</span>
          <h1 style={{ margin: '6px 0 12px', fontSize: 36, lineHeight: 1.15, letterSpacing: '-0.02em', maxWidth: 780 }}>
            Intelligent Vulnerability Management &amp; Risk Prioritization
          </h1>
          <p className="page-sub" style={{ fontSize: 15, maxWidth: 720, lineHeight: 1.6 }}>
            IVMRP unifies multi-scanner security findings, live threat intelligence (CISA KEV, EPSS, NVD), asset business
            criticality, and network attack-path analysis into deterministic risk scores, automated team routing, and
            verifiable SLA governance.
          </p>

          <div className="row-gap" style={{ marginTop: 24 }}>
            {user ? (
              <Link to={defaultPathForRole(user.role)} className="btn btn-primary">
                Continue as {user.username} ({user.role})
                <ArrowRight size={15} />
              </Link>
            ) : (
              <>
                <Link to="/login" className="btn btn-primary">
                  Sign In to Workspace
                  <ArrowRight size={15} />
                </Link>
                <Link to="/login?mode=signup" className="btn">
                  Create Account
                </Link>
              </>
            )}
          </div>
        </section>

        <section aria-labelledby="capabilities-heading">
          <h2 id="capabilities-heading" style={{ margin: '0 0 14px', fontSize: 20 }}>
            Core Platform Capabilities
          </h2>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))' }}>
            {CAPABILITIES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="row-gap">
                  <div className="brand-mark" style={{ width: 32, height: 32 }} aria-hidden="true">
                    <Icon size={16} />
                  </div>
                  <h3 style={{ margin: 0, fontSize: 16 }}>{title}</h3>
                </div>
                <p className="muted" style={{ margin: 0, lineHeight: 1.55 }}>
                  {desc}
                </p>
              </div>
            ))}
          </div>
        </section>

        <section aria-labelledby="roles-heading" className="card">
          <h2 id="roles-heading" style={{ margin: '0 0 14px', fontSize: 20 }}>
            Role-Scoped Workspaces
          </h2>
          <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
            {ROLES.map((r) => (
              <div
                key={r.name}
                style={{
                  padding: '12px 14px',
                  borderRadius: 10,
                  border: '1px solid var(--border)',
                  background: 'var(--surface-alt)',
                }}
              >
                <div style={{ fontWeight: 600, marginBottom: 4 }}>{r.name}</div>
                <div className="muted" style={{ fontSize: 13 }}>
                  {r.desc}
                </div>
              </div>
            ))}
          </div>
        </section>
      </main>
    </div>
  );
}
