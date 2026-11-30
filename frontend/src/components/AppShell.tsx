import { useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { LogOut, Radio, Search } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { NAV_SECTIONS, formatRoleLabel } from '../auth/roles';
import { AiAssistantOverlay } from './AiAssistantOverlay';

const DEMO_STREAM_CVES = [
  { host: '10.10.1.15', asset: 'payment-api-prod', title: 'Live RCE in Payment Gateway Deserializer', cvss_score: 9.8, category: 'java-library', cwe: 'CWE-502' },
  { host: '10.10.1.22', asset: 'customer-portal-ui', title: 'Live XSS & Token Exfiltration in Portal UI', cvss_score: 8.6, category: 'web-app', cwe: 'CWE-79' },
  { host: '10.10.0.5', asset: 'lb-prod', title: 'Live TLS Session Ticket Memory Disclosure', cvss_score: 7.5, category: 'network', cwe: 'CWE-200' },
  { host: '10.10.3.10', asset: 'core-db-prod', title: 'Live Privilege Escalation in Core DB Engine', cvss_score: 9.1, category: 'database', cwe: 'CWE-269' },
  { host: '10.10.4.12', asset: 'iam-directory', title: 'Live SAML Assertion Signature Bypass', cvss_score: 9.4, category: 'iam', cwe: 'CWE-347' },
];

export function AppShell() {
  const { user, logout } = useAuth();
  const qc = useQueryClient();
  const loc = useLocation();
  const nav = useNavigate();
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [simActive, setSimActive] = useState(false);
  const [simStatus, setSimStatus] = useState('');
  const simCancelRef = useRef(false);

  const toggleSimulation = async () => {
    if (simActive) {
      simCancelRef.current = true;
      setSimActive(false);
      setSimStatus('Live CVE stream stopped.');
      return;
    }
    simCancelRef.current = false;
    setSimActive(true);
    const endTime = Date.now() + 2 * 60 * 1000;
    let count = 0;
    while (Date.now() < endTime && !simCancelRef.current) {
      const item = DEMO_STREAM_CVES[count % DEMO_STREAM_CVES.length];
      count++;
      const today = new Date().toISOString().slice(0, 10);
      const stamp = String(Date.now()).slice(-5);
      const cveId = `CVE-2026-${stamp}`;
      const secsLeft = Math.max(0, Math.ceil((endTime - Date.now()) / 1000));
      setSimStatus(`Live Stream #${count} (${secsLeft}s left): Ingesting ${cveId} on ${item.asset} (CVSS ${item.cvss_score})...`);
      try {
        await api.uploadScan([{ ...item, cve_id: cveId, first_seen: today }]);
        qc.invalidateQueries({ queryKey: ['findings'] });
        qc.invalidateQueries({ queryKey: ['op-queues'] });
        qc.invalidateQueries({ queryKey: ['op-health'] });
        qc.invalidateQueries({ queryKey: ['tasks'] });
        qc.invalidateQueries({ queryKey: ['executive-metrics'] });
        qc.invalidateQueries({ queryKey: ['sla-forecast'] });
        qc.invalidateQueries({ queryKey: ['team-metrics'] });
        qc.invalidateQueries({ queryKey: ['attack-paths-graph'] });
        setSimStatus(`Live Stream #${count} (${secsLeft}s left): Ingested & scored ${cveId} on ${item.asset}`);
      } catch (err) {
        setSimStatus(`Stream error on ${cveId}: ${err instanceof Error ? err.message : 'failed'}`);
        break;
      }
      if (Date.now() < endTime && !simCancelRef.current) {
        await new Promise((r) => setTimeout(r, 4000));
      }
    }
    setSimActive(false);
    if (!simCancelRef.current) {
      setSimStatus(`Live stream finished (${count} CVEs ingested over 2 mins).`);
    }
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((o) => !o);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  if (!user) return null;

  const visibleNav = NAV_SECTIONS.filter((s) => s.roles.includes(user.role));
  const filteredNav = visibleNav.filter((s) =>
    s.label.toLowerCase().includes(cmdQuery.trim().toLowerCase())
  );

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>

      <header className="command-bar">
        <div className="command-bar-inner">
          <div className="row-gap" style={{ gap: 12, minWidth: 0, flex: 1 }}>
            <Link to="/" className="brand" style={{ color: 'inherit', flexShrink: 0 }}>
              <div className="brand-mark" aria-hidden="true">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
                  <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
                  <path d="M9 12L11 14L15 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
              <span className="brand-title">IVMRP</span>
            </Link>

            <nav className="pill-nav" aria-label="Primary navigation">
              {visibleNav.map((s) => (
                <Link
                  key={s.id}
                  to={s.path}
                  aria-current={loc.pathname === s.path ? 'page' : undefined}
                  className={`pill-nav-item ${loc.pathname === s.path ? 'active' : ''}`}
                >
                  {s.label}
                </Link>
              ))}
            </nav>
          </div>

          <div className="row-gap" style={{ flexWrap: 'nowrap', flexShrink: 0 }}>
            <button
              type="button"
              className="cmd-k-btn"
              onClick={() => { setCmdQuery(''); setCmdOpen(true); }}
              aria-label="Quick navigation search"
            >
              <span className="row-gap" style={{ gap: 6 }}>
                <Search size={14} aria-hidden="true" />
                <span>Search</span>
              </span>
              <kbd>⌘K</kbd>
            </button>

            <span className="role-pill" title={`Signed in as ${user.username}`}>
              {formatRoleLabel(user.role, user.team)}
            </span>

            {(user.role === 'analyst' || user.role === 'admin') && (
              <button
                type="button"
                className="icon-btn"
                onClick={toggleSimulation}
                aria-label={simActive ? 'Stop live CVE ingestion simulation' : 'Start live CVE ingestion simulation'}
                title={simActive ? 'Stop live CVE stream' : 'Simulate live CVE ingestion'}
                style={simActive ? { borderColor: 'var(--primary)', color: 'var(--primary)' } : undefined}
              >
                <Radio size={16} />
              </button>
            )}

            <button
              type="button"
              className="icon-btn"
              onClick={async () => {
                await logout();
                nav('/', { replace: true });
              }}
              aria-label="Sign out"
              title="Sign out"
            >
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </header>

      <main id="main-content" className="content" tabIndex={-1}>
        <Outlet />
      </main>

      <AiAssistantOverlay />

      {simStatus && (
        <div
          role="status"
          className="card"
          style={{
            position: 'fixed',
            bottom: 20,
            left: 20,
            zIndex: 60,
            padding: '10px 14px',
            borderLeft: '4px solid var(--primary)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            maxWidth: 420,
            fontSize: 12.5,
          }}
        >
          <span>{simStatus}</span>
          {!simActive && (
            <button type="button" className="btn" style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setSimStatus('')}>
              Dismiss
            </button>
          )}
        </div>
      )}

      {cmdOpen && (
        <div className="drawer-backdrop" role="dialog" aria-modal="true" aria-label="Quick navigation" style={{ justifyContent: 'center', alignItems: 'flex-start', paddingTop: 90 }} onClick={() => setCmdOpen(false)}>
          <div className="card" style={{ width: 'min(480px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
            <input
              autoFocus
              className="input"
              aria-label="Search sections"
              placeholder="Type a section name..."
              value={cmdQuery}
              onChange={(e) => setCmdQuery(e.target.value)}
            />
            <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 4 }}>
              {filteredNav.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className="btn"
                  style={{ justifyContent: 'space-between' }}
                  onClick={() => { nav(s.path); setCmdOpen(false); }}
                >
                  <span>{s.label}</span>
                  <span className="font-mono muted">{s.path}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
