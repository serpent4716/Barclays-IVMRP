import { useEffect, useState } from 'react';
import { Link, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { Moon, Sun, LogOut, Search } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { NAV_SECTIONS } from '../auth/roles';
import { AiAssistantOverlay } from './AiAssistantOverlay';

export function AppShell() {
  const { user, theme, toggleTheme, logout } = useAuth();
  const loc = useLocation();
  const nav = useNavigate();
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');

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

            <button
              type="button"
              className="icon-btn"
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
              onClick={toggleTheme}
            >
              {theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}
            </button>

            <span className="role-pill" title={`Signed in as ${user.username}`}>
              {user.role}
            </span>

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
