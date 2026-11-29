import { Link, Outlet, useLocation } from 'react-router-dom';
import { Moon, Sun, LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { NAV_SECTIONS } from '../auth/roles';

export function AppShell() {
  const { user, theme, toggleTheme, logout } = useAuth();
  const loc = useLocation();
  if (!user) return null;

  const visibleNav = NAV_SECTIONS.filter((s) => s.roles.includes(user.role));

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={18} /></div>
          <div>
            <div className="brand-title">Barclays IVMRP</div>
            <div className="brand-sub">Enterprise Risk Platform</div>
          </div>
        </div>
        <nav className="nav-list">
          {visibleNav.map((s) => (
            <Link
              key={s.id}
              to={s.path}
              className={`nav-item ${loc.pathname === s.path ? 'active' : ''}`}
            >
              {s.label}
            </Link>
          ))}
        </nav>
        <div className="muted" style={{ padding: '12px 10px 0', borderTop: '1px solid rgba(255,255,255,0.08)' }}>
          <div>Signed in: <strong>{user.username}</strong></div>
          <div>Role: <span style={{ textTransform: 'uppercase' }}>{user.role}</span>{user.team ? ` · ${user.team}` : ''}</div>
        </div>
      </aside>
      <div className="main-col">
        <header className="topbar">
          <div className="muted">Intelligent Vulnerability Management &amp; Remediation</div>
          <div className="row-gap">
            <button
              type="button"
              className="btn"
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
              onClick={toggleTheme}
            >
              {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
              {theme === 'light' ? 'Dark' : 'Light'}
            </button>
            <button type="button" className="btn" onClick={logout} aria-label="Sign out">
              <LogOut size={15} /> Sign out
            </button>
          </div>
        </header>
        <main id="main-content" className="content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
