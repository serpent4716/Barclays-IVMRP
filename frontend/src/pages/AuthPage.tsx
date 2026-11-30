import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { Eye, EyeOff, Info } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { defaultPathForRole, ROLE_LABELS, TEAM_OPTIONS } from '../auth/roles';
import type { Role } from '../api/client';

export function AuthPage() {
  const { login, signup } = useAuth();
  const nav = useNavigate();
  const [searchParams] = useSearchParams();
  const [mode, setMode] = useState<'login' | 'signup'>(
    searchParams.get('mode') === 'signup' ? 'signup' : 'login'
  );

  useEffect(() => {
    setMode(searchParams.get('mode') === 'signup' ? 'signup' : 'login');
  }, [searchParams]);
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('analyst123');
  const [role, setRole] = useState<Role>('analyst');
  const [team, setTeam] = useState(TEAM_OPTIONS[0]);
  const [showPwd, setShowPwd] = useState(false);
  const [fullName, setFullName] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const user = mode === 'login'
        ? await login(username, password, role, role === 'owner' ? team : undefined)
        : await signup(username, password, fullName, role, role === 'owner' ? team : undefined);
      nav(defaultPathForRole(user.role), { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-page obsidian-grid">
      <header className="auth-topbar">
        <Link to="/" className="brand" style={{ color: 'inherit' }}>
          <div className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
              <path d="M9 12L11 14L15 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <span className="brand-title">IVMRP</span>
        </Link>
        <div className="row-gap">
          <Link to="/" className="btn btn-sm">
            Home
          </Link>
        </div>
      </header>

      <main className="auth-wrap">
        <div className="auth-card">
          <div>
            <span className="page-eyebrow">Banking Security Command</span>
            <h1 style={{ margin: 0, fontSize: 24 }}>Sign in to IVMRP</h1>
            <p className="page-sub">Intelligent Vulnerability Management &amp; Risk Prioritization</p>
          </div>

          <div role="tablist" aria-label="Authentication mode" className="seg-tabs">
            <button
              role="tab"
              type="button"
              aria-selected={mode === 'login'}
              className={`seg-tab ${mode === 'login' ? 'active' : ''}`}
              onClick={() => { setMode('login'); setError(''); }}
            >
              Sign In
            </button>
            <button
              role="tab"
              type="button"
              aria-selected={mode === 'signup'}
              className={`seg-tab ${mode === 'signup' ? 'active' : ''}`}
              onClick={() => { setMode('signup'); setError(''); }}
            >
              Create Account
            </button>
          </div>

          {error && (
            <div role="alert" className="badge badge-danger" style={{ display: 'block', padding: 10, borderRadius: 8 }}>
              {error}
            </div>
          )}

          <form onSubmit={submit} aria-label={mode === 'login' ? 'Sign in form' : 'Sign up form'} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <label style={{ display: 'block' }}>
              <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Username</span>
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </label>

            {mode === 'signup' && (
              <label style={{ display: 'block' }}>
                <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Full name</span>
                <input className="input" value={fullName} onChange={(e) => setFullName(e.target.value)} />
              </label>
            )}

            <label style={{ display: 'block' }}>
              <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Role</span>
              <select
                className="select"
                value={role}
                onChange={(e) => {
                  const nextRole = e.target.value as Role;
                  setRole(nextRole);
                  if (mode === 'login') {
                    setUsername(nextRole);
                    setPassword(`${nextRole}123`);
                  }
                }}
              >
                {(mode === 'login'
                  ? (['analyst', 'owner', 'manager', 'executive', 'auditor', 'admin'] as const)
                  : (['analyst', 'owner', 'manager', 'executive', 'auditor'] as const)
                ).map((r) => (
                  <option key={r} value={r}>
                    {ROLE_LABELS[r]}
                  </option>
                ))}
              </select>
            </label>

            {role === 'owner' && (
              <label style={{ display: 'block' }}>
                <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Remediation Team</span>
                <select
                  className="select"
                  value={team}
                  onChange={(e) => {
                    const nextTeam = e.target.value;
                    setTeam(nextTeam);
                    if (mode === 'login') {
                      const demoUser = nextTeam === 'backend-dev-team' ? 'owner' : nextTeam;
                      setUsername(demoUser);
                      setPassword(`${demoUser}123`);
                    }
                  }}
                >
                  {TEAM_OPTIONS.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <label style={{ display: 'block' }}>
              <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Password</span>
              <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                <input
                  className="input"
                  style={{ paddingRight: 38 }}
                  type={showPwd ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  aria-label={showPwd ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPwd((v) => !v)}
                  style={{ position: 'absolute', right: 8, background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)' }}
                >
                  {showPwd ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </label>

            <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} disabled={busy}>
              {busy ? 'Authenticating...' : mode === 'login' ? 'Sign In to Workspace' : 'Create Account'}
            </button>
          </form>

          {mode === 'login' && (
            <div style={{ paddingTop: 14, borderTop: '1px solid var(--border)' }}>
              <div className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
                <span className="muted">Demo accounts (one-click sign in)</span>
                <span className="font-mono muted">&lt;role&gt;123</span>
              </div>
              <div className="row-gap">
                {(['admin', 'analyst', 'manager', 'executive', 'auditor', 'owner'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    className={`demo-pill ${username === r ? 'active' : ''}`}
                    disabled={busy}
                    onClick={async () => {
                      setUsername(r);
                      setPassword(`${r}123`);
                      setError('');
                      setBusy(true);
                      try {
                        const u = await login(r, `${r}123`);
                        nav(defaultPathForRole(u.role), { replace: true });
                      } catch (err) {
                        setError(err instanceof Error ? err.message : 'Quick login failed');
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {ROLE_LABELS[r]}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="row-gap muted">
            <Info size={14} aria-hidden="true" />
            <span>Demo environment, synthetic data</span>
          </div>
        </div>
      </main>
    </div>
  );
}
