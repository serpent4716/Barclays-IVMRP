import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { defaultPathForRole } from '../auth/roles';

export function AuthPage() {
  const { login, signup } = useAuth();
  const nav = useNavigate();
  const [mode, setMode] = useState<'login' | 'signup'>('login');
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('analyst123');
  const [fullName, setFullName] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const user = mode === 'login'
        ? await login(username, password)
        : await signup(username, password, fullName);
      nav(defaultPathForRole(user.role), { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-wrap">
      <form className="auth-card" onSubmit={submit} aria-label={mode === 'login' ? 'Sign in form' : 'Sign up form'}>
        <h1 style={{ margin: '0 0 6px', fontSize: 22 }}>Barclays IVMRP</h1>
        <p className="muted" style={{ margin: '0 0 18px' }}>
          {mode === 'login' ? 'Sign in to access your role workspace' : 'Create a new analyst account'}
        </p>

        {error && (
          <div role="alert" className="badge badge-danger" style={{ display: 'block', padding: 10, borderRadius: 8, marginBottom: 14 }}>
            {error}
          </div>
        )}

        <label style={{ display: 'block', marginBottom: 12 }}>
          <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Username</span>
          <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
        </label>

        {mode === 'signup' && (
          <label style={{ display: 'block', marginBottom: 12 }}>
            <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Full name</span>
            <input className="input" value={fullName} onChange={(e) => setFullName(e.target.value)} />
          </label>
        )}

        <label style={{ display: 'block', marginBottom: 18 }}>
          <span className="muted" style={{ display: 'block', marginBottom: 4 }}>Password</span>
          <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>

        <button className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} disabled={busy}>
          {busy ? 'Authenticating...' : mode === 'login' ? 'Sign in' : 'Create account'}
        </button>

        <div style={{ marginTop: 14, textAlign: 'center' }}>
          <button
            type="button"
            className="btn"
            onClick={() => { setMode(mode === 'login' ? 'signup' : 'login'); setError(''); }}
          >
            {mode === 'login' ? 'Need an account? Sign up' : 'Back to sign in'}
          </button>
        </div>

        {mode === 'login' && (
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
            <div className="muted" style={{ marginBottom: 8 }}>Quick Demo Login (password: <code>&lt;role&gt;123</code>):</div>
            <div className="row-gap">
              {(['admin', 'analyst', 'manager', 'executive', 'auditor', 'owner'] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={async () => {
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
                  {r}
                </button>
              ))}
            </div>
          </div>
        )}
      </form>
    </div>
  );
}
