import React, { createContext, useContext, useEffect, useState } from 'react';
import { api, User } from '../api/client';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  theme: 'light' | 'dark';
  login: (username: string, password: string, role?: string, team?: string) => Promise<User>;
  signup: (username: string, password: string, fullName?: string, role?: string, team?: string) => Promise<User>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function getSystemTheme(): 'light' | 'dark' {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'dark';
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [theme, setTheme] = useState<'light' | 'dark'>(getSystemTheme);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e: MediaQueryListEvent) => setTheme(e.matches ? 'dark' : 'light');
    setTheme(mq.matches ? 'dark' : 'light');
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  useEffect(() => {
    const tok = localStorage.getItem('ivmrp_token');
    if (!tok) {
      setLoading(false);
      return;
    }
    api
      .me()
      .then((u) => setUser(u))
      .catch(() => {
        localStorage.removeItem('ivmrp_token');
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const _extractUser = async (res: unknown): Promise<User> => {
    const r = res as Record<string, unknown>;
    if (r && typeof r === 'object' && r.user && typeof r.user === 'object') {
      return r.user as User;
    }
    if (r && r.role && r.username) {
      return {
        username: String(r.username),
        role: r.role as User['role'],
        team: r.team ? String(r.team) : null,
        full_name: r.full_name ? String(r.full_name) : undefined,
      };
    }
    return api.me();
  };

  const login = async (username: string, password: string, role?: string, team?: string) => {
    const res = await api.login(username, password, role, team);
    localStorage.setItem('ivmrp_token', res.token);
    const u = await _extractUser(res);
    setUser(u);
    return u;
  };

  const signup = async (username: string, password: string, fullName?: string, role?: string, team?: string) => {
    const res = await api.signup(username, password, fullName, role, team);
    localStorage.setItem('ivmrp_token', res.token);
    const u = await _extractUser(res);
    setUser(u);
    return u;
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore if token already expired
    }
    localStorage.removeItem('ivmrp_token');
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, theme, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
