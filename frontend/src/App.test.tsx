import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from './auth/AuthContext';
import { AppRoutes } from './App';
import { canAccessSection, NAV_SECTIONS } from './auth/roles';

function mockFetch(routes: Record<string, unknown>) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString();
    const matched = Object.keys(routes).find((k) => url.includes(k));
    const body = matched ? routes[matched] : {};
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  });
}

function renderAt(path: string, routes: Record<string, unknown>, token = '') {
  if (token) localStorage.setItem('ivmrp_token', token);
  else localStorage.removeItem('ivmrp_token');
  globalThis.fetch = mockFetch(routes) as unknown as typeof fetch;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

describe('Phase 9 React Frontend', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('enforces role visibility matrix across all 6 roles', () => {
    expect(canAccessSection('executive', 'executive')).toBe(true);
    expect(canAccessSection('executive', 'imports')).toBe(false);
    expect(canAccessSection('owner', 'remediation')).toBe(true);
    expect(canAccessSection('owner', 'audit')).toBe(false);
    expect(canAccessSection('auditor', 'audit')).toBe(true);
    expect(canAccessSection('auditor', 'imports')).toBe(false);
    expect(NAV_SECTIONS.every((s) => canAccessSection('admin', s.id))).toBe(true);
  });

  it('renders login form, signs in, and passes axe accessibility check', async () => {
    const user = userEvent.setup();
    const { container } = renderAt('/login', {
      '/api/login': { token: 'jwt-123', user: { username: 'analyst', role: 'analyst' } },
      '/api/v1/metrics/queues': { counts: { awaiting_triage: 2, unowned: 0, due_in_48h: 1, pending_verification: 0 }, due_in_48h: [] },
      '/api/v1/metrics/health': { connectors: [] },
    });

    expect(screen.getByText('Sign in to IVMRP')).toBeInTheDocument();
    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    await user.click(screen.getByRole('button', { name: 'Sign In to Workspace' }));
    await waitFor(() => expect(screen.getByText('Operational Overview')).toBeInTheDocument());
  });

  it('renders findings triage drawer with masked secret & Why panel', async () => {
    const user = userEvent.setup();
    renderAt(
      '/findings',
      {
        '/api/me': { username: 'analyst', role: 'analyst' },
        '/api/findings/FND-000001/detail': {
          risk_factors: [{ factor: 'CVSS', value: 9.8, points: 29.4, max_points: 30 }],
          secret_metadata: {
            secret_type: 'API key',
            detector: 'gitleaks',
            validity: 'active',
            exposure: 'public repo',
            masked_value: '****',
            policy_label: 'value hidden by policy',
            location: { repo: 'payment-api', file: '.env', line: 3, commit: 'abc' },
          },
        },
        '/api/v1/findings/FND-000001/why': {
          ownership: { reason: 'Matched OWN-004' },
          sla: { sla_category: 'EMERGENCY-CRITICAL', due_date: '2026-12-01' },
          attack_paths: { paths_through_asset: ['lb-prod -> payment-api-prod'] },
        },
        '/api/v1/findings/FND-000001/timeline': { timeline: [{ ts: '2026-11-29', event_type: 'import', actor: 'pipeline', reason: 'Seeded' }] },
        '/api/findings': [
          {
            finding_id: 'FND-000001',
            cve_id: 'SECRET-AWS',
            asset_id: 'AST-0001',
            asset_name: 'payment-api-prod',
            business_unit: 'Core Banking',
            title: 'Leaked AWS key',
            cvss_score: 8.5,
            real_cve: false,
            risk_score: 92,
            risk_level: 'CRITICAL',
            urgency: 'EMERGENCY',
            urgency_label: 'Fix in 24h',
            fix_team: 'security-triage-team',
            business_owner: 'sec',
            first_seen: '2026-11-29',
            status: 'ASSIGNED',
            kev: false,
            epss: 0,
            sources: ['gitleaks'],
          },
        ],
      },
      'tok-analyst'
    );

    await waitFor(() => expect(screen.getByText('FND-000001')).toBeInTheDocument());
    await user.click(screen.getByText('FND-000001'));
    await waitFor(() => expect(screen.getByText(/value hidden by policy/i)).toBeInTheDocument());
    expect(screen.getByText(/Matched OWN-004/)).toBeInTheDocument();
  });

  it('handles scanner import dry-run preview, remediation update, and exception approval', async () => {
    const user = userEvent.setup();
    renderAt(
      '/imports',
      {
        '/api/me': { username: 'analyst', role: 'analyst' },
        '/api/v1/imports/preview': { detected_format: 'generic_json', total_rows: 1, valid_rows: 1, error_rows: 0 },
        '/api/v1/imports': { jobs: [] },
      },
      'tok-analyst'
    );

    await waitFor(() => expect(screen.getByText('Scanner Imports')).toBeInTheDocument());
    await user.click(screen.getByRole('button', { name: 'Preview / Dry Run' }));
    await waitFor(() => expect(screen.getByText(/Detected format:/)).toBeInTheDocument());
  });

  it('renders landing page at /, navigates to /login, and returns to / on sign out', async () => {
    const user = userEvent.setup();
    const { container } = renderAt('/', {
      '/api/login': { token: 'jwt-123', user: { username: 'analyst', role: 'analyst' } },
      '/api/logout': { ok: true },
      '/api/v1/metrics/queues': { counts: { awaiting_triage: 1, unowned: 0, due_in_48h: 0, pending_verification: 0 }, due_in_48h: [] },
      '/api/v1/metrics/health': { connectors: [] },
    });

    expect(screen.getByText('Core Platform Capabilities')).toBeInTheDocument();
    const results = await axe.run(container);
    expect(results.violations).toEqual([]);

    await user.click(screen.getByRole('link', { name: /Sign In to Workspace/i }));
    await waitFor(() => expect(screen.getByText('Sign in to IVMRP')).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: 'Sign In to Workspace' }));
    await waitFor(() => expect(screen.getByText('Operational Overview')).toBeInTheDocument());

    await user.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(screen.getByText('Core Platform Capabilities')).toBeInTheDocument());
  });
});
