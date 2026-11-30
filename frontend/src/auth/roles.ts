import type { Role } from '../api/client';

export type SectionId =
  | 'executive'
  | 'overview'
  | 'findings'
  | 'assets'
  | 'attack-paths'
  | 'remediation'
  | 'exceptions'
  | 'imports'
  | 'integrations'
  | 'audit'
  | 'governance'
  | 'assistant';

export interface NavSection {
  id: SectionId;
  path: string;
  label: string;
  roles: Role[];
}

export const NAV_SECTIONS: NavSection[] = [
  { id: 'overview', path: '/overview', label: 'Overview', roles: ['analyst', 'manager', 'admin'] },
  { id: 'executive', path: '/executive', label: 'Executive', roles: ['executive', 'manager', 'admin'] },
  { id: 'findings', path: '/findings', label: 'Findings', roles: ['executive', 'analyst', 'manager', 'owner', 'auditor', 'admin'] },
  { id: 'assets', path: '/assets', label: 'Assets', roles: ['analyst', 'manager', 'auditor', 'admin'] },
  { id: 'attack-paths', path: '/attack-paths', label: 'Attack Paths', roles: ['executive', 'analyst', 'manager', 'admin'] },
  { id: 'remediation', path: '/remediation', label: 'Remediation', roles: ['analyst', 'manager', 'owner', 'admin'] },
  { id: 'exceptions', path: '/exceptions', label: 'Exceptions', roles: ['analyst', 'manager', 'owner', 'auditor', 'admin'] },
  { id: 'integrations', path: '/integrations', label: 'Integrations & Imports', roles: ['analyst', 'admin'] },
  { id: 'audit', path: '/audit', label: 'Audit', roles: ['auditor', 'admin'] },
  { id: 'governance', path: '/governance', label: 'Governance', roles: ['auditor', 'admin'] },
];

export const ROLE_LABELS: Record<Role, string> = {
  executive: 'Executive',
  analyst: 'Security Analyst',
  manager: 'Manager',
  owner: 'Remediation Team',
  auditor: 'Auditor',
  admin: 'Platform Admin',
};

export const TEAM_OPTIONS = [
  'backend-dev-team',
  'frontend-team',
  'infra-ops-team',
  'cloud-ops-team',
  'platform-team',
  'dba-team',
  'iam-ops-team',
  'security-triage-team',
];

export function formatRoleLabel(role: Role, team?: string | null): string {
  const base = ROLE_LABELS[role] || role;
  return role === 'owner' && team ? `${base} (${team})` : base;
}

export function defaultPathForRole(role: Role): string {
  if (role === 'executive') return '/executive';
  if (role === 'owner') return '/remediation';
  if (role === 'auditor') return '/audit';
  return '/overview';
}

export function canAccessSection(role: Role, sectionId: SectionId): boolean {
  const sec = NAV_SECTIONS.find((s) => s.id === sectionId);
  return sec ? sec.roles.includes(role) : false;
}
