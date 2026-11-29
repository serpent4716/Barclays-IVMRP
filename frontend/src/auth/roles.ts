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
  { id: 'executive', path: '/executive', label: 'Executive', roles: ['executive', 'manager', 'admin'] },
  { id: 'overview', path: '/overview', label: 'Overview', roles: ['analyst', 'manager', 'admin'] },
  { id: 'findings', path: '/findings', label: 'Findings', roles: ['executive', 'analyst', 'manager', 'owner', 'auditor', 'admin'] },
  { id: 'assets', path: '/assets', label: 'Assets', roles: ['analyst', 'manager', 'auditor', 'admin'] },
  { id: 'attack-paths', path: '/attack-paths', label: 'Attack Paths', roles: ['executive', 'analyst', 'manager', 'admin'] },
  { id: 'remediation', path: '/remediation', label: 'Remediation', roles: ['analyst', 'manager', 'owner', 'admin'] },
  { id: 'exceptions', path: '/exceptions', label: 'Exceptions', roles: ['analyst', 'manager', 'owner', 'auditor', 'admin'] },
  { id: 'imports', path: '/imports', label: 'Imports', roles: ['analyst', 'admin'] },
  { id: 'integrations', path: '/integrations', label: 'Integrations & API', roles: ['analyst', 'admin'] },
  { id: 'audit', path: '/audit', label: 'Audit & Traceability', roles: ['auditor', 'admin'] },
  { id: 'governance', path: '/governance', label: 'Governance & Admin', roles: ['auditor', 'admin'] },
  { id: 'assistant', path: '/assistant', label: 'Assistant', roles: ['executive', 'analyst', 'manager', 'owner', 'auditor', 'admin'] },
];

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
