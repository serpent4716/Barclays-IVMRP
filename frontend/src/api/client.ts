/**
 * Typed IVMRP API client generated against /api/v1/openapi.json contracts.
 */

export type Role = 'admin' | 'analyst' | 'manager' | 'executive' | 'auditor' | 'owner';

export interface User {
  user_id?: string;
  username: string;
  role: Role;
  team?: string | null;
  full_name?: string;
  email?: string;
}

export interface Finding {
  finding_id: string;
  cve_id: string;
  asset_id: string;
  asset_name: string;
  business_unit: string;
  title: string;
  cvss_score: number;
  cwe?: string;
  category?: string;
  real_cve: boolean;
  risk_score: number;
  risk_level: string;
  urgency: string;
  urgency_label: string;
  fix_team: string;
  assigned_user?: string | null;
  matched_rule_id?: string | null;
  unowned?: boolean;
  business_owner: string;
  fix_reason?: string;
  first_seen: string;
  status: string;
  kev: boolean;
  epss: number;
  sources: string[];
  finding_type?: string;
  secret_fingerprint?: string | null;
  secret_metadata?: {
    secret_type: string;
    detector: string;
    validity: string;
    exposure: string;
    masked_value: string;
    policy_label: string;
    location: { repo?: string; file?: string; line?: number; commit?: string };
  } | null;
}

export interface TaskItem {
  task_id: string;
  finding_id: string;
  cve_id: string;
  title: string;
  asset_name: string;
  fix_team: string;
  business_owner: string;
  urgency: string;
  status: string;
  due_date: string;
  closed_at?: string | null;
  overdue?: boolean;
  sla_paused_at?: string | null;
  sla_paused_days?: number;
  sla_category?: string | null;
  ticket_key?: string | null;
}

export interface RiskException {
  exception_id: string;
  finding_id: string;
  reason?: string;
  requested_by?: string;
  status: string;
  days: number;
  expires_at?: string | null;
  decided_by?: string | null;
  exception_type?: string;
  justification?: string;
  compensating_controls?: string;
  residual_risk?: string;
  required_approvers?: string[];
  approvals?: Array<{ actor: string; role: string; decision: string; comment?: string; ts: string }>;
  reviewer_comment?: string | null;
  created_at: string;
}

export interface Asset {
  asset_id: string;
  name: string;
  asset_type: string;
  business_service: string;
  business_unit: string;
  owner: string;
  criticality: string;
  internet_exposed: boolean;
  customer_facing: boolean;
  crown_jewel: boolean;
  sensitive_data: boolean;
  regulatory_relevance: boolean;
  ip?: string;
  aliases?: string[];
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function getStoredToken(): string {
  return localStorage.getItem('ivmrp_token') || '';
}

export async function apiFetch<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers || {});
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const errMsg = (data && typeof data === 'object' && 'error' in data)
      ? String((data as { error: string }).error)
      : `Request failed (${res.status})`;
    throw new ApiError(res.status, errMsg);
  }
  return data as T;
}

export const api = {
  login: (username: string, password: string, role?: string, team?: string) =>
    apiFetch<{ token: string; user: User }>('/api/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, role, team }),
    }),
  signup: (username: string, password: string, full_name?: string, role?: string, team?: string) =>
    apiFetch<{ token: string; user: User }>('/api/signup', {
      method: 'POST',
      body: JSON.stringify({ username, password, full_name, role, team }),
    }),
  logout: () => apiFetch('/api/logout', { method: 'POST' }),
  me: () => apiFetch<User>('/api/me'),
  getFindings: () => apiFetch<Finding[]>('/api/findings'),
  getFindingDetail: (fid: string) => apiFetch<Record<string, unknown>>(`/api/findings/${fid}/detail`),
  getFindingWhy: (fid: string) => apiFetch<Record<string, unknown>>(`/api/v1/findings/${fid}/why`),
  getFindingTimeline: (fid: string) => apiFetch<{ timeline: Array<Record<string, unknown>> }>(`/api/v1/findings/${fid}/timeline`),
  explainFinding: (fid: string) => apiFetch<{ answer: string; backend: string }>(`/api/findings/${fid}/explain`, { method: 'POST' }),
  getAssets: () => apiFetch<Asset[]>('/api/assets'),
  addAsset: (a: Partial<Asset>) => apiFetch<Asset>('/api/assets', { method: 'POST', body: JSON.stringify(a) }),
  updateAsset: (id: string, a: Partial<Asset>) => apiFetch<Asset>(`/api/assets/${id}`, { method: 'PUT', body: JSON.stringify(a) }),
  deleteAsset: (id: string) => apiFetch(`/api/assets/${id}`, { method: 'DELETE' }),
  getRelationships: () => apiFetch<{ relationships: Array<Record<string, unknown>>; edge_types: string[] }>('/api/v1/relationships'),
  addRelationship: (r: Record<string, unknown>) => apiFetch('/api/v1/relationships', { method: 'POST', body: JSON.stringify(r) }),
  deleteRelationship: (source_asset_id: string, target_asset_id: string) =>
    apiFetch('/api/v1/relationships', { method: 'DELETE', body: JSON.stringify({ source_asset_id, target_asset_id }) }),
  getAttackPathsGraph: () => apiFetch<Record<string, unknown>>('/api/attack-paths/graph'),
  whatIf: (fixed_finding_ids: string[]) =>
    apiFetch<Record<string, unknown>>('/api/v1/attack-paths/what-if', { method: 'POST', body: JSON.stringify({ fixed_finding_ids }) }),
  getTasks: () => apiFetch<TaskItem[]>('/api/tasks'),
  updateTask: (tid: string, body: Record<string, unknown>) =>
    apiFetch<TaskItem>(`/api/v1/tasks/${tid}`, { method: 'PATCH', body: JSON.stringify(body) }),
  reassignTask: (tid: string, body: Record<string, unknown>) =>
    apiFetch<TaskItem>(`/api/v1/tasks/${tid}/reassign`, { method: 'PATCH', body: JSON.stringify(body) }),
  getUnownedFindings: () => apiFetch<{ findings: Finding[]; count: number }>('/api/v1/findings/unowned'),
  assignFinding: (fid: string, body: Record<string, unknown>) =>
    apiFetch(`/api/v1/findings/${fid}/assign`, { method: 'POST', body: JSON.stringify(body) }),
  getExceptions: () => apiFetch<RiskException[]>('/api/exceptions'),
  requestException: (body: Record<string, unknown>) =>
    apiFetch<RiskException>('/api/v1/exceptions', { method: 'POST', body: JSON.stringify(body) }),
  decideException: (eid: string, body: Record<string, unknown>) =>
    apiFetch<RiskException>(`/api/v1/exceptions/${eid}/decision`, { method: 'POST', body: JSON.stringify(body) }),
  getExecutiveMetrics: () => apiFetch<Record<string, unknown>>('/api/v1/metrics/executive'),
  getOperationalQueues: () => apiFetch<Record<string, unknown>>('/api/v1/metrics/queues'),
  getHealthMetrics: () => apiFetch<Record<string, unknown>>('/api/v1/metrics/health'),
  getTeamMetrics: () => apiFetch<Record<string, unknown>>('/api/v1/metrics/teams'),
  getRecommendations: () => apiFetch<{ recommendations: Array<Record<string, unknown>> }>('/api/v1/recommendations'),
  previewImport: (body: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>('/api/v1/imports/preview', { method: 'POST', body: JSON.stringify(body) }),
  createImport: (body: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>('/api/v1/imports', { method: 'POST', body: JSON.stringify(body) }),
  uploadScan: (records: Array<Record<string, unknown>>, sourceName = 'Live Stream Simulator') =>
    apiFetch<Record<string, unknown>>('/api/sources/upload', {
      method: 'POST',
      body: JSON.stringify({
        source_id: 'LIVE-SIM',
        source_name: sourceName,
        source_type: 'Real-Time Stream',
        records,
      }),
    }),
  getImports: () => apiFetch<{ jobs: Array<Record<string, unknown>> }>('/api/v1/imports'),
  getImportErrors: (jobId: string) => apiFetch<{ errors: Array<Record<string, unknown>> }>(`/api/v1/imports/${jobId}/errors`),
  replayImport: (jobId: string) => apiFetch(`/api/v1/imports/${jobId}/replay`, { method: 'POST' }),
  getConnectors: () => apiFetch<{ connectors: Array<Record<string, unknown>> }>('/api/v1/connectors'),
  upsertConnector: (body: Record<string, unknown>) => apiFetch('/api/v1/connectors', { method: 'POST', body: JSON.stringify(body) }),
  testConnector: (id: string) => apiFetch(`/api/v1/connectors/${id}/test`, { method: 'POST' }),
  getApiKeys: () => apiFetch<{ keys: Array<Record<string, unknown>> }>('/api/v1/api-keys'),
  createApiKey: (name: string) => apiFetch('/api/v1/api-keys', { method: 'POST', body: JSON.stringify({ name, scopes: ['ingest:write'] }) }),
  getTickets: () => apiFetch<Array<Record<string, unknown>>>('/api/tickets'),
  createTicketForTask: (tid: string, provider = 'jira') =>
    apiFetch(`/api/v1/tasks/${tid}/ticket`, { method: 'POST', body: JSON.stringify({ provider }) }),
  getOpenApiSpec: () => apiFetch<Record<string, unknown>>('/api/v1/openapi.json'),
  getAudit: (params = '') => apiFetch<Array<Record<string, unknown>>>(`/api/audit${params}`),
  verifyAudit: () => apiFetch<{ valid: boolean; checked: number; broken_id: number | null }>('/api/v1/audit/verify'),
  getConfig: () => apiFetch<{ weights: Record<string, number>; sla_days: Record<string, number> }>('/api/config'),
  updateConfig: (body: Record<string, unknown>) => apiFetch('/api/config', { method: 'PUT', body: JSON.stringify(body) }),
  getOwnershipRules: () => apiFetch<{ rules: Array<Record<string, unknown>> }>('/api/v1/ownership/rules'),
  upsertOwnershipRule: (body: Record<string, unknown>) => apiFetch('/api/v1/ownership/rules', { method: 'POST', body: JSON.stringify(body) }),
  getSlaBreaches: () => apiFetch<{ breaches: Array<Record<string, unknown>> }>('/api/v1/sla/breaches'),
  getSlaForecast: () => apiFetch<{ forecasts: Array<Record<string, unknown>>; summary: Record<string, number> }>('/api/v1/sla/forecast'),
  runSlaAndExpiryScan: () => apiFetch<Record<string, unknown>>('/api/jobs/check-sla-and-expiry', { method: 'POST' }),
  getTaskReassignments: (tid: string) => apiFetch<{ reassignments: Array<Record<string, unknown>> }>(`/api/v1/tasks/${tid}/reassignments`),
  getExceptionReviewPack: (eid: string) => apiFetch<Record<string, unknown>>(`/api/v1/exceptions/${eid}/review-pack`),
  getUsers: () => apiFetch<User[]>('/api/users'),
  getSources: () => apiFetch<Array<Record<string, unknown>>>('/api/sources'),
  getFeedsStatus: () => apiFetch<{ feeds: Array<Record<string, unknown>> }>('/api/v1/feeds/status'),
  getAiStatus: () => apiFetch<Record<string, unknown>>('/api/ai/status'),
  getExecSummary: () => apiFetch<{ answer: string; backend: string }>('/api/ai/executive-summary', { method: 'POST' }),
  askAi: (question: string) => apiFetch<Record<string, unknown>>('/api/ask', { method: 'POST', body: JSON.stringify({ question }) }),
};
