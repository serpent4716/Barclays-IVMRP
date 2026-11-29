import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ErrorState } from '../components/States';

export function GovernancePage() {
  const cfgQ = useQuery({ queryKey: ['config'], queryFn: api.getConfig });
  const rulesQ = useQuery({ queryKey: ['ownership-rules'], queryFn: api.getOwnershipRules });
  const usersQ = useQuery({ queryKey: ['users'], queryFn: api.getUsers });
  const aiQ = useQuery({ queryKey: ['ai-status'], queryFn: api.getAiStatus });
  const feedsQ = useQuery({ queryKey: ['feeds-status'], queryFn: api.getFeedsStatus });

  if (cfgQ.isLoading) return <div className="card">Loading governance settings...</div>;
  if (cfgQ.error) return <ErrorState message={cfgQ.error.message} onRetry={cfgQ.refetch} />;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Governance &amp; Admin</h1>
          <p className="page-sub">Scoring weights, SLA turnaround days, ownership rules, users, and AI backend status</p>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <h2>Scoring Weights</h2>
          {Object.entries(cfgQ.data?.weights || {}).map(([k, v]) => (
            <div key={k} className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
              <span>{k}</span><strong>{v}</strong>
            </div>
          ))}
        </div>
        <div className="card">
          <h2>AI Backend &amp; Threat Feeds</h2>
          <p className="muted">Active backend: <strong>{String(aiQ.data?.active_backend || 'rules')}</strong> (<code>{String(aiQ.data?.model || 'rule-engine')}</code>)</p>
          {(feedsQ.data?.feeds || []).map((fd) => (
            <div key={String(fd.feed_name)} className="muted" style={{ marginTop: 4 }}>
              Feed <strong>{String(fd.feed_name).toUpperCase()}</strong>: {String(fd.source)} · {String(fd.refreshed_at)} ({String(fd.records_count)} records)
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h2>Ownership Rules</h2>
        <DataTable
          rows={rulesQ.data?.rules || []}
          storageKey="own_rules_tbl"
          columns={[
            { key: 'rule_id', label: 'Rule' },
            { key: 'priority', label: 'Priority' },
            { key: 'business_unit', label: 'BU' },
            { key: 'category', label: 'Category' },
            { key: 'team', label: 'Team' },
            { key: 'individual', label: 'Individual' },
          ]}
        />
      </div>

      <div className="card">
        <h2>Users &amp; Roles</h2>
        <DataTable
          rows={(usersQ.data || []) as unknown as Array<Record<string, unknown>>}
          storageKey="users_tbl"
          columns={[
            { key: 'username', label: 'Username' },
            { key: 'role', label: 'Role' },
            { key: 'team', label: 'Team' },
            { key: 'email', label: 'Email' },
          ]}
        />
      </div>
    </>
  );
}
