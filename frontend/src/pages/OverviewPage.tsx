import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { ErrorState } from '../components/States';
import { DataTable } from '../components/DataTable';
import { StatusBadge, UrgencyBadge } from '../components/Badges';

export function OverviewPage() {
  const queuesQ = useQuery({ queryKey: ['op-queues'], queryFn: api.getOperationalQueues });
  const healthQ = useQuery({ queryKey: ['op-health'], queryFn: api.getHealthMetrics });

  if (queuesQ.isLoading || healthQ.isLoading) return <div className="card">Loading operational overview...</div>;
  if (queuesQ.error) return <ErrorState message={queuesQ.error.message} onRetry={queuesQ.refetch} />;

  const q = queuesQ.data || {};
  const counts = (q.counts as Record<string, number>) || {};
  const dueSoon = (q.due_in_48h as Array<Record<string, unknown>>) || [];
  const health = healthQ.data || {};
  const connectors = (health.connectors as Array<Record<string, unknown>>) || [];

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Operational Overview</h1>
          <p className="page-sub">Triage queues, due-soon deadlines, and import/connector health</p>
        </div>
      </div>

      <div className="grid grid-4">
        <div className="kpi-card"><div className="kpi-label">Awaiting Triage</div><div className="kpi-value">{counts.awaiting_triage ?? 0}</div></div>
        <div className="kpi-card"><div className="kpi-label">Unowned Findings</div><div className="kpi-value">{counts.unowned ?? 0}</div></div>
        <div className="kpi-card"><div className="kpi-label">Due in 48 Hours</div><div className="kpi-value">{counts.due_in_48h ?? 0}</div></div>
        <div className="kpi-card"><div className="kpi-label">Pending Verification</div><div className="kpi-value">{counts.pending_verification ?? 0}</div></div>
      </div>

      <div className="card">
        <h2>Due in Next 48 Hours</h2>
        <DataTable
          rows={dueSoon}
          storageKey="due_48h"
          columns={[
            { key: 'task_id', label: 'Task' },
            { key: 'cve_id', label: 'CVE / ID' },
            { key: 'asset_name', label: 'Asset' },
            { key: 'fix_team', label: 'Team' },
            { key: 'urgency', label: 'Urgency', render: (r) => <UrgencyBadge urgency={String(r.urgency)} /> },
            { key: 'due_date', label: 'Due Date' },
          ]}
        />
      </div>

      <div className="card">
        <h2>Connector Health</h2>
        <DataTable
          rows={connectors}
          storageKey="conn_health"
          columns={[
            { key: 'connector_id', label: 'Connector' },
            { key: 'connector_type', label: 'Type' },
            { key: 'last_status', label: 'Status', render: (r) => <StatusBadge status={String(r.last_status || 'READY')} /> },
            { key: 'last_run_at', label: 'Last Run' },
          ]}
        />
      </div>
    </>
  );
}
