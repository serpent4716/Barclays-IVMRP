import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ErrorState } from '../components/States';
import { DataTable } from '../components/DataTable';
import { StatusBadge, UrgencyBadge } from '../components/Badges';
import { Bar, Doughnut, PALETTE, URGENCY_COLORS, countBy } from '../components/Charts';

export function OverviewPage() {
  const { user } = useAuth();
  const isManager = user?.role === 'manager';

  const queuesQ = useQuery({ queryKey: ['op-queues'], queryFn: api.getOperationalQueues });
  const healthQ = useQuery({ queryKey: ['op-health'], queryFn: api.getHealthMetrics });
  const forecastQ = useQuery({ queryKey: ['sla-forecast'], queryFn: api.getSlaForecast });
  const teamsQ = useQuery({ queryKey: ['team-metrics'], queryFn: api.getTeamMetrics, enabled: !isManager });

  if (queuesQ.isLoading || healthQ.isLoading) return <div className="card">Loading operational overview...</div>;
  if (queuesQ.error) return <ErrorState message={queuesQ.error.message} onRetry={queuesQ.refetch} />;

  const q = queuesQ.data || {};
  const counts = (q.counts as Record<string, number>) || {};
  const awaiting = (q.awaiting_triage as Array<Record<string, unknown>>) || [];
  const overdueGroups = (q.overdue_by_owner_and_sla as Array<Record<string, unknown>>) || [];
  const dueSoon = (q.due_in_48h as Array<Record<string, unknown>>) || [];
  const health = healthQ.data || {};
  const connectors = (health.connectors as Array<Record<string, unknown>>) || [];
  const staleSources = (health.stale_sources as Array<Record<string, unknown>>) || [];
  const importsMeta = (health.imports as Record<string, unknown>) || {};
  const lastImport = (importsMeta.last_run as Record<string, unknown>) || null;

  const forecasts = (forecastQ.data?.forecast as Array<Record<string, unknown>>) || [];
  const forecastDist = countBy(forecasts, 'forecast_tier', 'LOW');
  const teamWorkload = (teamsQ.data?.workload as Array<Record<string, unknown>>) || [];

  const urgencyDist = countBy(awaiting, 'urgency', 'UNKNOWN');
  const teamDist = countBy(awaiting, 'fix_team', 'unassigned');

  return (
    <>
      <div className="page-header">
        <div>
          <span className="page-eyebrow">
            {isManager ? 'Management Summary · Team & SLA Posture' : 'Analyst Operations · Deep Queue Telemetry'}
          </span>
          <h1>{isManager ? 'Team & SLA Summary' : 'Operational Overview'}</h1>
          <p className="page-sub">
            {isManager
              ? 'High-level team workload, overdue SLA groups, and breach risk summary'
              : 'In-depth triage queues, SLA breach forecast, team aging, and import/connector health'}
          </p>
        </div>
      </div>

      <div className="grid grid-4">
        <div className="kpi-card">
          <div className="kpi-label">Awaiting Triage</div>
          <div className="kpi-value">{counts.awaiting_triage ?? awaiting.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Overdue SLA Groups</div>
          <div className="kpi-value" style={{ color: (counts.overdue_groups ?? overdueGroups.length) > 0 ? 'var(--danger)' : undefined }}>
            {counts.overdue_groups ?? overdueGroups.length}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Due in 48 Hours</div>
          <div className="kpi-value">{counts.due_in_48h ?? dueSoon.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Pending Verification</div>
          <div className="kpi-value">{counts.pending_verification ?? 0}</div>
        </div>
      </div>

      {isManager ? (
        <div className="grid grid-2">
          <div className="card">
            <h2>Team Workload Summary</h2>
            <div style={{ maxHeight: 230 }}>
              <Bar
                data={{
                  labels: teamDist.labels,
                  datasets: [{ label: 'Open Tasks', data: teamDist.values, backgroundColor: '#10b981', borderRadius: 6 }],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
              />
            </div>
          </div>
          <div className="card">
            <h2>SLA Breach Risk Summary</h2>
            <div style={{ maxHeight: 230, display: 'flex', justifyContent: 'center' }}>
              <Doughnut
                data={{
                  labels: forecastDist.labels,
                  datasets: [
                    {
                      data: forecastDist.values,
                      backgroundColor: forecastDist.labels.map((l, i) => URGENCY_COLORS[l] || PALETTE[i % PALETTE.length]),
                      borderWidth: 0,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }}
              />
            </div>
          </div>
        </div>
      ) : (
        awaiting.length > 0 && (
          <div className="grid grid-2">
            <div className="card">
              <h2>Queue by Urgency</h2>
              <div style={{ maxHeight: 220, display: 'flex', justifyContent: 'center' }}>
                <Doughnut
                  data={{
                    labels: urgencyDist.labels,
                    datasets: [
                      {
                        data: urgencyDist.values,
                        backgroundColor: urgencyDist.labels.map((l, i) => URGENCY_COLORS[l] || PALETTE[i % PALETTE.length]),
                        borderWidth: 0,
                      },
                    ],
                  }}
                  options={{ maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }}
                />
              </div>
            </div>

            <div className="card">
              <h2>Open Findings by Fix Team</h2>
              <div style={{ maxHeight: 220 }}>
                <Bar
                  data={{
                    labels: teamDist.labels,
                    datasets: [{ label: 'Open Tasks', data: teamDist.values, backgroundColor: '#10b981', borderRadius: 6 }],
                  }}
                  options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
                />
              </div>
            </div>

            <div className="card">
              <h2>SLA Breach Likelihood Forecast</h2>
              <div style={{ maxHeight: 220 }}>
                <Bar
                  data={{
                    labels: forecastDist.labels,
                    datasets: [
                      {
                        label: 'Tasks',
                        data: forecastDist.values,
                        backgroundColor: forecastDist.labels.map((l, i) => URGENCY_COLORS[l] || PALETTE[i % PALETTE.length]),
                        borderRadius: 6,
                      },
                    ],
                  }}
                  options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
                />
              </div>
            </div>

            <div className="card">
              <h2>Team Open vs Emergency Workload</h2>
              <div style={{ maxHeight: 220 }}>
                <Bar
                  data={{
                    labels: teamWorkload.map((t) => String(t.team || 'team')),
                    datasets: [
                      {
                        label: 'Open',
                        data: teamWorkload.map((t) => Number(t.open || 0)),
                        backgroundColor: '#3b82f6',
                        borderRadius: 6,
                      },
                      {
                        label: 'Emergency',
                        data: teamWorkload.map((t) => Number(t.emergency || 0)),
                        backgroundColor: '#ef4444',
                        borderRadius: 6,
                      },
                    ],
                  }}
                  options={{ maintainAspectRatio: false }}
                />
              </div>
            </div>
          </div>
        )
      )}

      {overdueGroups.length > 0 && (
        <div className="card">
          <h2>Overdue by Owner &amp; SLA Tier</h2>
          <DataTable
            rows={overdueGroups}
            storageKey="overdue_groups"
            columns={[
              { key: 'owner', label: 'Owner Team' },
              { key: 'sla_category', label: 'SLA Tier' },
              { key: 'count', label: 'Overdue Tasks' },
              { key: 'task_ids', label: 'Task IDs', render: (r) => ((r.task_ids as string[]) || []).join(', ') },
            ]}
          />
        </div>
      )}

      {!isManager && (
        <div className="card">
          <h2>Awaiting Triage Queue</h2>
          <DataTable
            rows={awaiting}
            storageKey="awaiting_triage"
            columns={[
              { key: 'task_id', label: 'Task' },
              { key: 'cve_id', label: 'CVE / ID' },
              { key: 'asset_name', label: 'Asset' },
              { key: 'fix_team', label: 'Fix Team' },
              { key: 'urgency', label: 'Urgency', render: (r) => <UrgencyBadge urgency={String(r.urgency)} /> },
              { key: 'status', label: 'Status', render: (r) => <StatusBadge status={String(r.status || 'ASSIGNED')} /> },
              { key: 'due_date', label: 'Due Date' },
            ]}
          />
        </div>
      )}

      {!isManager && (
        <div className="grid grid-2">
          <div className="card">
            <h2>Import &amp; Stale Source Health</h2>
            {lastImport ? (
              <div style={{ marginBottom: 12, fontSize: 13 }}>
                <strong>Last Import:</strong> {String(lastImport.job_id)} ({String(lastImport.detected_format)}) —{' '}
                <StatusBadge status={String(lastImport.status)} /> · {String(lastImport.completed_at)}
              </div>
            ) : (
              <p className="muted">No import runs recorded yet.</p>
            )}
            <DataTable
              rows={staleSources}
              storageKey="stale_sources"
              columns={[
                { key: 'source_id', label: 'Source' },
                { key: 'name', label: 'Scanner' },
                { key: 'days_stale', label: 'Days Stale' },
                { key: 'last_activity', label: 'Last Activity' },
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
        </div>
      )}
    </>
  );
}
