import { useQuery, useMutation } from '@tanstack/react-query';
import { Chart as ChartJS, CategoryScale, LinearScale, PointElement, LineElement, BarElement, Tooltip, Legend } from 'chart.js';
import { Line, Bar } from 'react-chartjs-2';
import { api } from '../api/client';
import { ErrorState } from '../components/States';
import { DataTable } from '../components/DataTable';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, BarElement, Tooltip, Legend);

export function ExecutivePage() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['executive-metrics'],
    queryFn: api.getExecutiveMetrics,
  });

  const summaryMut = useMutation({ mutationFn: api.getExecSummary });

  if (isLoading) return <div className="card">Loading executive posture...</div>;
  if (error || !data) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load'} onRetry={refetch} />;

  const trend = (data.risk_trend as Array<Record<string, unknown>>) || [];
  const services = (data.business_service_heatmap as Array<Record<string, unknown>>) || [];
  const topAssets = (data.top_risky_assets as Array<Record<string, unknown>>) || [];
  const mttr = (data.mttr_by_urgency as Record<string, number>) || {};
  const accepted = (data.risk_accepted as Record<string, unknown>) || {};
  const ap = (data.attack_paths_to_crown_jewels as Record<string, unknown>) || {};

  return (
    <>
      <div className="page-header">
        <div>
          <span className="page-eyebrow">Enterprise Risk Posture · Live Snapshot</span>
          <h1>Banking Exposure &amp; Crown-Jewel Telemetry</h1>
          <p className="page-sub">Outcome-focused governance, risk reduction, and crown-jewel exposure (Read-only)</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => summaryMut.mutate()} disabled={summaryMut.isPending}>
          {summaryMut.isPending ? 'Generating...' : 'AI Board Brief'}
        </button>
      </div>

      {summaryMut.data && (
        <div className="card" style={{ borderLeft: '4px solid var(--accent)' }}>
          <h3>Executive AI Summary ({summaryMut.data.backend})</h3>
          <p style={{ margin: 0 }}>{summaryMut.data.answer}</p>
        </div>
      )}

      <div className="grid grid-4">
        <div className="kpi-card">
          <div className="kpi-label">Current Total Risk</div>
          <div className="kpi-value">{String(data.current_risk)}</div>
          <div className="muted">Reduction vs baseline: {String(data.risk_reduction_pct)}%</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">SLA Compliance</div>
          <div className="kpi-value">{String(data.sla_compliance_pct)}%</div>
          <div className="muted">Emergency MTTR: {mttr.EMERGENCY ?? 0}d</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Attack Paths to Crown Jewels</div>
          <div className="kpi-value">{String(ap.count ?? 0)}</div>
          <div className="muted">Crown jewel exposure: {String(data.crown_jewel_exposure)}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Risk Accepted (Exceptions)</div>
          <div className="kpi-value">{String(accepted.count ?? 0)}</div>
          <div className="muted">Internet exposure: {String(data.internet_facing_exposure)}</div>
        </div>
      </div>

      <div className="bento-12">
        <div className="card col-6">
          <h2>Risk Trend Over Time</h2>
          <div style={{ height: 240, width: '100%' }}>
            <Line
              data={{
                labels: trend.map((s) => `${s.snapshot_date}${s.is_synthetic ? ' (synthetic)' : ''}`),
                datasets: [
                  { label: 'Total Risk', data: trend.map((s) => Number(s.total_risk)), borderColor: '#10B981', tension: 0.25 },
                  { label: 'Exposed Risk', data: trend.map((s) => Number(s.exposed_risk)), borderColor: '#FB7185', tension: 0.25 },
                ],
              }}
              options={{ maintainAspectRatio: false, responsive: true }}
            />
          </div>
        </div>
        <div className="card col-6">
          <h2>Business-Service Heatmap</h2>
          <div style={{ height: 240, width: '100%' }}>
            <Bar
              data={{
                labels: services.slice(0, 6).map((s) => String(s.business_service)),
                datasets: [{ label: 'Total Risk', data: services.slice(0, 6).map((s) => Number(s.total_risk)), backgroundColor: '#10B981' }],
              }}
              options={{ maintainAspectRatio: false, responsive: true }}
            />
          </div>
        </div>
      </div>

      <div className="card">
        <h2>Top Risky Assets (Grouped by Asset)</h2>
        <DataTable
          rows={topAssets}
          storageKey="exec_assets"
          columns={[
            { key: 'asset_name', label: 'Asset' },
            { key: 'business_unit', label: 'Business Unit' },
            { key: 'business_service', label: 'Service' },
            { key: 'finding_count', label: 'Findings' },
            { key: 'max_risk', label: 'Max Risk' },
            { key: 'total_risk', label: 'Total Risk' },
          ]}
        />
      </div>
    </>
  );
}
