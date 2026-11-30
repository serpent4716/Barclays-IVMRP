import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, Finding } from '../api/client';
import { DataTable } from '../components/DataTable';
import { DetailDrawer } from '../components/DetailDrawer';
import { StatusBadge, UrgencyBadge } from '../components/Badges';
import { ErrorState } from '../components/States';
import { Bar, Doughnut, PALETTE, URGENCY_COLORS, countBy } from '../components/Charts';

export function FindingsPage() {
  const qc = useQueryClient();
  const [selected, setSelected] = useState<Finding | null>(null);
  const [reassignTeam, setReassignTeam] = useState('');
  const [saveAsRule, setSaveAsRule] = useState(false);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['findings'], queryFn: api.getFindings });

  const assignMut = useMutation({
    mutationFn: ({ fid, team, saveRule }: { fid: string; team: string; saveRule: boolean }) =>
      api.assignFinding(fid, { team, save_as_rule: saveRule }),
    onSuccess: () => {
      setReassignTeam('');
      setSaveAsRule(false);
      qc.invalidateQueries({ queryKey: ['findings'] });
      qc.invalidateQueries({ queryKey: ['finding-why', selected?.finding_id] });
    },
  });

  const detailQ = useQuery({
    queryKey: ['finding-detail', selected?.finding_id],
    queryFn: () => api.getFindingDetail(selected!.finding_id),
    enabled: Boolean(selected),
  });
  const whyQ = useQuery({
    queryKey: ['finding-why', selected?.finding_id],
    queryFn: () => api.getFindingWhy(selected!.finding_id),
    enabled: Boolean(selected),
  });
  const timelineQ = useQuery({
    queryKey: ['finding-timeline', selected?.finding_id],
    queryFn: () => api.getFindingTimeline(selected!.finding_id),
    enabled: Boolean(selected),
  });
  const explainMut = useMutation({ mutationFn: (fid: string) => api.explainFinding(fid) });

  if (isLoading) return <div className="card">Loading findings...</div>;
  if (error || !data) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load findings'} onRetry={refetch} />;

  const detail = detailQ.data as Record<string, unknown> | undefined;
  const why = whyQ.data as Record<string, Record<string, unknown>> | undefined;
  const secretMeta = (detail?.secret_metadata || selected?.secret_metadata) as Finding['secret_metadata'];
  const topFindings = [...data].sort((a, b) => b.risk_score - a.risk_score).slice(0, 6);
  const kevCount = data.filter((f) => f.kev).length;
  const highEpssCount = data.filter((f) => f.epss >= 0.5).length;
  const secretCount = data.filter((f) => !f.real_cve).length;
  const criticalCount = data.filter((f) => f.risk_score >= 85).length;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p className="page-sub">Prioritized CVEs and masked secret exposures with deterministic Why breakdown</p>
        </div>
      </div>

      {data.length > 0 && (
        <div className="grid grid-2">
          <div className="card">
            <h2>Exploitability &amp; Threat Intel Signals</h2>
            <div style={{ maxHeight: 210 }}>
              <Bar
                data={{
                  labels: ['CISA KEV', 'High EPSS (>=0.5)', 'Secret Leaks', 'Critical (>=85)'],
                  datasets: [
                    {
                      label: 'Findings',
                      data: [kevCount, highEpssCount, secretCount, criticalCount],
                      backgroundColor: ['#ef4444', '#f59e0b', '#8b5cf6', '#dc2626'],
                      borderRadius: 6,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
              />
            </div>
          </div>
          <div className="card">
            <h2>Highest Risk Findings</h2>
            <div style={{ maxHeight: 210 }}>
              <Bar
                data={{
                  labels: topFindings.map((f) => `${f.cve_id} (${f.asset_name})`),
                  datasets: [
                    {
                      label: 'Risk Score',
                      data: topFindings.map((f) => f.risk_score),
                      backgroundColor: '#ef4444',
                      borderRadius: 6,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { max: 100 } } }}
              />
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <DataTable
          rows={data as unknown as Array<Record<string, unknown>>}
          storageKey="findings_main"
          onRowClick={(r) => { explainMut.reset(); setSelected(r as unknown as Finding); }}
          columns={[
            { key: 'finding_id', label: 'ID' },
            { key: 'cve_id', label: 'CVE / Secret' },
            { key: 'asset_name', label: 'Asset' },
            { key: 'risk_score', label: 'Score', render: (r) => <strong>{String(r.risk_score)}/100</strong> },
            { key: 'urgency', label: 'Urgency', render: (r) => <UrgencyBadge urgency={String(r.urgency)} /> },
            { key: 'fix_team', label: 'Fix Team' },
            { key: 'business_owner', label: 'Business Owner' },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge status={String(r.status)} /> },
          ]}
        />
      </div>

      <DetailDrawer
        open={Boolean(selected)}
        title={selected ? `${selected.finding_id} · ${selected.cve_id}` : ''}
        onClose={() => setSelected(null)}
      >
        {selected && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="row-gap">
              <UrgencyBadge urgency={selected.urgency} />
              <StatusBadge status={selected.status} />
              <span>Score: <strong>{selected.risk_score}/100</strong></span>
            </div>
            <p style={{ margin: 0 }}>{selected.title}</p>

            {secretMeta && (
              <div className="card" style={{ borderLeft: '4px solid var(--danger)' }}>
                <strong>Secret Exposure:</strong> <code>{secretMeta.masked_value}</code>{' '}
                <span className="muted">({secretMeta.policy_label})</span>
                <div className="muted" style={{ marginTop: 6 }}>
                  Type: {secretMeta.secret_type} · Detector: {secretMeta.detector} · Validity: {secretMeta.validity} · Exposure: {secretMeta.exposure}
                </div>
              </div>
            )}

            {why && (
              <div className="card">
                <h3>Why Panel (Deterministic Rules)</h3>
                <div className="muted">Ownership: {String(why.ownership?.reason || selected.fix_reason || '')}</div>
                <div className="muted">SLA Category: {String(why.sla?.sla_category || selected.urgency)} · Due: {String(why.sla?.due_date || '-')}</div>
                <div className="muted">Attack Paths: {((why.attack_paths?.paths_through_asset as string[]) || []).length} path(s)</div>
              </div>
            )}

            <div className="card">
              <h3>Ownership &amp; Routing</h3>
              <div className="muted" style={{ marginBottom: 8 }}>
                Fix Team: <strong>{selected.fix_team}</strong> · Business Owner: <strong>{selected.business_owner}</strong>
              </div>
              <form
                className="row-gap"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (reassignTeam.trim()) {
                    assignMut.mutate({ fid: selected.finding_id, team: reassignTeam.trim(), saveRule: saveAsRule });
                  }
                }}
              >
                <input
                  className="input"
                  style={{ flex: 1 }}
                  placeholder="Reassign team (e.g. backend-dev-team)"
                  value={reassignTeam}
                  onChange={(e) => setReassignTeam(e.target.value)}
                />
                <label className="row-gap" style={{ gap: 6, fontSize: 12 }}>
                  <input type="checkbox" checked={saveAsRule} onChange={(e) => setSaveAsRule(e.target.checked)} />
                  <span>Save as rule</span>
                </label>
                <button type="submit" className="btn btn-primary" disabled={assignMut.isPending}>
                  {assignMut.isPending ? 'Assigning...' : 'Assign'}
                </button>
              </form>
            </div>

            {Array.isArray(detail?.risk_factors) && (
              <div className="card">
                <h3>Risk Factor Breakdown</h3>
                {(detail!.risk_factors as Array<Record<string, unknown>>).map((rf, i) => {
                  const pts = Number(rf.points || 0);
                  const maxPts = Math.max(1, Number(rf.max_points || 1));
                  const pct = Math.min(100, Math.round((pts / maxPts) * 100));
                  return (
                    <div key={i} style={{ marginBottom: 10 }}>
                      <div className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                        <span>{String(rf.factor)}: <strong>{String(rf.value)}</strong></span>
                        <span className="font-mono muted">+{String(rf.points)} / {String(rf.max_points)}</span>
                      </div>
                      <div style={{ height: 6, borderRadius: 9999, background: 'var(--surface-alt)', overflow: 'hidden' }}>
                        <div style={{ width: `${pct}%`, height: '100%', background: 'var(--primary)', borderRadius: 9999 }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            <div>
              <button type="button" className="btn btn-primary" onClick={() => explainMut.mutate(selected.finding_id)} disabled={explainMut.isPending}>
                {explainMut.isPending ? 'Explaining...' : 'Explain with AI'}
              </button>
              {explainMut.data && (
                <div className="card" style={{ marginTop: 10 }}>
                  <strong>AI Explanation ({explainMut.data.backend}):</strong>
                  <p style={{ margin: '6px 0 0' }}>{explainMut.data.answer}</p>
                </div>
              )}
            </div>

            {timelineQ.data && (
              <div className="card">
                <h3>Chronological Timeline</h3>
                {timelineQ.data.timeline.map((ev, idx) => (
                  <div key={idx} className="muted" style={{ marginBottom: 6 }}>
                    [{String(ev.ts)}] <strong>{String(ev.event_type)}</strong> by {String(ev.actor)}: {String(ev.reason || '')}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </>
  );
}
