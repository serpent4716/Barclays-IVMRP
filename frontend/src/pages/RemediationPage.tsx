import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, TaskItem } from '../api/client';
import { DataTable } from '../components/DataTable';
import { StatusBadge, UrgencyBadge } from '../components/Badges';
import { ErrorState } from '../components/States';
import { Bar, Doughnut, PALETTE, URGENCY_COLORS, countBy } from '../components/Charts';

export function RemediationPage() {
  const qc = useQueryClient();
  const tasksQ = useQuery({ queryKey: ['tasks'], queryFn: api.getTasks });
  const unownedQ = useQuery({ queryKey: ['unowned'], queryFn: api.getUnownedFindings });
  const breachesQ = useQuery({ queryKey: ['sla-breaches'], queryFn: api.getSlaBreaches });
  const forecastQ = useQuery({ queryKey: ['sla-forecast'], queryFn: api.getSlaForecast });

  const [tid, setTid] = useState('');
  const [status, setStatus] = useState('IN_PROGRESS');
  const [note, setNote] = useState('');
  const [evidence, setEvidence] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [scanMsg, setScanMsg] = useState('');

  const updateMut = useMutation({
    mutationFn: () => api.updateTask(tid, { status, note, evidence_link: evidence || undefined }),
    onSuccess: () => { setErrMsg(''); setNote(''); setEvidence(''); qc.invalidateQueries({ queryKey: ['tasks'] }); },
    onError: (e) => setErrMsg(e instanceof Error ? e.message : 'Update failed'),
  });

  const ticketMut = useMutation({
    mutationFn: (taskId: string) => api.createTicketForTask(taskId, 'jira'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tasks'] }),
  });

  const slaScanMut = useMutation({
    mutationFn: api.runSlaAndExpiryScan,
    onSuccess: (res) => {
      setScanMsg(`SLA scan complete: ${String(res.new_breaches ?? 0)} new breach(es), ${String(res.expired_exceptions ?? 0)} expired exception(s)`);
      qc.invalidateQueries({ queryKey: ['sla-breaches'] });
      qc.invalidateQueries({ queryKey: ['sla-forecast'] });
      qc.invalidateQueries({ queryKey: ['tasks'] });
    },
  });

  if (tasksQ.isLoading) return <div className="card">Loading remediation queue...</div>;
  if (tasksQ.error) return <ErrorState message={tasksQ.error.message} onRetry={tasksQ.refetch} />;

  const taskRows = (tasksQ.data || []) as unknown as Array<Record<string, unknown>>;
  const statusDist = countBy(taskRows, 'status', 'OPEN');
  const todayStr = new Date().toISOString().slice(0, 10);
  const pausedCount = taskRows.filter((r) => Boolean(r.sla_paused_at)).length;
  const overdueCount = taskRows.filter(
    (r) => !r.sla_paused_at && r.status !== 'CLOSED' && r.status !== 'VERIFIED' && String(r.due_date || '') < todayStr
  ).length;
  const onTrackCount = Math.max(0, taskRows.length - pausedCount - overdueCount);

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Remediation Tracking &amp; SLA Governance</h1>
          <p className="page-sub">State-machine enforced task workflow, ownership, SLA breach detection, and breach forecast</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => slaScanMut.mutate()} disabled={slaScanMut.isPending}>
          {slaScanMut.isPending ? 'Scanning...' : 'Run SLA & Expiry Scan'}
        </button>
      </div>

      {scanMsg && (
        <div className="card" style={{ borderLeft: '4px solid var(--ok)' }}>
          {scanMsg}
        </div>
      )}

      {taskRows.length > 0 && (
        <div className="grid grid-2">
          <div className="card">
            <h2>Tasks by Workflow Status</h2>
            <div style={{ maxHeight: 210 }}>
              <Bar
                data={{
                  labels: statusDist.labels,
                  datasets: [
                    {
                      label: 'Tasks',
                      data: statusDist.values,
                      backgroundColor: '#10b981',
                      borderRadius: 6,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
              />
            </div>
          </div>
          <div className="card">
            <h2>SLA Health (On-Track vs Overdue vs Paused)</h2>
            <div style={{ maxHeight: 210, display: 'flex', justifyContent: 'center' }}>
              <Doughnut
                data={{
                  labels: ['On-Track', 'Overdue', 'SLA Paused'],
                  datasets: [
                    {
                      data: [onTrackCount, overdueCount, pausedCount],
                      backgroundColor: ['#10b981', '#ef4444', '#f59e0b'],
                      borderWidth: 0,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }}
              />
            </div>
          </div>
        </div>
      )}

      <form className="card" onSubmit={(e: React.FormEvent) => { e.preventDefault(); updateMut.mutate(); }}>
        <h2>Update Task Status &amp; Evidence</h2>
        {errMsg && <p role="alert" style={{ color: 'var(--danger)' }}>{errMsg}</p>}
        <div className="row-gap">
          <input className="input" style={{ maxWidth: 140 }} placeholder="TASK-0001" value={tid} onChange={(e) => setTid(e.target.value)} required />
          <select className="select" style={{ maxWidth: 180 }} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Target status">
            <option value="IN_PROGRESS">IN_PROGRESS</option>
            <option value="REMEDIATED">REMEDIATED</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="CLOSED">CLOSED</option>
          </select>
          <input className="input" style={{ flex: 1 }} placeholder="Remediation note" value={note} onChange={(e) => setNote(e.target.value)} />
          <input className="input" style={{ flex: 1 }} placeholder="Evidence URL (optional)" value={evidence} onChange={(e) => setEvidence(e.target.value)} />
          <button className="btn btn-primary" type="submit">Update Task</button>
        </div>
      </form>

      <div className="card">
        <h2>Task Queue (Click any row to select)</h2>
        <DataTable
          rows={(tasksQ.data || []) as unknown as Array<Record<string, unknown>>}
          storageKey="tasks_tbl"
          onRowClick={(r) => setTid(String(r.task_id))}
          columns={[
            { key: 'task_id', label: 'Task' },
            { key: 'cve_id', label: 'CVE / ID' },
            { key: 'asset_name', label: 'Asset' },
            { key: 'fix_team', label: 'Fix Team' },
            { key: 'business_owner', label: 'Business Owner' },
            { key: 'urgency', label: 'Urgency', render: (r) => <UrgencyBadge urgency={String(r.urgency)} /> },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge status={String(r.status)} /> },
            { key: 'due_date', label: 'Due Date' },
            {
              key: 'ticket_key',
              label: 'Ticket',
              render: (r) => {
                const t = r as unknown as TaskItem;
                return t.ticket_key ? <code>{t.ticket_key}</code> : (
                  <button type="button" className="btn" onClick={(e) => { e.stopPropagation(); ticketMut.mutate(t.task_id); }}>Create Ticket</button>
                );
              },
            },
          ]}
        />
      </div>

      <div className="grid grid-2">
        <div className="card">
          <h2>SLA Breach Events ({breachesQ.data?.breaches?.length ?? 0})</h2>
          <DataTable
            rows={(breachesQ.data?.breaches || []) as Array<Record<string, unknown>>}
            storageKey="sla_breaches_tbl"
            columns={[
              { key: 'task_id', label: 'Task' },
              { key: 'sla_category', label: 'SLA Tier' },
              { key: 'days_overdue', label: 'Days Overdue' },
              { key: 'escalated_to', label: 'Escalated To' },
            ]}
          />
        </div>

        <div className="card">
          <h2>SLA Breach Likelihood Forecast</h2>
          <DataTable
            rows={(forecastQ.data?.forecasts || []) as Array<Record<string, unknown>>}
            storageKey="sla_forecast_tbl"
            columns={[
              { key: 'task_id', label: 'Task' },
              { key: 'fix_team', label: 'Team' },
              { key: 'breach_likelihood', label: 'Likelihood', render: (r) => <UrgencyBadge urgency={String(r.breach_likelihood || 'LOW')} /> },
              { key: 'days_remaining', label: 'Days Left' },
            ]}
          />
        </div>
      </div>

      {unownedQ.data && unownedQ.data.count > 0 && (
        <div className="card">
          <h2>Unowned Findings Queue ({unownedQ.data.count})</h2>
          <DataTable
            rows={unownedQ.data.findings as unknown as Array<Record<string, unknown>>}
            storageKey="unowned_tbl"
            columns={[
              { key: 'finding_id', label: 'Finding' },
              { key: 'cve_id', label: 'CVE' },
              { key: 'asset_name', label: 'Asset' },
              { key: 'business_unit', label: 'BU' },
            ]}
          />
        </div>
      )}
    </>
  );
}
