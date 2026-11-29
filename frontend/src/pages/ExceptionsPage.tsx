import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, RiskException } from '../api/client';
import { DataTable } from '../components/DataTable';
import { StatusBadge } from '../components/Badges';
import { ErrorState } from '../components/States';

export function ExceptionsPage() {
  const qc = useQueryClient();
  const excQ = useQuery({ queryKey: ['exceptions'], queryFn: api.getExceptions });

  const [fid, setFid] = useState('FND-000001');
  const [excType, setExcType] = useState('temporary');
  const [justification, setJustification] = useState('');
  const [controls, setControls] = useState('');
  const [residualRisk, setResidualRisk] = useState('MEDIUM');
  const [days, setDays] = useState(30);
  const [errMsg, setErrMsg] = useState('');

  const reqMut = useMutation({
    mutationFn: () => api.requestException({
      finding_id: fid,
      exception_type: excType,
      justification,
      compensating_controls: controls,
      residual_risk: residualRisk,
      days,
    }),
    onSuccess: () => { setErrMsg(''); setJustification(''); setControls(''); qc.invalidateQueries({ queryKey: ['exceptions'] }); },
    onError: (e) => setErrMsg(e instanceof Error ? e.message : 'Request failed'),
  });

  const decMut = useMutation({
    mutationFn: ({ eid, decision }: { eid: string; decision: 'APPROVED' | 'REJECTED' }) =>
      api.decideException(eid, { decision, reviewer_comment: `${decision} via UI` }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['exceptions'] }),
  });

  if (excQ.isLoading) return <div className="card">Loading risk exceptions...</div>;
  if (excQ.error) return <ErrorState message={excQ.error.message} onRetry={excQ.refetch} />;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Risk Exceptions</h1>
          <p className="page-sub">Temporary &amp; long-term exceptions, compensating controls, multi-step emergency approval</p>
        </div>
      </div>

      <form className="card" onSubmit={(e: React.FormEvent) => { e.preventDefault(); reqMut.mutate(); }}>
        <h2>Request Exception</h2>
        {errMsg && <p role="alert" style={{ color: 'var(--danger)' }}>{errMsg}</p>}
        <div className="grid grid-2">
          <input className="input" placeholder="Finding ID (e.g. FND-000001)" value={fid} onChange={(e) => setFid(e.target.value)} required />
          <select className="select" value={excType} onChange={(e) => setExcType(e.target.value)} aria-label="Exception type">
            <option value="temporary">Temporary</option>
            <option value="long_term">Long-Term</option>
          </select>
          <input className="input" placeholder="Business justification" value={justification} onChange={(e) => setJustification(e.target.value)} required />
          <input className="input" placeholder="Compensating controls" value={controls} onChange={(e) => setControls(e.target.value)} required />
          <select className="select" value={residualRisk} onChange={(e) => setResidualRisk(e.target.value)} aria-label="Residual risk">
            <option value="LOW">Residual Risk: LOW</option>
            <option value="MEDIUM">Residual Risk: MEDIUM</option>
            <option value="HIGH">Residual Risk: HIGH</option>
          </select>
          <input className="input" type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Duration days" />
        </div>
        <button className="btn btn-primary" style={{ marginTop: 12 }} type="submit">Submit Exception Request</button>
      </form>

      <div className="card">
        <h2>Approval Inbox &amp; History</h2>
        <DataTable
          rows={(excQ.data || []) as unknown as Array<Record<string, unknown>>}
          storageKey="exc_tbl"
          columns={[
            { key: 'exception_id', label: 'ID' },
            { key: 'finding_id', label: 'Finding' },
            { key: 'exception_type', label: 'Type' },
            { key: 'residual_risk', label: 'Residual' },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge status={String(r.status)} /> },
            { key: 'expires_at', label: 'Expires' },
            {
              key: 'actions',
              label: 'Actions',
              render: (r) => {
                const ex = r as unknown as RiskException;
                return (
                  <div className="row-gap">
                    {ex.status === 'PENDING' && (
                      <>
                        <button type="button" className="btn btn-primary" onClick={() => decMut.mutate({ eid: ex.exception_id, decision: 'APPROVED' })}>Approve</button>
                        <button type="button" className="btn btn-danger" onClick={() => decMut.mutate({ eid: ex.exception_id, decision: 'REJECTED' })}>Reject</button>
                      </>
                    )}
                    <a className="btn" href={`/api/v1/exceptions/${ex.exception_id}/review-pack`} target="_blank" rel="noreferrer">Review Pack</a>
                  </div>
                );
              },
            },
          ]}
        />
      </div>
    </>
  );
}
