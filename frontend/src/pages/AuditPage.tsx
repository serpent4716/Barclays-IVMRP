import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { StatusBadge } from '../components/Badges';
import { ErrorState } from '../components/States';

export function AuditPage() {
  const auditQ = useQuery({ queryKey: ['audit'], queryFn: () => api.getAudit() });
  const verifyQ = useQuery({ queryKey: ['audit-verify'], queryFn: api.verifyAudit });

  if (auditQ.isLoading) return <div className="card">Loading hash-chained audit trail...</div>;
  if (auditQ.error) return <ErrorState message={auditQ.error.message} onRetry={auditQ.refetch} />;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Audit &amp; Traceability</h1>
          <p className="page-sub">Append-only SHA-256 hash-chained ledger</p>
        </div>
        <div className="row-gap">
          {verifyQ.data && (
            <StatusBadge status={verifyQ.data.valid ? 'VERIFIED' : 'FAILED'} />
          )}
          <a className="btn btn-primary" href="/api/audit?format=csv">Export CSV</a>
        </div>
      </div>

      <div className="card">
        <DataTable
          rows={auditQ.data || []}
          storageKey="audit_tbl"
          columns={[
            { key: 'ts', label: 'Timestamp' },
            { key: 'user', label: 'Actor' },
            { key: 'action', label: 'Action' },
            { key: 'detail', label: 'Detail' },
            { key: 'row_hash', label: 'Hash', render: (r) => <code>{String(r.row_hash || '').slice(0, 12)}</code> },
          ]}
        />
      </div>
    </>
  );
}
