export function UrgencyBadge({ urgency }: { urgency: string }) {
  const u = (urgency || 'LOW').toUpperCase();
  const cls =
    u === 'EMERGENCY' ? 'badge-danger' :
    u === 'HIGH' ? 'badge-warn' :
    u === 'MEDIUM' ? 'badge-info' : 'badge-neutral';
  return <span className={`badge ${cls}`}>{u}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  const s = (status || 'OPEN').toUpperCase();
  const cls =
    s === 'CLOSED' || s === 'VERIFIED' || s === 'APPROVED' || s === 'PASS' || s === 'HEALTHY' || s === 'SYNCED' ? 'badge-ok' :
    s === 'REJECTED' || s === 'FAIL' || s === 'ERROR' || s === 'FAILED' ? 'badge-danger' :
    s === 'IN_PROGRESS' || s === 'REMEDIATED' || s === 'PENDING' || s === 'PENDING_RETRY' ? 'badge-warn' :
    'badge-info';
  return <span className={`badge ${cls}`}>{s}</span>;
}
