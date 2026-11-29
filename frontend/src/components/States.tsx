export function EmptyState({ title, description }: { title: string; description?: string }) {
  return (
    <div className="card" role="status" style={{ textAlign: 'center', padding: 32 }}>
      <p style={{ margin: 0, fontWeight: 600 }}>{title}</p>
      {description && <p className="muted" style={{ marginTop: 6 }}>{description}</p>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="card" role="alert" style={{ borderColor: 'var(--danger)' }}>
      <p style={{ margin: 0, color: 'var(--danger)', fontWeight: 600 }}>{message}</p>
      {onRetry && (
        <button type="button" className="btn" style={{ marginTop: 10 }} onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}
