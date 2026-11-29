import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { StatusBadge } from '../components/Badges';
import { ErrorState } from '../components/States';

export function ImportsPage() {
  const qc = useQueryClient();
  const importsQ = useQuery({ queryKey: ['imports'], queryFn: api.getImports });

  const [filename, setFilename] = useState('scan.json');
  const [sourceId, setSourceId] = useState('UI-IMPORT');
  const [rawContent, setRawContent] = useState('[{"cve_id":"CVE-2023-44487","host":"payment-api-prod"}]');
  const [previewRes, setPreviewRes] = useState<Record<string, unknown> | null>(null);

  const previewMut = useMutation({
    mutationFn: () => api.previewImport({ filename, source_id: sourceId, raw_content: rawContent }),
    onSuccess: (d) => setPreviewRes(d),
  });

  const importMut = useMutation({
    mutationFn: () => api.createImport({ filename, source_id: sourceId, raw_content: rawContent }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['imports'] }),
  });

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    setFilename(file.name);
    setRawContent(await file.text());
  };

  if (importsQ.isLoading) return <div className="card">Loading import jobs...</div>;
  if (importsQ.error) return <ErrorState message={importsQ.error.message} onRetry={importsQ.refetch} />;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Scanner Imports</h1>
          <p className="page-sub">Drag &amp; drop JSON, CSV, SARIF, or XML reports; dry-run preview; job history &amp; replay</p>
        </div>
      </div>

      <div className="card" onDragOver={(e) => e.preventDefault()} onDrop={handleDrop}>
        <h2>Upload &amp; Dry-Run Preview</h2>
        <div className="row-gap" style={{ marginBottom: 10 }}>
          <input className="input" style={{ maxWidth: 220 }} aria-label="Filename" value={filename} onChange={(e) => setFilename(e.target.value)} />
          <input className="input" style={{ maxWidth: 200 }} aria-label="Source ID" value={sourceId} onChange={(e) => setSourceId(e.target.value)} />
        </div>
        <textarea
          className="textarea"
          rows={5}
          aria-label="Scanner payload"
          value={rawContent}
          onChange={(e) => setRawContent(e.target.value)}
        />
        <div className="row-gap" style={{ marginTop: 10 }}>
          <button type="button" className="btn" onClick={() => previewMut.mutate()}>Preview / Dry Run</button>
          <button type="button" className="btn btn-primary" onClick={() => importMut.mutate()}>Run Import Job</button>
        </div>
        {previewRes && (
          <div className="muted" style={{ marginTop: 10 }}>
            Detected format: <strong>{String(previewRes.detected_format)}</strong> · Total: {String(previewRes.total_rows)} · Valid: {String(previewRes.valid_rows)} · Errors: {String(previewRes.error_rows)}
          </div>
        )}
      </div>

      <div className="card">
        <h2>Import Job History</h2>
        <DataTable
          rows={(importsQ.data?.jobs || [])}
          storageKey="imports_tbl"
          columns={[
            { key: 'job_id', label: 'Job ID' },
            { key: 'filename', label: 'File' },
            { key: 'detected_format', label: 'Format' },
            { key: 'status', label: 'Status', render: (r) => <StatusBadge status={String(r.status)} /> },
            { key: 'new_count', label: 'New' },
            { key: 'duplicate_count', label: 'Dup' },
            { key: 'rejected_count', label: 'Rejected' },
          ]}
        />
      </div>
    </>
  );
}
