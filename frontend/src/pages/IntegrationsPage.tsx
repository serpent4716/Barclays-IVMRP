import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { StatusBadge } from '../components/Badges';
import { ImportsPage } from './ImportsPage';

export function IntegrationsPage() {
  const qc = useQueryClient();
  const connQ = useQuery({ queryKey: ['connectors'], queryFn: api.getConnectors });
  const keysQ = useQuery({ queryKey: ['api-keys'], queryFn: api.getApiKeys });
  const oapiQ = useQuery({ queryKey: ['openapi'], queryFn: api.getOpenApiSpec });

  const [keyName, setKeyName] = useState('jenkins-ci');
  const [createdKey, setCreatedKey] = useState('');
  const [testMsg, setTestMsg] = useState('');

  const keyMut = useMutation({
    mutationFn: () => api.createApiKey(keyName) as Promise<{ api_key: string }>,
    onSuccess: (d) => { setCreatedKey(d.api_key); qc.invalidateQueries({ queryKey: ['api-keys'] }); },
  });

  const testMut = useMutation({
    mutationFn: (id: string) => api.testConnector(id) as Promise<{ ok?: boolean; error?: string }>,
    onSuccess: (d) => { setTestMsg(d.ok ? 'Connection healthy' : `Failed: ${d.error}`); qc.invalidateQueries({ queryKey: ['connectors'] }); },
    onError: (e) => setTestMsg(e instanceof Error ? e.message : 'Test failed'),
  });

  const pathCount = oapiQ.data?.paths ? Object.keys(oapiQ.data.paths as object).length : 0;

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Integrations &amp; API</h1>
          <p className="page-sub">Connectors, machine API keys, Test Connection, and embedded OpenAPI documentation ({pathCount} endpoints)</p>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <h2>Machine API Keys</h2>
          <form className="row-gap" onSubmit={(e: React.FormEvent) => { e.preventDefault(); keyMut.mutate(); }}>
            <input className="input" style={{ flex: 1 }} value={keyName} onChange={(e) => setKeyName(e.target.value)} required />
            <button className="btn btn-primary" type="submit">Create Key</button>
          </form>
          {createdKey && (
            <div className="badge badge-ok" style={{ display: 'block', marginTop: 10, padding: 10 }}>
              Copy once: <code>{createdKey}</code>
            </div>
          )}
          <div style={{ marginTop: 12 }}>
            <DataTable
              rows={keysQ.data?.keys || []}
              storageKey="apikeys_tbl"
              columns={[
                { key: 'key_id', label: 'ID' },
                { key: 'name', label: 'Name' },
                { key: 'key_prefix', label: 'Prefix' },
                { key: 'last_used_at', label: 'Last Used' },
              ]}
            />
          </div>
        </div>

        <div className="card">
          <h2>Configured Connectors</h2>
          {testMsg && <p className="muted"><strong>Test Result:</strong> {testMsg}</p>}
          <DataTable
            rows={connQ.data?.connectors || []}
            storageKey="conns_tbl"
            columns={[
              { key: 'connector_id', label: 'ID' },
              { key: 'connector_type', label: 'Type' },
              { key: 'last_status', label: 'Status', render: (r) => <StatusBadge status={String(r.last_status || 'READY')} /> },
              { key: 'secret_masked', label: 'Secret' },
              {
                key: 'test',
                label: 'Test',
                render: (r) => (
                  <button type="button" className="btn" onClick={() => testMut.mutate(String(r.connector_id))}>
                    Test Connection
                  </button>
                ),
              },
            ]}
          />
        </div>
      </div>

      <div className="card">
        <h2>CI / Webhook Quickstart (curl &amp; Jenkins)</h2>
        <pre style={{ overflowX: 'auto', fontSize: 12, margin: 0 }}>
{`curl -X POST http://localhost:8000/api/v1/ingest/trivy-ci \\
  -H "X-API-Key: ivmrp_YOUR_KEY" \\
  -H "Idempotency-Key: build-101" \\
  -F "file=@trivy-report.json"`}
        </pre>
      </div>

      <ImportsPage />
    </>
  );
}
