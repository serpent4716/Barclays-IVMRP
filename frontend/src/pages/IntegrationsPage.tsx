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
        <h2>Integration Setup Guide (Jenkins, SonarQube, JIRA &amp; ServiceNow)</h2>
        <p className="page-sub" style={{ marginBottom: 16 }}>
          Step-by-step instructions to connect CI/CD gates, SAST/SCA scanners, and two-way enterprise ticketing.
        </p>

        <div className="grid grid-2">
          <div style={{ padding: 14, borderRadius: 10, border: '1px solid var(--border)', background: 'var(--surface-alt)' }}>
            <h3 style={{ margin: '0 0 8px', fontSize: 16 }}>1. Jenkins (CI/CD Quality Gate)</h3>
            <ol style={{ margin: '0 0 10px', paddingLeft: 18, fontSize: 13, lineHeight: 1.55 }}>
              <li>Create a Machine API Key above and store it in Jenkins Credentials as <code>IVMRP_API_KEY</code>.</li>
              <li>Run Trivy / SARIF / OWASP DC in your pipeline stage, then POST the report to <code>/api/v1/ingest/trivy-ci</code> (or <code>/api/v1/ingest</code>).</li>
              <li>Check the returned <code>gate_passed</code> boolean to fail the build on <code>EMERGENCY</code> or <code>CRITICAL</code> findings.</li>
            </ol>
            <pre style={{ overflowX: 'auto', fontSize: 11.5, margin: 0 }}>
{`stage('IVMRP Security Gate') {
  steps {
    sh '''
      curl -sSf -X POST http://localhost:5000/api/v1/ingest/trivy-ci \\
        -H "X-API-Key: \${IVMRP_API_KEY}" \\
        -H "Idempotency-Key: jenkins-\${BUILD_NUMBER}" \\
        -F "file=@trivy-report.json"
    '''
  }
}`}
            </pre>
          </div>

          <div style={{ padding: 14, borderRadius: 10, border: '1px solid var(--border)', background: 'var(--surface-alt)' }}>
            <h3 style={{ margin: '0 0 8px', fontSize: 16 }}>2. SonarQube (SAST &amp; Code Quality)</h3>
            <ol style={{ margin: '0 0 10px', paddingLeft: 18, fontSize: 13, lineHeight: 1.55 }}>
              <li>Generate a SonarQube User Token under <strong>My Account → Security</strong>.</li>
              <li>Register a <code>sonarqube</code> connector above with your SonarQube URL and token (encrypted at rest via Fernet).</li>
              <li>Click <strong>Test Connection</strong> or trigger a pull via <code>POST /api/v1/connectors/&lt;id&gt;/pull</code>, or configure a SonarQube Webhook to <code>/api/v1/webhooks/sonarqube</code>.</li>
            </ol>
            <pre style={{ overflowX: 'auto', fontSize: 11.5, margin: 0 }}>
{`POST /api/v1/connectors
{
  "connector_id": "CONN-SONAR",
  "connector_type": "sonarqube",
  "base_url": "https://sonarqube.internal",
  "secret": "squ_your_sonarqube_token"
}`}
            </pre>
          </div>

          <div style={{ padding: 14, borderRadius: 10, border: '1px solid var(--border)', background: 'var(--surface-alt)' }}>
            <h3 style={{ margin: '0 0 8px', fontSize: 16 }}>3. JIRA (Two-Way Issue Sync)</h3>
            <ol style={{ margin: '0 0 10px', paddingLeft: 18, fontSize: 13, lineHeight: 1.55 }}>
              <li>Configure <code>JIRA_BASE_URL</code>, <code>JIRA_EMAIL</code>, and <code>JIRA_API_TOKEN</code> in <code>.env</code> (or register a <code>jira</code> connector).</li>
              <li>On the <strong>Remediation</strong> page, click <strong>Create Ticket</strong> on any task to open a linked JIRA issue (<code>POST /api/v1/tasks/&lt;tid&gt;/ticket</code>).</li>
              <li>Point a JIRA Automation / Webhook at <code>POST /api/v1/webhooks/ticketing</code> so status transitions (e.g. <em>Done</em> → <code>REMEDIATED</code>) sync back automatically.</li>
            </ol>
            <pre style={{ overflowX: 'auto', fontSize: 11.5, margin: 0 }}>
{`POST /api/v1/webhooks/ticketing
{
  "provider": "jira",
  "ticket_key": "SEC-1042",
  "status": "Done"
}`}
            </pre>
          </div>

          <div style={{ padding: 14, borderRadius: 10, border: '1px solid var(--border)', background: 'var(--surface-alt)' }}>
            <h3 style={{ margin: '0 0 8px', fontSize: 16 }}>4. ServiceNow (ITSM Incident &amp; Change Sync)</h3>
            <ol style={{ margin: '0 0 10px', paddingLeft: 18, fontSize: 13, lineHeight: 1.55 }}>
              <li>Configure <code>SERVICENOW_INSTANCE</code>, <code>SERVICENOW_USER</code>, and <code>SERVICENOW_PASSWORD</code> in <code>.env</code>.</li>
              <li>Create ServiceNow incidents from tasks via <code>POST /api/v1/tasks/&lt;tid&gt;/ticket</code> with <code>{"{\"provider\": \"servicenow\"}"}</code>.</li>
              <li>Configure a ServiceNow Business Rule to POST state updates to <code>/api/v1/webhooks/ticketing</code>; failed outbound deliveries are queued for automatic retry.</li>
            </ol>
            <pre style={{ overflowX: 'auto', fontSize: 11.5, margin: 0 }}>
{`POST /api/v1/tasks/TASK-0001/ticket
{
  "provider": "servicenow"
}`}
            </pre>
          </div>
        </div>
      </div>

      <ImportsPage />
    </>
  );
}
