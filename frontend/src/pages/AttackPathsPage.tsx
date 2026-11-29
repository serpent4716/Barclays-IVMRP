import { useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { ReactFlow, Background, Controls, Node, Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { api } from '../api/client';
import { ErrorState } from '../components/States';
import { DataTable } from '../components/DataTable';

export function AttackPathsPage() {
  const [selectedInfo, setSelectedInfo] = useState<string>('');
  const graphQ = useQuery({ queryKey: ['attack-paths-graph'], queryFn: api.getAttackPathsGraph });
  const whatIfMut = useMutation({ mutationFn: (fids: string[]) => api.whatIf(fids) });

  if (graphQ.isLoading) return <div className="card">Computing NetworkX &amp; ARBAC attack paths...</div>;
  if (graphQ.error || !graphQ.data) return <ErrorState message={graphQ.error instanceof Error ? graphQ.error.message : 'Failed'} onRetry={graphQ.refetch} />;

  const d = graphQ.data;
  const rawNodes = (d.nodes as Array<Record<string, unknown>>) || [];
  const rawEdges = (d.edges as Array<Record<string, unknown>>) || [];
  const paths = (d.paths as Array<Record<string, unknown>>) || [];
  const chokes = (d.choke_points as Array<Record<string, unknown>>) || [];
  const arbac = (d.arbac_patterns as Array<Record<string, unknown>>) || [];

  const rfNodes: Node[] = rawNodes.map((n, i) => ({
    id: String(n.id),
    position: {
      x: n.internet_exposed ? 60 : n.crown_jewel ? 620 : 340,
      y: 40 + (i % 6) * 85,
    },
    data: { label: `${String(n.name)} (${String(n.max_risk)}/100)` },
    style: {
      background: n.crown_jewel ? '#fef2f2' : n.internet_exposed ? '#eff6ff' : '#fffbeb',
      border: `2px solid ${n.crown_jewel ? '#dc2626' : n.internet_exposed ? '#2563eb' : '#d97706'}`,
      borderRadius: 8,
      fontSize: 12,
      color: '#0f172a',
    },
  }));

  const rfEdges: Edge[] = rawEdges.map((e, idx) => ({
    id: `e-${idx}`,
    source: String(e.source),
    target: String(e.target),
    label: String(e.edge_type || 'network_reachable'),
    animated: Boolean(e.on_attack_path),
    style: { stroke: e.on_attack_path ? '#dc2626' : '#64748b', strokeWidth: e.on_attack_path ? 2.5 : 1.2 },
  }));

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Attack Paths &amp; ARBAC Engine</h1>
          <p className="page-sub">NetworkX multi-hop paths, ARBAC role-escalation patterns, choke points, and What-If simulator</p>
        </div>
      </div>

      <div className="card" style={{ height: 420 }}>
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          fitView
          onNodeClick={(_, node) => setSelectedInfo(`Node ${node.id}: ${String(node.data.label)}`)}
          onEdgeClick={(_, edge) => setSelectedInfo(`Edge ${edge.source} -> ${edge.target} (${String(edge.label)})`)}
        >
          <Background />
          <Controls />
        </ReactFlow>
      </div>

      {selectedInfo && <div className="card"><strong>Selected:</strong> {selectedInfo}</div>}

      {chokes.length > 0 && (
        <div className="card">
          <div className="row-gap" style={{ justifyContent: 'space-between' }}>
            <h2>Choke Points (Highest-Impact Fixes)</h2>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => whatIfMut.mutate((chokes[0].enabling_finding_ids as string[]) || [])}
            >
              What-If: Fix Top Choke Point
            </button>
          </div>
          {whatIfMut.data && (
            <p className="badge badge-ok" style={{ display: 'inline-block', marginBottom: 10 }}>
              Simulation: Eliminates {String(whatIfMut.data.paths_eliminated)} path(s) ({String(whatIfMut.data.before_count)} -&gt; {String(whatIfMut.data.after_count)})
            </p>
          )}
          <DataTable
            rows={chokes}
            storageKey="choke_tbl"
            columns={[
              { key: 'asset_name', label: 'Asset' },
              { key: 'cve_id', label: 'Enabling Finding' },
              { key: 'paths_cut', label: 'Paths Cut' },
              { key: 'recommendation', label: 'Recommendation' },
            ]}
          />
        </div>
      )}

      <div className="grid grid-2">
        <div className="card">
          <h2>Ranked Attack Paths</h2>
          <DataTable
            rows={paths}
            storageKey="ranked_paths"
            columns={[
              { key: 'target', label: 'Target' },
              { key: 'hops', label: 'Hops' },
              { key: 'path_risk', label: 'Path Risk' },
              { key: 'names', label: 'Route', render: (r) => ((r.names as string[]) || []).join(' -> ') },
            ]}
          />
        </div>
        <div className="card">
          <h2>ARBAC Role-Based Attack Patterns</h2>
          <DataTable
            rows={arbac}
            storageKey="arbac_patterns"
            columns={[
              { key: 'pattern_id', label: 'Pattern' },
              { key: 'target_asset_name', label: 'Target' },
              { key: 'risk_score', label: 'Risk' },
              { key: 'role_chain', label: 'Role Escalation', render: (r) => ((r.role_chain as string[]) || []).join(' -> ') },
            ]}
          />
        </div>
      </div>
    </>
  );
}
