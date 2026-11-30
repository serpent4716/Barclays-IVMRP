import { useMemo, useState } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { ReactFlow, Background, Controls, Node, Edge, MarkerType, Position } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { ArrowRight, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { ErrorState } from '../components/States';
import { DataTable } from '../components/DataTable';
import { Bar } from '../components/Charts';

interface HopDetail {
  source: string;
  target: string;
  edge_type?: string;
  enabling_cve?: string;
  enabling_finding_id?: string;
}

interface AttackPathItem extends Record<string, unknown> {
  target: string;
  hops: number;
  path_risk: number;
  path: string[];
  names: string[];
  hop_details?: HopDetail[];
}

export function AttackPathsPage() {
  const [selectedInfo, setSelectedInfo] = useState<string>('');
  const [selectedPathIdx, setSelectedPathIdx] = useState<number | null>(null);
  const [whatIfActive, setWhatIfActive] = useState(false);
  const [showVulnNodes, setShowVulnNodes] = useState(true);
  const graphQ = useQuery({ queryKey: ['attack-paths-graph'], queryFn: api.getAttackPathsGraph });
  const findingsQ = useQuery({ queryKey: ['findings'], queryFn: api.getFindings });
  const whatIfMut = useMutation({
    mutationFn: (fids: string[]) => api.whatIf(fids),
    onSuccess: () => setWhatIfActive(true),
  });

  const d = graphQ.data || {};
  const rawNodes = (d.nodes as Array<Record<string, unknown>>) || [];
  const rawEdges = (d.edges as Array<Record<string, unknown>>) || [];
  const paths = (d.paths as AttackPathItem[]) || [];
  const chokes = (d.choke_points as Array<Record<string, unknown>>) || [];
  const arbac = (d.arbac_patterns as Array<Record<string, unknown>>) || [];
  const findings = findingsQ.data || [];

  const activePath = selectedPathIdx !== null && paths[selectedPathIdx] ? paths[selectedPathIdx] : null;

  const { rfNodes, rfEdges } = useMemo(() => {
    const topChoke = chokes[0] || null;
    const topChokeName = topChoke ? String(topChoke.asset_name || '') : '';
    const topChokeNode = rawNodes.find((n) => String(n.name) === topChokeName);
    const topChokeId = topChokeNode ? String(topChokeNode.id) : '';

    // All paths opened up by the top choke point
    const chokePaths = topChokeId ? paths.filter((p) => p.path.includes(topChokeId)) : [];
    const chokeNodeIds = new Set<string>();
    const chokeEdgeKeys = new Set<string>();
    for (const p of chokePaths) {
      for (const nid of p.path) chokeNodeIds.add(nid);
      for (let i = 0; i < p.path.length - 1; i++) {
        chokeEdgeKeys.add(`${p.path[i]}->${p.path[i + 1]}`);
      }
    }

    const activeNodeIds = new Set<string>(activePath ? activePath.path : []);
    const activeEdgeMap = new Map<string, HopDetail>();
    if (activePath) {
      const details = activePath.hop_details || [];
      for (let i = 0; i < activePath.path.length - 1; i++) {
        const key = `${activePath.path[i]}->${activePath.path[i + 1]}`;
        activeEdgeMap.set(key, details[i] || { source: activePath.path[i], target: activePath.path[i + 1] });
      }
    }

    const colCounts = [0, 0, 0];
    const nodes: Node[] = rawNodes.map((n) => {
      const id = String(n.id);
      const name = String(n.name);
      const isTopChoke = Boolean(topChokeName && name === topChokeName);
      const col = n.crown_jewel ? 2 : n.internet_exposed ? 0 : 1;
      const row = colCounts[col]++;
      const inChokePaths = chokeNodeIds.has(id);
      const isFocus = activePath ? activeNodeIds.has(id) || isTopChoke : true;
      const roleLabel = isTopChoke
        ? whatIfActive
          ? 'FIXED CHOKE POINT'
          : 'TOP CHOKE POINT'
        : n.crown_jewel
          ? 'Crown Jewel'
          : n.internet_exposed
            ? 'Ingress'
            : 'Pivot';
      const vulnsCount = Number(n.vulns_count ?? 0);

      const borderColor = isTopChoke
        ? whatIfActive
          ? '#10b981'
          : '#8b5cf6'
        : inChokePaths && !activePath
          ? '#8b5cf6'
          : n.crown_jewel
            ? '#dc2626'
            : n.internet_exposed
              ? '#2563eb'
              : '#d97706';

      const bgColor = isTopChoke
        ? whatIfActive
          ? '#ecfdf5'
          : '#f5f3ff'
        : n.crown_jewel
          ? '#fef2f2'
          : n.internet_exposed
            ? '#eff6ff'
            : '#fffbeb';

      return {
        id,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        position: { x: 40 + col * 340, y: 30 + row * 105 },
        data: {
          label: `${roleLabel}: ${name} (${String(n.max_risk)}/100 · ${vulnsCount} vulns${isTopChoke && topChoke ? ` · cuts ${String(topChoke.paths_cut)} paths` : ''})`,
        },
        style: {
          width: 245,
          background: bgColor,
          border: `${isTopChoke ? 3 : isFocus ? 2 : 1.5}px solid ${borderColor}`,
          boxShadow: isTopChoke
            ? whatIfActive
              ? '0 0 0 4px rgba(16, 185, 129, 0.25)'
              : '0 0 0 4px rgba(139, 92, 246, 0.25)'
            : undefined,
          borderRadius: 10,
          fontSize: 12,
          fontWeight: isFocus ? 600 : 400,
          color: '#0f172a',
          opacity: isFocus ? 1 : 0.2,
          padding: '8px 10px',
        },
      };
    });

    const edges: Edge[] = rawEdges.map((e, idx) => {
      const src = String(e.source);
      const dst = String(e.target);
      const key = `${src}->${dst}`;
      const hop = activeEdgeMap.get(key);
      const isChokeEdge = chokeEdgeKeys.has(key);
      const isClosedByWhatIf = whatIfActive && isChokeEdge;
      const isSelectedEdge = activePath ? Boolean(hop) : isChokeEdge || Boolean(e.on_attack_path);

      const strokeColor = isClosedByWhatIf
        ? '#10b981'
        : activePath && hop
          ? '#ef4444'
          : isChokeEdge
            ? '#8b5cf6'
            : e.on_attack_path
              ? '#ef4444'
              : '#64748b';

      const edgeLabel = isClosedByWhatIf
        ? 'CLOSED'
        : hop?.enabling_cve
          ? `${hop.enabling_cve}`
          : '';

      return {
        id: `e-${idx}`,
        source: src,
        target: dst,
        label: edgeLabel,
        animated: isSelectedEdge && !isClosedByWhatIf,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
        },
        labelStyle: { fill: '#f8fafc', fontWeight: 600, fontSize: 11 },
        labelBgStyle: { fill: isClosedByWhatIf ? '#059669' : '#dc2626', fillOpacity: 0.9 },
        labelBgPadding: [6, 3],
        labelBgBorderRadius: 4,
        style: {
          stroke: strokeColor,
          strokeWidth: isSelectedEdge ? 2.5 : 1.2,
          strokeDasharray: isClosedByWhatIf ? '6 4' : undefined,
          opacity: activePath ? (hop ? 1 : 0.14) : isSelectedEdge ? 0.95 : 0.35,
        },
      };
    });

    // Attach dynamic vulnerability nodes for active/newly ingested findings
    const vulnNodes: Node[] = [];
    const vulnEdges: Edge[] = [];
    if (showVulnNodes && findings.length > 0) {
      const seenPerAsset: Record<string, number> = {};
      const sortedFindings = [...findings]
        .filter((f) => f.status !== 'CLOSED' && f.status !== 'VERIFIED')
        .sort((a, b) => (b.cve_id.startsWith('CVE-2026-') ? 1 : 0) - (a.cve_id.startsWith('CVE-2026-') ? 1 : 0) || b.risk_score - a.risk_score);

      let vRow = 0;
      for (const f of sortedFindings) {
        const assetNode = nodes.find((n) => n.id === f.asset_id);
        if (!assetNode) continue;
        const cnt = seenPerAsset[f.asset_id] || 0;
        if (cnt >= 1 && !f.cve_id.startsWith('CVE-2026-')) continue;
        if (vulnNodes.length >= 10) break;
        seenPerAsset[f.asset_id] = cnt + 1;

        const vid = `vuln-${f.finding_id}`;
        const isLiveNew = f.cve_id.startsWith('CVE-2026-');
        vulnNodes.push({
          id: vid,
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          position: { x: -260, y: 20 + vRow * 74 },
          data: { label: `${f.cve_id} (${f.risk_score}/100 · ${f.urgency})` },
          style: {
            width: 220,
            background: isLiveNew ? '#fef2f2' : '#f8fafc',
            border: `2px solid ${isLiveNew ? '#ef4444' : '#64748b'}`,
            borderRadius: 8,
            fontSize: 11,
            fontWeight: 600,
            color: '#0f172a',
            padding: '6px 8px',
          },
        });
        vulnEdges.push({
          id: `ve-${f.finding_id}`,
          source: vid,
          target: f.asset_id,
          animated: isLiveNew,
          markerEnd: { type: MarkerType.ArrowClosed, color: isLiveNew ? '#ef4444' : '#94a3b8' },
          style: { stroke: isLiveNew ? '#ef4444' : '#94a3b8', strokeWidth: isLiveNew ? 2 : 1.2, strokeDasharray: '4 3' },
        });
        vRow++;
      }
    }

    return { rfNodes: [...vulnNodes, ...nodes], rfEdges: [...vulnEdges, ...edges] };
  }, [rawNodes, rawEdges, activePath, chokes, paths, whatIfActive, showVulnNodes, findings]);

  if (graphQ.isLoading) return <div className="card">Computing NetworkX &amp; ARBAC attack paths...</div>;
  if (graphQ.error || !graphQ.data) {
    return <ErrorState message={graphQ.error instanceof Error ? graphQ.error.message : 'Failed'} onRetry={graphQ.refetch} />;
  }

  return (
    <>
      <div className="page-header">
        <div>
          <span className="page-eyebrow">Graph Traversal · Step-by-Step Decoder</span>
          <h1>Attack Paths &amp; ARBAC Engine</h1>
          <p className="page-sub">Select any ranked path below to isolate its exact ingress-to-crown-jewel chain and enabling CVEs</p>
        </div>
        <div className="row-gap">
          <button
            type="button"
            className="btn"
            onClick={() => { graphQ.refetch(); findingsQ.refetch(); }}
            disabled={graphQ.isFetching || findingsQ.isFetching}
          >
            <RefreshCw size={14} />
            {graphQ.isFetching ? 'Refreshing...' : 'Refresh Graph'}
          </button>
          <button
            type="button"
            className={`btn ${showVulnNodes ? 'btn-primary' : ''}`}
            onClick={() => setShowVulnNodes((v) => !v)}
          >
            {showVulnNodes ? 'Hide Vuln Nodes' : 'Show Vuln Nodes'}
          </button>
          <button
            type="button"
            className={`btn ${selectedPathIdx === null ? 'btn-primary' : ''}`}
            onClick={() => setSelectedPathIdx(null)}
          >
            All &amp; Choke-Point Paths ({paths.length})
          </button>
          {paths.length > 0 && (
            <button
              type="button"
              className={`btn ${selectedPathIdx !== null ? 'btn-primary' : ''}`}
              onClick={() => {
                const topChokeName = chokes[0] ? String(chokes[0].asset_name || '') : '';
                const chokeIdx = topChokeName ? paths.findIndex((p) => p.names.includes(topChokeName)) : 0;
                setSelectedPathIdx(chokeIdx >= 0 ? chokeIdx : 0);
              }}
            >
              Isolate Top Choke Path
            </button>
          )}
        </div>
      </div>

      {activePath && (
        <div className="card" style={{ borderLeft: '4px solid var(--danger)' }}>
          <div className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 10 }}>
            <strong>
              Decoded Path #{(selectedPathIdx ?? 0) + 1} · Risk {activePath.path_risk}/100 ({activePath.hops} hop{activePath.hops === 1 ? '' : 's'})
            </strong>
            <span className="muted" style={{ fontSize: 12 }}>
              Target: {activePath.target}
            </span>
          </div>
          <div className="row-gap" style={{ flexWrap: 'wrap', gap: 8 }}>
            {activePath.names.map((name, idx) => {
              const hop = activePath.hop_details?.[idx];
              return (
                <div key={`${name}-${idx}`} className="row-gap" style={{ gap: 8 }}>
                  <span
                    className="badge"
                    style={{
                      background:
                        idx === 0
                          ? 'rgba(37, 99, 235, 0.16)'
                          : idx === activePath.names.length - 1
                            ? 'rgba(220, 38, 38, 0.16)'
                            : 'rgba(217, 119, 6, 0.16)',
                      padding: '6px 10px',
                      borderRadius: 8,
                    }}
                  >
                    {idx === 0 ? 'Ingress: ' : idx === activePath.names.length - 1 ? 'Crown Jewel: ' : 'Pivot: '}
                    <strong>{name}</strong>
                  </span>
                  {idx < activePath.names.length - 1 && (
                    <span className="row-gap" style={{ gap: 4, fontSize: 12 }}>
                      <ArrowRight size={14} aria-hidden="true" />
                      {hop?.enabling_cve && <code>{hop.enabling_cve}</code>}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="card" style={{ height: 440 }}>
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          fitView
          onNodeClick={(_, node) => setSelectedInfo(`Node ${node.id}: ${String(node.data.label)}`)}
          onEdgeClick={(_, edge) => setSelectedInfo(`Edge ${edge.source} -> ${edge.target}${edge.label ? ` (${String(edge.label)})` : ''}`)}
        >
          <Background />
          <Controls />
        </ReactFlow>
      </div>

      {selectedInfo && <div className="card"><strong>Selected:</strong> {selectedInfo}</div>}

      {chokes.length > 0 && (
        <div className="card">
          <div className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
            <h2>Top Choke-Point Vulnerabilities (Blocking Most Crown-Jewel Paths)</h2>
            <div className="row-gap">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => whatIfMut.mutate((chokes[0].enabling_finding_ids as string[]) || [])}
              >
                What-If: Fix Top Choke Point
              </button>
              {whatIfActive && (
                <button type="button" className="btn" onClick={() => setWhatIfActive(false)}>
                  Reset What-If
                </button>
              )}
            </div>
          </div>
          {whatIfMut.data && (
            <p className="badge badge-ok" style={{ display: 'inline-block', marginBottom: 10 }}>
              Simulation: Eliminates {String(whatIfMut.data.paths_eliminated)} path(s) ({String(whatIfMut.data.before_count)} -&gt; {String(whatIfMut.data.after_count)})
            </p>
          )}
          <div style={{ height: 190, marginBottom: 14 }}>
            <Bar
              data={{
                labels: chokes.slice(0, 6).map((c) => `${String(c.cve_id || c.asset_name)} (${String(c.asset_name)})`),
                datasets: [
                  {
                    label: 'Crown-Jewel Paths Blocked',
                    data: chokes.slice(0, 6).map((c) => Number(c.paths_cut || 0)),
                    backgroundColor: '#10b981',
                    borderRadius: 6,
                  },
                ],
              }}
              options={{ maintainAspectRatio: false, indexAxis: 'y', plugins: { legend: { display: false } } }}
            />
          </div>
          <DataTable
            rows={chokes}
            storageKey="choke_tbl"
            columns={[
              { key: 'asset_name', label: 'Asset' },
              { key: 'cve_id', label: 'Enabling Vulnerability' },
              { key: 'paths_cut', label: 'Crown-Jewel Paths Blocked' },
              { key: 'recommendation', label: 'Recommendation' },
            ]}
          />
        </div>
      )}

      <div className="grid grid-2">
        <div className="card">
          <h2>Ranked Attack Paths (Click row to isolate)</h2>
          <DataTable
            rows={paths}
            storageKey="ranked_paths"
            onRowClick={(r) => {
              const idx = paths.findIndex((p) => p.target === r.target && p.names.join('>') === (r.names as string[]).join('>'));
              setSelectedPathIdx(idx >= 0 ? idx : 0);
            }}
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
