import React, { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api, Asset } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ErrorState } from '../components/States';
import { Bar, Doughnut, PALETTE, countBy } from '../components/Charts';

export function AssetsPage() {
  const qc = useQueryClient();
  const assetsQ = useQuery({ queryKey: ['assets'], queryFn: api.getAssets });
  const relsQ = useQuery({ queryKey: ['relationships'], queryFn: api.getRelationships });

  const [assetId, setAssetId] = useState('');
  const [name, setName] = useState('');
  const [bu, setBu] = useState('Core Banking');
  const [src, setSrc] = useState('');
  const [dst, setDst] = useState('');
  const [edgeType, setEdgeType] = useState('network_reachable');

  const addAssetMut = useMutation({
    mutationFn: () => api.addAsset({ asset_id: assetId, name, business_unit: bu, asset_type: 'server', business_service: 'Core', owner: 'ops', criticality: 'high' }),
    onSuccess: () => { setAssetId(''); setName(''); qc.invalidateQueries({ queryKey: ['assets'] }); qc.invalidateQueries({ queryKey: ['attack-paths-graph'] }); },
  });

  const delAssetMut = useMutation({
    mutationFn: (id: string) => api.deleteAsset(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assets'] }); qc.invalidateQueries({ queryKey: ['attack-paths-graph'] }); },
  });

  const addRelMut = useMutation({
    mutationFn: () => api.addRelationship({ source_asset_id: src, target_asset_id: dst, edge_type: edgeType }),
    onSuccess: () => { setSrc(''); setDst(''); qc.invalidateQueries({ queryKey: ['relationships'] }); qc.invalidateQueries({ queryKey: ['attack-paths-graph'] }); },
  });

  if (assetsQ.isLoading) return <div className="card">Loading assets...</div>;
  if (assetsQ.error) return <ErrorState message={assetsQ.error.message} onRetry={assetsQ.refetch} />;

  const assetRows = (assetsQ.data || []) as unknown as Array<Record<string, unknown>>;
  const envDist = countBy(assetRows, 'environment', 'prod');
  const buDist = countBy(assetRows, 'business_unit', 'Core');

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Assets &amp; Relationships</h1>
          <p className="page-sub">Manage asset inventory and directed dependency / trust relationships</p>
        </div>
      </div>

      {assetRows.length > 0 && (
        <div className="grid grid-2">
          <div className="card">
            <h2>Assets by Environment</h2>
            <div style={{ maxHeight: 210, display: 'flex', justifyContent: 'center' }}>
              <Doughnut
                data={{
                  labels: envDist.labels,
                  datasets: [
                    {
                      data: envDist.values,
                      backgroundColor: envDist.labels.map((_, i) => PALETTE[i % PALETTE.length]),
                      borderWidth: 0,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }}
              />
            </div>
          </div>
          <div className="card">
            <h2>Assets by Business Unit</h2>
            <div style={{ maxHeight: 210 }}>
              <Bar
                data={{
                  labels: buDist.labels,
                  datasets: [
                    {
                      label: 'Assets',
                      data: buDist.values,
                      backgroundColor: '#3b82f6',
                      borderRadius: 6,
                    },
                  ],
                }}
                options={{ maintainAspectRatio: false, plugins: { legend: { display: false } } }}
              />
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-2">
        <form className="card" onSubmit={(e: React.FormEvent) => { e.preventDefault(); addAssetMut.mutate(); }}>
          <h2>Register Asset</h2>
          <div className="row-gap">
            <input className="input" style={{ flex: 1 }} placeholder="AST-0099" value={assetId} onChange={(e) => setAssetId(e.target.value)} required />
            <input className="input" style={{ flex: 2 }} placeholder="Asset hostname" value={name} onChange={(e) => setName(e.target.value)} required />
            <input className="input" style={{ flex: 1 }} placeholder="Business Unit" value={bu} onChange={(e) => setBu(e.target.value)} />
            <button className="btn btn-primary" type="submit">Add Asset</button>
          </div>
        </form>

        <form className="card" onSubmit={(e: React.FormEvent) => { e.preventDefault(); addRelMut.mutate(); }}>
          <h2>Add Relationship Edge</h2>
          <div className="row-gap">
            <input className="input" style={{ flex: 1 }} placeholder="Source ID" value={src} onChange={(e) => setSrc(e.target.value)} required />
            <input className="input" style={{ flex: 1 }} placeholder="Target ID" value={dst} onChange={(e) => setDst(e.target.value)} required />
            <select className="select" style={{ flex: 1 }} value={edgeType} onChange={(e) => setEdgeType(e.target.value)}>
              {(relsQ.data?.edge_types || ['network_reachable', 'calls_service', 'shares_credential', 'cloud_trust']).map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <button className="btn btn-primary" type="submit">Add Edge</button>
          </div>
        </form>
      </div>

      <div className="card">
        <h2>Asset Inventory</h2>
        <DataTable
          rows={(assetsQ.data || []) as unknown as Array<Record<string, unknown>>}
          storageKey="assets_tbl"
          columns={[
            { key: 'asset_id', label: 'ID' },
            { key: 'name', label: 'Name' },
            { key: 'asset_type', label: 'Type' },
            { key: 'business_unit', label: 'Business Unit' },
            { key: 'criticality', label: 'Criticality' },
            {
              key: 'actions',
              label: 'Actions',
              render: (r) => (
                <button type="button" className="btn" onClick={() => delAssetMut.mutate((r as unknown as Asset).asset_id)}>
                  Delete
                </button>
              ),
            },
          ]}
        />
      </div>
    </>
  );
}
