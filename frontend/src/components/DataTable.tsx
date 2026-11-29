import React, { useMemo, useState } from 'react';
import { EmptyState } from './States';

export interface Column<T> {
  key: string;
  label: string;
  render?: (row: T) => React.ReactNode;
  sortValue?: (row: T) => string | number;
}

interface DataTableProps<T> {
  rows: T[];
  columns: Column<T>[];
  storageKey?: string;
  pageSize?: number;
  onRowClick?: (row: T) => void;
  emptyTitle?: string;
}

export function DataTable<T extends Record<string, unknown>>({
  rows,
  columns,
  storageKey,
  pageSize = 10,
  onRowClick,
  emptyTitle = 'No matching records',
}: DataTableProps<T>) {
  const [query, setQuery] = useState(() => (storageKey ? localStorage.getItem(`flt_${storageKey}`) || '' : ''));
  const [sortCol, setSortCol] = useState<string>('');
  const [sortAsc, setSortAsc] = useState(true);
  const [page, setPage] = useState(0);

  const handleQuery = (val: string) => {
    setQuery(val);
    setPage(0);
    if (storageKey) localStorage.setItem(`flt_${storageKey}`, val);
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const base = q
      ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q))
      : rows;
    if (!sortCol) return base;
    const col = columns.find((c) => c.key === sortCol);
    return [...base].sort((a, b) => {
      const av = col?.sortValue ? col.sortValue(a) : String(a[sortCol] ?? '');
      const bv = col?.sortValue ? col.sortValue(b) : String(b[sortCol] ?? '');
      if (av < bv) return sortAsc ? -1 : 1;
      if (av > bv) return sortAsc ? 1 : -1;
      return 0;
    });
  }, [rows, query, sortCol, sortAsc, columns]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = filtered.slice(page * pageSize, (page + 1) * pageSize);

  const toggleSort = (key: string) => {
    if (sortCol === key) setSortAsc(!sortAsc);
    else {
      setSortCol(key);
      setSortAsc(true);
    }
  };

  return (
    <div>
      <div className="row-gap" style={{ marginBottom: 12, justifyContent: 'space-between' }}>
        <input
          className="input"
          style={{ maxWidth: 300 }}
          aria-label="Filter table rows"
          placeholder="Search or filter..."
          value={query}
          onChange={(e) => handleQuery(e.target.value)}
        />
        <span className="muted">{filtered.length} record(s)</span>
      </div>

      {paged.length === 0 ? (
        <EmptyState title={emptyTitle} />
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                {columns.map((c) => (
                  <th key={c.key} onClick={() => toggleSort(c.key)}>
                    {c.label} {sortCol === c.key ? (sortAsc ? '▲' : '▼') : ''}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {paged.map((row, idx) => (
                <tr
                  key={idx}
                  style={onRowClick ? { cursor: 'pointer' } : undefined}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                >
                  {columns.map((c) => (
                    <td key={c.key}>{c.render ? c.render(row) : String(row[c.key] ?? '')}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {totalPages > 1 && (
        <div className="row-gap" style={{ marginTop: 12, justifyContent: 'flex-end' }}>
          <button type="button" className="btn" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
            Prev
          </button>
          <span className="muted">Page {page + 1} of {totalPages}</span>
          <button type="button" className="btn" disabled={page + 1 >= totalPages} onClick={() => setPage((p) => p + 1)}>
            Next
          </button>
        </div>
      )}
    </div>
  );
}
