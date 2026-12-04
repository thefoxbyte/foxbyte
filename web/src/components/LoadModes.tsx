import type { PipelineTable } from '../api'

// One row of the load modes: a source table and how it is loaded (point 2.2).
export type LoadRow = { table: string } & PipelineTable

export const rowsFromTables = (t?: Record<string, PipelineTable>): LoadRow[] =>
  Object.entries(t || {}).map(([table, v]) => ({ table, ...v }))

// tablesFromRows is what the spec stores: a row with no table name is left out,
// and so is anything an incremental row does not use.
export const tablesFromRows = (rows: LoadRow[]): Record<string, PipelineTable> | undefined => {
  const out: Record<string, PipelineTable> = {}
  for (const r of rows) {
    const name = r.table.trim()
    if (!name) continue
    const t: PipelineTable = { mode: r.mode === 'incremental' || r.mode === 'cdc' ? r.mode : 'full' }
    if (r.key?.length) t.key = r.key
    if (r.soft_delete?.trim() && t.mode !== 'cdc') t.soft_delete = r.soft_delete.trim()
    if (t.mode === 'incremental') {
      t.watermark = (r.watermark || '').trim()
      if (r.compare_keys) t.compare_keys = r.compare_keys
      if (r.lookback?.trim()) t.lookback = r.lookback.trim()
    }
    out[name] = t
  }
  return Object.keys(out).length ? out : undefined
}

const list = (s: string) => s.split(',').map(x => x.trim()).filter(Boolean)

export default function LoadModes({ rows, onChange }: { rows: LoadRow[]; onChange: (rows: LoadRow[]) => void }) {
  const set = (i: number, patch: Partial<LoadRow>) => onChange(rows.map((r, j) => j === i ? { ...r, ...patch } : r))
  return (
    <div>
      <h3 style={{ margin: '16px 0 0' }}>Load modes</h3>
      <p className="hint" style={{ marginTop: 4 }}>
        A table not listed is read in full each run. With an <b>incremental</b> table the pipeline&rsquo;s branch is kept:
        each run snapshots it, then reads only the rows whose watermark column is at or after the highest one read last time,
        and merges them by key. Deleted rows go by a soft-delete column, or by comparing every key with the source every so many runs.
        A <b>cdc</b> table (Postgres sources) is read from a replication slot: each run applies what was inserted, updated, deleted
        or truncated since the last, deletes included, once change data capture is set up on the source.
      </p>
      {rows.map((r, i) => (
        <div className="panel" key={i} style={{ padding: 12, marginTop: 8 }} aria-label={`load mode ${r.table || i + 1}`}>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <input value={r.table} onChange={e => set(i, { table: e.target.value })} placeholder="source table" aria-label="source table" style={{ width: 160 }} />
            <select value={r.mode || 'full'} onChange={e => set(i, { mode: e.target.value })} aria-label="load mode">
              <option value="full">full</option><option value="incremental">incremental</option><option value="cdc">cdc</option>
            </select>
            {r.mode === 'incremental' &&
              <input value={r.watermark || ''} onChange={e => set(i, { watermark: e.target.value })} placeholder="watermark (updated_at)" aria-label="watermark column" style={{ width: 170 }} />}
            <input value={(r.key || []).join(', ')} onChange={e => set(i, { key: list(e.target.value) })} placeholder="key (primary key)" aria-label="key columns" style={{ width: 140 }} />
            <button className="ghost" onClick={() => onChange(rows.filter((_, j) => j !== i))} aria-label="remove load mode">✕</button>
          </div>
          {r.mode === 'incremental' && (
            <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 8 }}>
              <input value={r.soft_delete || ''} onChange={e => set(i, { soft_delete: e.target.value })} placeholder="soft-delete column (deleted_at)" aria-label="soft-delete column" style={{ width: 200 }} />
              <label className="muted" style={{ fontSize: 13 }}>compare keys every
                <input type="number" min={0} value={r.compare_keys ?? 0} onChange={e => set(i, { compare_keys: Number(e.target.value) })}
                  aria-label="compare keys every" style={{ width: 60, margin: '0 6px' }} />runs (0: never)</label>
              <input value={r.lookback || ''} onChange={e => set(i, { lookback: e.target.value })} placeholder="lookback (10m)" aria-label="lookback" style={{ width: 110 }} />
            </div>
          )}
        </div>
      ))}
      <button className="ghost" style={{ marginTop: 8 }} onClick={() => onChange([...rows, { table: '', mode: 'incremental' }])}>+ Add a load mode</button>
    </div>
  )
}
