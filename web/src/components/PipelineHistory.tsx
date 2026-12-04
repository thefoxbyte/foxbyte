import { useState } from 'react'
import { rollbackPipeline, type PipelineCount, type PipelineHistory } from '../api'

// The counts of one run: what it did to each table and model (point 2.4).
export function Counts({ counts }: { counts: PipelineCount[] }) {
  if (!counts.length) return null
  return (
    <table className="tbl" style={{ fontSize: 12.5, width: '100%', marginTop: 6 }}>
      <thead><tr><th>table or model</th><th>how</th><th>inserted</th><th>updated</th><th>deleted</th><th>unchanged</th></tr></thead>
      <tbody>
        {counts.map(c => (
          <tr key={c.kind + c.name}>
            <td>{c.kind === 'model' ? <i>{c.name}</i> : c.name}{c.note && <div className="muted" style={{ fontSize: 11.5 }}>{c.note}</div>}</td>
            <td>{c.mode}{c.compared ? ', keys compared' : ''}</td>
            <td>{c.inserted}</td><td>{c.updated}</td><td>{c.deleted}</td><td>{c.unchanged}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// A kept pipeline branch's runs, newest first, each undoable while its
// snapshot is kept.
export default function PipelineHistoryPanel({ id, history, onChanged }: { id: string; history: PipelineHistory; onChanged: () => void }) {
  const [busy, setBusy] = useState(0)
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  if (!history.kept) return null
  const undo = async (run: number) => {
    if (!window.confirm(`Put ${history.branch} back as it was before run #${run}? That run and every one after it are undone: their rows, watermarks and history.`)) return
    setBusy(run); setErr(''); setMsg('')
    try {
      const r = await rollbackPipeline(id, run)
      setMsg(`${r.branch} is as it was before run #${r.run}.`)
      onChanged()
    } catch (e) { setErr((e as Error).message) } finally { setBusy(0) }
  }
  return (
    <div className="panel" style={{ marginTop: 12 }} aria-label="kept branch history">
      <div className="console-head" style={{ padding: '0 0 6px' }}><span>Runs on {history.branch}</span></div>
      {msg && <div className="muted" style={{ fontSize: 13 }}>{msg}</div>}
      {err && <div className="err">{err}</div>}
      {history.runs.map(r => (
        <div key={r.id} style={{ borderTop: '1px solid var(--border)', padding: '8px 0' }} aria-label={`run ${r.id}`}>
          <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', fontSize: 13 }}>
            <span>
              <b>#{r.id}</b> {r.mode}, <span style={{ color: r.status === 'success' ? 'var(--green)' : r.status === 'running' ? 'var(--muted)' : 'var(--red)' }}>{r.status}</span>
              <span className="muted"> · {new Date(r.started).toLocaleString()}</span>
            </span>
            {r.undo && <button className="ghost" disabled={busy !== 0} onClick={() => undo(r.id)}>
              {busy === r.id ? 'Rolling back…' : 'Undo this run and later'}</button>}
          </div>
          <Counts counts={r.counts} />
          {r.notes.map((n, i) => <div key={i} className="muted" style={{ fontSize: 12 }}>{n}</div>)}
        </div>
      ))}
      {history.watermarks.some(w => w.mode === 'incremental' || w.mode === 'cdc') && (
        <div style={{ borderTop: '1px solid var(--border)', paddingTop: 8, fontSize: 12.5 }}>
          <b>Next run reads</b>
          {history.watermarks.filter(w => w.mode === 'incremental').map(w => (
            <div key={w.table} className="muted">{w.table}: {w.column} at or after {w.from || 'the start'}
              {w.lastCompare ? `, keys last compared in run #${w.lastCompare}` : ', keys never compared'}</div>
          ))}
          {history.watermarks.filter(w => w.mode === 'cdc').map(w => (
            <div key={w.table} className="muted">{w.table}: what changed on the source after {w.from || 'the start'} (its slot)</div>
          ))}
        </div>
      )}
    </div>
  )
}
