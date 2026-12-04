// SPDX-License-Identifier: AGPL-3.0-or-later
import { useId, useState } from 'react'
import { declareSource, type PIIFindingDetail, type PIISource } from '../api'

// Saying what a column was built from (point 4.4): an embedding, a summary or
// a chunk of text. Confirmed, it is erased with its source and hidden wherever
// its source is masked.

export const sourceText = (s: PIISource) => {
  const from = s.columns.map(c => `${s.schema}.${s.table}.${c}`).join(', ')
  return (s.on ?? []).length ? `${from} (${s.on!.map(j => `${j.column} = ${j.source}`).join(', ')})` : from
}

const list = (v: string) => v.split(',').map(x => x.trim()).filter(Boolean)

export function SourceForm({ branch, column, source, onSaved, onClose }: {
  branch: string
  column?: string // fixed, when the finding is already there
  source?: PIISource | null
  onSaved: (d: PIIFindingDetail) => void
  onClose?: () => void
}) {
  const id = useId()
  const [col, setCol] = useState(column ?? '')
  const [from, setFrom] = useState(source ? source.columns.map(c => `${source.schema}.${source.table}.${c}`).join(', ') : '')
  const [on, setOn] = useState((source?.on ?? []).map(j => `${j.column} = ${j.source}`).join(', '))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const links = list(on).map(x => x.split('=').map(y => y.trim()))
    if (links.some(l => l.length !== 2 || !l[0] || !l[1])) { setErr('A link is written column = source column, such as note_id = id.'); return }
    setBusy(true); setErr('')
    try { onSaved(await declareSource(branch, col.trim(), list(from), links.map(([column, source]) => ({ column, source })))) }
    catch (x) { setErr((x as Error).message) }
    finally { setBusy(false) }
  }

  const field = { display: 'block', marginTop: 10, fontSize: 13 }
  return (
    <form onSubmit={save} aria-label="What it was built from">
      {!column && (
        <>
          <label htmlFor={id + 'c'} style={field}>Column</label>
          <input id={id + 'c'} value={col} onChange={e => setCol(e.target.value)} placeholder="public.chunks.summary" required style={{ width: '100%' }} />
        </>
      )}
      <label htmlFor={id + 'f'} style={field}>Built from</label>
      <input id={id + 'f'} value={from} onChange={e => setFrom(e.target.value)} placeholder="public.notes.body" required style={{ width: '100%' }} />
      <label htmlFor={id + 'o'} style={field}>Linked by (only if the two tables have no foreign key)</label>
      <input id={id + 'o'} value={on} onChange={e => setOn(e.target.value)} placeholder="note_id = id" style={{ width: '100%' }} />
      {err && <div className="err" style={{ marginTop: 10 }}>{err}</div>}
      <div className="row" style={{ justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
        {onClose && <button type="button" className="ghost" onClick={onClose}>Cancel</button>}
        <button className="primary" disabled={busy}>Save and confirm</button>
      </div>
    </form>
  )
}

export function DeclareSource({ branch, onSaved, onClose }: {
  branch: string
  onSaved: (d: PIIFindingDetail) => void
  onClose: () => void
}) {
  const titleId = useId()
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-up" role="dialog" aria-modal="true" aria-labelledby={titleId}
        style={{ maxWidth: 560, width: '100%' }} onClick={e => e.stopPropagation()}>
        <h3 id={titleId}>Add derived data</h3>
        <p className="modal-body" style={{ marginTop: 0 }}>
          A summary, a chunk of text, a cache or an embedding built from other data. It is erased with what it was built
          from, and hidden from masked accounts wherever that is masked.
        </p>
        <SourceForm branch={branch} onSaved={onSaved} onClose={onClose} />
      </div>
    </div>
  )
}
