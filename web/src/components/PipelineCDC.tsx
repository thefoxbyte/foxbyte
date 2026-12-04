// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { getPipelineCDC, setupPipelineCDC, teardownPipelineCDC, type PipelineCDC } from '../api'

export const humanSize = (n: number) =>
  n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : n >= 2 ** 20 ? `${(n / 2 ** 20).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} kB` : `${n} bytes`

// Change data capture on a saved pipeline (point 2.3). Setting it up writes
// to the source, so the SQL it runs is on the page before the button is.
export default function PipelineCDCPanel({ id, reload = 0 }: { id: string; reload?: number }) {
  const [v, setV] = useState<PipelineCDC | null>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  const load = () => getPipelineCDC(id).then(setV).catch(e => setErr((e as Error).message))
  useEffect(() => { load() }, [id, reload])
  if (!v) return err ? <div className="err">{err}</div> : null

  const setup = async () => {
    if (!window.confirm(`Run this on the source?\n\n${(v.plan?.sql || []).join('\n')}`)) return
    setBusy(true); setErr(''); setMsg('')
    try {
      await setupPipelineCDC(id)
      setMsg('Set up. The next run reads the source in full once, then only what changed.')
      await load()
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const remove = async (forget = false) => {
    if (!window.confirm(forget
      ? `Forget this setup without reaching the source? A slot left there keeps its WAL until it is dropped by hand.`
      : `Run this on the source?\n\n${v.teardown_sql.join('\n')}\n\nThe branch and its rows stay.`)) return
    setBusy(true); setErr(''); setMsg('')
    try {
      await teardownPipelineCDC(id, forget)
      setMsg('Removed from the source.')
      await load()
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }

  const st = v.status
  return (
    <div className="panel" style={{ marginTop: 12 }} aria-label="change data capture">
      <div className="console-head" style={{ padding: '0 0 6px' }}><span>Change data capture on the source</span></div>
      {msg && <div className="muted" style={{ fontSize: 13 }}>{msg}</div>}
      {v.setup ? (
        <div style={{ fontSize: 13 }}>
          <div>Slot <code>{v.setup.slot}</code> for {v.setup.tables.join(', ')}</div>
          {st?.error && <div className="err">The source could not be asked: {st.error}</div>}
          {st && !st.error && (st.slot_state.exists
            ? <div className="muted" aria-label="slot state">Keeps {humanSize(st.slot_state.retained_wal)} of the source&rsquo;s WAL
                (limit {humanSize(v.setup.max_retained_wal)}); read {st.idle_for} ago; resumes at {st.slot_state.confirmed || '—'}</div>
            : <div className="muted" aria-label="slot state">{v.setup.dropped_why
                ? `Dropped to protect the source: ${v.setup.dropped_why}. The next run makes it again and reads these tables in full.`
                : 'No slot on the source yet: the next run makes it and reads these tables in full.'}</div>)}
          {st?.warning && <div style={{ color: 'var(--amber, var(--red))' }}>{st.warning}</div>}
          <div className="row" style={{ gap: 8, marginTop: 8 }}>
            <button className="ghost" disabled={busy} onClick={() => remove(false)}>Remove from the source</button>
            {st?.error && <button className="ghost" disabled={busy} onClick={() => remove(true)}>Forget it</button>}
          </div>
        </div>
      ) : (
        <div style={{ fontSize: 13 }}>
          {v.plan_error && <div className="err">{v.plan_error}</div>}
          {v.plan?.problems?.length
            ? <div><b>The source is not ready:</b><ul style={{ margin: '4px 0' }}>{v.plan.problems.map(p => <li key={p}>{p}</li>)}</ul></div>
            : v.plan && <>
                <div>Setting it up runs this on the source:</div>
                <pre aria-label="setup sql" style={{ fontSize: 12, whiteSpace: 'pre-wrap', margin: '6px 0' }}>{v.plan.sql.join('\n')}</pre>
                <div className="muted">A slot keeps the source&rsquo;s WAL until a run reads it. It is dropped once it keeps
                  more than {humanSize(v.max_retained_wal)}, or no run reads it for {v.max_idle}; the next run then reads these tables in full.</div>
                <button className="primary" style={{ marginTop: 8 }} disabled={busy} onClick={setup}>
                  {busy ? 'Setting up…' : 'Set up on the source'}</button>
              </>}
        </div>
      )}
      {err && <div className="err">{err}</div>}
    </div>
  )
}
