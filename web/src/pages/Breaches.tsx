// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  breachDrafts, breachNotifyOff, breachReads, closeBreach, getBreaches, openBreach, setBreachNotify, updateBreach,
  type Breach, type BreachDraft, type BreachReader, type BreachUpdate,
} from '../api'

// The breach register (point 16.5): each breach, from when the controller
// became aware of it, with the clocks of every law the install follows (the
// GDPR's 72 hours to the authority, Art. 33, and people told, Art. 34; the
// DPDP Rules' intimation to the Board without delay, its report within 72
// hours, and each person told, Rule 7), who read the places it names (the
// audit log), and warnings to a signed webhook. Admins. Words and counts:
// never a person's value. Each law's notices are drafted from the entry, with
// what it does not hold marked [to fill: …]; FoxByte sends none of them.

const when = (s?: string) => (s ? new Date(s).toLocaleString() : '')
const nowISO = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z')

export function clockText(c: { state: string; left?: string; done?: string }) {
  switch (c.state) {
    case 'met': return c.done ? `done ${when(c.done)}` : 'done'
    case 'late': return c.left ?? 'late'
    case 'due': return c.left ?? 'due'
    default: return 'to decide'
  }
}

export default function Breaches() {
  const [list, setList] = useState<Breach[]>([])
  const [notify, setNotify] = useState('')
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [title, setTitle] = useState('')
  const [aware, setAware] = useState('')
  const [places, setPlaces] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  const [reads, setReads] = useState<{ id: number; readers: BreachReader[]; notes: string[] } | null>(null)
  const [drafts, setDrafts] = useState<{ id: number; drafts: BreachDraft[] } | null>(null)
  const [why, setWhy] = useState('')
  const [hook, setHook] = useState('')
  const [key, setKey] = useState('')

  const load = useCallback(async () => {
    try { const r = await getBreaches(); setList(r.breaches); setNotify(r.notify) } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setErr(''); setMsg('')
    try { setMsg(await fn()); await load(); return true } catch (x) { setErr((x as Error).message); return false } finally { setBusy(false) }
  }
  const record = async (e: FormEvent) => {
    e.preventDefault()
    if (await run(async () => {
      const b = await openBreach({ title: title.trim(), awareAt: aware ? new Date(aware).toISOString() : undefined,
        places: places.split(/[\s,]+/).filter(Boolean) })
      setOpen(b.id)
      return `Breach #${b.id} is recorded; its clocks run from ${when(b.awareAt)}.`
    })) { setTitle(''); setAware(''); setPlaces('') }
  }
  const mark = (b: Breach, u: BreachUpdate, said: string) => run(async () => { await updateBreach(b.id, u); return `#${b.id}: ${said}.` })

  return (
    <div className="fade-up">
      <h1>Breaches</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        Each personal data breach, from when you became aware of it, with what each law you follow asks and by when.
        FoxByte keeps the record and the clocks; telling the authority, the Board and the people is yours.
      </p>
      {err && <div className="err" data-testid="breach-err">{err}</div>}
      {msg && <p className="ok" data-testid="breach-msg">{msg}</p>}

      <form className="panel" style={{ marginTop: 12 }} onSubmit={record} data-testid="breach-new">
        <h2 style={{ marginTop: 0 }}>Record a breach</h2>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <label className="field" style={{ flex: 1, minWidth: 220 }}>Title<input aria-label="Breach title" value={title} onChange={e => setTitle(e.target.value)} /></label>
          <label className="field">Became aware (blank: now)<input aria-label="Became aware" type="datetime-local" value={aware} onChange={e => setAware(e.target.value)} /></label>
          <label className="field" style={{ flex: 1, minWidth: 220 }}>Tables it touched<input aria-label="Breach places" placeholder="public.customers, public.orders" value={places} onChange={e => setPlaces(e.target.value)} /></label>
        </div>
        <button className="primary" disabled={busy || !title.trim()}>Record</button>
      </form>

      <div className="panel" style={{ marginTop: 12 }} data-testid="breach-list">
        <h2 style={{ marginTop: 0 }}>The register</h2>
        {list.length === 0 ? <p className="muted">No breach is recorded.</p> : list.map(b => (
          <div key={b.id} data-testid={`breach-${b.id}`} style={{ borderTop: '1px solid var(--line)', paddingTop: 8, marginTop: 8 }}>
            <b>#{b.id} {b.title}</b> <span className="muted">({b.state}; aware {when(b.awareAt)}{b.places.length ? `; ${b.places.join(', ')}` : ''})</span>{' '}
            <button className="ghost" onClick={() => setOpen(open === b.id ? null : b.id)}>{open === b.id ? 'Hide' : 'Show'}</button>
            <ul style={{ margin: '6px 0' }}>
              {b.clocks.map(c => (
                <li key={c.id} data-testid={`clock-${b.id}-${c.id}`} className={c.state === 'late' ? 'err' : undefined}>
                  <span className="muted">{c.law}:</span> {c.what} — <b>{clockText(c)}</b>
                </li>
              ))}
            </ul>
            {open === b.id && b.state === 'open' && (
              <div className="row" style={{ gap: 8, flexWrap: 'wrap' }} data-testid={`breach-actions-${b.id}`}>
                {!b.authorityAt && <button className="ghost" disabled={busy} onClick={() => mark(b, { authorityAt: nowISO() }, 'the authority was notified')}>The authority is notified</button>}
                {!b.boardAt && <button className="ghost" disabled={busy} onClick={() => mark(b, { boardAt: nowISO() }, 'the Board was intimated')}>The Board is intimated</button>}
                {!b.boardReportAt && <button className="ghost" disabled={busy} onClick={() => mark(b, { boardReportAt: nowISO() }, "the Board's report was sent")}>The Board&rsquo;s report is sent</button>}
                {!b.peopleTold && <button className="ghost" disabled={busy} onClick={() => mark(b, { peopleTold: 'yes' }, 'the people were told')}>The people are told</button>}
                <button className="ghost" disabled={busy} onClick={async () => {
                  try { setReads({ id: b.id, ...(await breachReads(b.id)) }) } catch (x) { setErr((x as Error).message) }
                }}>Who read its tables</button>
                <label className="field" style={{ flex: 1, minWidth: 200 }}>Why (people not told, or closing)<input aria-label="Breach why" value={why} onChange={e => setWhy(e.target.value)} /></label>
                {!b.peopleTold && <button className="ghost" disabled={busy || !why.trim()} onClick={async () => {
                  if (await mark(b, { peopleWhy: why.trim(), peopleTold: 'no' }, 'the people were not told, and why')) setWhy('')
                }}>Not told (Art. 34(3))</button>}
                <button className="ghost" disabled={busy || !why.trim()} onClick={async () => {
                  if (await run(async () => { await closeBreach(b.id, why.trim()); return `#${b.id} is closed.` })) setWhy('')
                }}>Close</button>
              </div>
            )}
            {open === b.id && (
              <div className="row" style={{ gap: 8, marginTop: 6 }}>
                <button className="ghost" data-testid={`breach-drafts-${b.id}-open`} onClick={async () => {
                  if (drafts && drafts.id === b.id) { setDrafts(null); return }
                  try { setDrafts({ id: b.id, ...(await breachDrafts(b.id)) }) } catch (x) { setErr((x as Error).message) }
                }}>{drafts && drafts.id === b.id ? 'Hide the notice drafts' : 'Notice drafts'}</button>
              </div>
            )}
            {drafts && drafts.id === b.id && (
              <div data-testid={`breach-drafts-${b.id}`}>
                <p className="muted" style={{ fontSize: 13 }}>
                  Drafted from this entry for each law you follow. Fill every <code>[to fill: …]</code>, check the wording, and send each
                  the way the Board, the authority or your own channels ask: FoxByte sends none of them. Then record it above.
                </p>
                {drafts.drafts.map(d => (
                  <div key={d.id} data-testid={`breach-draft-${d.id}`} style={{ marginTop: 10 }}>
                    <b>{d.title}</b> <span className="muted">({d.law}, {d.rule}) to {d.to}</span>
                    <p className="muted" style={{ margin: '2px 0', fontSize: 13 }}>{d.how}</p>
                    {d.missing.length > 0 && <p className="err" style={{ margin: '2px 0', fontSize: 13 }} data-testid={`breach-draft-${d.id}-gaps`}>
                      {d.missing.length} gap{d.missing.length === 1 ? '' : 's'} to fill: {d.missing.join('; ')}</p>}
                    <pre><code style={{ whiteSpace: 'pre-wrap' }}>{d.text}</code>
                      <button className="copy" onClick={() => navigator.clipboard?.writeText(d.text)}>copy</button>
                    </pre>
                  </div>
                ))}
              </div>
            )}
            {reads && reads.id === b.id && (
              <div data-testid={`breach-reads-${b.id}`}>
                {reads.readers.length === 0 ? <p className="muted">No statement on its tables in the audit log.</p> : (
                  <table aria-label="Who read its tables"><thead><tr><th>Table</th><th>Login</th><th className="num">Reads</th><th className="num">Writes</th><th>First</th><th>Last</th></tr></thead>
                    <tbody>{reads.readers.map(r => <tr key={r.table + r.login}><td>{r.table}</td><td>{r.login}</td><td className="num">{r.reads}</td><td className="num">{r.writes}</td><td>{when(r.first)}</td><td>{when(r.last)}</td></tr>)}</tbody>
                  </table>
                )}
                <ul className="muted" style={{ fontSize: 13 }}>{reads.notes.map(n => <li key={n}>{n}</li>)}</ul>
              </div>
            )}
          </div>
        ))}
      </div>

      <form className="panel" style={{ marginTop: 12 }} data-testid="breach-notify" onSubmit={async e => {
        e.preventDefault()
        await run(async () => { const r = await setBreachNotify(hook.trim()); setKey(r.secret); setHook(''); return `Warnings go to ${r.url}.` })
      }}>
        <h2 style={{ marginTop: 0 }}>Warnings</h2>
        <p className="muted" style={{ marginTop: 0 }}>Every console page shows an open breach&rsquo;s clocks, and fox check says how long is left. A webhook can be told too, at 24 hours left and when a deadline passes, signed.</p>
        {notify ? <p>Warnings go to <code>{notify}</code>. <button type="button" className="ghost" disabled={busy} onClick={() => run(async () => { await breachNotifyOff(); setKey(''); return 'The webhook is off.' })}>Stop</button></p> : null}
        {key && <p data-testid="breach-key">The key they are signed with, shown this once: <code>{key}</code></p>}
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="field" style={{ flex: 1, minWidth: 240 }}>Address<input aria-label="Warnings address" placeholder="https://hooks.example.com/fox" value={hook} onChange={e => setHook(e.target.value)} /></label>
          <button className="primary" disabled={busy || !hook.trim()}>Send warnings there</button>
        </div>
      </form>
    </div>
  )
}
