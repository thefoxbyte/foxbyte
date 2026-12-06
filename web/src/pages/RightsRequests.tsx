// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  closeRightsRequest, extendRightsRequest, fileRightsRequest, getIntakeKeys, getRightsRegister, makeIntakeKey, revokeIntakeKey,
  rightsNotifyOff, setRightsNotify, setRightsPeriod, verifyRightsRequest,
  type IntakeKey, type RightsClock, type RightsRegister, type RightsRequest,
} from '../api'
import { useConfirm } from '../confirm'
import { useFeatures, why } from '../features'

// The rights-request register (review follow-up A2). Each request a person
// made under the DPDP Act or the GDPR, from when the customer received it,
// with its deadline and whose deadline it is: the law's (a DPDP grievance's
// ninety days, Rule 14(3); the GDPR's month, Art. 12(3)) or FoxByte's default
// where no rule sets one. Who verified the person and how, what FoxByte did
// for the request, and how it closed. Only the identifier's kind and last
// four characters are kept. Admins; filing also by an intake key, from the
// customer's own application.

const when = (s?: string) => (s ? new Date(s).toLocaleString() : '')
const day = (s?: string) => (s ? new Date(s).toLocaleDateString() : '')

export function rightsClockText(c: RightsClock) {
  switch (c.state) {
    case 'met': return 'answered in time'
    case 'closed late': return 'answered late'
    default: return c.left ?? c.state
  }
}

const clockClass = (c: RightsClock) => (c.state === 'late' || c.state === 'closed late' ? 'err' : undefined)
const clockStyle = (c: RightsClock) => (c.state === 'soon' ? { color: 'var(--amber)', fontWeight: 600 } : undefined)

export default function RightsRequests() {
  const [reg, setReg] = useState<RightsRegister | null>(null)
  const [keys, setKeys] = useState<IntakeKey[]>([])
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [openOnly, setOpenOnly] = useState(true)
  const [sel, setSel] = useState<number | null>(null)
  const { can, edition } = useFeatures()
  const licensed = can('dpdp') || can('gdpr')

  const load = useCallback(async () => {
    try {
      setReg(await getRightsRegister())
      setKeys((await getIntakeKeys()).keys)
    } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setErr(''); setMsg('')
    try { setMsg(await fn()); await load(); return true } catch (x) { setErr((x as Error).message); return false } finally { setBusy(false) }
  }

  const list = (reg?.requests ?? []).filter(r => !openOnly || r.state === 'open')
  const picked = reg?.requests.find(r => r.id === sel) ?? null

  return (
    <div className="fade-up">
      <h1>Rights requests</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        Each request a person makes about their personal data, from when you received it, with its deadline and whose
        deadline it is. Receiving it, checking who the person is and answering them stay with you: FoxByte keeps the clock,
        the verification, what it did for the request, and how it closed.
      </p>
      {edition && !licensed && (
        <p className="muted" style={{ fontSize: 13 }} data-testid="rights-licence">{why(edition, 'Filing rights requests')} Requests filed earlier can still be read.</p>
      )}
      {err && <div className="err" role="alert" data-testid="register-err">{err}</div>}
      {msg && <p className="ok" role="status" data-testid="register-msg">{msg}</p>}

      {reg && licensed && <FileForm reg={reg} busy={busy} run={run} onFiled={setSel} />}

      <div className="panel" style={{ marginTop: 12 }} data-testid="rights-list">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
          <h2 style={{ margin: 0 }}>The register</h2>
          <label className="row" style={{ gap: 6 }}><input type="checkbox" aria-label="Open requests only" checked={openOnly} onChange={e => setOpenOnly(e.target.checked)} />Open only</label>
        </div>
        {list.length === 0 ? <p className="muted">{openOnly ? 'No request is open.' : 'No request is filed.'}</p> : (
          <table aria-label="Rights requests" style={{ marginTop: 8 }}>
            <thead><tr><th>#</th><th>Law</th><th>Kind</th><th>Reference</th><th>Person</th><th>Received</th><th>Due</th><th>Verified</th><th>State</th></tr></thead>
            <tbody>{list.map(r => (
              <tr key={r.id} data-testid={`rights-${r.id}`} onClick={() => setSel(r.id)} style={{ cursor: 'pointer' }}>
                <td>{r.id}</td><td>{r.lawName}</td><td>{r.kind}</td><td>{r.ref}</td>
                <td>{r.identifierKind} …{r.identifierLast4}</td><td>{day(r.receivedAt)}</td>
                <td className={clockClass(r.clock)} style={clockStyle(r.clock)} data-testid={`rights-clock-${r.id}`}>{day(r.dueAt)} — {rightsClockText(r.clock)}{r.clock.law ? '' : ' *'}</td>
                <td>{r.verifiedAt ? 'yes' : 'not yet'}</td><td>{r.state === 'closed' ? r.outcome : 'open'}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
        {list.some(r => !r.clock.law) && <p className="muted" style={{ fontSize: 13 }}>* FoxByte&rsquo;s default: no rule sets a period for this kind of request.</p>}
      </div>

      {picked && reg && <Detail key={picked.id} r={picked} reg={reg} busy={busy} run={run} />}

      <Settings reg={reg} busy={busy} run={run} licensed={licensed} />
      <IntakeKeys keys={keys} busy={busy} run={run} licensed={licensed} />
    </div>
  )
}

type Run = (fn: () => Promise<string>) => Promise<boolean>

function FileForm({ reg, busy, run, onFiled }: { reg: RightsRegister; busy: boolean; run: Run; onFiled: (id: number) => void }) {
  const laws = Object.keys(reg.kinds)
  const [law, setLaw] = useState(laws[0] ?? '')
  const [kind, setKind] = useState('')
  const [ref, setRef] = useState('')
  const [identKind, setIdentKind] = useState('email')
  const [ident, setIdent] = useState('')
  const [received, setReceived] = useState('')
  const [note, setNote] = useState('')
  const [verified, setVerified] = useState(false)
  const [method, setMethod] = useState('signed-in')
  const [by, setBy] = useState('')
  const kinds = reg.kinds[law] ?? []
  const k = kinds.find(x => x.id === kind)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (await run(async () => {
      const v = await fileRightsRequest({
        law: laws.length > 1 ? law : undefined, kind, ref: ref.trim(), identifierKind: identKind, identifier: ident.trim(),
        receivedAt: received ? new Date(received).toISOString().replace(/\.\d+Z$/, 'Z') : undefined, note: note.trim(),
        verified: verified ? { method, by: by.trim() } : undefined,
      })
      onFiled(v.id)
      return `Request #${v.id} is filed; it is due ${when(v.dueAt)} (${v.clock.basis}).`
    })) { setRef(''); setIdent(''); setReceived(''); setNote(''); setVerified(false); setBy('') }
  }

  return (
    <form className="panel" style={{ marginTop: 12 }} onSubmit={submit} data-testid="rights-new">
      <h2 style={{ marginTop: 0 }}>File a request</h2>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        {laws.length > 1 && (
          <label className="field">Law<select aria-label="Law" value={law} onChange={e => { setLaw(e.target.value); setKind('') }}>
            {laws.map(l => <option key={l} value={l}>{l}</option>)}
          </select></label>
        )}
        <label className="field">Kind<select aria-label="Kind" value={kind} onChange={e => setKind(e.target.value)}>
          <option value="">choose…</option>
          {kinds.map(x => <option key={x.id} value={x.id}>{x.id} ({x.basis})</option>)}
        </select></label>
        <label className="field">Your reference<input aria-label="Reference" placeholder="TKT-1042" value={ref} onChange={e => setRef(e.target.value)} /></label>
        <label className="field">Received (blank: now)<input aria-label="Received" type="datetime-local" value={received} onChange={e => setReceived(e.target.value)} /></label>
      </div>
      {k && <p className="muted" style={{ fontSize: 13, margin: '4px 0' }}>{k.what}.</p>}
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <label className="field">The person is known by<select aria-label="Identifier kind" value={identKind} onChange={e => setIdentKind(e.target.value)}>
          {reg.identifiers.map(i => <option key={i} value={i}>{i}</option>)}
        </select></label>
        <label className="field" style={{ flex: 1, minWidth: 220 }}>Identifier (only its last four characters are kept)
          <input aria-label="Identifier" autoComplete="off" value={ident} onChange={e => setIdent(e.target.value)} /></label>
        <label className="field" style={{ flex: 1, minWidth: 220 }}>Note<input aria-label="Note" value={note} onChange={e => setNote(e.target.value)} /></label>
      </div>
      <label className="row" style={{ gap: 6, margin: '6px 0' }}><input type="checkbox" aria-label="Already verified" checked={verified} onChange={e => setVerified(e.target.checked)} />The person is already verified</label>
      {verified && (
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <label className="field">How<select aria-label="Verified how" value={method} onChange={e => setMethod(e.target.value)}>
            {reg.methods.map(m => <option key={m} value={m}>{m}</option>)}
          </select></label>
          <label className="field">By<input aria-label="Verified by" placeholder="support@ or the app" value={by} onChange={e => setBy(e.target.value)} /></label>
        </div>
      )}
      <button className="primary" disabled={busy || !kind || !ident.trim()}>File</button>
    </form>
  )
}

function Detail({ r, reg, busy, run }: { r: RightsRequest; reg: RightsRegister; busy: boolean; run: Run }) {
  const [method, setMethod] = useState('signed-in')
  const [by, setBy] = useState('')
  const [vnote, setVnote] = useState('')
  const [months, setMonths] = useState(2)
  const [reason, setReason] = useState('')
  const [outcome, setOutcome] = useState('done')
  const [cnote, setCnote] = useState('')
  const open = r.state === 'open'
  const gdpr = r.law !== 'dpdp'

  return (
    <div className="panel" style={{ marginTop: 12 }} data-testid="rights-detail">
      <h2 style={{ marginTop: 0 }}>#{r.id}: {r.kind} under {r.lawName}{r.ref ? ` (${r.ref})` : ''}</h2>
      <p style={{ margin: '2px 0' }}>{r.what}.</p>
      <p style={{ margin: '2px 0', ...clockStyle(r.clock) }} className={clockClass(r.clock)}>
        Due {when(r.dueAt)}: <b>{rightsClockText(r.clock)}</b>. <span className="muted">{r.clock.basis}.</span>
      </p>
      <p className="muted" style={{ margin: '2px 0', fontSize: 13 }}>
        The person: {r.identifierKind} ending …{r.identifierLast4}. Received {when(r.receivedAt)}; filed by {r.filedBy}.{r.note ? ` ${r.note}` : ''}
      </p>
      <p style={{ margin: '6px 0' }} data-testid="rights-verified">
        {r.verifiedAt ? <>Verified {when(r.verifiedAt)}, {r.verifyMethod}, by {r.verifiedBy} (recorded by {r.verifyRecordedBy}){r.verifyNote ? `: ${r.verifyNote}` : ''}.</>
          : <b>The person is not verified yet: FoxByte acts for this request only once they are.</b>}
      </p>
      {r.extendedAt && <p style={{ margin: '2px 0' }}>Extended {when(r.extendedAt)}: {r.extendWhy}</p>}

      <h3>What FoxByte did for it</h3>
      {(r.links ?? []).length === 0 ? <p className="muted" style={{ marginTop: 0 }}>Nothing yet. An erasure, an access export, a correction or a restriction runs for it with
        its number: <code>--request {r.id}</code> on the command line.</p> : (
        <ul data-testid="rights-links">{(r.links ?? []).map((l, i) => <li key={i}>{l.action}{l.ref ? ` ${l.ref}` : ''}: {l.detail} <span className="muted">({l.by}, {when(l.at)})</span></li>)}</ul>
      )}
      {open && r.kind === 'withdrawal' && (r.links ?? []).length === 0 && (
        <p className="muted" style={{ marginTop: 0 }} data-testid="rights-withdrawal-hint">A consent withdrawn: once verified, act on it on the <Link to="/privacy">Privacy</Link> page&rsquo;s
          &ldquo;A consent withdrawn&rdquo;, with its number and the person&rsquo;s values.</p>
      )}
      {!open && <p data-testid="rights-closed">Closed {when(r.closedAt)} by {r.closedBy}: <b>{r.outcome}</b>. {r.outcomeNote}</p>}

      {open && !r.verifiedAt && (
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} data-testid="rights-verify" onSubmit={async e => {
          e.preventDefault()
          await run(async () => { await verifyRightsRequest(r.id, { method, by: by.trim(), note: vnote.trim() }); return `#${r.id}: the person's verification is recorded.` })
        }}>
          <label className="field">Verified how<select aria-label="Verification method" value={method} onChange={e => setMethod(e.target.value)}>
            {reg.methods.map(m => <option key={m} value={m}>{m}</option>)}
          </select></label>
          <label className="field">By<input aria-label="Verification by" value={by} onChange={e => setBy(e.target.value)} /></label>
          <label className="field" style={{ flex: 1, minWidth: 200 }}>Note (needed for other)<input aria-label="Verification note" value={vnote} onChange={e => setVnote(e.target.value)} /></label>
          <button className="primary" disabled={busy}>Record the verification</button>
        </form>
      )}
      {open && gdpr && !r.extendedAt && (
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end', marginTop: 8 }} data-testid="rights-extend" onSubmit={async e => {
          e.preventDefault()
          if (await run(async () => { const v = await extendRightsRequest(r.id, months, reason.trim()); return `#${r.id} is now due ${when(v.dueAt)}. Tell the person, with the reasons, within the first month.` })) setReason('')
        }}>
          <label className="field">Extend by<select aria-label="Extend by" value={months} onChange={e => setMonths(Number(e.target.value))}>
            <option value={1}>1 month</option><option value={2}>2 months</option>
          </select></label>
          <label className="field" style={{ flex: 1, minWidth: 240 }}>The reasons (Art. 12(3))<input aria-label="Extension reasons" value={reason} onChange={e => setReason(e.target.value)} /></label>
          <button className="ghost" disabled={busy || !reason.trim()}>Extend</button>
        </form>
      )}
      {open && (
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end', marginTop: 8 }} data-testid="rights-close" onSubmit={async e => {
          e.preventDefault()
          if (await run(async () => { await closeRightsRequest(r.id, outcome, cnote.trim()); return `#${r.id} is closed: ${outcome}.` })) setCnote('')
        }}>
          <label className="field">Outcome<select aria-label="Outcome" value={outcome} onChange={e => setOutcome(e.target.value)}>
            {reg.outcomes.map(o => <option key={o} value={o}>{o}</option>)}
          </select></label>
          <label className="field" style={{ flex: 1, minWidth: 240 }}>What the person was told<input aria-label="Outcome note" value={cnote} onChange={e => setCnote(e.target.value)} /></label>
          <button className="ghost" disabled={busy || !cnote.trim()}>Close</button>
        </form>
      )}
    </div>
  )
}

function Settings({ reg, busy, run, licensed }: { reg: RightsRegister | null; busy: boolean; run: Run; licensed: boolean }) {
  const [days, setDays] = useState('')
  const [hook, setHook] = useState('')
  const [key, setKey] = useState('')
  const s = reg?.settings
  const dpdp = !!reg && 'dpdp' in reg.kinds
  return (
    <div className="panel" style={{ marginTop: 12 }} data-testid="rights-settings">
      <h2 style={{ marginTop: 0 }}>Deadlines and warnings</h2>
      {dpdp && (
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={async e => {
          e.preventDefault()
          if (await run(async () => { const r = await setRightsPeriod(Number(days)); return `New DPDP requests are due in ${r.dpdpDays} days.` })) setDays('')
        }}>
          <p className="muted" style={{ flexBasis: '100%', margin: 0 }}>
            The DPDP Act&rsquo;s period for new requests: <b data-testid="rights-days">{s?.dpdpDays ?? 90} days</b>. Rule 14(3) sets at most
            ninety days for a grievance; no rule sets one for the other kinds, and FoxByte gives them the same. You may shorten it.
          </p>
          <label className="field">Days (1 to 90)<input aria-label="DPDP days" type="number" min={1} max={90} value={days} onChange={e => setDays(e.target.value)} /></label>
          <button className="ghost" disabled={busy || !licensed || !days}>Set</button>
        </form>
      )}
      <form style={{ marginTop: 10 }} onSubmit={async e => {
        e.preventDefault()
        await run(async () => { const r = await setRightsNotify(hook.trim()); setKey(r.secret); setHook(''); return `Warnings go to ${r.url}.` })
      }}>
        <p className="muted" style={{ marginTop: 0 }}>fox check says when a request is due within seven days or late. A webhook can be told too, seven days before a deadline and when it passes, signed.</p>
        {s?.notify ? <p>Warnings go to <code>{s.notify}</code>. <button type="button" className="ghost" disabled={busy} onClick={() => run(async () => { await rightsNotifyOff(); setKey(''); return 'The webhook is off.' })}>Stop</button></p> : null}
        {key && <p data-testid="rights-key">The key they are signed with, shown this once: <code>{key}</code></p>}
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="field" style={{ flex: 1, minWidth: 240 }}>Address<input aria-label="Rights warnings address" placeholder="https://hooks.example.com/fox" value={hook} onChange={e => setHook(e.target.value)} /></label>
          <button className="primary" disabled={busy || !licensed || !hook.trim()}>Send warnings there</button>
        </div>
      </form>
    </div>
  )
}

function IntakeKeys({ keys, busy, run, licensed }: { keys: IntakeKey[]; busy: boolean; run: Run; licensed: boolean }) {
  const [name, setName] = useState('')
  const [secret, setSecret] = useState('')
  const confirm = useConfirm()
  return (
    <div className="panel" style={{ marginTop: 12 }} data-testid="intake-keys">
      <h2 style={{ marginTop: 0 }}>Intake keys</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Your own application can file the requests it receives: an intake key opens <code>/api/intake/rights</code> and nothing
        else. It files, and reads back the state of what it filed. It runs no SQL and reads no data.
      </p>
      {secret && <p data-testid="intake-secret">The key, shown this once: <code>{secret}</code></p>}
      {keys.length > 0 && (
        <table aria-label="Intake keys"><thead><tr><th>Name</th><th>Prefix</th><th>Made by</th><th>Last used</th><th /></tr></thead>
          <tbody>{keys.map(k => (
            <tr key={k.id}><td>{k.name}</td><td><code>{k.prefix}</code></td><td>{k.owner}</td><td>{k.lastUsed ? new Date(k.lastUsed * 1000).toLocaleString() : 'never'}</td>
              <td><button className="ghost" disabled={busy} onClick={async () => {
                if (!await confirm({ title: `Revoke ${k.name}?`, message: <>The application using it can no longer file requests.</>, confirmText: 'Revoke', danger: true })) return
                await run(async () => { await revokeIntakeKey(k.id); setSecret(''); return `${k.name} is revoked.` })
              }}>Revoke</button></td></tr>
          ))}</tbody>
        </table>
      )}
      <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end', marginTop: 8 }} onSubmit={async e => {
        e.preventDefault()
        if (await run(async () => { const r = await makeIntakeKey(name.trim()); setSecret(r.secret); return `${r.key.name} is made.` })) setName('')
      }}>
        <label className="field">Name<input aria-label="Intake key name" placeholder="support-portal" value={name} onChange={e => setName(e.target.value)} /></label>
        <button className="primary" disabled={busy || !licensed || !name.trim()}>Make a key</button>
      </form>
    </div>
  )
}
