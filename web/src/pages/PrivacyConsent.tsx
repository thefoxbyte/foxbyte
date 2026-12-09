// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { showConsent, withdrawConsent, type ConsentOutcome, type ConsentProof } from '../api'
import { parseValues } from './PrivacyRights'

// A consent's withdrawal (review follow-up A3), on the Privacy page. It is
// filed in the rights register as a withdrawal; once the person is verified
// and their values are given, the person's rows in the tables resting on
// consent are restricted at once, and an erasure of those tables alone is
// made for an admin to apply. Consent IDs narrow the person's rows, never
// widen them. The proof shows the consent IDs and notice versions their rows
// rest on. Nothing here keeps a value: the register keeps the identifier's
// last four characters.

export const METHODS = ['signed-in', 'code', 'document', 'other']

export function splitIDs(text: string): string[] {
  return text.split(/[\n,]/).map(s => s.trim()).filter(Boolean)
}

export default function PrivacyConsent({ laws }: { laws: string[] }) {
  const [values, setValues] = useState('')
  const [ids, setIds] = useState('')
  const [law, setLaw] = useState(laws[0] ?? 'dpdp')
  const [ref, setRef] = useState('')
  const [note, setNote] = useState('')
  const [rq, setRq] = useState('') // a withdrawal filed before, verified since
  const [verified, setVerified] = useState(false)
  const [method, setMethod] = useState('signed-in')
  const [by, setBy] = useState('')
  const [out, setOut] = useState<ConsentOutcome | null>(null)
  const [proof, setProof] = useState<ConsentProof | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setErr('')
    try { await fn() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const withdraw = (e: FormEvent) => {
    e.preventDefault()
    run(async () => {
      setOut(null); setProof(null)
      const vals = parseValues(values)
      const consentIds = splitIDs(ids)
      const o = rq
        ? await withdrawConsent({ request: Number(rq), values: vals, consentIds })
        : await withdrawConsent({
          law: laws.length > 1 ? law : undefined, ref: ref.trim(), note: note.trim(), values: vals, consentIds,
          verified: verified ? { method, by: by.trim() } : undefined,
        })
      setOut(o)
      setValues(''); setIds(''); setRef(''); setNote(''); setRq(''); setVerified(false); setBy('')
    })
  }
  const show = () => run(async () => { setOut(null); setProof(await showConsent(parseValues(values))) })

  return (
    <div data-testid="privacy-consent">
      <form className="panel" style={{ marginTop: 12 }} onSubmit={withdraw} data-testid="consent-form">
        <h2 style={{ marginTop: 0 }}>A consent withdrawn</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          DPDP Act s.6(4) and (6); GDPR Art. 7(3). Filed in the rights register as a withdrawal. Once the person is verified, their rows in the
          tables whose <Link to="/dpdp-inventory">inventory</Link> entry rests on consent are restricted at once, and an erasure of those tables alone is
          made for an admin to apply. Tables resting on another basis, or kept by a law, are left, and the answer says why.
        </p>
        <div className="row">
          <label className="field">The values the person is known by, one a line
            <textarea aria-label="Values for the consent" rows={3} placeholder={'email:asha@example.in\nphone:+91 98765 43210'} value={values} onChange={e => setValues(e.target.value)} />
          </label>
          <label className="field">Consent IDs withdrawn (optional, one a line)
            <textarea aria-label="Consent IDs" rows={3} placeholder="c-5521" value={ids} onChange={e => setIds(e.target.value)}
              title="With IDs, only the person's rows holding one of them; without, every row of theirs that rests on consent" />
          </label>
        </div>
        <p className="muted hint">A value is <code>category:value</code> or the value alone. With consent IDs, only the person&rsquo;s rows holding one of them are touched.</p>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          <label className="field">For a withdrawal filed before, # (optional)
            <input aria-label="Withdrawal request" inputMode="numeric" value={rq} onChange={e => setRq(e.target.value.replace(/\D/g, ''))} placeholder="the register's number" />
          </label>
          {!rq && laws.length > 1 && (
            <label className="field">Law<select aria-label="Consent law" value={law} onChange={e => setLaw(e.target.value)}>
              {laws.map(l => <option key={l} value={l}>{l}</option>)}
            </select></label>
          )}
          {!rq && <label className="field">Reference (optional)<input aria-label="Consent reference" value={ref} onChange={e => setRef(e.target.value)} /></label>}
          {!rq && <label className="field" style={{ flex: 1, minWidth: 180 }}>Note (optional)<input aria-label="Consent note" value={note} onChange={e => setNote(e.target.value)} /></label>}
        </div>
        {!rq && (
          <label className="row" style={{ gap: 6, margin: '6px 0' }}>
            <input type="checkbox" aria-label="Person verified" checked={verified} onChange={e => setVerified(e.target.checked)} />The person is already verified
          </label>
        )}
        {!rq && verified && (
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field">How<select aria-label="Consent verified how" value={method} onChange={e => setMethod(e.target.value)}>
              {METHODS.map(m => <option key={m} value={m}>{m}</option>)}
            </select></label>
            <label className="field">By<input aria-label="Consent verified by" placeholder="support@ or the app" value={by} onChange={e => setBy(e.target.value)} /></label>
          </div>
        )}
        <div className="row" style={{ gap: 8 }}>
          <button className="primary" disabled={busy || !values.trim()}>{rq ? `Act on #${rq}` : 'Record the withdrawal'}</button>
          <button type="button" className="ghost" disabled={busy || !values.trim()} onClick={show}>Show their consent</button>
        </div>
      </form>
      {err && <div className="err" data-testid="consent-err" style={{ marginTop: 12 }}>{err}</div>}

      {out && (
        <div className="panel" style={{ marginTop: 12 }} data-testid="consent-outcome">
          <p style={{ marginTop: 0 }}>
            <Link to="/rights-requests">Rights request</Link> <b>#{out.request.id}</b>, a withdrawal under {out.request.lawName}: {out.request.identifierKind} ending …{out.request.identifierLast4};
            due {new Date(out.request.dueAt).toLocaleDateString()}.
          </p>
          {out.plan && (
            <ul>
              {out.plan.tables.map(t => <li key={t.table}>withdrawn from <code>{t.table}</code>: found by {t.by}; on erasure, {t.action === 'delete' ? 'deleted' : 'cleared'}</li>)}
              {out.plan.left.map(l => <li key={l.table} className="muted">left: <code>{l.table}</code>, {l.why}</li>)}
              {out.plan.readers.map(r => <li key={r} className="muted">read from inside FoxByte: {r}</li>)}
            </ul>
          )}
          {out.restriction && (
            <p data-testid="consent-restricted">Restriction <b>#{out.restriction.id}</b>: {out.restriction.rows} row(s) on {out.restriction.branches.length} branch(es); no SQL session reads or changes them now.</p>
          )}
          {out.erasure && (
            <p data-testid="consent-erasure">Erasure <b>#{out.erasure.id}</b> made for those tables: an admin applies it on the <Link to="/erasure-requests">Erasure requests</Link> page.</p>
          )}
          {out.waiting && <p className="pii-warning" role="status" data-testid="consent-waiting">Waiting: {out.waiting}</p>}
        </div>
      )}

      {proof && (
        <div className="panel" style={{ marginTop: 12 }} data-testid="consent-proof">
          <p style={{ marginTop: 0 }}>Consent for {proof.refs.map(r => `${r.categories.join('/')} ending ${r.last4}`).join(', ')}, on main.</p>
          {proof.tables.length === 0 && <p className="muted">No table holding personal data rests on consent.</p>}
          {proof.tables.map(t => (
            <div key={t.table} data-testid={`consent-table-${t.table}`}>
              <h3 style={{ marginBottom: 4 }}><code>{t.table}</code>: {t.rows} row(s)</h3>
              {t.consentColumn
                ? <ul>{Object.entries(t.ids ?? {}).sort().map(([id, n]) => <li key={id}><code>{t.consentColumn}</code> {id || '(none)'}: {n} row(s)</li>)}</ul>
                : <p className="muted" style={{ margin: 0 }}>No consent column named in the inventory.</p>}
              {t.notices.length === 0
                ? <p className="pii-warning" role="status">No notice version named in the inventory.</p>
                : <p style={{ margin: 0 }}>Notices: {t.notices.map(n => `${n.version} from ${n.from}${n.ref ? ` (${n.ref})` : ''}`).join('; ')}</p>}
            </div>
          ))}
          {proof.withdrawals.length > 0 && <p>Withdrawals: {proof.withdrawals.map(w => `#${w.id} received ${new Date(w.receivedAt).toLocaleDateString()}, ${w.state}`).join('; ')}</p>}
          {proof.restricted.length > 0 && <p>Restrictions: {proof.restricted.map(r => `#${r.id} ${r.state}, ${r.rows} row(s)`).join('; ')}</p>}
          <ul className="muted" style={{ fontSize: 13 }}>{proof.limits.map(l => <li key={l}>{l}</li>)}</ul>
        </div>
      )}
    </div>
  )
}
