// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  exportRestricted, getPrivacyRequests, liftRestriction, rectifyPerson, restrictPerson,
  type DPDPChoice, type ErasureValue, type PrivacyRequest,
} from '../api'

// A person's restriction and correction (point 16.3), on the Privacy page.
// Both apply on main and every branch. A restriction hides the person's rows
// from every SQL session, table owners included; the use Article 18(2) allows
// is an export here, with its ground, recorded. A correction sets columns of
// the person's rows. Neither keeps a value: a request shows the values' last
// four characters and what it did.

export function parseValues(text: string): ErasureValue[] {
  return text.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
    const m = /^([a-z_]{1,12}):(.*)$/.exec(l)
    return m ? { category: m[1], value: m[2].trim() } : { category: '', value: l }
  })
}

function download(name: string, body: string) {
  const url = URL.createObjectURL(new Blob([body], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  URL.revokeObjectURL(url)
}

export default function PrivacyRights({ gdpr }: { gdpr: boolean }) {
  const [reqs, setReqs] = useState<PrivacyRequest[]>([])
  const [rg, setRg] = useState<DPDPChoice[]>([])
  const [ug, setUg] = useState<DPDPChoice[]>([])
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [rValues, setRValues] = useState('')
  const [ground, setGround] = useState('18a')
  const [rNote, setRNote] = useState('')
  const [rRq, setRRq] = useState('') // a rights request's number (review A2)
  const [cValues, setCValues] = useState('')
  const [sets, setSets] = useState('')
  const [cNote, setCNote] = useState('')
  const [cRq, setCRq] = useState('')
  const [acting, setActing] = useState<{ id: number; what: 'lift' | 'export' } | null>(null)
  const [why, setWhy] = useState('')
  const [useGround, setUseGround] = useState('claims')

  const load = useCallback(async () => {
    try { const r = await getPrivacyRequests(); setReqs(r.requests); setRg(r.restrictGrounds); setUg(r.useGrounds) }
    catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  // run does one action; what it answers is the message shown.
  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setErr(''); setMsg('')
    try { setMsg(await fn()); await load(); return true } catch (x) { setErr((x as Error).message); return false } finally { setBusy(false) }
  }
  const restrict = async (e: FormEvent) => {
    e.preventDefault()
    if (await run(async () => {
      const v = rRq ? await restrictPerson(parseValues(rValues), ground, rNote.trim(), Number(rRq)) : await restrictPerson(parseValues(rValues), ground, rNote.trim())
      return `Restricted: ${v.rows} row(s) on ${v.branches.length} branch(es).`
    })) { setRValues(''); setRNote(''); setRRq('') }
  }
  const correct = async (e: FormEvent) => {
    e.preventDefault()
    const ss = sets.split('\n').map(l => l.trim()).filter(Boolean)
    if (await run(async () => {
      const v = cRq ? await rectifyPerson(parseValues(cValues), ss, cNote.trim(), Number(cRq)) : await rectifyPerson(parseValues(cValues), ss, cNote.trim())
      return `Corrected: ${v.rows} row(s) on ${v.branches.length} branch(es).`
    })) { setCValues(''); setSets(''); setCNote(''); setCRq('') }
  }
  const act = async (e: FormEvent) => {
    e.preventDefault()
    if (!acting) return
    const { id, what } = acting
    if (what === 'lift') {
      if (await run(async () => { await liftRestriction(id, why.trim()); return `Restriction #${id} is lifted.` })) { setActing(null); setWhy('') }
    } else if (await run(async () => {
      const x = await exportRestricted(id, useGround, why.trim(), 'main')
      download(`restricted-${id}.json`, JSON.stringify(x, null, 2))
      return `Restriction #${id}: ${x.rows} row(s) read under ${useGround}, and recorded.`
    })) { setActing(null); setWhy('') }
  }
  const refs = (r: PrivacyRequest) => r.refs.map(x => `${x.categories.join('/')} ending ${x.last4}`).join(', ')
  const label = (cs: DPDPChoice[], v: string) => cs.find(c => c.value === v)?.label ?? v

  return (
    <div data-testid="privacy-rights">
      {err && <div className="err" data-testid="rights-err" style={{ marginTop: 12 }}>{err}</div>}
      {msg && <p className="ok" data-testid="rights-msg">{msg}</p>}
      {gdpr && (
        <form className="panel" style={{ marginTop: 12 }} onSubmit={restrict} data-testid="restrict-form">
          <h2 style={{ marginTop: 0 }}>Restrict a person&rsquo;s data (Article 18)</h2>
          <p className="muted" style={{ marginTop: 0 }}>Their rows, on main and every branch, are kept but neither read nor changed by any SQL session, table owners included, until lifted.</p>
          <label className="field">The values the person is known by, one a line<textarea aria-label="Values to restrict" rows={3} placeholder="email:asha@example.in" value={rValues} onChange={e => setRValues(e.target.value)} /></label>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>Ground<select aria-label="Restriction ground" value={ground} onChange={e => setGround(e.target.value)}>
              {rg.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
            </select></label>
            <label className="field">Note (optional)<input aria-label="Restriction note" value={rNote} onChange={e => setRNote(e.target.value)} /></label>
            <label className="field">For rights request # (optional)<input aria-label="Rights request for the restriction" inputMode="numeric" value={rRq} onChange={e => setRRq(e.target.value.replace(/\D/g, ''))} placeholder="the register's number" /></label>
          </div>
          <button className="primary" disabled={busy || !rValues.trim()}>Restrict</button>
        </form>
      )}
      <form className="panel" style={{ marginTop: 12 }} onSubmit={correct} data-testid="rectify-form">
        <h2 style={{ marginTop: 0 }}>Correct a person&rsquo;s data</h2>
        <p className="muted" style={{ marginTop: 0 }}>GDPR Article 16, DPDP Act s.12: columns of their rows set, on main and every branch. Neither the old nor the new value is kept here.</p>
        <div className="row">
          <label className="field">The values the person is known by, one a line<textarea aria-label="Values to correct" rows={3} placeholder="email:asha@example.in" value={cValues} onChange={e => setCValues(e.target.value)} /></label>
          <label className="field">What to set, one a line: schema.table.column=value<textarea aria-label="Corrections" rows={3} placeholder="public.customers.phone=+49 151 0000000" value={sets} onChange={e => setSets(e.target.value)} /></label>
        </div>
        <div className="row">
          <label className="field">Note (optional)<input aria-label="Correction note" value={cNote} onChange={e => setCNote(e.target.value)} /></label>
          <label className="field">For rights request # (optional)<input aria-label="Rights request for the correction" inputMode="numeric" value={cRq} onChange={e => setCRq(e.target.value.replace(/\D/g, ''))} placeholder="the register's number" /></label>
        </div>
        <button className="primary" disabled={busy || !cValues.trim() || !sets.trim()}>Correct</button>
      </form>
      <div className="panel" style={{ marginTop: 12 }} data-testid="privacy-requests">
        <h2 style={{ marginTop: 0 }}>Restrictions and corrections</h2>
        {reqs.length === 0 ? <p className="muted">None.</p> : (
          <ul>
            {reqs.map(r => (
              <li key={r.id} data-testid={`privacy-request-${r.id}`}>
                <b>#{r.id} {r.kind === 'restrict' ? 'restriction' : 'correction'}</b>, {r.state}: {refs(r)}, {r.rows} row(s) on {r.branches.length} branch(es)
                {r.ground && <span className="muted"> — {r.ground === 'withdrawal' ? 'consent withdrawn' : label(rg, r.ground)}</span>}
                {r.places.length > 0 && <span className="muted"> — {r.places.join(', ')}</span>}
                {r.liftWhy && <span className="muted"> — lifted: {r.liftWhy}</span>}
                {r.kind === 'restrict' && r.state === 'active' && (
                  <> <button className="ghost" disabled={busy} onClick={() => { setActing({ id: r.id, what: 'export' }); setWhy('') }}>Use under Art. 18(2)…</button>
                    <button className="ghost" disabled={busy} onClick={() => { setActing({ id: r.id, what: 'lift' }); setWhy('') }}>Lift…</button></>
                )}
              </li>
            ))}
          </ul>
        )}
        {acting && (
          <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={act} data-testid="request-action">
            {acting.what === 'export' && (
              <label className="field">Ground<select aria-label="Use ground" value={useGround} onChange={e => setUseGround(e.target.value)}>
                {ug.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
              </select></label>
            )}
            <label className="field" style={{ flex: 1, minWidth: 220 }}>{acting.what === 'lift' ? 'Why it is lifted (the person is told first)' : 'Why it is used'}
              <input aria-label="Why" value={why} onChange={e => setWhy(e.target.value)} />
            </label>
            <button className="primary" disabled={busy || !why.trim()}>{acting.what === 'lift' ? `Lift #${acting.id}` : `Read #${acting.id}`}</button>
            <button type="button" className="ghost" onClick={() => setActing(null)}>Cancel</button>
          </form>
        )}
      </div>
    </div>
  )
}
