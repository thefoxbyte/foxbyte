// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState } from 'react'
import {
  dpiaUrl, getSDF, getTransfers, giveAuditPack, makeAuditPack, periodQuery, sdfOff, setIndiaOnly, setPlaceCountry,
  setRestrictedCountries, setSDF, verifyAuditPack,
  type PackCheck, type SDFPack, type SDFView, type TransferMap, type TransferPlace,
} from '../api'
import { useConfirm } from '../confirm'
import { useFeatures, why } from '../features'

// A Significant Data Fiduciary and where data goes (review follow-up A4;
// DPDP s.10, s.16, Rule 13). The status and its twelve-month cycles, the DPIA
// prefilled for the DPO, the signed audit pack for the auditor and marking it
// given, and the map of every place FoxByte sends data with its country and
// the India-only tables. Admins; setting is Enterprise.

const WARN = 'color-mix(in srgb, var(--red) 78%, var(--text))'

export default function Sdf() {
  const { can, edition } = useFeatures()
  const allowed = edition !== null && can('dpdp')
  const [v, setV] = useState<SDFView | null>(null)
  const [map, setMap] = useState<TransferMap | null>(null)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const load = useCallback(async () => {
    setErr('')
    try {
      const [s, m] = await Promise.all([getSDF(), getTransfers()])
      setV(s); setMap(m)
    } catch (e) { setErr((e as Error).message) }
  }, [])
  useEffect(() => { if (allowed) load() }, [allowed, load])

  if (edition === null) return <div className="fade-up"><h1>SDF and transfers</h1></div>
  if (!allowed) {
    return (
      <div className="fade-up">
        <h1>SDF and transfers</h1>
        <p className="muted" data-testid="sdf-locked">{why(edition, 'The SDF documents and the transfers map')}</p>
      </div>
    )
  }
  const done = async (text: string, f: () => Promise<unknown>) => {
    setErr(''); setMsg('')
    try { await f(); setMsg(text); await load(); return true } catch (e) { setErr((e as Error).message); return false }
  }
  return (
    <div className="fade-up">
      <h1>SDF and transfers</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        A Significant Data Fiduciary carries out a DPIA and an audit once in every twelve months from its notification (s.10(2)(c), Rule 13(1)).
        FoxByte prefills the database&rsquo;s part of the DPIA, signs a period&rsquo;s evidence into one audit pack, and maps where it sends data.
      </p>
      {err && <div className="err" style={{ marginTop: 12 }} data-testid="sdf-err">{err}</div>}
      {msg && <p className="ok" style={{ marginTop: 12 }} data-testid="sdf-msg">{msg}</p>}
      {v && <Status v={v} done={done} />}
      {v && <Documents v={v} done={done} setErr={setErr} setMsg={setMsg} />}
      {map && <Transfers map={map} done={done} />}
    </div>
  )
}

type Done = (text: string, f: () => Promise<unknown>) => Promise<boolean>

function Status({ v, done }: { v: SDFView; done: Done }) {
  const [notified, setNotified] = useState(v.notified ?? '')
  const [reference, setReference] = useState(v.reference ?? '')
  const [dpo, setDpo] = useState(v.dpo ?? '')
  const [auditor, setAuditor] = useState(v.auditor ?? '')
  const [offWhy, setOffWhy] = useState('')
  const confirm = useConfirm()
  const c = v.current
  return (
    <section style={{ marginTop: 18 }}>
      <h2>The status</h2>
      {v.on ? (
        <div data-testid="sdf-status">
          <p>Significant Data Fiduciary since <b>{v.notified}</b>{v.reference ? ` (${v.reference})` : ''}. DPO: {v.dpo || '—'}. Auditor: {v.auditor || '—'}.</p>
          {c && (
            <p data-testid="sdf-cycle">
              Cycle {c.n}: {c.start} to {c.end}, <b style={{ color: c.state === 'due' || c.state === 'ended' ? WARN : undefined }}>{c.state}</b>
              {(c.state === 'running' || c.state === 'due') && `, ${c.daysLeft} day(s) left`}
              {c.given ? `: pack given to ${c.given.givenTo}` : c.made > 0 ? `; ${c.made} pack(s) made, none given yet` : ''}
            </p>
          )}
        </div>
      ) : (
        <p className="muted" data-testid="sdf-status">
          {v.offReason ? `Not a Significant Data Fiduciary: turned off (${v.offReason}).` : 'No Significant Data Fiduciary status recorded.'}
        </p>
      )}
      {v.warnings.length > 0 && <ul data-testid="sdf-warnings" style={{ color: WARN }}>{v.warnings.map(w => <li key={w}>{w}</li>)}</ul>}
      <div className="panel" style={{ display: 'grid', gap: 8, maxWidth: 560 }}>
        <label>Notification date <input type="date" aria-label="Notification date" value={notified} onChange={e => setNotified(e.target.value)} /></label>
        <label>Notification reference <input aria-label="Notification reference" value={reference} onChange={e => setReference(e.target.value)} maxLength={300} /></label>
        <label>Data Protection Officer <input aria-label="Data Protection Officer" value={dpo} onChange={e => setDpo(e.target.value)} maxLength={300} /></label>
        <label>Independent data auditor <input aria-label="Independent data auditor" value={auditor} onChange={e => setAuditor(e.target.value)} maxLength={300} /></label>
        <div className="row" style={{ gap: 8 }}>
          <button className="primary" disabled={!notified} onClick={() => done('The SDF status is recorded.', () => setSDF({ notified, reference, dpo, auditor }))}>Save the status</button>
        </div>
        {v.on && (
          <div className="row" style={{ gap: 8 }}>
            <input aria-label="Why it is no longer an SDF" placeholder="Why it is no longer an SDF" value={offWhy} onChange={e => setOffWhy(e.target.value)} style={{ flex: 1 }} />
            <button className="ghost" style={{ color: WARN }} disabled={!offWhy.trim()} onClick={async () => {
              if (!await confirm({ title: 'Turn the SDF status off?', message: 'What was recorded stays; the cycles and their warnings stop.', confirmText: 'Turn off', danger: true })) return
              await done('The SDF status is off.', () => sdfOff(offWhy.trim()))
            }}>Turn off…</button>
          </div>
        )}
      </div>
    </section>
  )
}

function Documents({ v, done, setErr, setMsg }: { v: SDFView; done: Done; setErr: (s: string) => void; setMsg: (s: string) => void }) {
  const [cycle, setCycle] = useState('')
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const [made, setMade] = useState('')
  const [busy, setBusy] = useState(false)
  const [check, setCheck] = useState<PackCheck | null>(null)
  const custom = cycle === 'custom'
  const period = periodQuery(custom ? { since, until } : { cycle })
  const cycles = v.current ? Array.from({ length: v.current.n }, (_, i) => String(v.current!.n - i)) : []
  const make = async () => {
    setErr(''); setMsg(''); setMade(''); setBusy(true)
    try {
      const { text, pack } = await makeAuditPack(period)
      const a = document.createElement('a')
      a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
      a.download = `audit-pack-${pack.signature.hash.slice(0, 12)}.json`
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 1000)
      setMade(pack.signature.hash)
      await done(`Audit pack made and signed by key ${pack.signature.keyId}.`, async () => undefined)
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <section style={{ marginTop: 18 }}>
      <h2>The DPIA and the audit pack</h2>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <label>Period{' '}
          <select aria-label="Period" value={cycle} onChange={e => setCycle(e.target.value)}>
            <option value="">{v.on ? 'This cycle' : 'The last twelve months'}</option>
            {cycles.slice(1).map(n => <option key={n} value={n}>Cycle {n}</option>)}
            <option value="custom">Dates of my own</option>
          </select>
        </label>
        {custom && <>
          <input type="date" aria-label="From" value={since} onChange={e => setSince(e.target.value)} />
          <input type="date" aria-label="To" value={until} onChange={e => setUntil(e.target.value)} />
        </>}
        <a className="btn" href={dpiaUrl(period)} download="dpia.md" data-testid="sdf-dpia">Download the DPIA (Markdown)</a>
        <button className="primary" onClick={make} disabled={busy || (custom && !since)} data-testid="sdf-make-pack">{busy ? 'Signing…' : 'Make the audit pack'}</button>
      </div>
      <p className="muted" style={{ fontSize: 13 }}>
        The DPIA fills only what the database knows and leaves the assessment marked for the DPO. The pack is the period&rsquo;s existing evidence, signed with the
        install&rsquo;s anchor key; anyone can check it offline with <code>fox-verify --pack</code>.
      </p>
      {made && <p data-testid="sdf-pack-made">Pack <code>{made}</code></p>}
      <Packs packs={v.packs} done={done} />
      <div className="row" style={{ gap: 8, marginTop: 10, alignItems: 'center' }}>
        <label>Check a pack <input type="file" accept="application/json,.json" aria-label="Pack to check" onChange={async e => {
          const f = e.target.files?.[0]
          if (!f) return
          setErr(''); setCheck(null)
          try { setCheck(await verifyAuditPack(await f.text())) } catch (x) { setErr((x as Error).message) }
        }} /></label>
      </div>
      {check && (
        <div data-testid="sdf-verify-result" style={{ marginTop: 6 }}>
          <b style={{ color: check.ok ? undefined : WARN }}>{check.ok ? 'Intact' : 'Not intact'}</b>{check.hash ? `: ${check.hash.slice(0, 16)}…` : ''}
          <ul style={{ fontSize: 13 }}>{[...check.problems, ...check.notes].map(p => <li key={p}>{p}</li>)}</ul>
        </div>
      )}
    </section>
  )
}

function Packs({ packs, done }: { packs: SDFPack[]; done: Done }) {
  const [to, setTo] = useState<Record<string, string>>({})
  if (packs.length === 0) return <p className="muted" data-testid="sdf-packs">No audit pack made yet.</p>
  return (
    <div className="table-wrap">
      <table aria-label="Audit packs" data-testid="sdf-packs">
        <thead><tr><th>Pack</th><th>Cycle</th><th>Period</th><th>Made</th><th>Given</th></tr></thead>
        <tbody>
          {packs.map(p => (
            <tr key={p.hash} data-testid={`sdf-pack-${p.hash.slice(0, 16)}`}>
              <td><code>{p.hash.slice(0, 16)}</code></td>
              <td>{p.cycle || '—'}</td>
              <td>{p.since.slice(0, 10)} to {p.until.slice(0, 10)}</td>
              <td>{p.madeAt.slice(0, 10)} by {p.madeBy}</td>
              <td>
                {p.givenAt ? `${p.givenTo}, ${p.givenAt.slice(0, 10)}` : (
                  <span className="row" style={{ gap: 6 }}>
                    <input aria-label={`Given to, for ${p.hash.slice(0, 16)}`} placeholder="The auditor" value={to[p.hash] ?? ''}
                      onChange={e => setTo({ ...to, [p.hash]: e.target.value })} />
                    <button className="ghost" disabled={!(to[p.hash] ?? '').trim()}
                      onClick={() => done(`Pack ${p.hash.slice(0, 16)} marked as given${p.cycle ? `; cycle ${p.cycle} is closed` : ''}.`,
                        () => giveAuditPack(p.hash, (to[p.hash] ?? '').trim()))}>Mark as given</button>
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Transfers({ map, done }: { map: TransferMap; done: Done }) {
  const [table, setTable] = useState('')
  const [reason, setReason] = useState('')
  const [countries, setCountries] = useState(map.restricted.join(', '))
  const [reference, setReference] = useState(map.restrictedRef ?? '')
  const [stopped, setStopped] = useState<string[]>([])
  return (
    <section style={{ marginTop: 22 }}>
      <h2>Where data goes</h2>
      <p className="muted" style={{ fontSize: 13 }}>Every place FoxByte itself sends data, and the country an admin recorded for it. A country suggested from a cloud region is not proof.</p>
      <div className="table-wrap">
        <table aria-label="Where data goes" data-testid="transfers-table">
          <thead><tr><th>Place</th><th>What goes</th><th>Endpoint</th><th>Country</th></tr></thead>
          <tbody>{map.places.map(p => <PlaceRow key={p.id} p={p} done={done} onStopped={setStopped} />)}</tbody>
        </table>
      </div>
      {stopped.length > 0 && <p data-testid="transfers-stopped" style={{ color: WARN }}>Stopped streaming the India-only {stopped.join(', ')}.</p>}
      {map.warnings.length > 0 && <ul data-testid="transfers-warnings" style={{ color: WARN }}>{map.warnings.map(w => <li key={w}>{w}</li>)}</ul>}

      <h3 style={{ marginTop: 16 }}>India-only tables (Rule 13(4))</h3>
      {map.indiaOnly.length === 0 ? <p className="muted" data-testid="india-only-list">No table is marked India-only.</p> : (
        <ul data-testid="india-only-list">
          {map.indiaOnly.map(t => <IndiaOnlyRow key={t.table} table={t.table} why={t.reason} warnings={t.warnings} done={done} />)}
        </ul>
      )}
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <input aria-label="Table to keep in India" placeholder="schema.table" value={table} onChange={e => setTable(e.target.value)} />
        <input aria-label="Why it stays in India" placeholder="The notification, or the sector's rule" value={reason} onChange={e => setReason(e.target.value)} style={{ flex: 1 }} />
        <button className="primary" disabled={!table.trim() || !reason.trim()} onClick={async () => {
          let got: string[] = []
          if (await done(`${table.trim()} is India-only.`, async () => { got = (await setIndiaOnly(table.trim(), reason.trim())).stopped })) {
            setStopped(got); setTable(''); setReason('')
          }
        }}>Mark India-only</button>
      </div>

      <h3 style={{ marginTop: 16 }}>Countries restricted under s.16(1)</h3>
      <p className="muted" style={{ fontSize: 13 }}>Only once the Government notifies them. FoxByte ships no list of its own.</p>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        <input aria-label="Restricted countries" placeholder="ISO codes, comma-separated" value={countries} onChange={e => setCountries(e.target.value)} />
        <input aria-label="Notification reference for the restriction" placeholder="The notification's reference" value={reference} onChange={e => setReference(e.target.value)} style={{ flex: 1 }} />
        <button className="ghost" disabled={!reference.trim()} onClick={() => done('The restricted countries are recorded.',
          () => setRestrictedCountries(countries.split(/[\s,]+/).filter(Boolean), reference.trim()))}>Save the list</button>
      </div>
      <h3 style={{ marginTop: 16 }}>What the map cannot show</h3>
      <ul style={{ fontSize: 13 }} data-testid="transfers-limits">{map.limits.map(l => <li key={l}>{l}</li>)}</ul>
    </section>
  )
}

function PlaceRow({ p, done, onStopped }: { p: TransferPlace; done: Done; onStopped: (s: string[]) => void }) {
  const [editing, setEditing] = useState(false)
  const [country, setCountry] = useState(p.country && !p.implied ? p.country : p.suggested ?? '')
  const [reason, setReason] = useState('')
  return (
    <tr data-testid={`transfer-${p.id}`}>
      <td><b>{p.name}</b>{(p.notes ?? []).map(n => <div key={n} className="muted" style={{ fontSize: 12 }}>{n}</div>)}</td>
      <td style={{ fontSize: 13 }}>{p.what}{p.tables && p.tables.length > 0 ? `: ${p.tables.join(', ')}` : ''}</td>
      <td style={{ fontSize: 13 }}><code>{p.endpoint || '—'}</code></td>
      <td>
        {p.country ? <b style={{ color: p.restricted ? WARN : undefined }}>{p.country}{p.implied ? ' (this machine)' : ''}{p.restricted ? ' (restricted)' : ''}</b>
          : <span style={{ color: WARN }}>none recorded{p.suggested ? ` (suggested ${p.suggested})` : ''}</span>}
        {!editing && <button className="ghost" style={{ fontSize: 12, padding: '1px 8px', marginLeft: 6 }} onClick={() => setEditing(true)}>Record…</button>}
        {editing && (
          <div className="row" style={{ gap: 6, marginTop: 6, flexWrap: 'wrap' }}>
            <input aria-label={`Country for ${p.name}`} placeholder="IN" value={country} onChange={e => setCountry(e.target.value.toUpperCase())} maxLength={2} style={{ width: 52 }} />
            <input aria-label={`Reason for ${p.name}`} placeholder="Why: the contract, the region…" value={reason} onChange={e => setReason(e.target.value)} />
            <button className="primary" disabled={!reason.trim()} onClick={async () => {
              let got: string[] = []
              if (await done(`${p.name}: ${country || 'no country'}.`, async () => { got = (await setPlaceCountry(p.id, country, reason.trim())).stopped })) {
                onStopped(got); setEditing(false)
              }
            }}>Save</button>
            <button className="ghost" onClick={() => setEditing(false)}>Cancel</button>
          </div>
        )}
      </td>
    </tr>
  )
}

function IndiaOnlyRow({ table, why, warnings, done }: { table: string; why: string; warnings: string[]; done: Done }) {
  const [reason, setReason] = useState('')
  const [open, setOpen] = useState(false)
  return (
    <li data-testid={`india-only-${table}`}>
      <b>{table}</b> <span className="muted">({why})</span>
      {warnings.map(w => <div key={w} style={{ color: WARN, fontSize: 13 }}>{w}</div>)}
      {!open && <button className="ghost" style={{ fontSize: 12, padding: '1px 8px', marginLeft: 6 }} onClick={() => setOpen(true)}>Unmark…</button>}
      {open && (
        <span className="row" style={{ gap: 6 }}>
          <input aria-label={`Why ${table} may leave India`} value={reason} onChange={e => setReason(e.target.value)} />
          <button className="ghost" disabled={!reason.trim()} onClick={() => done(`${table} is no longer India-only.`, () => setIndiaOnly(table, reason.trim(), true))}>Unmark</button>
        </span>
      )}
    </li>
  )
}

// SdfWarnings is the SDF's cycle warnings on the other DPDP pages, as fox
// check gives them; nothing when there are none, or for a reader who is not
// an admin.
export function SdfWarnings() {
  const [ws, setWs] = useState<string[]>([])
  useEffect(() => {
    let live = true
    getSDF().then(v => { if (live) setWs(v.warnings ?? []) }).catch(() => { /* not an admin, or not licensed: nothing to say */ })
    return () => { live = false }
  }, [])
  if (ws.length === 0) return null
  return (
    <div className="err" style={{ marginTop: 10 }} data-testid="sdf-banner">
      {ws.map(w => <div key={w}>Significant Data Fiduciary: {w}.</div>)}
      <a href="/sdf">SDF and transfers</a>
    </div>
  )
}
