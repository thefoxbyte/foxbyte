// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  accessRequest, getAccount, getBranches, getPrivacy, privacyRecordUrl, privacySecurityUrl, setPrivacyController, setPrivacyLaws,
  type AccessExport, type Branch, type ErasureValue, type PrivacyController, type PrivacySettings,
} from '../api'
import { MentionList } from '../MentionList'
import { useFeatures, why } from '../features'
import PrivacyConsent from './PrivacyConsent'
import PrivacyRights from './PrivacyRights'

// Privacy (point 16): the laws this install follows, the controller the
// GDPR's record of processing names, and a person's access request (GDPR
// Articles 15 and 20, the DPDP Act's s.11): their rows, found as an erasure
// finds them, handed over as JSON or CSV. FoxByte keeps nothing of a request
// but the values' last four characters and the counts, in the security log.
// FoxByte helps with these laws; it does not make anyone compliant.

const LAWS: { value: string; label: string }[] = [
  { value: 'dpdp', label: 'India’s DPDP Act, 2023' },
  { value: 'gdpr', label: 'The GDPR (EU)' },
  { value: 'uk-gdpr', label: 'The UK GDPR' },
]

// accessCSV is the export one value a line, as the engine's CSV is.
export function accessCSV(x: AccessExport): string {
  const cell = (s: string) => {
    let v = s
    if (v !== '' && '=+-@\t\r'.includes(v[0])) v = "'" + v
    return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v
  }
  const lines = ['schema,table,row,column,value']
  for (const t of x.tables) {
    t.rows.forEach((r, i) => {
      for (const c of Object.keys(r).sort()) {
        const v = r[c]
        const s = v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v)
        lines.push([t.schema, t.table, String(i + 1), c, s].map(cell).join(','))
      }
    })
  }
  return lines.join('\n') + '\n'
}

function download(name: string, body: string, type: string) {
  const url = URL.createObjectURL(new Blob([body], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

export default function Privacy() {
  const { can, edition } = useFeatures()
  const [admin, setAdmin] = useState<boolean | null>(null)
  const [st, setSt] = useState<PrivacySettings | null>(null)
  const [laws, setLaws] = useState<string[]>([])
  const [reason, setReason] = useState('')
  const [ctl, setCtl] = useState<PrivacyController>({ name: '', contact: '', dpo: '', representative: '', measures: '' })
  const [branches, setBranches] = useState<Branch[]>([])
  const [branch, setBranch] = useState('main')
  const [values, setValues] = useState('')
  const [note, setNote] = useState('')
  const [rq, setRq] = useState('') // a rights request's number (review A2)
  const [got, setGot] = useState<AccessExport | null>(null)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const p = await getPrivacy()
      setSt(p.settings); setLaws(p.settings.laws); setCtl(p.settings.controller)
    } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => {
    getAccount().then(a => { setAdmin(!!a.admin); if (a.admin) { load(); getBranches().then(setBranches).catch(() => {}) } }).catch(() => setAdmin(false))
  }, [load])

  const gdpr = (st?.laws ?? []).some(l => l === 'gdpr' || l === 'uk-gdpr')
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true); setErr(''); setMsg('')
    try { await fn(); setMsg(ok); setReason(''); await load() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const saveLaws = (e: FormEvent) => {
    e.preventDefault()
    act(() => setPrivacyLaws(laws, reason.trim()), `This install follows: ${laws.map(l => LAWS.find(x => x.value === l)?.label ?? l).join(', ')}.`)
  }
  const saveCtl = (e: FormEvent) => {
    e.preventDefault()
    act(() => setPrivacyController(ctl, reason.trim()), `The record names ${ctl.name.trim()} as the controller.`)
  }
  const ask = async (e: FormEvent) => {
    e.preventDefault()
    const vals: ErasureValue[] = values.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
      const m = /^([a-z_]{1,12}):(.*)$/.exec(l)
      return m ? { category: m[1], value: m[2].trim() } : { category: '', value: l }
    })
    setBusy(true); setErr(''); setMsg(''); setGot(null)
    try { setGot(rq ? await accessRequest(branch, vals, note.trim(), Number(rq)) : await accessRequest(branch, vals, note.trim())); setValues('') } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const options = branches.length ? branches : ([{ name: 'main' }] as Branch[])

  return (
    <div className="fade-up">
      <h1>Privacy</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        The laws this install follows, the controller the GDPR&rsquo;s record names, and a person&rsquo;s request for their data.
        FoxByte helps with these laws; it does not make anyone compliant, and its reading of them is not legal advice.
      </p>
      {admin === false && <p className="muted" data-testid="privacy-not-admin">The privacy settings and requests are an admin&rsquo;s.</p>}
      {err && <div className="err" data-testid="privacy-err">{err}</div>}
      {msg && <p className="ok" data-testid="privacy-msg">{msg}</p>}
      {admin && st && (
        <>
          <div className="section-label">Settings</div>
          {/* Asked once, for the two saves below it that need one. */}
          <div className="panel reason-panel">
            <label className="field">Why these settings change<input aria-label="Why it changes" placeholder="e.g. we now serve customers in the EU" value={reason} onChange={e => setReason(e.target.value)} /></label>
            <p className="muted">Recorded in the security log with each save of the laws or the controller below. Both stay disabled until it is filled.</p>
          </div>

          <form className="panel" style={{ marginTop: 12 }} onSubmit={saveLaws} data-testid="privacy-laws">
            <h2 style={{ marginTop: 0 }}>Laws</h2>
            <p className="muted" style={{ marginTop: 0 }}>Each <Link to="/dpdp-inventory">inventory</Link> entry carries the fields of every law chosen, and the reports are worded for each.</p>
            {LAWS.map(l => (
              <label key={l.value} className="row" style={{ gap: 6, alignItems: 'center' }}>
                <input type="checkbox" aria-label={l.label} checked={laws.includes(l.value)}
                  onChange={e => setLaws(ls => e.target.checked ? [...ls, l.value] : ls.filter(x => x !== l.value))} />{l.label}
              </label>
            ))}
            <button className="primary" disabled={busy || laws.length === 0 || !reason.trim()}>Save the laws</button>
          </form>

          {gdpr && (
            <form className="panel" style={{ marginTop: 12 }} onSubmit={saveCtl} data-testid="privacy-controller">
              <h2 style={{ marginTop: 0 }}>Record of processing (Article 30)</h2>
              {!can('gdpr') && edition !== null && <p className="muted">{why(edition, 'The GDPR toolkit')}</p>}
              <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                <label className="field">Controller<input aria-label="Controller" value={ctl.name} onChange={e => setCtl(c => ({ ...c, name: e.target.value }))} /></label>
                <label className="field">Contact<input aria-label="Controller contact" value={ctl.contact} onChange={e => setCtl(c => ({ ...c, contact: e.target.value }))} /></label>
                <label className="field">DPO<input aria-label="DPO contact" value={ctl.dpo} onChange={e => setCtl(c => ({ ...c, dpo: e.target.value }))} /></label>
                <label className="field">Representative (Art. 27)<input aria-label="Representative" value={ctl.representative} onChange={e => setCtl(c => ({ ...c, representative: e.target.value }))} /></label>
              </div>
              <label className="field">Security measures, in general (Art. 30(1)(g))<textarea aria-label="Security measures" rows={2} value={ctl.measures} onChange={e => setCtl(c => ({ ...c, measures: e.target.value }))} /></label>
              <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                <button className="primary" disabled={busy || !ctl.name.trim() || !reason.trim() || !can('gdpr')}>Save the controller</button>
                <a className="btn ghost" href={privacyRecordUrl(branch, 'csv')} download data-testid="record-csv">The record (CSV)</a>
                <a className="btn ghost" href={privacyRecordUrl(branch, 'json')} download>The record (JSON)</a>
                <a className="btn ghost" href={privacySecurityUrl()} download="article-32.json" data-testid="security-link">Article 32 (JSON)</a>
              </div>
            </form>
          )}

          {!gdpr && (
            <form className="panel" style={{ marginTop: 12 }} data-testid="privacy-fiduciary" onSubmit={e => {
              e.preventDefault()
              act(() => setPrivacyController(ctl, reason.trim()), `Breach notices name ${ctl.name.trim()}.`)
            }}>
              <h2 style={{ marginTop: 0 }}>Who answers for you</h2>
              <p className="muted" style={{ marginTop: 0 }}>Named in each breach notice drafted on the Breaches page: your organisation, and who
                answers people&rsquo;s questions about it (Rule 7(1)(e)).</p>
              {!can('gdpr') && !can('dpdp') && edition !== null && <p className="muted">{why(edition, 'The breach notices')}</p>}
              <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                <label className="field">Organisation<input aria-label="Organisation" value={ctl.name} onChange={e => setCtl(c => ({ ...c, name: e.target.value }))} /></label>
                <label className="field">Contact for questions<input aria-label="Contact for questions" value={ctl.contact} onChange={e => setCtl(c => ({ ...c, contact: e.target.value }))} /></label>
                <label className="field">DPO<input aria-label="DPO contact" value={ctl.dpo} onChange={e => setCtl(c => ({ ...c, dpo: e.target.value }))} /></label>
              </div>
              <button className="primary" disabled={busy || !ctl.name.trim() || !reason.trim() || !(can('gdpr') || can('dpdp'))}>Save</button>
            </form>
          )}

          <div className="section-label">A person&rsquo;s requests</div>
          <form className="panel" onSubmit={ask} data-testid="privacy-access">
            <h2 style={{ marginTop: 0 }}>A person&rsquo;s request for their data</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              The right of access and to portability (GDPR Articles 15 and 20; DPDP Act s.11): the person&rsquo;s rows, found as an
              erasure finds them, with what the inventory says of each table. Nothing is kept here.
            </p>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <label className="field">Branch<select aria-label="Access branch" value={branch} onChange={e => setBranch(e.target.value)}>
                {options.map(b => <option key={b.name} value={b.name}>{b.name}</option>)}
              </select></label>
              <label className="field" style={{ flex: 1, minWidth: 200 }}>Note (optional)<input aria-label="Access note" placeholder="ticket 4711" value={note} onChange={e => setNote(e.target.value)} /></label>
              <label className="field">For rights request # (optional)<input aria-label="Rights request for the access" inputMode="numeric" value={rq} onChange={e => setRq(e.target.value.replace(/\D/g, ''))} placeholder="the register's number" /></label>
            </div>
            <label className="field">The values the person is known by, one a line (category:value, or the value alone)
              <textarea aria-label="Values" rows={3} placeholder={'email:asha@example.in\nphone:+91 98765 43210'} value={values} onChange={e => setValues(e.target.value)} />
            </label>
            <button className="primary" disabled={busy || !values.trim()}>{busy ? 'Searching…' : 'Find their data'}</button>
          </form>

          {got && (
            <div className="panel" style={{ marginTop: 12 }} data-testid="access-result">
              <p><b>{got.rows}</b> row(s) in <b>{got.tables.length}</b> table(s) on {got.branch}, for {got.refs.map(r => `${r.categories.join('/')} ending ${r.last4}`).join(', ')}.</p>
              <ul>
                {got.tables.map(t => (
                  <li key={`${t.schema}.${t.table}`}>{t.schema}.{t.table}: {t.rows.length} row(s), {t.why}{t.entry ? `; for ${t.entry.purpose}` : '; no inventory entry'}</li>
                ))}
              </ul>
              {(got.mentions ?? []).length > 0 && (
                <div className="pii-warning" role="status" data-testid="access-mentions">
                  Other rows whose text mentions them, not handed over: the text can hold other people, so read it and decide.
                  <MentionList mentions={got.mentions ?? []} />
                </div>
              )}
              {got.elsewhere.length > 0 && (
                <p className="muted" data-testid="access-elsewhere">Elsewhere: {got.elsewhere.map(e => e.rows >= 0 ? `${e.branch} (${e.rows}${e.mentions ? `, and ${e.mentions} whose text mentions them` : ''})` : `${e.branch} (${e.note})`).join(', ')}</p>
              )}
              <div className="row" style={{ gap: 8 }}>
                <button type="button" className="primary" onClick={() => download(`access-${got.branch}.json`, JSON.stringify(got, null, 2), 'application/json')}>Download JSON</button>
                <button type="button" className="ghost" onClick={() => download(`access-${got.branch}.csv`, accessCSV(got), 'text/csv')}>Download CSV</button>
                <button type="button" className="ghost" onClick={() => setGot(null)}>Clear</button>
              </div>
              <ul className="muted" style={{ fontSize: 13 }}>{got.limits.map(l => <li key={l}>{l}</li>)}</ul>
            </div>
          )}
          <PrivacyConsent laws={st.laws} />
          <PrivacyRights gdpr={gdpr} />
        </>
      )}
    </div>
  )
}
