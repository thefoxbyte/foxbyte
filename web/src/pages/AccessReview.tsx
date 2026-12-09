// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState } from 'react'
import { accessReviewCsvUrl, getAccessReview, type AccessReview as Report } from '../api'
import { useFeatures, why } from '../features'

// The access review report (point 4.8): who can reach what, with which keys,
// who may override the guardrails where, and who has gone quiet. Admins only,
// and Enterprise. The tables download as CSV; the page prints, for a PDF.

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : 'never')
const counts = (m: Record<string, number> | null) => {
  const e = Object.entries(m ?? {}).sort(([a], [b]) => a.localeCompare(b))
  return e.length ? e.map(([b, n]) => `${b} ${n}`).join(', ') : '–'
}

export default function AccessReview() {
  const [dormant, setDormant] = useState('90')
  const [days, setDays] = useState(90)
  const [report, setReport] = useState<Report | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const { can, edition } = useFeatures()
  const licensed = can('access-review')

  const load = useCallback(async (n: number) => {
    setBusy(true); setErr('')
    try { setReport(await getAccessReview(n)) }
    catch (e) { setReport(null); setErr((e as Error).message) }
    finally { setBusy(false) }
  }, [])
  useEffect(() => { if (licensed) load(90) }, [licensed, load])

  const produce = () => {
    const n = Number(dormant)
    if (!Number.isInteger(n) || n < 1 || n > 3650) { setErr('Dormant is 1 to 3,650 days.'); return }
    setDays(n)
    load(n)
  }

  const s = report?.summary
  // attn: a count that wants looking at when it is not zero (dormant
  // accounts, stale keys, branches nobody owns, applications with findings).
  const stat = (label: string, value: number, attn = false) => (
    <div className={'panel ar-stat' + (attn && value > 0 ? ' attn' : '')}>
      <div className="ar-stat-l">{label}</div>
      <div className="ar-stat-v">{value}</div>
    </div>
  )
  const head = (title: string, n?: number) => (
    <h2 className="ar-h">{title}{n !== undefined && <span className="ar-count">{n}</span>}</h2>
  )

  return (
    <div className="fade-up access-review">
      <h1>Access review</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        Every account, what it can reach and with which keys, who may override the guardrails, who has gone quiet, and
        the applications that say whom a change was made for.
      </p>

      {edition && !licensed && (
        <div className="panel" style={{ marginTop: 8 }}><p style={{ margin: 0 }}>{why(edition, 'The access review report')}</p></div>
      )}

      {licensed && (
        <div className="panel ar-bar no-print">
          <div className="ar-produce">
            <label className="muted" htmlFor="ar-dormant">Dormant after (days)</label>
            <input id="ar-dormant" type="number" min={1} max={3650} value={dormant}
              onChange={e => setDormant(e.target.value)} />
            <button className="primary" onClick={produce} disabled={busy}>{busy ? 'Producing…' : 'Produce report'}</button>
          </div>
          {report && (
            <div className="ar-exports">
              <span className="muted">Download CSV</span>
              <div className="ar-csv" role="group" aria-label="Download a table as CSV">
                {(['accounts', 'keys', 'branches', 'applications'] as const).map(sec => (
                  <a key={sec} className="btn ghost" href={accessReviewCsvUrl(days, sec)} download>{sec[0].toUpperCase() + sec.slice(1)}</a>
                ))}
              </div>
              <button className="ghost" onClick={() => window.print()}>Print or save as PDF</button>
            </div>
          )}
        </div>
      )}

      {err && <div className="err" style={{ marginTop: 12 }}>{err}</div>}

      {report && s && (
        <>
          <p className="muted ar-generated" data-testid="ar-generated">
            Produced {new Date(report.generated).toLocaleString()}; dormant after {report.dormantDays} days.
          </p>
          <div className="ar-stats">
            {stat('Accounts', s.accounts)}{stat('Admins', s.admins)}{stat('Dormant', s.dormant, true)}
            {stat('Keys', s.keys)}{stat('Agent keys', s.agentKeys)}{stat('Stale keys', s.staleKeys, true)}
            {stat('Branches', s.branches)}{stat('Unowned', s.unowned, true)}
            {stat('Applications', s.applications ?? 0)}{stat('To look at', s.appsWithFindings ?? 0, true)}
          </div>

          {head('Accounts', (report.accounts ?? []).length)}
          <div className="table-wrap">
            <table aria-label="Accounts">
              <thead><tr><th>Account</th><th>Reaches</th><th>Sees unmasked</th><th>Vault</th><th>May override on</th><th className="num">Keys</th><th>Last active</th><th>Status</th></tr></thead>
              <tbody>
                {(report.accounts ?? []).map(a => (
                  <tr key={a.id}>
                    <td>{a.email}{a.admin && <> <span className="badge primary">admin</span></>}
                      {(a.sso ?? []).length > 0 && <div className="muted" style={{ fontSize: 12 }} data-testid={`sso-${a.email}`}>signs in through {a.sso!.join(', ')}{a.lastSso ? `, last ${day(a.lastSso)}` : ''}</div>}
                      {(a.byGroups ?? []).length > 0 && <div className="muted" style={{ fontSize: 12 }}>by groups: {a.byGroups!.join('; ')}</div>}
                    </td>
                    <td>{a.reaches}{(a.owns ?? []).length > 0 && <div className="muted" style={{ fontSize: 12 }}>owns {a.owns!.join(', ')}</div>}</td>
                    <td style={{ fontSize: 13 }} data-testid={`unmasked-${a.email}`}>{a.unmasked}</td>
                    <td style={{ fontSize: 13 }} data-testid={`vault-${a.email}`}>{a.vault || '–'}</td>
                    <td>{(a.overrideOn ?? []).length > 0 ? a.overrideOn!.join(', ') : '–'}</td>
                    <td className="num">{a.keys}</td>
                    <td title={`sign-in ${day(a.lastSignIn)} · key ${day(a.lastKeyUse)} · query ${day(a.lastQuery)}`}>{day(a.lastActive)}</td>
                    <td>{a.leaver ? <span className="badge warn" data-testid={`leaver-${a.email}`}>left the directory</span> : a.dormant ? <span className="badge warn">dormant</span> : <span className="ar-ok">active</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {head('Keys', (report.keys ?? []).length)}
          {(report.keys ?? []).length === 0 ? <p className="muted">No keys.</p> : (
            <div className="table-wrap">
              <table aria-label="Keys">
                <thead><tr><th>Key</th><th>Owner</th><th>Kind</th><th>Reach</th><th className="num">Age</th><th>Last used</th><th>Status</th></tr></thead>
                <tbody>
                  {report.keys!.map(k => (
                    <tr key={k.id}>
                      <td><code>{k.prefix}…</code> {k.name}</td>
                      <td>{k.owner}</td>
                      <td title={k.identity}>{k.kind}</td>
                      <td>{k.reach}</td>
                      <td className="num">{k.ageDays}d</td>
                      <td>{day(k.lastUsed)}</td>
                      <td>{k.stale
                        ? <><span className="badge warn" title={k.why}>stale</span><span className="sr-only">: </span><div className="ar-why">{k.why}</div></>
                        : <span className="ar-ok">in use</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {head('Branches', (report.branches ?? []).length)}
          <div className="table-wrap">
            <table aria-label="Branches">
              <thead><tr><th>Branch</th><th>State</th><th>Owner</th><th>May override its guardrails</th></tr></thead>
              <tbody>
                {(report.branches ?? []).map(b => (
                  <tr key={b.name}>
                    <td><code>{b.name}</code></td>
                    <td>{b.state}</td>
                    <td>{b.owner || (b.name === 'main' ? '(the install)' : '–')}</td>
                    <td>{b.asked ? ((b.admins ?? []).join(', ') || '–') : <span className="muted">not running: not read</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {head('Applications', (report.applications ?? []).length)}
          <p className="muted ar-sub">
            Applications that say which of their users a transaction acts for, with a key only they hold. What each key
            asserted is counted on running branches: Blackbox records, and agent sessions started for a user.
          </p>
          {(report.applications ?? []).length === 0 ? <p className="muted">No application is registered.</p> : (
            <>
              <div className="table-wrap">
                <table aria-label="Applications">
                  <thead><tr><th>Application</th><th>Account</th><th>Key</th><th className="num">Age</th><th>State</th><th>Records</th><th>Sessions</th><th>Last asserted</th></tr></thead>
                  <tbody>
                    {report.applications!.flatMap(a => {
                      const keys = a.keys ?? []
                      const acct = a.account || <span className="muted">(account gone)</span>
                      if (keys.length === 0) {
                        return [<tr key={a.name}><td>{a.name}</td><td>{acct}</td><td className="muted">no key</td><td /><td /><td /><td /><td /></tr>]
                      }
                      return keys.map(k => (
                        <tr key={a.name + '/' + k.kid}>
                          <td>{a.name}</td>
                          <td>{acct}</td>
                          <td><code>{k.kid}</code></td>
                          <td className="num">{k.ageDays}d</td>
                          <td>{k.active ? 'active' : <span className="badge">revoked {day(k.revoked)}</span>}
                            {k.compromisedSince && <> <span className="badge">reported compromised</span></>}</td>
                          <td>{counts(k.records)}</td>
                          <td>{counts(k.sessions)}</td>
                          <td>{day(k.lastAsserted)}</td>
                        </tr>
                      ))
                    })}
                  </tbody>
                </table>
              </div>
              {report.applications!.some(a => (a.findings ?? []).length > 0) && (
                <div className="ar-findings-box">
                  <div className="ar-findings-h">To look at</div>
                  <ul className="ar-findings" aria-label="Application findings">
                    {report.applications!.flatMap(a => (a.findings ?? []).map(f => <li key={a.name + f}><b>{a.name}</b>: {f}</li>))}
                  </ul>
                </div>
              )}
            </>
          )}

          {head('Vault grants', (report.vaultGrants ?? []).length)}
          {(report.vaultGrants ?? []).length === 0 ? (
            <p className="muted">No vault grants.</p>
          ) : (
            <div className="table-wrap">
              <table aria-label="Vault grants">
                <thead><tr><th>Account</th><th>Kind</th><th>May</th><th className="num">An hour</th><th>Expires</th><th>Given by</th><th>Last used</th></tr></thead>
                <tbody>
                  {report.vaultGrants!.map(g => (
                    <tr key={g.id} data-testid={`vault-grant-${g.id}`}>
                      <td>{g.email}</td>
                      <td>{g.kind}</td>
                      <td>{g.permission === 'detokenise' ? 'read values back' : 'put in, find keys'}</td>
                      <td className="num">{g.perHour}</td>
                      <td>{g.expires ? day(g.expires) : 'never'}</td>
                      <td>{g.grantedBy}</td>
                      <td>{day(g.lastUsed)}{g.unused && <> <span className="badge warn">unused 90 days</span></>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="panel ar-limits">
            <h3>What this report cannot claim</h3>
            <ul>{(report.limits ?? []).map(l => <li key={l}>{l}</li>)}</ul>
          </div>
        </>
      )}
    </div>
  )
}
