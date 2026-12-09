// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  campaignCsvUrl, decideLine, enableUser, getCampaign, getCampaigns, listUsers, signCampaign, startCampaign,
  type AccountWithMFA, type Campaign, type CampaignLine,
} from '../api'
import { useAuth } from '../auth-context'
import { useFeatures, why } from '../features'
import { useLatest } from '../useLatest'

// Access review campaigns (point 4.9): the access that grants power, a line
// each — every account, its admin grant, its keys, its vault grants and its
// unmask rights — approved or revoked by an admin, then signed off. A revoke
// takes effect when it is decided. Nobody decides their own lines; a grant
// a group gives is revoked at the group. Quarterly by default. Admins, and
// Enterprise; reading what was recorded is free.

const day = (s?: string | null) => (s ? new Date(s).toLocaleDateString() : '')
const when = (s?: string | null) => (s ? new Date(s).toLocaleString() : '')

export function decisionText(l: CampaignLine) {
  if (!l.decision) return 'undecided'
  return l.outcome ? `${l.decision}: ${l.outcome}` : l.decision
}

// How a line's decision looks: a badge for the decision, and what a revoke did
// underneath it. The text reads as decisionText does ("revoke: account
// disabled…"), for a screen reader and for anything that reads the row.
function Decision({ l }: { l: CampaignLine }) {
  if (!l.decision) return <span className="badge cmp-undecided">undecided</span>
  return (
    <>
      <span className={'badge ' + (l.decision === 'revoke' ? 'danger' : 'ok')}>{l.decision}</span>
      {l.outcome && <><span className="sr-only">: </span><div className="cmp-outcome">{l.outcome}</div></>}
    </>
  )
}

export default function Campaigns() {
  const { can, edition } = useFeatures()
  const licensed = can('access-review')
  const [list, setList] = useState<Campaign[]>([])
  const [due, setDue] = useState<{ last: string | null; due: boolean; every: number } | null>(null)
  const [open, setOpen] = useState<Campaign | null>(null)
  const { user } = useAuth()
  const me = (user?.email ?? '').toLowerCase()
  const [disabled, setDisabled] = useState<AccountWithMFA[]>([])
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [days, setDays] = useState('14')
  const [notes, setNotes] = useState<Record<number, string>>({})
  const latest = useLatest()

  const load = useCallback(async () => {
    try {
      const r = await getCampaigns()
      setList(r.campaigns); setDue({ last: r.lastSigned, due: r.due, every: r.everyDays })
      const u = await listUsers()
      setDisabled(u.users.filter(x => x.disabled))
    } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const show = useCallback(async (id: number) => {
    const mine = latest()
    try { const c = await getCampaign(id); if (mine()) setOpen(c) } catch (x) { setErr((x as Error).message) }
  }, [latest])

  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setErr(''); setMsg('')
    try { const m = await fn(); setMsg(m); await load(); return true } catch (x) { setErr((x as Error).message); return false } finally { setBusy(false) }
  }
  const start = async (e: FormEvent) => {
    e.preventDefault()
    const n = Number(days)
    if (!Number.isInteger(n) || n < 1 || n > 365) { setErr('The deadline is 1 to 365 days away.'); return }
    await run(async () => {
      const c = await startCampaign(name.trim(), n)
      setName(''); setOpen(c)
      return `Campaign #${c.id} started: ${c.lineCount} line(s) to decide by ${day(c.deadline)}.`
    })
  }
  const decide = (c: Campaign, l: CampaignLine, d: 'approve' | 'revoke') => run(async () => {
    const got = await decideLine(c.id, l.n, d, (notes[l.n] ?? '').trim())
    setNotes(x => ({ ...x, [l.n]: '' }))
    await show(c.id)
    return `Line ${l.n} (${l.what}, ${l.account}): ${decisionText(got)}.`
  })
  const sign = (c: Campaign) => run(async () => {
    const s = await signCampaign(c.id)
    setOpen(s)
    return `Campaign #${s.id} is signed off; its digest is in the security log.`
  })

  return (
    <div className="fade-up">
      <h1>Review campaigns</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        The access that grants power, a line each, approved or revoked by an admin and then signed off. A revoke takes
        effect when it is decided. Nobody decides their own lines, and a grant a group gives is revoked at the group.
      </p>
      {edition && !licensed && (
        <div className="panel" style={{ marginTop: 8 }}><p style={{ margin: 0 }}>{why(edition, 'Access review campaigns')}</p></div>
      )}
      {err && <div className="err" data-testid="campaign-err">{err}</div>}
      {msg && <p className="ok" data-testid="campaign-msg">{msg}</p>}

      {due && (
        <p data-testid="campaign-due" className={'cmp-due ' + (due.due ? 'late' : 'muted')}>
          {due.last == null
            ? `No campaign has been signed off yet; one is due every ${due.every} days.`
            : due.due
              ? `The last sign-off was ${day(due.last)}, more than ${due.every} days ago: a campaign is due.`
              : `The last sign-off was ${day(due.last)}; the next is due within ${due.every} days of it.`}
        </p>
      )}

      {licensed && (
        <form className="panel" style={{ marginTop: 12 }} onSubmit={start} data-testid="campaign-new">
          <h2 style={{ marginTop: 0 }}>Start a campaign</h2>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
            <label className="field" style={{ flex: 1, minWidth: 220 }}>Name (blank: today&rsquo;s date)<input aria-label="Campaign name" value={name} onChange={e => setName(e.target.value)} /></label>
            <label className="field cmp-days">Days to decide<input aria-label="Days to decide" type="number" min={1} max={365} value={days} onChange={e => setDays(e.target.value)} /></label>
            <button className="primary" disabled={busy}>Start</button>
          </div>
        </form>
      )}

      <div className="panel" style={{ marginTop: 12 }} data-testid="campaign-list">
        <h2 style={{ marginTop: 0 }}>Campaigns</h2>
        {list.length === 0 ? <p className="muted">None yet.</p> : (
          <table aria-label="Campaigns">
            <thead><tr><th>#</th><th>Name</th><th>State</th><th className="num">Lines</th><th className="num">Undecided</th><th className="num">Revoked</th><th>Deadline</th><th>Signed off</th><th /></tr></thead>
            <tbody>{list.map(c => (
              <tr key={c.id} data-testid={`campaign-${c.id}`}>
                <td>{c.id}</td><td>{c.name}</td>
                <td><span className={'badge ' + (c.overdue ? 'danger' : c.state === 'open' ? 'primary' : 'ok')}>{c.overdue ? 'open, overdue' : c.state}</span></td>
                <td className="num">{c.lineCount}</td><td className="num">{c.undecided}</td><td className="num">{c.revoked}</td>
                <td>{day(c.deadline)}</td><td>{c.signedBy ? `${c.signedBy}, ${day(c.signedAt)}` : ''}</td>
                <td><button className="ghost" onClick={() => show(c.id)}>Open</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>

      {open && (
        <div className="panel" style={{ marginTop: 12 }} data-testid="campaign-open">
          <h2 style={{ marginTop: 0 }}>#{open.id} {open.name}</h2>
          <p className="muted" style={{ marginTop: 0 }}>
            Started by {open.createdBy} {when(open.createdAt)} · deadline {day(open.deadline)} · {open.undecided} undecided, {open.revoked} revoked
            {open.state === 'signed' && <> · signed off by {open.signedBy} {when(open.signedAt)}</>}
          </p>
          {open.digest && <p data-testid="campaign-digest" style={{ fontSize: 13 }}>SHA-256 <code>{open.digest}</code></p>}
          {open.lineCount > 0 && (
            <div className="cmp-progress" aria-hidden>
              <div className="cmp-bar"><div style={{ width: `${Math.round(100 * (open.lineCount - open.undecided) / open.lineCount)}%` }} /></div>
              <span className="muted">{open.lineCount - open.undecided} of {open.lineCount} decided</span>
            </div>
          )}
          <div className="row" style={{ gap: 8 }}>
            <a className="btn ghost" href={campaignCsvUrl(open.id)} download>CSV</a>
            {open.state === 'open' && licensed && (
              <button className="primary" disabled={busy || open.undecided > 0} onClick={() => sign(open)}
                title={open.undecided > 0 ? 'Every line must be decided first' : undefined}>Sign off</button>
            )}
          </div>
          <table aria-label="Campaign lines" style={{ marginTop: 8 }}>
            <thead><tr><th className="num">Line</th><th>Account</th><th>Access</th><th>Detail</th><th>Decision</th><th /></tr></thead>
            <tbody>{(open.lines ?? []).map(l => {
              const own = me !== '' && l.account.toLowerCase() === me
              return (
                <tr key={l.n} data-testid={`line-${l.n}`}>
                  <td className="num">{l.n}</td><td>{l.account}</td>
                  <td>{l.what}{l.groupGiven && <div className="muted" style={{ fontSize: 12 }}>given by {l.groupGiven}: revoke it at the group</div>}</td>
                  <td className="muted" style={{ fontSize: 13 }}>{l.detail}</td>
                  <td>
                    <Decision l={l} />{l.decidedBy && <div className="muted" style={{ fontSize: 12 }}>{l.decidedBy}{l.note ? `: ${l.note}` : ''}</div>}
                  </td>
                  <td>
                    {open.state === 'open' && licensed && l.decision !== 'revoke' && (own
                      ? <span className="muted" style={{ fontSize: 12 }}>yours: another admin decides</span>
                      : (
                        <div className="cmp-act">
                          <input aria-label={`Note for line ${l.n}`} placeholder="note" value={notes[l.n] ?? ''}
                            onChange={e => setNotes(x => ({ ...x, [l.n]: e.target.value }))} />
                          <button className="ghost" disabled={busy} onClick={() => decide(open, l, 'approve')}>Approve</button>
                          {!l.groupGiven && <button className="ghost danger" disabled={busy} onClick={() => decide(open, l, 'revoke')}>Revoke</button>}
                        </div>
                      ))}
                  </td>
                </tr>
              )
            })}</tbody>
          </table>
        </div>
      )}

      {disabled.length > 0 && (
        <div className="panel" style={{ marginTop: 12 }} data-testid="campaign-disabled">
          <h2 style={{ marginTop: 0 }}>Accounts a review disabled</h2>
          <p className="muted" style={{ marginTop: 0 }}>They sign in no way. Enabled again, they can sign in; their keys and sessions do not come back.</p>
          <ul>{disabled.map(u => (
            <li key={u.id}>{u.email}{' '}
              <button className="ghost" disabled={busy} onClick={() => run(async () => { await enableUser(u.id); return `${u.email} can sign in again.` })}>Enable</button>
            </li>
          ))}</ul>
        </div>
      )}
    </div>
  )
}
