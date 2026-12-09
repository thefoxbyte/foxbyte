// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  addGroupMap, enforceDomain, getEnforced, getGroupMaps, getLDAP, removeGroupMap, removeLDAP, setLDAP, sweepNow, unenforceDomain,
  type EnforcedDomain, type GroupMap, type LDAPSettings, type SSOProvider, type SweepResult,
} from '../api'
import { useConfirm } from '../confirm'

// Groups, enforcement and the directory (points 14.3, 14.4), on the Single
// sign-on page. Groups from a provider's sign-in or the directory give admin
// or vault grants, looked at at every sign-in and sweep; a domain enforced
// signs in only through its provider, admins too; the directory is read
// hourly for who has left, with a service account, never a sign-in.

const when = (s: number) => (s ? new Date(s * 1000).toLocaleString() : '')

export default function SSODirectory({ providers, licensed }: { providers: SSOProvider[]; licensed: boolean }) {
  const [maps, setMaps] = useState<GroupMap[]>([])
  const [enforced, setEnforced] = useState<EnforcedDomain[]>([])
  const [dir, setDir] = useState<LDAPSettings | null>(null)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [reason, setReason] = useState('')
  const [grp, setGrp] = useState({ source: '', group: '', grant: 'admin', kind: '' })
  const [dom, setDom] = useState({ domain: '', provider: '' })
  const [ld, setLd] = useState({ url: '', startTls: false, bindDn: '', password: '', base: '', userFilter: '', disabledFilter: '', groupBase: '', domains: '' })
  const [sweep, setSweep] = useState<SweepResult | null>(null)
  const confirm = useConfirm()

  const load = useCallback(async () => {
    try {
      const [g, e, l] = await Promise.all([getGroupMaps(), getEnforced(), getLDAP()])
      setMaps(g.groups); setEnforced(e.enforced); setDir(l.ldap)
    } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    if (!reason.trim()) { setErr('Say why first (Why, below).'); return false }
    setBusy(true); setErr(''); setMsg('')
    try { await fn(); setMsg(ok); setReason(''); await load(); return true } catch (x) { setErr((x as Error).message); return false } finally { setBusy(false) }
  }
  const sources = [...providers.map(p => p.name), ...(dir ? ['ldap'] : [])]
  const grantText = (m: GroupMap) => m.grant === 'admin' ? 'admin' : `${m.grant === 'vault-use' ? 'vault use' : 'vault detokenise'} on ${m.vaultKind}`

  const addGroup = async (e: FormEvent) => {
    e.preventDefault()
    const grant = grp.grant === 'admin' ? 'admin' : `${grp.grant}:${grp.kind.trim()}`
    if (await act(() => addGroupMap(grp.source || sources[0], grp.group.trim(), grant, reason.trim()), `Members of ${grp.group.trim()} get ${grant} at their next sign-in.`)) {
      setGrp(g => ({ ...g, group: '', kind: '' }))
    }
  }
  const enforce = async (e: FormEvent) => {
    e.preventDefault()
    const d = dom.domain.trim().toLowerCase()
    const p = dom.provider || providers[0]?.name || ''
    if (!await confirm({ title: `Enforce ${d}?`, message: `Every account in ${d}, admins too, will sign in only through ${p}. If it is down, the way back in is fox sso enforce off ${d} on the machine.`, confirmText: 'Enforce', danger: true })) return
    if (await act(() => enforceDomain(d, p, reason.trim()), `${d} signs in only through ${p}.`)) setDom({ domain: '', provider: '' })
  }
  const saveDir = async (e: FormEvent) => {
    e.preventDefault()
    if (await act(() => setLDAP({ ...ld, domains: ld.domains.split(/[\s,]+/).filter(Boolean), reason: reason.trim() }), 'The directory is set; it is swept hourly.')) {
      setLd(l => ({ ...l, password: '' }))
    }
  }
  const check = async () => {
    setBusy(true); setErr(''); setMsg('')
    try { setSweep(await sweepNow()); await load() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }

  return (
    <div data-testid="sso-directory">
      {err && <div className="err" data-testid="ssod-err" style={{ marginTop: 12 }}>{err}</div>}
      {msg && <p className="ok" data-testid="ssod-msg">{msg}</p>}
      <div className="section-label">Groups, domains and the directory</div>
      {/* Asked once, for every change in the three panels below. */}
      <div className="panel reason-panel">
        <label className="field">Why these change<input aria-label="Why it changes" placeholder="e.g. the platform team moves to Okta" value={reason} onChange={e => setReason(e.target.value)} /></label>
        <p className="muted">Recorded in the security log with each change to the groups, enforced domains or directory below.</p>
      </div>

      <div className="panel" style={{ marginTop: 12 }} data-testid="sso-groups">
        <h2 style={{ marginTop: 0 }}>Groups</h2>
        <p className="muted" style={{ marginTop: 0 }}>A group from a provider&rsquo;s sign-in (its <code>groups</code> claim) or from the directory gives a grant, at each sign-in and sweep, and takes it back when the person leaves the group. A grant given by hand is never taken back.</p>
        {maps.length === 0 ? <p className="muted">None.</p> : (
          <ul className="item-list">
            {maps.map(m => (
              <li key={m.id} data-testid={`group-${m.id}`}>
                <span className="il-main"><b className="il-name">{m.group}</b> <span className="muted">({m.source === 'ldap' ? 'the directory' : m.source})</span> gives <span className={'badge' + (m.grant === 'admin' ? ' warn' : ' primary')}>{grantText(m)}</span></span>{' '}
                <button className="ghost" disabled={busy} onClick={async () => {
                  if (await confirm({ title: `Stop ${m.group} giving ${grantText(m)}?`, message: 'What it gave is taken back at each member’s next sign-in or sweep.', confirmText: 'Remove', danger: true })) {
                    await act(() => removeGroupMap(m.id, reason.trim()), `${m.group} no longer gives ${grantText(m)}.`)
                  }
                }}>Remove…</button>
              </li>
            ))}
          </ul>
        )}
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={addGroup}>
          <label className="field">From<select aria-label="Group source" value={grp.source || sources[0] || ''} onChange={e => setGrp(g => ({ ...g, source: e.target.value }))}>
            {sources.length === 0 && <option value="">no provider yet</option>}
            {sources.map(s => <option key={s} value={s}>{s === 'ldap' ? 'the directory' : s}</option>)}
          </select></label>
          <label className="field">Group<input aria-label="Group name" value={grp.group} onChange={e => setGrp(g => ({ ...g, group: e.target.value }))} /></label>
          <label className="field">Gives<select aria-label="Group grant" value={grp.grant} onChange={e => setGrp(g => ({ ...g, grant: e.target.value }))}>
            <option value="admin">admin</option><option value="vault-use">vault use</option><option value="vault-detokenise">vault detokenise</option>
          </select></label>
          {grp.grant !== 'admin' && <label className="field">Kind<input aria-label="Vault kind" placeholder="aadhaar" value={grp.kind} onChange={e => setGrp(g => ({ ...g, kind: e.target.value }))} /></label>}
          <button className="primary" disabled={busy || !licensed || sources.length === 0 || !grp.group.trim()}>Add</button>
        </form>
      </div>

      <div className="panel" style={{ marginTop: 12 }} data-testid="sso-enforced">
        <h2 style={{ marginTop: 0 }}>Enforced domains</h2>
        <p className="muted" style={{ marginTop: 0 }}>Every account in an enforced domain signs in only through its provider: no password, admins too. On the machine, <code>fox sso enforce off &lt;domain&gt;</code> is the way back in.</p>
        {enforced.length === 0 ? <p className="muted">None.</p> : (
          <ul className="item-list">
            {enforced.map(e => (
              <li key={e.domain} data-testid={`enforced-${e.domain}`}>
                <span className="il-main"><b>{e.domain}</b> through {e.provider} <span className="muted">since {when(e.at)}, by {e.by}</span></span>{' '}
                <button className="ghost" disabled={busy} onClick={() => act(() => unenforceDomain(e.domain, reason.trim()), `${e.domain} may sign in with a password again.`)}>Stop enforcing</button>
              </li>
            ))}
          </ul>
        )}
        <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={enforce}>
          <label className="field">Domain<input aria-label="Domain to enforce" placeholder="example.com" value={dom.domain} onChange={e => setDom(d => ({ ...d, domain: e.target.value }))} /></label>
          <label className="field">Through<select aria-label="Enforced through" value={dom.provider || providers[0]?.name || ''} onChange={e => setDom(d => ({ ...d, provider: e.target.value }))}>
            {providers.length === 0 && <option value="">no provider yet</option>}
            {providers.map(p => <option key={p.name} value={p.name}>{p.label}</option>)}
          </select></label>
          <button className="primary" disabled={busy || !licensed || providers.length === 0 || !dom.domain.trim()}>Enforce…</button>
        </form>
      </div>

      <div className="panel" style={{ marginTop: 12 }} data-testid="sso-ldap">
        <h2 style={{ marginTop: 0 }}>Directory (LDAP or Active Directory)</h2>
        <p className="muted" style={{ marginTop: 0 }}>Read hourly with a service account for who has left and which groups people are in; never a sign-in. Someone it says is disabled or gone loses their sessions, API keys and group grants. Where there is none, an SSO account&rsquo;s keys stop after 30 days without a sign-in through its provider.</p>
        {dir && (
          <div data-testid="sso-ldap-now" className="sso-now">
            <span className={'badge' + (dir.lastSweep ? ' ok' : ' warn')}>{dir.lastSweep ? 'connected' : 'not swept yet'}</span>
            <dl>
              <dt>Directory</dt><dd><code>{dir.url}</code></dd>
              <dt>Reads as</dt><dd><code>{dir.bindDn}</code></dd>
              <dt>For</dt><dd>{dir.domains.join(', ')}</dd>
              <dt>Last sweep</dt><dd>{dir.lastSweep ? `${when(dir.lastSweep)}: ${dir.lastResult}.` : 'Not swept yet.'}</dd>
            </dl>
          </div>
        )}
        <form onSubmit={saveDir}>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>Address<input aria-label="Directory address" placeholder={dir?.url ?? 'ldaps://dc.example.com:636'} value={ld.url} onChange={e => setLd(l => ({ ...l, url: e.target.value }))} required /></label>
            <label className="row" style={{ gap: 6, alignItems: 'center' }}><input type="checkbox" aria-label="StartTLS" checked={ld.startTls} onChange={e => setLd(l => ({ ...l, startTls: e.target.checked }))} />StartTLS</label>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>Service account<input aria-label="Service account DN" placeholder={dir?.bindDn ?? 'CN=fox,OU=Service,DC=example,DC=com'} value={ld.bindDn} onChange={e => setLd(l => ({ ...l, bindDn: e.target.value }))} required /></label>
            <label className="field">Its password<input aria-label="Service account password" type="password" autoComplete="off" placeholder={dir ? 'kept unless a new one is given' : ''} value={ld.password} onChange={e => setLd(l => ({ ...l, password: e.target.value }))} required={!dir} /></label>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>Base<input aria-label="Directory base" placeholder={dir?.base ?? 'DC=example,DC=com'} value={ld.base} onChange={e => setLd(l => ({ ...l, base: e.target.value }))} required /></label>
            <label className="field">Email domains<input aria-label="Directory domains" placeholder="example.com" value={ld.domains} onChange={e => setLd(l => ({ ...l, domains: e.target.value }))} required /></label>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <label className="field">User filter<input aria-label="User filter" placeholder="(mail={email})" value={ld.userFilter} onChange={e => setLd(l => ({ ...l, userFilter: e.target.value }))} /></label>
            <label className="field" style={{ flex: 1, minWidth: 240 }}>Disabled filter<input aria-label="Disabled filter" placeholder="(userAccountControl:1.2.840.113556.1.4.803:=2)" value={ld.disabledFilter} onChange={e => setLd(l => ({ ...l, disabledFilter: e.target.value }))} /></label>
            <label className="field">Group base<input aria-label="Group base" placeholder="the base" value={ld.groupBase} onChange={e => setLd(l => ({ ...l, groupBase: e.target.value }))} /></label>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <button className="primary" disabled={busy || !licensed}>{dir ? 'Save the directory' : 'Set the directory up'}</button>
            {dir && <button type="button" className="ghost" disabled={busy} onClick={check}>Check now</button>}
            {dir && <button type="button" className="ghost" disabled={busy} onClick={async () => {
              if (await confirm({ title: 'Remove the directory?', message: 'Nothing is swept; what its groups gave is taken back at each account’s next sign-in.', confirmText: 'Remove', danger: true })) {
                await act(() => removeLDAP(reason.trim()), 'The directory is removed.')
              }
            }}>Remove…</button>}
          </div>
        </form>
        {sweep && (
          <div data-testid="sso-sweep" style={{ marginTop: 8 }}>
            <p>Checked {sweep.checked} account(s): {sweep.leavers.length} left, {sweep.changes.length} change(s), {sweep.problems.length} problem(s).</p>
            <ul>{[...sweep.leavers.map(l => `${l} has left: its sessions, keys and group grants are gone`), ...sweep.changes, ...sweep.problems].map(x => <li key={x}>{x}</li>)}</ul>
          </div>
        )}
      </div>
    </div>
  )
}
