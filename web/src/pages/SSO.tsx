// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { getAccount, getSSOProviders, removeSSOProvider, setSSOProvider, type SSOProvider } from '../api'
import { useConfirm } from '../confirm'
import { useFeatures, why } from '../features'
import SSODirectory from './SSODirectory'

// Single sign-on (point 14.1): the company's own OpenID Connect providers,
// each limited to its email domains. Only accounts an admin made sign in
// through one; an account with the same email is joined when the provider
// has verified it. Admins; Enterprise.

type Form = { name: string; label: string; issuer: string; clientId: string; secret: string; domains: string; trustMfa: boolean }
const empty: Form = { name: '', label: '', issuer: '', clientId: '', secret: '', domains: '', trustMfa: true }

export default function SSO() {
  const { can, edition } = useFeatures()
  const licensed = can('sso')
  const [admin, setAdmin] = useState<boolean | null>(null)
  const [list, setList] = useState<SSOProvider[]>([])
  const [base, setBase] = useState('')
  const [form, setForm] = useState<Form>(empty)
  const [editing, setEditing] = useState<string | null>(null)
  const [reason, setReason] = useState('')
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const confirm = useConfirm()

  const load = useCallback(async () => {
    try {
      const r = await getSSOProviders()
      setList(r.providers); setBase(r.redirectBase)
    } catch (x) { setErr((x as Error).message) }
  }, [])
  useEffect(() => {
    getAccount().then(a => { setAdmin(!!a.admin); if (a.admin) load() }).catch(() => setAdmin(false))
  }, [load])

  const field = (k: keyof Form) => (e: { target: { value: string } }) => setForm(f => ({ ...f, [k]: e.target.value }))
  const edit = (p: SSOProvider) => {
    setEditing(p.name); setMsg(''); setErr('')
    setForm({ name: p.name, label: p.label, issuer: p.issuer, clientId: p.clientId, secret: '', domains: p.domains.join(', '), trustMfa: p.trustMfa })
  }
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(''); setMsg('')
    try {
      const name = form.name.trim()
      const r = await setSSOProvider(name, {
        label: form.label, issuer: form.issuer, clientId: form.clientId, secret: form.secret,
        domains: form.domains.split(/[\s,]+/).filter(Boolean), trustMfa: form.trustMfa, reason: reason.trim(),
      })
      await load()
      setForm(empty); setEditing(null); setReason('')
      setMsg(`${r.provider.label} is ${editing ? 'changed' : 'added'}. Register ${r.provider.redirect} with the provider.`)
    } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const remove = async (p: SSOProvider) => {
    if (!reason.trim()) { setErr('Say why it goes first (Why, above).'); return }
    if (!await confirm({ title: `Remove ${p.label}?`, message: 'Its accounts stay and sign in another way; their joins to it go.', confirmText: 'Remove', danger: true })) return
    setBusy(true); setErr(''); setMsg('')
    try { await removeSSOProvider(p.name, reason.trim()); setReason(''); await load(); setMsg(`${p.label} is removed.`) }
    catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }

  return (
    <div className="fade-up">
      <h1>Single sign-on</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        Sign in through the company&rsquo;s own provider (Okta, Microsoft Entra ID, Keycloak, ADFS, Google Workspace), by OpenID Connect.
        Only accounts an admin made sign in through it, and only with an email in its domains; passwords keep working as the fallback.
      </p>
      {!licensed && edition !== null && <p className="muted" data-testid="sso-locked">{why(edition, 'Single sign-on')}</p>}
      {admin === false && <p className="muted" data-testid="sso-not-admin">Sign-in providers are an admin&rsquo;s to set.</p>}
      {err && <div className="err" data-testid="sso-err">{err}</div>}
      {msg && <p className="ok" data-testid="sso-msg">{msg}</p>}

      {admin && (
        <>
          <div className="section-label">Sign-in providers</div>
          <div className="panel" data-testid="sso-list">
            <h2 style={{ marginTop: 0 }}>Providers</h2>
            {list.length === 0 ? <p className="muted">None yet.</p> : (
              <div className="table-wrap">
                <table className="sso-providers">
                  <thead><tr><th>Provider</th><th>Issuer</th><th>Domains</th><th>Its second factor</th><th>Redirect address</th><th></th></tr></thead>
                  <tbody>
                    {list.map(p => (
                      <tr key={p.name} data-testid={`sso-${p.name}`}>
                        <td className="sso-name"><b>{p.label}</b> <span className="muted">{p.name}</span></td>
                        <td><code>{p.issuer}</code></td>
                        <td>{p.domains.join(', ')}</td>
                        <td><span className={'badge' + (p.trustMfa ? ' ok' : '')}>{p.trustMfa ? 'trusted when used' : 'not trusted'}</span></td>
                        <td><code>{p.redirect}</code></td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <button className="ghost" disabled={busy || !licensed} onClick={() => edit(p)}>Edit</button>{' '}
                          <button className="ghost" disabled={busy} onClick={() => remove(p)}>Remove…</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <form className="panel" style={{ marginTop: 12 }} onSubmit={save} data-testid="sso-form">
            <h2 style={{ marginTop: 0 }}>{editing ? `Change ${editing}` : 'Add a provider'}</h2>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <label className="field">Name<input aria-label="Provider name" placeholder="corp" value={form.name} disabled={!!editing} onChange={field('name')} required /></label>
              <label className="field">Label<input aria-label="Provider label" placeholder="Corp staff" value={form.label} onChange={field('label')} /></label>
            </div>
            <label className="field">Issuer<input aria-label="Issuer" placeholder="https://idp.example.com/realms/staff" value={form.issuer} onChange={field('issuer')} required /></label>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <label className="field">Client id<input aria-label="Client id" value={form.clientId} onChange={field('clientId')} required /></label>
              <label className="field">Client secret<input aria-label="Client secret" type="password" autoComplete="off"
                placeholder={editing ? 'kept unless a new one is given' : ''} value={form.secret} onChange={field('secret')} required={!editing} /></label>
            </div>
            <label className="field">Email domains<input aria-label="Email domains" placeholder="example.com, example.in" value={form.domains} onChange={field('domains')} required /></label>
            <label className="row" style={{ gap: 6, alignItems: 'center' }}>
              <input type="checkbox" aria-label="Trust the provider's second factor" checked={form.trustMfa} onChange={e => setForm(f => ({ ...f, trustMfa: e.target.checked }))} />
              Trust the provider&rsquo;s second factor when its sign-in says one was used (FoxByte&rsquo;s own is still asked for a step-up)
            </label>
            {base && <p className="muted">Register <code>{base}{form.name.trim() || '<name>'}/callback</code> with the provider as the redirect address.</p>}
            <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <label className="field" style={{ flex: 1, minWidth: 200 }}>Why<input aria-label="Why the providers change" value={reason} onChange={e => setReason(e.target.value)} /></label>
              <button className="primary" disabled={busy || !licensed || !reason.trim()}>{editing ? 'Save' : 'Add'}</button>
              {editing && <button type="button" className="ghost" onClick={() => { setEditing(null); setForm(empty) }}>Cancel</button>}
            </div>
          </form>
          <SSODirectory providers={list} licensed={licensed} />
        </>
      )}
    </div>
  )
}
