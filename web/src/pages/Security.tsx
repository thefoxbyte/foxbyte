// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { QRCodeSVG } from 'qrcode.react'
import {
  beginTOTP, confirmTOTP, getAccount, getMFA, getMFAPolicy, listUsers, newRecoveryCodes, passkeyBegin, passkeyFinish,
  removePasskey, removeTOTP, resetUserMFA, setMFAPolicy,
  type AccountWithMFA, type MFAPolicy, type MFAStatus,
} from '../api'
import { useAuth } from '../auth-context'
import { useConfirm } from '../confirm'
import { createPasskey, passkeysAvailable } from '../webauthn'

// Your second factor (point 15): an authenticator app, passkeys, and ten
// recovery codes; for admins, who must have one, and each account's, with a
// reset. In every edition.

const policyWords: Record<MFAPolicy, string> = {
  none: 'Nobody is required (anyone may set one up)',
  admins: 'Admins (the default)',
  grants: 'Admins, and accounts that may read values back from the vault',
  everyone: 'Every console account',
}
const day = (s?: string) => (s ? new Date(s).toLocaleDateString() : '')

export default function Security() {
  const { setEnrol } = useAuth()
  const [params] = useSearchParams()
  const [st, setSt] = useState<MFAStatus | null>(null)
  const [admin, setAdmin] = useState(false)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [enrolling, setEnrolling] = useState<{ secret: string; uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [keyName, setKeyName] = useState('')
  const [busy, setBusy] = useState(false)
  const confirm = useConfirm()

  const load = useCallback(async () => {
    try {
      const s = await getMFA()
      setSt(s)
      setEnrol(s.required && !s.totp && s.passkeys.length === 0)
      getAccount().then(a => setAdmin(!!a.admin)).catch(() => setAdmin(false))
    } catch (x) { setErr((x as Error).message) }
  }, [setEnrol])
  useEffect(() => { load() }, [load])

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true); setErr(''); setMsg('')
    try { await fn(); setMsg(ok); await load() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const confirmApp = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr('')
    try {
      const r = await confirmTOTP(code.trim())
      setCodes(r.recovery); setEnrolling(null); setCode('')
      setMsg('The authenticator app is set up.')
      await load()
    } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  const addPasskey = async () => {
    setBusy(true); setErr(''); setMsg('')
    try {
      const r = await passkeyFinish(keyName.trim() || 'Passkey', await createPasskey(await passkeyBegin()))
      if (r.recovery) setCodes(r.recovery)
      setKeyName(''); setMsg(`Passkey “${r.passkey.name}” added.`)
      await load()
    } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }

  const none = st && !st.totp && st.passkeys.length === 0
  return (
    <div className="fade-up">
      <h1>Security</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        A second factor at sign-in: a code from an authenticator app, or a passkey, with recovery codes for when neither is at hand. API and agent keys are credentials of their own and are not asked for one.
      </p>
      {(params.get('enrol') === '1' || (st?.required && none)) && none && (
        <div className="pii-warning" role="status" data-testid="mfa-enrol">
          This account must set up a second factor before anything else: the install&rsquo;s policy requires one ({policyWords[(st?.policy ?? 'admins') as MFAPolicy]}).
        </div>
      )}
      {err && <div className="err" data-testid="mfa-err">{err}</div>}
      {msg && <p className="ok" data-testid="mfa-msg">{msg}</p>}

      {codes && (
        <div className="panel" style={{ marginTop: 12 }} data-testid="mfa-recovery-codes">
          <h3 style={{ marginTop: 0 }}>Your recovery codes</h3>
          <p className="muted" style={{ marginTop: 0 }}>Each works once, in place of a code. Keep them somewhere safe: they are not shown again.</p>
          <pre style={{ columns: 2, fontSize: 15 }}>{codes.join('\n')}</pre>
          <button className="ghost" onClick={() => setCodes(null)}>I have kept them</button>
        </div>
      )}

      {st && (
        <>
          <div className="sec-factors">
          <div className={'panel sec-card' + (enrolling ? ' wide' : '')} data-testid="mfa-app">
            <h2 className="sec-h">Authenticator app <span className={'badge ' + (st.totp ? 'ok' : '')}>{st.totp ? 'on' : 'off'}</span></h2>
            {st.totp ? (
              <p>Set up since {day(st.since)}.</p>
            ) : (
              <p className="muted">Not set up. Any TOTP app works: Google Authenticator, Microsoft Authenticator, 1Password, Authy, and others.</p>
            )}
            {!enrolling && (
              <div className="row" style={{ gap: 8 }}>
                <button className={st.totp ? 'ghost' : 'primary'} disabled={busy} onClick={() => act(async () => setEnrolling(await beginTOTP()), '')}>
                  {st.totp ? 'Replace it…' : 'Set up an authenticator app'}
                </button>
                {st.totp && <button className="ghost" disabled={busy} onClick={async () => {
                  if (!await confirm({ title: 'Remove the authenticator app?', message: 'Signing in will no longer ask for its codes.', confirmText: 'Remove', danger: true })) return
                  act(removeTOTP, 'The authenticator app is removed.')
                }}>Remove…</button>}
              </div>
            )}
            {enrolling && (
              <form onSubmit={confirmApp} data-testid="mfa-enrolling">
                <p>Scan this code with your authenticator app:</p>
                {/* Drawn here in the browser from the otpauth address: the
                    secret is never sent to a QR service. Black on white with a
                    quiet zone, so phone cameras read it in either theme.
                    qrcode.react's notices ship at /licenses/. */}
                <div style={{ display: 'inline-block', background: '#fff', padding: 8, borderRadius: 8, lineHeight: 0 }}>
                  <QRCodeSVG value={enrolling.uri} size={192} level="M" marginSize={2} bgColor="#ffffff" fgColor="#000000"
                    title="QR code for your authenticator app" data-testid="mfa-qr" />
                </div>
                <p>Or add this key by hand (the app&rsquo;s &ldquo;enter a setup key&rdquo; option), or open the link on the device it is on:</p>
                <p><code data-testid="mfa-secret" style={{ fontSize: 16, letterSpacing: 1 }}>{enrolling.secret.match(/.{1,4}/g)?.join(' ')}</code></p>
                <p><a href={enrolling.uri} data-testid="mfa-uri">{enrolling.uri.split('?')[0]}</a></p>
                <label className="field">Then the six-digit code it shows
                  <input aria-label="Code from the app" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={e => setCode(e.target.value)} />
                </label>
                <div className="row" style={{ gap: 8, marginTop: 8 }}>
                  <button className="primary" disabled={busy || code.trim().length !== 6}>Confirm</button>
                  <button type="button" className="ghost" onClick={() => { setEnrolling(null); setCode('') }}>Cancel</button>
                </div>
              </form>
            )}
          </div>

          <div className="panel sec-card" data-testid="mfa-passkeys">
            <h2 className="sec-h">Passkeys and security keys <span className={'badge ' + (st.passkeys.length ? 'ok' : '')}>{st.passkeys.length}</span></h2>
            {st.passkeys.length === 0 ? <p className="muted">None.</p> : (
              <ul className="sec-list">
                {st.passkeys.map(p => (
                  <li key={p.id} data-testid={`passkey-${p.name}`}>
                    <span><b>{p.name}</b> <span className="muted">added {day(p.created)}{p.lastUsed ? `, last used ${day(p.lastUsed)}` : ''}</span></span>{' '}
                    <button className="ghost" disabled={busy} onClick={async () => {
                      if (!await confirm({ title: `Remove ${p.name}?`, message: 'It will no longer sign this account in.', confirmText: 'Remove', danger: true })) return
                      act(() => removePasskey(p.id), `${p.name} is removed.`)
                    }}>Remove…</button>
                  </li>
                ))}
              </ul>
            )}
            {passkeysAvailable() ? (
              <div className="sec-add">
                <label className="field">Name<input aria-label="Passkey name" placeholder="Laptop" value={keyName} onChange={e => setKeyName(e.target.value)} /></label>
                <button className="ghost" disabled={busy} onClick={addPasskey}>Add a passkey</button>
              </div>
            ) : <p className="muted">This browser cannot make passkeys.</p>}
          </div>

          <div className="panel sec-card" data-testid="mfa-recovery">
            <h2 className="sec-h">Recovery codes <span className={'badge ' + (st.recovery > 2 ? 'ok' : st.recovery > 0 ? 'warn' : '')}>{st.recovery}</span></h2>
            <p>{st.recovery} unused.</p>
            <p className="muted sec-note">Each works once, in place of a code, when neither the app nor a passkey is at hand.</p>
            <button className="ghost" disabled={busy || none === true} onClick={async () => {
              if (!await confirm({ title: 'Make new recovery codes?', message: 'The ones you have stop working.', confirmText: 'Make new ones' })) return
              setBusy(true); setErr('')
              try { setCodes((await newRecoveryCodes()).recovery); await load() } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
            }}>New codes…</button>
          </div>
          </div>

          {admin && <AdminSecurity onError={setErr} onDone={setMsg} />}
        </>
      )}
    </div>
  )
}

function AdminSecurity({ onError, onDone }: { onError: (e: string) => void; onDone: (m: string) => void }) {
  const [policy, setPolicy] = useState<MFAPolicy>('admins')
  const [chosen, setChosen] = useState<MFAPolicy>('admins')
  const [reason, setReason] = useState('')
  const [users, setUsers] = useState<AccountWithMFA[]>([])
  const load = useCallback(async () => {
    try {
      const [p, u] = await Promise.all([getMFAPolicy(), listUsers()])
      setPolicy(p.policy); setChosen(p.policy); setUsers(u.users)
    } catch (x) { onError((x as Error).message) }
  }, [onError])
  useEffect(() => { load() }, [load])
  return (
    <div className="panel" style={{ marginTop: 12 }} data-testid="mfa-admin">
      <h2 style={{ marginTop: 0 }}>For the install</h2>
      <div className="section-label">The policy</div>
      <form className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }} onSubmit={async e => {
        e.preventDefault()
        // Read back before saying so: a choice made after the message is not
        // undone by the reload.
        const saved = chosen
        try { await setMFAPolicy(saved, reason.trim()); await load(); setReason(''); onDone(`The policy is now: ${policyWords[saved]}.`) } catch (x) { onError((x as Error).message) }
      }}>
        <label className="field">Who must have a second factor
          <select aria-label="Second-factor policy" value={chosen} onChange={e => setChosen(e.target.value as MFAPolicy)}>
            {(Object.keys(policyWords) as MFAPolicy[]).map(p => <option key={p} value={p}>{policyWords[p]}</option>)}
          </select>
        </label>
        <label className="field" style={{ flex: 1, minWidth: 200 }}>Why<input aria-label="Why the policy changes" value={reason} onChange={e => setReason(e.target.value)} /></label>
        <button className="primary" disabled={chosen === policy || !reason.trim()}>Save</button>
      </form>
      <div className="section-label" style={{ marginTop: 'var(--s-5)' }}>Each account</div>
      <div className="table-wrap">
        <table aria-label="Accounts' second factors">
          <thead><tr><th>Account</th><th>Authenticator app</th><th className="num">Passkeys</th><th className="num">Recovery codes</th><th>Required</th><th></th></tr></thead>
          <tbody>
            {users.map(u => (
              <tr key={u.id} data-testid={`mfa-user-${u.email}`}>
                <td>{u.email}</td>
                <td><span className={'badge ' + (u.mfa.totp ? 'ok' : '')}>{u.mfa.totp ? 'yes' : 'no'}</span></td>
                <td className="num">{u.mfa.passkeys.length}</td>
                <td className="num">{u.mfa.recovery}</td>
                <td>{u.mfa.required
                  ? (u.mfa.totp || u.mfa.passkeys.length ? 'yes' : <span className="badge danger">yes, none set up</span>)
                  : <span className="muted">no</span>}</td>
                <td><ResetButton u={u} onDone={async m => { onDone(m); await load() }} onError={onError} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function ResetButton({ u, onDone, onError }: { u: AccountWithMFA; onDone: (m: string) => void; onError: (e: string) => void }) {
  const [asking, setAsking] = useState(false)
  const [reason, setReason] = useState('')
  if (!u.mfa.totp && u.mfa.passkeys.length === 0) return null
  if (!asking) return <button className="ghost" onClick={() => setAsking(true)}>Reset…</button>
  return (
    <form className="row" style={{ gap: 6 }} onSubmit={async e => {
      e.preventDefault()
      try { await resetUserMFA(u.id, reason.trim()); setAsking(false); setReason(''); onDone(`${u.email}'s second factors are reset, and its sessions ended.`) } catch (x) { onError((x as Error).message) }
    }}>
      <input aria-label={`Why reset ${u.email}`} placeholder="why" value={reason} onChange={e => setReason(e.target.value)} />
      <button className="primary" disabled={!reason.trim()}>Reset</button>
      <button type="button" className="ghost" onClick={() => setAsking(false)}>Cancel</button>
    </form>
  )
}
