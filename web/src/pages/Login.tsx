import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { login, mfaPasskeyBegin, mfaPasskeyFinish, mfaVerify, register, providers, oauthUrl, ssoUrl, type Providers, type SignInAnswer } from '../api'
import { passkeysAvailable, usePasskey } from '../webauthn'
import { useAuth } from '../auth-context'
import { Mark, Wordmark } from '../components/brand'
import { BRAND } from '../brand'

export default function Login() {
  const { user, setUser, enrol, setEnrol } = useAuth()
  const nav = useNavigate()
  // `fox start` opens this page as /login?setup=<token> on a first run, so the
  // token is already here and nobody has to copy it out of a terminal.
  const [params] = useSearchParams()
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [token, setToken] = useState(params.get('setup') ?? '')
  // Read once: the token is taken out of the address bar below, and the wording
  // should not change when it goes.
  const [tokenFromLink] = useState(() => (params.get('setup') ?? '') !== '')
  // A sign-in through the company's provider that came back refused says why.
  const [err, setErr] = useState(() => ssoWords(params.get('sso')))
  const [busy, setBusy] = useState(false)
  const [prov, setProv] = useState<Providers | null>(null)
  // A sign-in whose password (or provider) was right, waiting for its second
  // factor (point 15): the factors the account may give. The provider's
  // sign-in comes back here as ?mfa=1.
  const [factor, setFactor] = useState<string[] | null>(() => (params.get('mfa') === '1' ? ['totp', 'passkey', 'recovery'] : null))
  const [code, setCode] = useState('')

  useEffect(() => { if (user) nav(enrol ? '/security?enrol=1' : '/dashboard') }, [user, enrol, nav])
  // A one-time token does not belong in the address bar or in history; it is in
  // the form now.
  useEffect(() => {
    if (tokenFromLink) window.history.replaceState({}, '', '/login')
  }, [tokenFromLink])
  useEffect(() => {
    providers().then(p => {
      setProv(p)
      // A fresh install has no account yet: the only thing to do is create it.
      if (p.setup) setMode('register')
    }).catch(() => {})
  }, [])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setErr(''); setBusy(true)
    try {
      const r: SignInAnswer = mode === 'login' ? await login(email, password) : await register(email, password, setup ? token : undefined)
      if (!r.user && r.mfa?.methods) { setFactor(r.mfa.methods); return }
      if (r.user) {
        setEnrol(!!r.mfa?.enrol)
        setUser(r.user)
        nav(r.mfa?.enrol ? '/security?enrol=1' : '/dashboard')
      }
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const setup = prov?.setup === true
  const signupOpen = prov?.signup === true

  const verify = async (e: FormEvent) => {
    e.preventDefault()
    setErr(''); setBusy(true)
    try {
      const r = await mfaVerify(code.trim())
      setUser(r.user); nav('/dashboard')
    } catch (x) { setErr((x as Error).message); setCode('') } finally { setBusy(false) }
  }
  const withPasskey = async () => {
    setErr(''); setBusy(true)
    try {
      const r = await mfaPasskeyFinish(await usePasskey(await mfaPasskeyBegin()))
      setUser(r.user); nav('/dashboard')
    } catch (x) { setErr((x as Error).message) } finally { setBusy(false) }
  }
  if (factor) {
    return (
      <div className="authcard fade-up" data-testid="mfa-step">
        <div className="auth-brand"><Mark size={30} /><b><Wordmark /></b></div>
        <h1>Second factor</h1>
        <p className="muted">
          {factor.includes('totp') ? 'Give the six-digit code from your authenticator app' : 'Use your passkey'}
          {factor.includes('recovery') ? ', or one of your recovery codes.' : '.'}
        </p>
        <form onSubmit={verify} className="form">
          <input aria-label="Code" placeholder="123456 or a recovery code" inputMode="text" autoComplete="one-time-code" autoFocus
            value={code} onChange={e => setCode(e.target.value)} required />
          {err && <div className="err">{err}</div>}
          <button className="primary" disabled={busy || !code.trim()}>{busy ? '…' : 'Continue'}</button>
        </form>
        {factor.includes('passkey') && passkeysAvailable() && (
          <button className="ghost" style={{ marginTop: 8, width: '100%' }} disabled={busy} onClick={withPasskey}>Use a passkey</button>
        )}
        <p className="hint">
          Lost your second factor? An admin can reset it, or, on the machine {BRAND.product} runs on:{' '}
          <code>{BRAND.cli} user mfa reset {email.trim() || 'you@example.com'} --reason "…"</code>.
        </p>
        <button className="ghost" style={{ marginTop: 4 }} onClick={() => { setFactor(null); setCode(''); setErr('') }}>Back</button>
      </div>
    )
  }

  return (
    <div className="authcard fade-up">
      <div className="auth-brand"><Mark size={30} /><b><Wordmark /></b></div>
      {setup ? (
        <h1>Create the first account</h1>
      ) : signupOpen ? (
        <div className="authtabs" role="tablist">
          <button className={mode === 'login' ? 'active' : ''} onClick={() => { setMode('login'); setErr('') }}>Log in</button>
          <button className={mode === 'register' ? 'active' : ''} onClick={() => { setMode('register'); setErr('') }}>Sign up</button>
        </div>
      ) : (
        <h1>Log in</h1>
      )}
      <p className="muted">
        {setup
          ? tokenFromLink
            ? 'This install has no account yet. The first one is its admin; its setup token came in with this link, so just choose an email and a password.'
            : 'This install has no account yet. The first one is its admin, so it needs the setup token that fox start printed (fox setup-token shows it again).'
          : mode === 'register'
          ? 'Create a FoxByte account to get a dashboard, SQL console, and API keys.'
          : 'Access your FoxByte dashboard, SQL console, and API keys.'}
      </p>

      {prov && !setup && (prov.github || prov.google || (prov.sso?.length ?? 0) > 0) && (
        <div className="oauth" data-testid="sso-buttons">
          {prov.sso?.map(p => <a key={p.name} className="btn ghost" href={ssoUrl(p.name)}>Sign in with {p.label}</a>)}
          {prov.github && <a className="btn ghost" href={oauthUrl('github')}>Continue with GitHub</a>}
          {prov.google && <a className="btn ghost" href={oauthUrl('google')}>Continue with Google</a>}
          <div className="divider"><span>or</span></div>
        </div>
      )}

      <form onSubmit={submit} className="form">
        <input type="email" placeholder="you@example.com" value={email} onChange={e => setEmail(e.target.value)} required />
        <input type="password" placeholder="password" value={password} onChange={e => setPassword(e.target.value)} required />
        {setup && (
          <input type="text" placeholder="setup token" autoComplete="off" spellCheck={false}
            value={token} onChange={e => setToken(e.target.value)} required />
        )}
        {err && <div className="err">{err}</div>}
        <button className="primary" disabled={busy}>{busy ? '…' : mode === 'login' ? 'Log in' : 'Create account'}</button>
      </form>

      {!signupOpen && !setup && (
        <p className="hint">
          Signups are closed on this instance. An admin can create your account with{' '}
          <code>{BRAND.cli} user create you@example.com</code>.
        </p>
      )}

      {/* The one place someone locked out actually looks. A password cannot be
          recovered — only a hash of it is stored — so the honest answer is how to
          set a new one, and it needs the machine rather than an inbox: there is no
          mail server in a local install, and access to the machine is what owning
          the install means. */}
      {mode === 'login' && !setup && (
        <p className="hint">
          Forgotten your password? It cannot be recovered, but a new one can be set on
          the machine {BRAND.product} runs on:{' '}
          <code>{BRAND.cli} user passwd {email.trim() || 'you@example.com'}</code>.
          That signs the account out everywhere and is recorded in the security log.
        </p>
      )}
    </div>
  )
}

// ssoWords is why a sign-in through the company's provider came back refused.
export function ssoWords(code: string | null): string {
  switch (code) {
    case null: case '': return ''
    case 'no-account': return 'There is no FoxByte account for this email. An admin makes it first (fox user create <email> --sso).'
    case 'domain': return 'This email is not one the provider signs in here. Ask an admin which address to use.'
    case 'unverified': return 'The provider has not verified this email, so it cannot be joined to an account.'
    case 'state': return 'That sign-in had expired, or was started in another browser. Try again.'
    case 'off': return "Single sign-on needs FoxByte's Enterprise licence (its sso feature)."
    case 'unknown': return 'That sign-in provider is not set up here any more.'
    case 'leaver': return 'The company directory says this account has left. Ask an admin if that is wrong.'
    case 'directory': return 'The company directory could not be read to check this account. Try again in a moment.'
    default: return 'The provider’s sign-in could not be checked. Try again, or ask an admin to look at the security log.'
  }
}
