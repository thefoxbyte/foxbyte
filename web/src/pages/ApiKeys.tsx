import { useEffect, useState } from 'react'
import { listKeys, createKey, revokeKey, changePassword, type ApiKey } from '../api'
import { useConfirm } from '../confirm'
import QueryHistoryPanel from '../components/QueryHistoryPanel'

// The gateway listens beside the control plane, so the host the console was
// opened on is the host to connect to.
const dsn = (key: string) =>
  `postgresql://dbadmin:${key}@${window.location.hostname || 'localhost'}:6432/main?sslmode=require`

export default function ApiKeys() {
  const confirm = useConfirm()
  const [keys, setKeys] = useState<ApiKey[]>([])
  const [name, setName] = useState('')
  const [forAgent, setForAgent] = useState(false)
  const [fresh, setFresh] = useState<{ key: string; agent: boolean } | null>(null)
  const [err, setErr] = useState('')

  const refresh = () => listKeys().then(r => setKeys(r.keys || [])).catch(e => setErr((e as Error).message))
  useEffect(() => { refresh() }, [])

  const create = async () => {
    const n = name.trim()
    if (!n) return
    setErr('')
    try {
      const r = await createKey(n, forAgent ? 'agent' : '')
      setFresh({ key: r.key, agent: forAgent })
      setName('')
      setForAgent(false)
      await refresh()
    } catch (e) { setErr((e as Error).message) }
  }
  const revoke = async (k: ApiKey) => {
    const ok = await confirm({
      title: 'Revoke API key',
      message: <>Revoke <b>{k.name}</b> (<code>{k.prefix}…</code>)? Anything using it stops working immediately. This can't be undone.</>,
      confirmText: 'Revoke',
      danger: true,
    })
    if (!ok) return
    setErr('')
    try { await revokeKey(k.id); await refresh() } catch (e) { setErr((e as Error).message) }
  }

  return (
    <div className="fade-up">
      <div className="page-head">
        <div>
          <h1>API keys</h1>
          <p className="sub">
            A key is the password for a connection: send it as a <code>Bearer</code> token to the
            API and agent endpoints, or as the password when you connect through the gateway.
            Giving one to an AI agent? Make it an <b>agent key</b>: it opens your branches through
            the gateway as an agent, so its changes are recorded as an agent's and the agent
            guardrails apply. It cannot sign in here or use the control-plane API.
          </p>
        </div>
      </div>

      <div className="panel key-new">
        <label className="field key-name">Name
          <input placeholder="key name (e.g. ci, laptop)" value={name} onChange={e => setName(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') create() }} />
        </label>
        <label className="key-agent-toggle" title="Recorded as an agent, with the agent guardrails; refused by the console and the control-plane API">
          <input type="checkbox" checked={forAgent} onChange={e => setForAgent(e.target.checked)} /> for an AI agent
          <span className="key-agent-hint">recorded as an agent; cannot sign in here</span>
        </label>
        <button className="primary" onClick={create} disabled={!name.trim()}>Create key</button>
      </div>
      {err && <div className="err">{err}</div>}

      {/* Shown once, and with the connection string already assembled: this is
          the moment someone actually needs it, right after signing in. */}
      {fresh && (
        <div className="panel key-fresh">
          <b>New {fresh.agent ? 'agent key' : 'key'} — copy it now, it won’t be shown again.</b>
          <pre><code>{fresh.key}</code>
            <button className="copy" onClick={() => navigator.clipboard?.writeText(fresh.key)}>copy</button>
          </pre>
          <p className="muted">Connect to the <code>main</code> branch with it{fresh.agent ? ', as an agent' : ''}:</p>
          <pre><code>{dsn(fresh.key)}</code>
            <button className="copy" onClick={() => navigator.clipboard?.writeText(dsn(fresh.key))}>copy</button>
          </pre>
        </div>
      )}

      <h2 className="ar-h">Your keys <span className="ar-count">{keys.length}</span></h2>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Kind</th><th>Prefix</th><th>Created</th><th /></tr></thead>
          <tbody>
            {keys.length === 0
              ? <tr><td colSpan={5} className="muted">No keys yet — name one above and create it.</td></tr>
              : keys.map(k => (
                <tr key={k.id}>
                  <td><b>{k.name}</b></td>
                  <td><span className={'badge key-kind ' + (k.kind === 'agent' ? 'warn' : k.kind === 'realtime' ? 'primary' : '')}>{keyKind(k)}</span></td>
                  <td className="mono muted">{k.prefix}…</td>
                  <td className="muted">{new Date(k.created * 1000).toLocaleString()}</td>
                  <td><div className="actions"><button className="ghost danger" onClick={() => revoke(k)}>Revoke</button></div></td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>

      <PasswordPanel />
      <QueryHistoryPanel />
    </div>
  )
}

// What a key can do, in a word: an agent key and a realtime key say so; a key
// scoped to one branch names it.
export function keyKind(k: ApiKey): string {
  if (k.kind === 'agent') return 'agent'
  if (k.kind === 'realtime') return `realtime · ${k.scope ?? ''}`
  if (k.scope) return `branch · ${k.scope}`
  return 'account'
}

// Changing the password signs out every other session of the account: whoever
// else was signed in with the old one is out.
function PasswordPanel() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr(''); setMsg(''); setBusy(true)
    try {
      await changePassword(current, next)
      setCurrent(''); setNext('')
      setMsg('Password changed. Every other session of this account was signed out.')
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="panel" style={{ marginTop: 24 }}>
      <h2 style={{ marginTop: 0 }}>Your password</h2>
      <form onSubmit={submit} className="key-pw">
        <label className="field">Current password
          <input type="password" placeholder="current password" autoComplete="current-password"
            value={current} onChange={e => setCurrent(e.target.value)} />
        </label>
        <label className="field">New password
          <input type="password" placeholder="new password (8+ characters)" autoComplete="new-password"
            value={next} onChange={e => setNext(e.target.value)} required minLength={8} />
        </label>
        <button className="primary" disabled={busy || next.length < 8}>{busy ? '…' : 'Change password'}</button>
      </form>
      <p className="hint key-pw-hint">Changing it signs out every other session of this account.</p>
      {err && <div className="err">{err}</div>}
      {msg && <p className="muted">{msg}</p>}
    </div>
  )
}
