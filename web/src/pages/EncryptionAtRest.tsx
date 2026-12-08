// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react'
import { getEncryption, type EncryptionStatus } from '../api'

// Encryption at rest (B3), on the Hardening page: whether this install's data
// is encrypted with the customer's own key, by which provider and key, each
// dataset, and what is wrong. Read-only: setting it up, migrating and
// rotating are CLI steps, since they involve the machine's own files and the
// provider's credentials.

const when = (t?: string) => (t ? new Date(t).toLocaleString() : 'never')

export default function EncryptionAtRest() {
  const [st, setSt] = useState<EncryptionStatus | null>(null)
  const [err, setErr] = useState('')
  useEffect(() => {
    let live = true
    getEncryption().then(s => { if (live) setSt(s) }).catch(e => { if (live) setErr((e as Error).message) })
    return () => { live = false }
  }, [])

  const problems = st?.problems ?? []
  const plain = st?.plainCopies ?? []
  const badge = !st ? '' : !st.on ? (st.plainStandby ? 'plain copy of an encrypted primary' : 'off')
    : problems.length ? 'problem' : plain.length ? 'plain copies kept' : 'on'
  return (
    <section className="panel" style={{ marginTop: 18 }} data-testid="encryption-at-rest" aria-label="Encryption at rest">
      <h2 style={{ marginTop: 0 }}>
        Encryption at rest {badge && <span className={'badge' + (badge === 'on' ? ' primary' : '')} data-testid="encryption-state">{badge}</span>}
      </h2>
      {err && <div className="err">{err}</div>}
      {st && !st.on && (
        <>
          {(st.notes ?? []).map(n => <p key={n} className="muted" style={{ margin: '4px 0' }}>{n}</p>)}
        </>
      )}
      {st && st.on && (
        <>
          <table aria-label="Encryption at rest: key" style={{ marginBottom: 10 }}>
            <tbody>
              <tr><th>Provider</th><td>{st.describe || st.provider}</td></tr>
              <tr><th>Key</th><td><code>{st.keyId}</code></td></tr>
              <tr><th>Set up</th><td>{when(st.createdAt)}</td></tr>
              <tr><th>Rotated</th><td>{when(st.rotatedAt)}</td></tr>
              {st.migratedAt && <tr><th>Migrated</th><td>{when(st.migratedAt)}</td></tr>}
              <tr><th>Last unlock</th><td>{st.lastUnlock ? when(st.lastUnlock) : 'not in the security log'}</td></tr>
              <tr><th>Recovery copy</th><td data-testid="encryption-recovery">{
                !st.recoveryExportedAt ? <span className="muted">none (optional: <code>fox encryption recovery export</code>)</span>
                  : st.recoveryCurrent ? <>exported {when(st.recoveryExportedAt)}, of this key</>
                    : <span style={{ color: 'var(--amber)' }}>exported {when(st.recoveryExportedAt)}, of an earlier key: opens nothing now</span>
              }</td></tr>
              <tr><th>Boot file</th><td><code>{st.bootFile}</code></td></tr>
            </tbody>
          </table>
          <div className="table-wrap">
            <table aria-label="Encryption at rest: datasets">
              <thead><tr><th>Dataset</th><th>Encryption</th><th>Encryption root</th><th>Key</th><th>Mounted</th></tr></thead>
              <tbody>
                {(st.datasets ?? []).map(d => (
                  <tr key={d.name} data-testid={`dataset-${d.name}`} className={d.inScope ? '' : 'muted'}>
                    <td><code>{d.name}</code>{!d.inScope && <span className="muted" style={{ fontSize: 12 }}> (not one of FoxByte&rsquo;s encryption roots)</span>}</td>
                    <td>{d.encryption}</td><td>{d.encryptionRoot}</td><td>{d.keyStatus}</td><td>{d.mounted ? 'yes' : 'no'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {problems.length > 0 && (
            <div className="err" style={{ marginTop: 10 }} data-testid="encryption-problems">
              <ul style={{ margin: 0 }}>{problems.map(p => <li key={p}>{p}</li>)}</ul>
            </div>
          )}
          {(st.notes ?? []).map(n => <p key={n} className="muted" style={{ fontSize: 13 }}>{n}</p>)}
        </>
      )}
      {st && (
        <p className="muted" style={{ fontSize: 13, marginBottom: 0 }}>
          {st.limit}{st.zfsLimit && <> {st.zfsLimit}</>} Setting it up, moving an install with data and rotating the key are
          done on the machine: <code>fox encryption setup</code>, <code>migrate</code>, <code>rotate</code>, <code>recovery</code> and <code>status</code>.
        </p>
      )}
    </section>
  )
}
