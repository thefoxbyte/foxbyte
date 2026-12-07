// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  deleteVaultOrphans, getVault, getVaultBackups, getVaultGrants, getVaultKinds, getVaultLog, getVaultMine, getVaultOrphans, getVaultRestore,
  grantVault, revokeVaultGrant, vaultDelete, vaultDetokenise, vaultFind, vaultRotate, vaultTokenise, vaultUpdate, verifyVaultRestore,
  type VaultBackups, type VaultGrant, type VaultKind, type VaultLogEntry, type VaultMine, type VaultOrphan, type VaultRestoreCheck, type VaultRestoreState, type VaultState,
} from '../api'
import { useConfirm } from '../confirm'
import { useFeatures, why } from '../features'

// The vault (point 13): where it stands, its kinds and keys, its grants and
// access log for admins (13.1, 13.2); putting a value in or finding its key
// for admins and holders of a use grant; reading a value back for holders of a
// detokenise grant, with a purpose, shown masked until revealed; rotating a
// kind's keys, and deleting or updating values, for admins (13.4). Enterprise.

const WARN = 'color-mix(in srgb, var(--red) 78%, var(--text))'

// How a value read back is shown before it is revealed: Aadhaar by its last
// four digits, text by its length, anything else not at all.
export function masked(kind: string, v: string): string {
  if (kind === 'aadhaar') return v.length >= 4 ? `XXXX XXXX ${v.slice(-4)}` : '****'
  if (kind === 'text') return `(${[...v].length} characters)`
  return '••••'
}

type GrantInput = { email: string; kind: string; permission: 'use' | 'detokenise'; per_hour?: number; expires?: string }

export default function Vault() {
  const { can, edition } = useFeatures()
  const [mine, setMine] = useState<VaultMine | null>(null)
  const [st, setSt] = useState<VaultState | null>(null)
  const [kinds, setKinds] = useState<VaultKind[]>([])
  const [grants, setGrants] = useState<VaultGrant[]>([])
  const [log, setLog] = useState<VaultLogEntry[]>([])
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)
  const [rotating, setRotating] = useState('')
  const confirm = useConfirm()

  const load = useCallback(async () => {
    setBusy(true); setErr('')
    try {
      const m = await getVaultMine()
      setMine(m)
      setKinds(m.kinds ?? [])
      if (m.admin) {
        const s = await getVault()
        setSt(s)
        if (s.set_up) {
          setKinds(await getVaultKinds())
          setGrants(await getVaultGrants())
          try { setLog((await getVaultLog(50)).entries ?? []) } catch { setLog([]) }
        }
      }
    } catch (e) { setErr((e as Error).message) }
    finally { setBusy(false) }
  }, [])
  // Asked only once the engine has said what it serves: before that, can()
  // answers yes to everything.
  const known = edition !== null
  const allowed = known && can('vault')
  useEffect(() => { if (allowed) load() }, [load, allowed])

  if (!known) return <div className="fade-up"><h1>Vault</h1></div>
  if (!allowed) {
    return (
      <div className="fade-up">
        <h1>Vault</h1>
        <p className="muted" data-testid="vault-locked">{why(edition, 'The vault')}</p>
      </div>
    )
  }

  const admin = !!mine?.admin
  const myGrants = mine?.grants ?? []
  const useKinds = admin ? kinds.map(k => k.name) : myGrants.filter(g => g.permission === 'use').map(g => g.kind)
  const readKinds = myGrants.filter(g => g.permission === 'detokenise').map(g => g.kind)
  const s = st?.status

  const give = async (g: GrantInput) => {
    setErr(''); setMsg('')
    try {
      const made = await grantVault(g)
      setMsg(`Grant ${made.id}: ${made.email} may ${made.permission === 'detokenise' ? 'read back' : 'put in and find'} ${made.kind} values, up to ${made.per_hour} an hour.`)
      load()
      return true
    } catch (e) { setErr((e as Error).message); return false }
  }
  const revoke = async (g: VaultGrant) => {
    const yes = await confirm({
      title: `Revoke grant ${g.id}?`,
      message: `${g.email} may no longer ${g.permission === 'detokenise' ? 'read back' : 'put in or find'} ${g.kind} values. The grant stays in the record and the access review.`,
      confirmText: 'Revoke',
      danger: true,
    })
    if (!yes) return
    setErr(''); setMsg('')
    try { await revokeVaultGrant(g.id); setMsg(`Grant ${g.id} revoked.`); load() } catch (e) { setErr((e as Error).message) }
  }

  const rotate = async (kind: string, key: 'data' | 'index') => {
    const yes = await confirm({
      title: `Rotate the ${kind} ${key} key?`,
      message: key === 'data'
        ? `A new data key is made in the HSM, every ${kind} record is encrypted again under it while the vault keeps answering, and the old key is destroyed in the HSM. Values deleted or updated before now, still in the vault database's backups, can then never be read again.`
        : `A new index key is made in the HSM, every ${kind} record is indexed again under it while the vault keeps answering (values are found under the old key or the new one meanwhile), and the old key is destroyed in the HSM. Reference keys do not change.`,
      confirmText: 'Rotate',
      danger: true,
    })
    if (!yes) return
    setErr(''); setMsg(''); setRotating(`${kind}-${key}`)
    try {
      const r = await vaultRotate(kind, key)
      setMsg(`Rotated the ${kind} ${key} key: ${r.results?.[0] ?? 'done'}.`)
      load()
    } catch (e) { setErr((e as Error).message) }
    finally { setRotating('') }
  }

  return (
    <div className="fade-up vault">
      <h1>Vault</h1>
      <p className="lead" style={{ marginTop: -2 }}>
        The one place this install keeps its most sensitive values, Aadhaar first. Each value is encrypted inside an HSM;
        applications keep a reference key in its place. Reading a value back is its own permission, granted by an admin.
      </p>
      <div className="row" style={{ gap: 10 }}>
        <button className="ghost" onClick={load} disabled={busy}>{busy ? 'Reading…' : 'Refresh'}</button>
        {admin && st?.set_up && <Link className="btn ghost" to="/vault/evidence" data-testid="vault-evidence-link">Evidence for audits</Link>}
      </div>
      {err && <div className="err" style={{ marginTop: 12 }} data-testid="vault-err">{err}</div>}
      {msg && <p className="ok" style={{ marginTop: 12 }} data-testid="vault-msg">{msg}</p>}

      {mine && !mine.set_up && (
        <div className="panel" style={{ marginTop: 14 }} data-testid="vault-state">
          <p style={{ margin: 0 }}><b>Not set up</b> on this install.</p>
          <p className="muted" style={{ margin: '8px 0 0', fontSize: 13 }}>
            The operator sets it up on the machine: <code>fox vault setup</code>, with FoxByte&rsquo;s own software token for trials,
            or with your HSM.
          </p>
        </div>
      )}

      {mine?.set_up && !admin && (
        <div className="panel" style={{ marginTop: 14 }} data-testid="vault-mine">
          {myGrants.length === 0
            ? <p style={{ margin: 0 }}>You hold no vault grant. An admin gives them.</p>
            : (
              <>
                <p style={{ margin: 0 }}><b>Your vault grants</b></p>
                <ul style={{ margin: '6px 0 0' }}>
                  {myGrants.map(g => (
                    <li key={g.id}>
                      {g.permission === 'detokenise' ? 'Read back' : 'Put in and find'} {g.kind} values, {g.used_last_hour} of {g.per_hour} this hour
                      {g.expires && <>, until {new Date(g.expires).toLocaleDateString()}</>}
                    </li>
                  ))}
                </ul>
              </>
            )}
        </div>
      )}

      {admin && st?.set_up && (
        <div className="panel" style={{ marginTop: 14 }} data-testid="vault-state">
          <p style={{ margin: 0 }}>
            <b>Set up</b> {st.config && new Date(st.config.set_up_at).toLocaleDateString()}
            {' · '}database {st.database_running ? 'running' : <span style={{ color: WARN }}>stopped</span>}
            {' · '}service {st.service_running ? 'running' : <span style={{ color: WARN }}>stopped</span>}
          </p>
          {s && (
            <p style={{ margin: '8px 0 0' }} data-testid="vault-token">
              Token <code>{s.token.label}</code>: {s.token.maker} {s.token.model}, serial {s.token.serial}
              {s.token.software && (
                <span className="badge" style={{ marginLeft: 8, color: WARN }}>Software token: not UIDAI-compliant (trials and testing only)</span>
              )}
            </p>
          )}
          {st.status_error && <p style={{ margin: '8px 0 0', color: WARN }}>The service did not answer: {st.status_error}</p>}
          {s && (
            <p style={{ margin: '8px 0 0' }} data-testid="vault-log">
              Access log: {s.log.entries} entries;{' '}
              {s.log.broken_at === 0 ? 'the chain holds.' : <b style={{ color: WARN }}>the chain breaks at entry {s.log.broken_at}.</b>}{' '}
              {st.anchor.holds ? <>Against the security log: {st.anchor.note}.</> : <b style={{ color: WARN }}>Against the security log: {st.anchor.note}.</b>}
            </p>
          )}
        </div>
      )}

      {admin && s && (
        <>
          <h2 style={{ marginTop: 18 }}>Kinds</h2>
          <div className="table-wrap">
            <table aria-label="Vault kinds">
              <thead><tr><th>Kind</th><th>Reference keys</th><th>Records</th><th>Accepts</th><th>Rules</th></tr></thead>
              <tbody>
                {s.kinds.map(k => {
                  const d = kinds.find(x => x.name === k.name)
                  return (
                    <tr key={k.name} data-testid={`vault-kind-${k.name}`}>
                      <td><b>{k.name}</b></td>
                      <td><code>{k.prefix}…</code>{d?.legacy && <div className="muted" style={{ fontSize: 12 }}>legacy: {d.legacy}</div>}</td>
                      <td>{k.records}</td>
                      <td style={{ fontSize: 13 }}>{d?.check ?? ''}</td>
                      <td style={{ fontSize: 13 }}>
                        {k.rules || 'none mapped'}
                        <div style={{ color: k.compliant.startsWith('no:') ? WARN : undefined }}>{k.compliant}</div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          <h2 style={{ marginTop: 18 }}>Keys</h2>
          <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>As the token reports them back. FoxByte never holds a key.</p>
          <div className="table-wrap">
            <table aria-label="Vault keys">
              <thead><tr><th>Key</th><th>Role</th><th>Made</th><th>Records</th><th>Uses</th><th>Protected</th></tr></thead>
              <tbody>
                {s.kinds.flatMap(k => k.keys.map(key => (
                  <tr key={key.label} data-testid={`vault-key-${key.label}`}>
                    <td><code>{key.label}</code></td>
                    <td>{key.role}{key.current ? ' (current)' : ''}</td>
                    <td style={{ fontSize: 13 }}>{key.created ? new Date(key.created).toLocaleDateString() : ''}</td>
                    <td>{key.records}</td>
                    <td>{key.uses}</td>
                    <td>
                      {key.destroyed ? <>destroyed{key.destroyed_at && <> {new Date(key.destroyed_at).toLocaleDateString()}</>}</>
                        : key.sensitive && !key.extractable && key.never_extractable && key.local ? 'made in the token, never extractable'
                          : <b style={{ color: WARN }}>not protected: it can leave the token</b>}
                    </td>
                  </tr>
                )))}
              </tbody>
            </table>
          </div>
          <div className="row" style={{ gap: 8, marginTop: 10, flexWrap: 'wrap' }} data-testid="vault-rotate">
            {s.kinds.flatMap(k => (['data', 'index'] as const).map(key => (
              <button key={`${k.name}-${key}`} className="ghost" disabled={rotating !== ''} onClick={() => rotate(k.name, key)}>
                {rotating === `${k.name}-${key}` ? `Rotating the ${k.name} ${key} key…` : `Rotate the ${k.name} ${key} key`}
              </button>
            )))}
          </div>

          <Grants kinds={kinds} grants={grants} onGrant={give} onRevoke={revoke} />
        </>
      )}

      {mine?.set_up && useKinds.length > 0 && <PutIn kinds={kinds.filter(k => useKinds.includes(k.name))} onDone={load} onErr={setErr} />}
      {mine?.set_up && readKinds.length > 0 && <ReadBack kinds={readKinds} onDone={load} onErr={setErr} />}
      {admin && st?.set_up && kinds.length > 0 && <Change kinds={kinds.map(k => k.name)} onDone={load} onErr={setErr} />}

      {admin && st?.set_up && <Backups />}

      {admin && st?.set_up && (
        <>
          <h2 style={{ marginTop: 18 }}>Access log</h2>
          <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>The newest 50 calls: who, what, which reference keys and why. Never a value.</p>
          <div className="table-wrap">
            <table aria-label="Vault access log">
              <thead><tr><th className="num">#</th><th>When</th><th>Who</th><th>Call</th><th>Kind</th><th className="num">N</th><th>Purpose</th><th>Result</th></tr></thead>
              <tbody>
                {log.map(e => (
                  <tr key={e.seq}>
                    <td className="num">{e.seq}</td>
                    <td style={{ fontSize: 13 }}>{new Date(e.at).toLocaleString()}</td>
                    <td>{e.actor}</td>
                    <td>{e.action}</td>
                    <td>{e.kind}</td>
                    <td className="num">{e.n}</td>
                    <td style={{ fontSize: 13 }}>{e.purpose}</td>
                    <td style={{ fontSize: 13 }}>{e.result}</td>
                  </tr>
                ))}
                {log.length === 0 && <tr><td colSpan={8} className="muted">No calls yet.</td></tr>}
              </tbody>
            </table>
          </div>
          <Orphans onChange={load} />
        </>
      )}
    </div>
  )
}

// ago says how long ago a time was, coarsely: "40s", "12m", "3h", "2d".
export function ago(at: string | undefined, now = Date.now()): string {
  if (!at) return ''
  const s = Math.max(0, Math.round((now - new Date(at).getTime()) / 1000))
  if (s < 90) return `${s}s`
  if (s < 90 * 60) return `${Math.round(s / 60)}m`
  if (s < 36 * 3600) return `${Math.round(s / 3600)}h`
  return `${Math.round(s / 86400)}d`
}

// What each rehearsal step failing means (the CLI's words, vaultrestore.go).
const STEP_WORDS: Record<string, string> = {
  probe: 'storing the probe value', archived: 'archiving its WAL', copied: 'copying the archive to the bucket',
  pulled: 'reading the archive back', restored: 'restoring it', opened: 'opening it with the keys', matched: 'reading the probe back',
}

// A rehearsal starts containers of its own, and a browser on the same
// machine as the engine (Chromium, on Linux) drops whatever request it has in
// flight when they change the host's network: Verify now's own, often. The
// rehearsal goes on all the same and records how it went, so that record is
// read back until it is a newer one than the page had before the click.
export const rehearsalPoll = { pause: 3000, tries: 120 } // up to 6 minutes

export async function awaitRehearsal(before: string | undefined, read = getVaultRestore): Promise<VaultRestoreCheck | undefined> {
  for (let i = 0; i < rehearsalPoll.tries; i++) {
    await new Promise(res => setTimeout(res, rehearsalPoll.pause))
    try {
      const s = await read()
      if (s.last && s.last.at !== before) return s.last
    } catch { /* dropped too, or not answered yet: read again */ }
  }
  return undefined
}

// Backups and standby (review B1): the vault database backed up off the
// machine, its restore rehearsed with the keys, its standby, and the keys'
// own copy. Taking a backup, the standby and failovers stay the operator's,
// at the command line; a rehearsal can be asked for here.
function Backups() {
  const [b, setB] = useState<VaultBackups | null>(null)
  const [r, setR] = useState<VaultRestoreState | null>(null)
  const [err, setErr] = useState('')
  const [note, setNote] = useState('')
  const [verifying, setVerifying] = useState(false)
  const load = useCallback(async () => {
    try {
      const [bb, rr] = await Promise.all([getVaultBackups(), getVaultRestore()])
      setB(bb); setR(rr)
    } catch (e) { setErr((e as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])
  const verify = async () => {
    setErr(''); setNote(''); setVerifying(true)
    try {
      const before = (r ?? await getVaultRestore().catch(() => null))?.last?.at
      let c: VaultRestoreCheck | undefined
      try {
        c = await verifyVaultRestore()
      } catch (e) {
        if (!(e instanceof TypeError)) throw e // the engine's answer, not a dropped request
        c = await awaitRehearsal(before)
        if (!c) throw new Error('The connection dropped while the restore was rehearsed, and no result came within 6 minutes: Refresh reads it once it is recorded.')
      }
      setNote(c.ok
        ? `The vault restores: base backup ${c.base_backup} restored from the bucket, opened with ${c.keys}, the probe read back (${c.seconds}s).`
        : `The rehearsal failed at ${STEP_WORDS[c.step] ?? c.step}: ${c.error ?? ''}`)
      await load()
    } catch (e) { setErr((e as Error).message) }
    finally { setVerifying(false) }
  }
  const st = b?.status
  const sb = b?.standby
  const tok = b?.token
  const last = r?.last
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Backups and standby</h2>
      <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>
        A backup of the vault is ciphertext: it restores only with the keys it was made under, so the restore is rehearsed with them.
      </p>
      {err && <div className="err" data-testid="vault-backups-err">{err}</div>}
      {note && <p data-testid="vault-verify-note" style={{ color: last && !last.ok ? WARN : undefined }}>{note}</p>}
      {st && (
        <div className="panel" data-testid="vault-backups">
          <p style={{ margin: 0 }}>
            <b>Backed up: {st.backed_up ? 'yes' : <span style={{ color: WARN }}>no</span>}</b>
            {' · '}to <code>{st.root}</code>{st.own_target ? ' (the vault\'s own target)' : ' (main\'s target)'}{st.encrypted ? ', encrypted' : ''}
          </p>
          <p style={{ margin: '6px 0 0', fontSize: 13 }}>
            {st.newest ? <>Newest base backup <code>{st.newest.name}</code>, {ago(st.newest.finished)} ago</> : 'No base backup yet'}
            {st.last_mirror && <> · WAL copied to the bucket {ago(st.last_mirror)} ago</>}
            {' · '}{(b?.backups ?? []).length} in the bucket
          </p>
          {(st.problems ?? []).length > 0 && (
            <ul style={{ margin: '6px 0 0', color: WARN, fontSize: 13 }}>{(st.problems ?? []).map(p => <li key={p}>{p}</li>)}</ul>
          )}
          {b?.backups_error && <p style={{ margin: '6px 0 0', color: WARN, fontSize: 13 }}>The bucket could not be listed: {b.backups_error}</p>}
        </div>
      )}
      {r && (
        <div className="panel" style={{ marginTop: 10 }} data-testid="vault-restore">
          <p style={{ margin: 0 }}>
            <b>Restore: {r.proven ? 'proven' : <span style={{ color: WARN }}>not proven</span>}</b>
            {last && (last.ok
              ? <> · base backup <code>{last.base_backup}</code> restored {ago(last.at)} ago, opened with {last.keys}, in {last.seconds}s</>
              : <> · the last rehearsal, {ago(last.at)} ago, <span style={{ color: WARN }}>failed at {STEP_WORDS[last.step] ?? last.step}</span>{last.error && <>: {last.error}</>}</>)}
          </p>
          {r.advice && <p className="muted" style={{ margin: '6px 0 0', fontSize: 13 }}>{r.advice}</p>}
          <div className="row" style={{ marginTop: 8 }}>
            <button className="ghost" onClick={verify} disabled={verifying} data-testid="vault-verify">
              {verifying ? 'Rehearsing the restore…' : 'Verify now'}
            </button>
            {verifying && <span className="muted" style={{ fontSize: 13 }}>Restoring a copy from the bucket: seconds to minutes.</span>}
          </div>
        </div>
      )}
      {sb && (
        <div className="panel" style={{ marginTop: 10 }} data-testid="vault-standby">
          {!sb.configured
            ? <p style={{ margin: 0 }}><b>Standby: <span style={{ color: WARN }}>none</span></b> · <code>fox vault standby enable</code>, or <code>fox ha enable</code> with main&rsquo;s</p>
            : sb.mode === 'shipping'
              ? <p style={{ margin: 0 }}><b>This machine&rsquo;s vault is a standby</b>, replaying the primary&rsquo;s archive from <code>{sb.addr}</code>
                {sb.segments_behind !== undefined && sb.segments_behind >= 0 && <>, {sb.segments_behind} segment(s) behind</>}</p>
              : <p style={{ margin: 0 }}>
                <b>Standby at {sb.addr}: {sb.healthy ? 'streaming' : <span style={{ color: WARN }}>{sb.running ? 'not streaming' : 'not running'}</span>}</b>
                {sb.lag_bytes >= 0 && <> · {sb.lag_bytes} bytes behind</>}
              </p>}
          {sb.configured && !sb.healthy && sb.problem && <p style={{ margin: '6px 0 0', color: WARN, fontSize: 13 }}>{sb.problem}</p>}
          {sb.last_failover && (
            <p className="muted" style={{ margin: '6px 0 0', fontSize: 13 }}>
              Last failover {new Date(sb.last_failover.at).toLocaleString()}, from {sb.last_failover.from} to {sb.last_failover.to}
            </p>
          )}
        </div>
      )}
      {tok?.software && (
        <div className="panel" style={{ marginTop: 10 }} data-testid="vault-token-export">
          <p style={{ margin: 0 }}>
            <b>The keys&rsquo; copy: {tok.exported && tok.current
              ? <>exported {tok.exported_at && new Date(tok.exported_at).toLocaleDateString()}, as the token is now</>
              : <span style={{ color: WARN }}>{tok.exported ? 'out of date' : 'none'}</span>}</b>
          </p>
          {tok.advice && <p className="muted" style={{ margin: '6px 0 0', fontSize: 13 }}>{tok.advice}</p>}
        </div>
      )}
    </>
  )
}

// Orphans (13.3): keys migrations made on branches now gone. The vault
// deletes one only if that branch's migrations made it and nobody else was
// handed it; the rest are kept, and counted.
function Orphans({ onChange }: { onChange: () => void }) {
  const [orphans, setOrphans] = useState<VaultOrphan[] | null>(null)
  const [note, setNote] = useState('')
  const [err, setErr] = useState('')
  const confirm = useConfirm()
  const load = useCallback(async () => {
    try { setOrphans(await getVaultOrphans()) } catch (e) { setOrphans([]); setErr((e as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])
  const pending = (orphans ?? []).reduce((n, o) => n + o.keys.pending, 0)
  const del = async (run?: number) => {
    const ok = await confirm({
      title: 'Delete orphaned keys',
      message: <>Delete from the vault the keys {run ? <>run {run}</> : 'these migrations'} made on branches now gone? A key is deleted only if
        nobody else was handed it or read it back; the rest are kept. A key deleted can never be read back.</>,
      confirmText: 'Delete',
      danger: true,
    })
    if (!ok) return
    setErr(''); setNote('')
    try {
      const r = await deleteVaultOrphans(run)
      setNote(`${r.deleted} key(s) deleted; ${r.kept} kept, because someone else was handed them.`)
      await load(); onChange()
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Orphaned keys</h2>
      <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>
        Keys a migration made on a branch that has since been deleted or made again: no table holds them, unless someone else was handed them too.
      </p>
      {err && <div className="err">{err}</div>}
      {note && <p data-testid="orphans-note">{note}</p>}
      <div className="table-wrap">
        <table aria-label="Orphaned keys">
          <thead><tr><th className="num">Run</th><th>Branch</th><th>Ran</th><th>By</th><th>Why</th><th className="num">Made</th><th className="num">To delete</th><th className="num">Deleted</th><th className="num">Kept</th><th /></tr></thead>
          <tbody>
            {(orphans ?? []).map(o => (
              <tr key={o.run}>
                <td className="num">{o.run}</td>
                <td><code>{o.branch}</code></td>
                <td style={{ fontSize: 13 }}>{new Date(o.ran).toLocaleString()}</td>
                <td>{o.actor}</td>
                <td style={{ fontSize: 13 }}>{o.why}</td>
                <td className="num">{o.keys.made}</td>
                <td className="num">{o.keys.pending}</td>
                <td className="num">{o.keys.deleted}</td>
                <td className="num">{o.keys.kept}</td>
                <td>{o.keys.pending > 0 && <button className="ghost" aria-label={`Delete run ${o.run}'s orphaned keys`} onClick={() => del(o.run)}>Delete…</button>}</td>
              </tr>
            ))}
            {orphans && orphans.length === 0 && <tr><td colSpan={10} className="muted">None: every branch a migration ran on is still there.</td></tr>}
          </tbody>
        </table>
      </div>
      {pending > 1 && (orphans ?? []).filter(o => o.keys.pending > 0).length > 1 && (
        <p><button className="ghost" onClick={() => del()}>Delete all {pending} orphaned keys…</button></p>
      )}
    </>
  )
}

function Grants({ kinds, grants, onGrant, onRevoke }: {
  kinds: VaultKind[]; grants: VaultGrant[]
  onGrant: (g: GrantInput) => Promise<boolean>
  onRevoke: (g: VaultGrant) => void
}) {
  const [email, setEmail] = useState('')
  const [kind, setKind] = useState(kinds[0]?.name ?? 'aadhaar')
  const [permission, setPermission] = useState<'use' | 'detokenise'>('use')
  const [perHour, setPerHour] = useState('')
  const [expires, setExpires] = useState('')
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Grants</h2>
      <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>
        Admins put values in and find keys without a grant. Reading values back needs a grant, admins included: grant it to yourself when you need it.
        A masked account is never given it.
      </p>
      <div className="table-wrap">
        <table aria-label="Vault grants">
          <thead><tr><th className="num">#</th><th>Account</th><th>Kind</th><th>May</th><th>This hour</th><th>Expires</th><th>Last used</th><th>Given by</th><th /></tr></thead>
          <tbody>
            {grants.map(g => (
              <tr key={g.id} data-testid={`grant-${g.email}-${g.kind}-${g.permission}`}>
                <td className="num">{g.id}</td>
                <td>{g.email}</td>
                <td>{g.kind}</td>
                <td>{g.permission === 'detokenise' ? 'read back' : 'put in, find'}</td>
                <td>{g.used_last_hour} of {g.per_hour}</td>
                <td>{g.expires ? new Date(g.expires).toLocaleDateString() : 'never'}</td>
                <td>{g.last_used ? new Date(g.last_used).toLocaleString() : 'never'}</td>
                <td>{g.granted_by}</td>
                <td><button className="ghost" onClick={() => onRevoke(g)}>Revoke…</button></td>
              </tr>
            ))}
            {grants.length === 0 && <tr><td colSpan={9} className="muted">No grants.</td></tr>}
          </tbody>
        </table>
      </div>
      <form className="row" aria-label="Give a vault grant" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end', marginTop: 10 }}
        onSubmit={async e => {
          e.preventDefault()
          if (!email.trim()) return
          const ok = await onGrant({
            email: email.trim(), kind, permission,
            ...(perHour ? { per_hour: Number(perHour) } : {}), ...(expires.trim() ? { expires: expires.trim() } : {}),
          })
          if (ok) { setEmail(''); setPerHour(''); setExpires('') }
        }}>
        <label className="field">Account<input aria-label="Account" value={email} onChange={e => setEmail(e.target.value)} placeholder="name@example.com" /></label>
        <label className="field">Kind
          <select aria-label="Grant kind" value={kind} onChange={e => setKind(e.target.value)}>
            {kinds.map(k => <option key={k.name} value={k.name}>{k.name}</option>)}
          </select>
        </label>
        <label className="field">May
          <select aria-label="Permission" value={permission} onChange={e => setPermission(e.target.value as 'use' | 'detokenise')}>
            <option value="use">put in, find</option>
            <option value="detokenise">read back</option>
          </select>
        </label>
        <label className="field">An hour<input aria-label="Limit an hour" inputMode="numeric" value={perHour} onChange={e => setPerHour(e.target.value)} placeholder={permission === 'detokenise' ? '100' : '100000'} style={{ width: 90 }} /></label>
        <label className="field">Expires<input aria-label="Expires" value={expires} onChange={e => setExpires(e.target.value)} placeholder="30d or 2026-12-31" style={{ width: 150 }} /></label>
        <button className="primary" type="submit" disabled={!email.trim()}>Give the grant</button>
      </form>
    </>
  )
}

function PutIn({ kinds, onDone, onErr }: { kinds: VaultKind[]; onDone: () => void; onErr: (s: string) => void }) {
  const [kind, setKind] = useState(kinds[0]?.name ?? 'aadhaar')
  const [value, setValue] = useState('')
  const [legacy, setLegacy] = useState(false)
  const [busy, setBusy] = useState(false)
  const [answer, setAnswer] = useState<{ ref?: string; note: string } | null>(null)
  const act = async (what: 'tokenise' | 'find') => {
    const v = value.trim()
    if (!v) return
    setBusy(true); onErr(''); setAnswer(null)
    try {
      const r = what === 'tokenise' ? await vaultTokenise(kind, [v], legacy ? 'legacy' : undefined) : await vaultFind(kind, [v])
      const res = r.results?.[0] ?? ''
      const ref = r.refs?.[0] || undefined
      let note = ''
      if (res === 'refused') note = `Refused: not a ${kind} value, so nothing was made.`
      else if (res === 'not found') note = 'Not in the vault.'
      else if (what === 'tokenise') note = r.new?.[0] ? 'Put in the vault: this is its reference key.' : 'Already in the vault: this is the reference key it has.'
      else note = 'In the vault: this is its reference key.'
      setAnswer({ ref, note })
      // The value is not kept on the page once it has been sent.
      setValue('')
      onDone()
    } catch (e) { onErr((e as Error).message) }
    finally { setBusy(false) }
  }
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Put a value in, or find its reference key</h2>
      <div className="panel" data-testid="vault-tool">
        <div className="row" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end' }}>
          <label className="field">Kind
            <select aria-label="Kind" value={kind} onChange={e => { setKind(e.target.value); setLegacy(false) }}>
              {kinds.map(k => <option key={k.name} value={k.name}>{k.name}</option>)}
            </select>
          </label>
          <label className="field" style={{ flex: 1, minWidth: 220 }}>Value
            <input aria-label="Value" type="password" autoComplete="off" value={value} onChange={e => setValue(e.target.value)} />
          </label>
          {kinds.find(x => x.name === kind)?.legacy && (
            <label className="row" style={{ gap: 6, fontSize: 13 }}>
              <input type="checkbox" checked={legacy} onChange={e => setLegacy(e.target.checked)} /> Legacy format
            </label>
          )}
          <button className="primary" onClick={() => act('tokenise')} disabled={busy || !value.trim()}>Put in the vault</button>
          <button className="ghost" onClick={() => act('find')} disabled={busy || !value.trim()}>Find</button>
        </div>
        {answer && (
          <p style={{ margin: '10px 0 0' }} data-testid="vault-answer">
            {answer.note} {answer.ref && <code data-testid="vault-ref">{answer.ref}</code>}
          </p>
        )}
        <p className="muted" style={{ margin: '10px 0 0', fontSize: 13 }}>
          The value is sent once and not kept on this page; the vault&rsquo;s log and the security log record the call, never the value.
        </p>
      </div>
    </>
  )
}

// Change (13.4): an admin deletes a value, or replaces it under the same
// reference key, saying why. The new value is sent once and not kept.
function Change({ kinds, onDone, onErr }: { kinds: string[]; onDone: () => void; onErr: (s: string) => void }) {
  const [kind, setKind] = useState(kinds[0] ?? 'aadhaar')
  const [ref, setRef] = useState('')
  const [purpose, setPurpose] = useState('')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  const confirm = useConfirm()
  const ready = ref.trim() !== '' && purpose.trim() !== ''
  const del = async () => {
    const yes = await confirm({
      title: `Delete ${ref.trim()}?`,
      message: `The ${kind} value under this reference key is deleted, and the key answers "not found" to everyone, wherever it is kept. Its ciphertext stays in the vault database's backups until the ${kind} data key is next rotated.`,
      confirmText: 'Delete',
      danger: true,
    })
    if (!yes) return
    setBusy(true); onErr(''); setNote('')
    try {
      const r = await vaultDelete(kind, [ref.trim()], purpose.trim())
      setNote(r.results?.[0] === 'done' ? `Deleted ${ref.trim()}.` : `Not deleted: ${r.results?.[0] ?? 'no answer'}.`)
      onDone()
    } catch (e) { onErr((e as Error).message) }
    finally { setBusy(false) }
  }
  const update = async () => {
    const v = value.trim()
    if (!v) return
    setBusy(true); onErr(''); setNote('')
    try {
      const r = await vaultUpdate(kind, [ref.trim()], [v], purpose.trim())
      const res = r.results?.[0] ?? ''
      if (res === 'done') setNote(`Updated: ${ref.trim()} now holds the new value.`)
      else if (res === 'unchanged') setNote(`Unchanged: ${ref.trim()} holds that value already.`)
      else if (res === 'another key holds it') setNote(`Not updated: another reference key, ${r.refs?.[0] ?? ''}, holds that value.`)
      else if (res === 'refused') setNote(`Not updated: not a ${kind} value.`)
      else setNote(`Not updated: ${res || 'no answer'}.`)
      setValue('')
      onDone()
    } catch (e) { onErr((e as Error).message) }
    finally { setBusy(false) }
  }
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Delete or update a value</h2>
      <div className="panel" data-testid="vault-change">
        <div className="row" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end' }}>
          <label className="field">Kind
            <select aria-label="Kind of the value to change" value={kind} onChange={e => setKind(e.target.value)}>
              {kinds.map(k => <option key={k} value={k}>{k}</option>)}
            </select>
          </label>
          <label className="field" style={{ minWidth: 240 }}>Reference key
            <input aria-label="Reference key to change" value={ref} onChange={e => setRef(e.target.value)} />
          </label>
          <label className="field" style={{ flex: 1, minWidth: 200 }}>Purpose
            <input aria-label="Purpose of the change" value={purpose} onChange={e => setPurpose(e.target.value)} placeholder="why, kept in the logs" />
          </label>
        </div>
        <div className="row" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end', marginTop: 10 }}>
          <label className="field" style={{ flex: 1, minWidth: 220 }}>New value
            <input aria-label="New value" type="password" autoComplete="off" value={value} onChange={e => setValue(e.target.value)} />
          </label>
          <button className="primary" onClick={update} disabled={busy || !ready || !value.trim()}>Update</button>
          <button className="ghost" style={{ color: WARN }} onClick={del} disabled={busy || !ready}>Delete…</button>
        </div>
        {note && <p style={{ margin: '10px 0 0' }} data-testid="vault-change-note">{note}</p>}
        <p className="muted" style={{ margin: '10px 0 0', fontSize: 13 }}>
          Admins only. The reference key stays the same on an update. The vault&rsquo;s log and the security log keep the call and its purpose, never a value.
        </p>
      </div>
    </>
  )
}

function ReadBack({ kinds, onDone, onErr }: { kinds: string[]; onDone: () => void; onErr: (s: string) => void }) {
  const [kind, setKind] = useState(kinds[0])
  const [ref, setRef] = useState('')
  const [purpose, setPurpose] = useState('')
  const [busy, setBusy] = useState(false)
  const [got, setGot] = useState<{ kind: string; value?: string; note: string } | null>(null)
  const [shown, setShown] = useState(false)
  const read = async () => {
    if (!ref.trim() || !purpose.trim()) return
    setBusy(true); onErr(''); setGot(null); setShown(false)
    try {
      const r = await vaultDetokenise(kind, [ref.trim()], purpose.trim())
      const res = r.results?.[0] ?? ''
      if (res === 'done') setGot({ kind, value: r.values?.[0] ?? '', note: 'Read back.' })
      else if (res === 'not found') setGot({ kind, note: 'No such reference key in the vault.' })
      else setGot({ kind, note: `The record ${res}: it was changed, or moved to another record. The read is in the log.` })
      onDone()
    } catch (e) { onErr((e as Error).message) }
    finally { setBusy(false) }
  }
  return (
    <>
      <h2 style={{ marginTop: 18 }}>Read a value back</h2>
      <div className="panel" data-testid="vault-read">
        <div className="row" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end' }}>
          <label className="field">Kind
            <select aria-label="Read kind" value={kind} onChange={e => { setKind(e.target.value); setGot(null) }}>
              {kinds.map(k => <option key={k} value={k}>{k}</option>)}
            </select>
          </label>
          <label className="field" style={{ minWidth: 260 }}>Reference key
            <input aria-label="Reference key" autoComplete="off" value={ref} onChange={e => setRef(e.target.value)} />
          </label>
          <label className="field" style={{ flex: 1, minWidth: 220 }}>Purpose
            <input aria-label="Purpose" value={purpose} onChange={e => setPurpose(e.target.value)} placeholder="Why it is read: kept in the vault's log" />
          </label>
          <button className="primary" onClick={read} disabled={busy || !ref.trim() || !purpose.trim()}>Read back</button>
        </div>
        {got && (
          <p style={{ margin: '10px 0 0' }} data-testid="vault-read-answer">
            {got.note}{' '}
            {got.value !== undefined && (
              <>
                <code data-testid="vault-value">{shown ? got.value : masked(got.kind, got.value)}</code>{' '}
                <button className="ghost" onClick={() => setShown(v => !v)}>{shown ? 'Hide' : 'Reveal'}</button>
              </>
            )}
          </p>
        )}
        <p className="muted" style={{ margin: '10px 0 0', fontSize: 13 }}>
          Each read states its purpose, counts against your grant&rsquo;s limit an hour, and is in the vault&rsquo;s log and the security log, never with the value.
        </p>
      </div>
    </>
  )
}
