// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual,
    getVault: vi.fn(),
    getVaultKinds: vi.fn(),
    getVaultMine: vi.fn(),
    getVaultGrants: vi.fn(),
    getVaultLog: vi.fn(),
    grantVault: vi.fn(),
    revokeVaultGrant: vi.fn(),
    vaultTokenise: vi.fn(),
    vaultFind: vi.fn(),
    vaultDetokenise: vi.fn(),
    getVaultOrphans: vi.fn(async () => []),
    deleteVaultOrphans: vi.fn(),
    vaultRotate: vi.fn(),
    vaultDelete: vi.fn(),
    vaultUpdate: vi.fn(),
    getStatus: vi.fn(),
    getVaultBackups: vi.fn(),
    getVaultRestore: vi.fn(),
    verifyVaultRestore: vi.fn(),
  }
})

import {
  deleteVaultOrphans, getStatus, getVault, getVaultGrants, getVaultKinds, getVaultLog, getVaultMine, getVaultOrphans, grantVault, revokeVaultGrant,
  vaultDelete, vaultDetokenise, vaultFind, vaultRotate, vaultTokenise, vaultUpdate, type Status, type VaultGrant, type VaultKind, type VaultMine, type VaultState,
  getVaultBackups, getVaultRestore, verifyVaultRestore, type VaultBackups, type VaultRestoreState,
} from '../api'
import { ConfirmProvider } from '../confirm'
import Vault, { ago, awaitRehearsal, masked, rehearsalPoll } from './Vault'

const minsAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString()
const backups = (over: Partial<VaultBackups> = {}): VaultBackups => ({
  status: {
    target: 'local object store', own_target: false, root: 's3://wal-archive/vault/7581234567890123456', encrypted: false,
    newest: { name: 'base_000000010000000000000006', finished: minsAgo(120) }, interval: '24h', retain: 7, last_mirror: minsAgo(1),
    archiver: { failing: false }, database_running: true, backed_up: true, problems: [], mirror_within: '5m',
  },
  backups: [{ name: 'base_000000010000000000000006', finished: minsAgo(120) }],
  standby: { configured: true, mode: 'local', addr: '172.29.213.4', running: true, streaming: true, lag_bytes: 0, healthy: true },
  token: { software: true, exported: true, exported_at: '2026-12-07T08:00:00Z', current: true, fingerprint: 'bc2a47a12f89a62c' },
  ...over,
})
const proven: VaultRestoreState = {
  proven: true,
  last: { at: minsAgo(30), ok: true, step: 'matched', base_backup: 'base_000000010000000000000006', seconds: 4, keys: 'the software token bc2a47a12f89a62c' },
}

const status = (features: string[], edition: 'standard' | 'enterprise' = 'enterprise') =>
  ({ edition, features }) as unknown as Status

const key = (label: string, role: 'data' | 'index', records: number) => ({
  label, role, current: true, destroyed: false, uses: records, records,
  sensitive: true, extractable: false, always_sensitive: true, never_extractable: true, local: true,
})

const setUp: VaultState = {
  set_up: true,
  config: { set_up_at: '2026-11-14T10:00:00Z', subnet: '172.29.213.0/29', db_addr: '172.29.213.2', service_addr: '172.29.213.3', pg_major: '18', token: 'fox-vault' },
  database_running: true,
  service_running: true,
  status: {
    token: { label: 'fox-vault', maker: 'SoftHSM project', model: 'SoftHSM v2', serial: 'abc123', software: true },
    kinds: [
      { name: 'aadhaar', prefix: 'AR', rules: 'UIDAI Circular No. 14 of 2025', hsm_required: true, compliant: 'no: software token (trials and testing only)', records: 3,
        keys: [key('vault-aadhaar-data-1', 'data', 3), key('vault-aadhaar-index-1', 'index', 3)] },
      { name: 'text', prefix: 'TX', rules: '', hsm_required: false, compliant: 'no rules mapped', records: 1,
        keys: [key('vault-text-data-1', 'data', 1), key('vault-text-index-1', 'index', 1)] },
    ],
    log: { entries: 7, broken_at: 0, head: '7:' + 'a'.repeat(64) },
  },
  anchor: { recorded: '7:' + 'a'.repeat(64), holds: true, note: 'entry 7 is as the security log saw it' },
}

const KINDS: VaultKind[] = [
  { name: 'aadhaar', prefix: 'AR', check: '12 digits, the first 2 to 9, passing the Verhoeff check', legacy: '12 digits starting with 1, which no Aadhaar number does', rules: 'UIDAI Circular No. 14 of 2025', hsm_required: true },
  { name: 'text', prefix: 'TX', check: 'any text, up to 4,096 bytes', hsm_required: false },
]

const grant = (id: number, email: string, kind: string, permission: 'use' | 'detokenise', extra: Partial<VaultGrant> = {}): VaultGrant => ({
  id, email, kind, permission, per_hour: permission === 'detokenise' ? 100 : 100000, granted_by: 'admin@example.com',
  granted_at: '2026-11-15T10:00:00Z', used_last_hour: 0, ...extra,
})

const mine = (over: Partial<VaultMine> = {}): VaultMine => ({ set_up: true, admin: true, grants: [], kinds: KINDS, ...over })

function page() {
  render(<MemoryRouter><ConfirmProvider><Vault /></ConfirmProvider></MemoryRouter>)
}

describe('Vault page', () => {
  beforeEach(() => {
    for (const f of [getVault, getVaultMine, getVaultGrants, getVaultLog, grantVault, revokeVaultGrant, vaultTokenise, vaultFind, vaultDetokenise, vaultRotate, vaultDelete, vaultUpdate]) vi.mocked(f).mockReset()
    vi.mocked(getVaultKinds).mockResolvedValue(KINDS)
    vi.mocked(getVaultMine).mockResolvedValue(mine())
    vi.mocked(getVaultGrants).mockResolvedValue([])
    vi.mocked(getVaultLog).mockResolvedValue({ entries: [] })
    vi.mocked(getVaultOrphans).mockReset().mockResolvedValue([])
    vi.mocked(getStatus).mockResolvedValue(status(['vault']))
    vi.mocked(getVaultBackups).mockReset().mockResolvedValue(backups())
    vi.mocked(getVaultRestore).mockReset().mockResolvedValue(proven)
    vi.mocked(verifyVaultRestore).mockReset()
  })
  afterEach(cleanup)

  it('an admin sees the backups, the restore proven, the standby and the keys\' copy', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    page()
    const b = await screen.findByTestId('vault-backups')
    expect(b.textContent).toContain('Backed up: yes')
    expect(b.textContent).toContain('s3://wal-archive/vault/7581234567890123456')
    expect(b.textContent).toContain('base_000000010000000000000006, 2h ago')
    // The fixture says a minute ago when it is built; the page renders a moment
    // later, so a slow runner can round it to 61s.
    expect(b.textContent).toMatch(/WAL copied to the bucket 6\ds ago/)
    expect(screen.getByTestId('vault-restore').textContent).toMatch(/Restore: proven · base backup base_0+10+6 restored 30m ago, opened with the software token bc2a47a12f89a62c, in 4s/)
    expect(screen.getByTestId('vault-standby').textContent).toContain('Standby at 172.29.213.4: streaming · 0 bytes behind')
    expect(screen.getByTestId('vault-token-export').textContent).toContain('as the token is now')
  })

  it('says what is wrong: no backup, a rehearsal failed at a step, no standby, the keys not exported', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    const b = backups()
    vi.mocked(getVaultBackups).mockResolvedValue({
      ...b,
      status: { ...b.status, backed_up: false, newest: undefined, problems: ['no base backup of the vault yet: fox vault backup now'] },
      backups: [],
      standby: { configured: false, running: false, streaming: false, lag_bytes: -1, healthy: false, problem: 'the vault has no standby' },
      token: { software: true, exported: false, current: false, advice: 'fox vault token export FILE' },
    })
    vi.mocked(getVaultRestore).mockResolvedValue({
      proven: false, advice: 'fox vault backup verify',
      last: { at: minsAgo(5), ok: false, step: 'copied', error: 'the bucket did not answer', seconds: 3, keys: 'the software token x' },
    })
    page()
    const bk = await screen.findByTestId('vault-backups')
    expect(bk.textContent).toContain('Backed up: no')
    expect(bk.textContent).toContain('No base backup yet')
    expect(bk.textContent).toContain('no base backup of the vault yet')
    expect(screen.getByTestId('vault-restore').textContent).toContain('Restore: not proven · the last rehearsal, 5m ago, failed at copying the archive to the bucket: the bucket did not answer')
    expect(screen.getByTestId('vault-standby').textContent).toContain('Standby: none')
    expect(screen.getByTestId('vault-token-export').textContent).toContain('none')
    expect(screen.getByTestId('vault-token-export').textContent).toContain('fox vault token export FILE')
  })

  it('Verify now rehearses the restore and says how it went, then reads the state again', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(verifyVaultRestore).mockResolvedValue({ ...proven.last!, at: new Date().toISOString(), seconds: 5 })
    page()
    fireEvent.click(await screen.findByTestId('vault-verify'))
    expect((await screen.findByTestId('vault-verify-note')).textContent).toContain('The vault restores: base backup base_000000010000000000000006 restored from the bucket, opened with the software token bc2a47a12f89a62c, the probe read back (5s).')
    expect(verifyVaultRestore).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(getVaultRestore).toHaveBeenCalledTimes(2))
  })

  it('Verify now\'s request dropped by the browser: the rehearsal\'s own record is read back once it is newer', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    rehearsalPoll.pause = 1
    const newer = { ...proven.last!, at: new Date().toISOString(), seconds: 7 }
    vi.mocked(verifyVaultRestore).mockRejectedValue(new TypeError('Failed to fetch'))
    // The page's first read; then the old record while it runs, a read
    // dropped too, and the new one.
    vi.mocked(getVaultRestore).mockResolvedValueOnce(proven).mockResolvedValueOnce(proven)
      .mockRejectedValueOnce(new TypeError('Failed to fetch')).mockResolvedValue({ proven: true, last: newer })
    page()
    fireEvent.click(await screen.findByTestId('vault-verify'))
    expect((await screen.findByTestId('vault-verify-note')).textContent).toContain('the probe read back (7s).')
    expect(screen.queryByTestId('vault-backups-err')).toBeNull()
    expect(verifyVaultRestore).toHaveBeenCalledTimes(1)
    rehearsalPoll.pause = 3000
  })

  it('awaitRehearsal gives up, saying nothing came, when no newer record does', async () => {
    rehearsalPoll.pause = 1
    rehearsalPoll.tries = 3
    const read = vi.fn().mockResolvedValue(proven)
    expect(await awaitRehearsal(proven.last!.at, read)).toBeUndefined()
    expect(read).toHaveBeenCalledTimes(3)
    expect(await awaitRehearsal(undefined, read)).toEqual(proven.last)
    Object.assign(rehearsalPoll, { pause: 3000, tries: 120 })
  })

  it('a rehearsal already running is said, not hidden', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(verifyVaultRestore).mockRejectedValue(new Error('a rehearsal of the vault\'s restore is running already'))
    page()
    fireEvent.click(await screen.findByTestId('vault-verify'))
    expect((await screen.findByTestId('vault-backups-err')).textContent).toContain('running already')
  })

  it('a machine whose vault is a standby fed from the bucket says so', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(getVaultBackups).mockResolvedValue(backups({
      standby: { configured: true, mode: 'shipping', addr: 's3://dr/vault/7581234567890123456', running: true, streaming: true, lag_bytes: -1, segments_behind: 0, healthy: true },
    }))
    page()
    expect((await screen.findByTestId('vault-standby')).textContent).toContain("This machine’s vault is a standby, replaying the primary’s archive from s3://dr/vault/7581234567890123456, 0 segment(s) behind")
  })

  it('an account that is not an admin sees nothing of the backups', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false }))
    page()
    await screen.findByTestId('vault-mine')
    expect(screen.queryByTestId('vault-backups')).toBeNull()
    expect(getVaultBackups).not.toHaveBeenCalled()
  })

  it('is locked without the feature, and never asks the engine', async () => {
    vi.mocked(getStatus).mockResolvedValue(status([], 'standard'))
    page()
    expect((await screen.findByTestId('vault-locked')).textContent).toMatch(/part of Enterprise/)
    expect(getVaultMine).not.toHaveBeenCalled()
    expect(getVault).not.toHaveBeenCalled()
  })

  it('says how to set it up when the install has none', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ set_up: false }))
    vi.mocked(getVault).mockResolvedValue({ set_up: false, database_running: false, service_running: false, anchor: { holds: true, note: '' } })
    page()
    expect((await screen.findByTestId('vault-state')).textContent).toMatch(/Not set up.*fox vault setup/)
    expect(getVaultKinds).not.toHaveBeenCalled()
  })

  it('shows the token, the kinds, the keys and the log, and that a software token is not compliant', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    page()
    expect((await screen.findByTestId('vault-token')).textContent).toMatch(/SoftHSM project.*not UIDAI-compliant/)
    expect((screen.getByTestId('vault-kind-aadhaar')).textContent).toMatch(/AR….*3.*Verhoeff.*UIDAI.*no: software token/)
    expect((screen.getByTestId('vault-kind-aadhaar')).textContent).toMatch(/legacy: 12 digits starting with 1/)
    expect((screen.getByTestId('vault-kind-text')).textContent).toMatch(/none mapped/)
    expect(screen.getAllByText('made in the token, never extractable')).toHaveLength(4)
    expect((screen.getByTestId('vault-log')).textContent).toMatch(/7 entries; the chain holds\. Against the security log: entry 7 is as the security log saw it/)
  })

  it('warns when the log was cut, or a key could leave the token', async () => {
    const bad = structuredClone(setUp)
    bad.anchor = { recorded: '9:' + 'b'.repeat(64), holds: false, note: 'the security log saw entry 9, which the vault’s access log no longer holds: entries were cut off its end' }
    bad.status!.kinds[0].keys[0].extractable = true
    vi.mocked(getVault).mockResolvedValue(bad)
    page()
    expect((await screen.findByTestId('vault-log')).textContent).toMatch(/cut off its end/)
    expect(screen.getByText(/not protected: it can leave the token/)).toBeTruthy()
  })

  it('puts a value in, shows its reference key, and does not keep the value', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(vaultTokenise).mockResolvedValue({ refs: ['AR' + '7'.repeat(26)], new: [true], results: ['done'] })
    page()
    await screen.findByTestId('vault-tool')
    const input = screen.getByLabelText('Value') as HTMLInputElement
    expect(input.type).toBe('password')
    fireEvent.change(input, { target: { value: '2341 2341 2346' } })
    fireEvent.click(screen.getByLabelText('Legacy format'))
    fireEvent.click(screen.getByText('Put in the vault'))
    await waitFor(() => expect(vaultTokenise).toHaveBeenCalledWith('aadhaar', ['2341 2341 2346'], 'legacy'))
    expect((await screen.findByTestId('vault-ref')).textContent).toContain('AR' + '7'.repeat(26))
    expect((screen.getByTestId('vault-answer')).textContent).toMatch(/Put in the vault/)
    expect(input.value).toBe('')
  })

  it('finds a reference key, and says plainly when a value is not there or refused', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(vaultFind).mockResolvedValueOnce({ refs: [''], results: ['not found'] })
    page()
    await screen.findByTestId('vault-tool')
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: '234123412346' } })
    fireEvent.click(screen.getByText('Find'))
    expect((await screen.findByTestId('vault-answer')).textContent).toContain('Not in the vault.')
    vi.mocked(vaultTokenise).mockResolvedValueOnce({ refs: [''], new: [false], results: ['refused'] })
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: '123412341234' } })
    fireEvent.click(screen.getByText('Put in the vault'))
    await waitFor(() => expect((screen.getByTestId('vault-answer')).textContent).toMatch(/Refused: not a aadhaar value/))
    expect(screen.queryByTestId('vault-ref')).toBeNull()
  })

  it('an admin holds no read-back by being one: no box to read values back without a grant', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    page()
    await screen.findByTestId('vault-tool')
    expect(screen.queryByTestId('vault-read')).toBeNull()
  })

  it('an account with no grant is told so, and asks nothing an admin would', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, kinds: [] }))
    page()
    expect((await screen.findByTestId('vault-mine')).textContent).toContain('You hold no vault grant')
    expect(getVault).not.toHaveBeenCalled()
    expect(getVaultGrants).not.toHaveBeenCalled()
    expect(screen.queryByTestId('vault-tool')).toBeNull()
    expect(screen.queryByTestId('vault-read')).toBeNull()
  })

  it('an account with a use grant on text may put text in, and nothing else', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, grants: [grant(4, 'dev@example.com', 'text', 'use', { used_last_hour: 3 })] }))
    page()
    expect((await screen.findByTestId('vault-mine')).textContent).toMatch(/Put in and find text values, 3 of 100000 this hour/)
    const kind = screen.getByLabelText('Kind') as HTMLSelectElement
    expect([...kind.options].map(o => o.value)).toEqual(['text'])
    expect(screen.queryByTestId('vault-read')).toBeNull()
    expect(screen.queryByLabelText('Vault grants')).toBeNull()
  })

  it('reads a value back with a purpose, shows it masked, and reveals it only when asked', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, grants: [grant(5, 'kyc@example.com', 'aadhaar', 'detokenise')] }))
    vi.mocked(vaultDetokenise).mockResolvedValue({ values: ['234123412346'], results: ['done'] })
    page()
    await screen.findByTestId('vault-read')
    fireEvent.change(screen.getByLabelText('Reference key'), { target: { value: 'AR' + '7'.repeat(26) } })
    const go = screen.getByText('Read back') as HTMLButtonElement
    expect(go.disabled).toBe(true) // no purpose yet
    fireEvent.change(screen.getByLabelText('Purpose'), { target: { value: 'KYC re-check, ticket 42' } })
    fireEvent.click(go)
    await waitFor(() => expect(vaultDetokenise).toHaveBeenCalledWith('aadhaar', ['AR' + '7'.repeat(26)], 'KYC re-check, ticket 42'))
    expect((await screen.findByTestId('vault-value')).textContent).toBe('XXXX XXXX 2346')
    expect(document.body.textContent).not.toContain('234123412346')
    fireEvent.click(screen.getByText('Reveal'))
    expect(screen.getByTestId('vault-value').textContent).toBe('234123412346')
    fireEvent.click(screen.getByText('Hide'))
    expect(screen.getByTestId('vault-value').textContent).toBe('XXXX XXXX 2346')
  })

  it('says when a reference key is not there, or its record did not verify', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, grants: [grant(5, 'kyc@example.com', 'aadhaar', 'detokenise')] }))
    vi.mocked(vaultDetokenise).mockResolvedValueOnce({ values: [''], results: ['did not verify'] })
    page()
    await screen.findByTestId('vault-read')
    fireEvent.change(screen.getByLabelText('Reference key'), { target: { value: 'ARX' } })
    fireEvent.change(screen.getByLabelText('Purpose'), { target: { value: 'audit' } })
    fireEvent.click(screen.getByText('Read back'))
    expect((await screen.findByTestId('vault-read-answer')).textContent).toMatch(/did not verify: it was changed, or moved/)
    expect(screen.queryByTestId('vault-value')).toBeNull()
  })

  it('shows the engine’s refusal: a limit reached, say', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, grants: [grant(5, 'kyc@example.com', 'aadhaar', 'detokenise', { used_last_hour: 100 })] }))
    vi.mocked(vaultDetokenise).mockRejectedValue(new Error('limit reached: the grant allows 100 values an hour, and 100 were used in the last hour'))
    page()
    await screen.findByTestId('vault-read')
    fireEvent.change(screen.getByLabelText('Reference key'), { target: { value: 'ARX' } })
    fireEvent.change(screen.getByLabelText('Purpose'), { target: { value: 'audit' } })
    fireEvent.click(screen.getByText('Read back'))
    expect((await screen.findByTestId('vault-err')).textContent).toMatch(/limit reached/)
  })

  it('an admin gives a grant from the page', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(grantVault).mockResolvedValue(grant(9, 'kyc@example.com', 'aadhaar', 'detokenise', { per_hour: 5 }))
    page()
    const form = await screen.findByRole('form', { name: 'Give a vault grant' })
    fireEvent.change(within(form).getByLabelText('Account'), { target: { value: 'kyc@example.com' } })
    fireEvent.change(within(form).getByLabelText('Permission'), { target: { value: 'detokenise' } })
    fireEvent.change(within(form).getByLabelText('Limit an hour'), { target: { value: '5' } })
    fireEvent.change(within(form).getByLabelText('Expires'), { target: { value: '7d' } })
    fireEvent.click(within(form).getByText('Give the grant'))
    await waitFor(() => expect(grantVault).toHaveBeenCalledWith({ email: 'kyc@example.com', kind: 'aadhaar', permission: 'detokenise', per_hour: 5, expires: '7d' }))
    expect((await screen.findByTestId('vault-msg')).textContent).toMatch(/Grant 9: kyc@example.com may read back aadhaar values, up to 5 an hour/)
  })

  it('an admin revokes a grant after confirming, and the log shows calls without values', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(getVaultGrants).mockResolvedValue([grant(9, 'kyc@example.com', 'aadhaar', 'detokenise', { used_last_hour: 2 })])
    vi.mocked(getVaultLog).mockResolvedValue({ entries: [{ seq: 7, at: '2026-11-15T10:00:00Z', actor: 'kyc@example.com', action: 'detokenise', kind: 'aadhaar', refs: ['ARX'], n: 1, purpose: 'audit', result: 'done 1' }] })
    vi.mocked(revokeVaultGrant).mockResolvedValue(grant(9, 'kyc@example.com', 'aadhaar', 'detokenise', { revoked_at: '2026-11-16T10:00:00Z' }))
    page()
    const row = await screen.findByTestId('grant-kyc@example.com-aadhaar-detokenise')
    expect(row.textContent).toMatch(/read back.*2 of 100/)
    const log = screen.getByRole('table', { name: 'Vault access log' })
    expect(log.textContent).toMatch(/kyc@example.com.*detokenise.*aadhaar.*audit.*done 1/)
    fireEvent.click(within(row).getByText('Revoke…'))
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(revokeVaultGrant).toHaveBeenCalledWith(9))
  })

  it("an admin sees a migration's orphaned keys and deletes them after confirming; kept ones are said so", async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(getVaultOrphans).mockResolvedValue([
      { run: 4, branch: 'rehearse', actor: 'ops@example.com', ran: '2026-11-21T10:00:00Z', why: 'the branch was deleted', keys: { made: 3, pending: 3, deleted: 0, kept: 0 } },
    ])
    vi.mocked(deleteVaultOrphans).mockResolvedValue({ runs: [4], deleted: 2, kept: 1 })
    page()
    const table = await screen.findByRole('table', { name: 'Orphaned keys' })
    await waitFor(() => expect(table.textContent).toMatch(/rehearse.*ops@example.com.*the branch was deleted/))
    fireEvent.click(within(table).getByRole('button', { name: "Delete run 4's orphaned keys" }))
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(deleteVaultOrphans).toHaveBeenCalledWith(4))
    expect((await screen.findByTestId('orphans-note')).textContent).toBe('2 key(s) deleted; 1 kept, because someone else was handed them.')
  })

  it('an admin rotates a kind’s index key after confirming, and the keys show when each was made and destroyed', async () => {
    const rotated = structuredClone(setUp)
    rotated.status!.kinds[0].keys = [
      { ...key('vault-aadhaar-index-1', 'index', 0), current: false, destroyed: true, created: '2026-11-14T10:00:00Z', destroyed_at: '2026-11-22T10:00:00Z' },
      { ...key('vault-aadhaar-index-2', 'index', 3), created: '2026-11-22T10:00:00Z' },
    ]
    vi.mocked(getVault).mockResolvedValueOnce(setUp).mockResolvedValue(rotated)
    vi.mocked(vaultRotate).mockResolvedValue({ results: ['done: 3 records indexed under vault-aadhaar-index-2 in 40ms; destroyed vault-aadhaar-index-1'] })
    page()
    fireEvent.click(await screen.findByRole('button', { name: 'Rotate the aadhaar index key' }))
    expect(vaultRotate).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('button', { name: 'Rotate' }))
    await waitFor(() => expect(vaultRotate).toHaveBeenCalledWith('aadhaar', 'index'))
    expect((await screen.findByTestId('vault-msg')).textContent).toMatch(/Rotated the aadhaar index key: done: 3 records indexed under vault-aadhaar-index-2/)
    expect((await screen.findByTestId('vault-key-vault-aadhaar-index-1')).textContent).toMatch(/destroyed \d/)
  })

  it('an admin updates a value under its key, with a purpose, and is told when another key holds it', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(vaultUpdate).mockResolvedValueOnce({ refs: [''], results: ['done'] }).mockResolvedValueOnce({ refs: ['AR' + '8'.repeat(26)], results: ['another key holds it'] })
    page()
    const panel = await screen.findByTestId('vault-change')
    const update = within(panel).getByRole('button', { name: 'Update' }) as HTMLButtonElement
    const value = within(panel).getByLabelText('New value') as HTMLInputElement
    expect(value.type).toBe('password')
    fireEvent.change(within(panel).getByLabelText('Reference key to change'), { target: { value: 'AR' + '7'.repeat(26) } })
    fireEvent.change(value, { target: { value: '2341 2341 2346' } })
    expect(update.disabled).toBe(true) // no purpose yet
    fireEvent.change(within(panel).getByLabelText('Purpose of the change'), { target: { value: 'corrected by the customer' } })
    fireEvent.click(update)
    await waitFor(() => expect(vaultUpdate).toHaveBeenCalledWith('aadhaar', ['AR' + '7'.repeat(26)], ['2341 2341 2346'], 'corrected by the customer'))
    expect((await screen.findByTestId('vault-change-note')).textContent).toMatch(/Updated: AR7+ now holds the new value/)
    expect(value.value).toBe('')
    fireEvent.change(value, { target: { value: '4567 8901 2341' } })
    fireEvent.click(update)
    await waitFor(() => expect((screen.getByTestId('vault-change-note')).textContent).toMatch(/another reference key, AR8+, holds that value/))
  })

  it('an admin deletes a value only after confirming, with a purpose', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    vi.mocked(vaultDelete).mockResolvedValue({ results: ['done'] })
    page()
    const panel = await screen.findByTestId('vault-change')
    fireEvent.change(within(panel).getByLabelText('Reference key to change'), { target: { value: 'AR' + '7'.repeat(26) } })
    fireEvent.change(within(panel).getByLabelText('Purpose of the change'), { target: { value: 'account closed' } })
    fireEvent.click(within(panel).getByRole('button', { name: 'Delete…' }))
    expect(vaultDelete).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(vaultDelete).toHaveBeenCalledWith('aadhaar', ['AR' + '7'.repeat(26)], 'account closed'))
    expect((await screen.findByTestId('vault-change-note')).textContent).toBe('Deleted ' + 'AR' + '7'.repeat(26) + '.')
  })

  it('an account that is not an admin is offered no rotation, deletion or update', async () => {
    vi.mocked(getVaultMine).mockResolvedValue(mine({ admin: false, grants: [grant(4, 'dev@example.com', 'aadhaar', 'use')] }))
    page()
    await screen.findByTestId('vault-tool')
    expect(screen.queryByTestId('vault-change')).toBeNull()
    expect(screen.queryByTestId('vault-rotate')).toBeNull()
  })

  it('says when there are no orphaned keys', async () => {
    vi.mocked(getVault).mockResolvedValue(setUp)
    page()
    expect(await screen.findByText(/None: every branch a migration ran on is still there/)).toBeTruthy()
  })

  it('says how long ago, coarsely', () => {
    const now = Date.parse('2026-12-07T12:00:00Z')
    expect([ago('2026-12-07T11:59:20Z', now), ago('2026-12-07T11:48:00Z', now), ago('2026-12-07T09:00:00Z', now), ago('2026-12-04T12:00:00Z', now), ago(undefined, now)])
      .toEqual(['40s', '12m', '3h', '3d', ''])
  })

  it('masks a value read back by its kind', () => {
    expect(masked('aadhaar', '234123412346')).toBe('XXXX XXXX 2346')
    expect(masked('text', 'Asha Rao')).toBe('(8 characters)')
    expect(masked('pan', 'ABCDE1234F')).toBe('••••')
  })
})
