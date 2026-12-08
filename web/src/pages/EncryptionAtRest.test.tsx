// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getEncryption: vi.fn() }
})

import { getEncryption, type EncryptionStatus } from '../api'
import EncryptionAtRest from './EncryptionAtRest'

const on: EncryptionStatus = {
  on: true, storage: 'zfs', locked: false, bootFile: '/etc/dbengine/encryption.json', provider: 'aws-kms',
  describe: 'AWS KMS key arn:aws:kms:ap-south-1:1:key/k', keyId: 'arn:aws:kms:ap-south-1:1:key/k',
  createdAt: '2026-12-08T10:00:00Z', lastUnlock: '2026-12-08T11:00:00Z',
  roots: ['dbpool/branches', 'dbpool/state'],
  datasets: [
    { name: 'dbpool/branches', encryption: 'aes-256-gcm', encryptionRoot: 'dbpool/branches', keyStatus: 'available', mounted: true, inScope: true },
    { name: 'dbpool/branches/main', encryption: 'aes-256-gcm', encryptionRoot: 'dbpool/branches', keyStatus: 'available', mounted: true, inScope: true },
    { name: 'dbpool/branches.plain', encryption: 'off', encryptionRoot: '-', keyStatus: '-', mounted: true, inScope: false },
  ],
  limit: 'This protects a stolen disk.', zfsLimit: "ZFS's own master key stays.",
}

describe('Encryption at rest panel', () => {
  afterEach(cleanup)

  it('shows the provider, the key and every dataset, read-only', async () => {
    vi.mocked(getEncryption).mockResolvedValue(on)
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-state')).textContent).toBe('on')
    const key = screen.getByRole('table', { name: 'Encryption at rest: key' })
    expect(key.textContent).toContain('AWS KMS key arn:aws:kms')
    expect(key.textContent).toContain('Rotatednever')
    expect(within(screen.getByTestId('dataset-dbpool/branches/main')).getByText('available')).toBeTruthy()
    expect(screen.getByTestId('dataset-dbpool/branches.plain').textContent).toContain("not one of FoxByte’s encryption roots")
    const panel = screen.getByTestId('encryption-at-rest')
    expect(panel.textContent).toContain('This protects a stolen disk.')
    expect(panel.textContent).toContain('fox encryption setup')
    expect(within(panel).queryAllByRole('button')).toHaveLength(0) // nothing to change here
  })

  it('says what is wrong, and when plain copies are kept', async () => {
    vi.mocked(getEncryption).mockResolvedValue({ ...on, problems: ['dbpool/audit is not encrypted'] })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-state')).textContent).toBe('problem')
    expect(screen.getByTestId('encryption-problems').textContent).toContain('dbpool/audit is not encrypted')
    cleanup()
    vi.mocked(getEncryption).mockResolvedValue({ ...on, plainCopies: ['dbpool/branches.plain'], notes: ['the plain copies a migration kept are still on the disk'] })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-state')).textContent).toBe('plain copies kept')
    expect(screen.getByText('the plain copies a migration kept are still on the disk')).toBeTruthy()
  })

  it('shows the recovery copy: none, of this key, or of an earlier one', async () => {
    vi.mocked(getEncryption).mockResolvedValue(on)
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-recovery')).textContent).toContain('none (optional: fox encryption recovery export)')
    cleanup()
    vi.mocked(getEncryption).mockResolvedValue({ ...on, recoveryExportedAt: '2026-12-08T12:00:00Z', recoveryCurrent: true })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-recovery')).textContent).toMatch(/^exported .*, of this key$/)
    cleanup()
    vi.mocked(getEncryption).mockResolvedValue({ ...on, recoveryExportedAt: '2026-12-08T12:00:00Z', recoveryCurrent: false })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-recovery')).textContent).toContain('of an earlier key: opens nothing now')
  })

  it('warns on a plain machine that follows an encrypted primary', async () => {
    vi.mocked(getEncryption).mockResolvedValue({ on: false, storage: 'zfs', locked: false, limit: 'x', plainStandby: true,
      notes: ['this machine follows 10.0.0.1:5433, which is encrypted at rest, and its copy of that data is plain'] })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-state')).textContent).toBe('plain copy of an encrypted primary')
    expect(screen.getByText(/its copy of that data is plain/)).toBeTruthy()
  })

  it('says how to set it up when it is off, and shows an error', async () => {
    vi.mocked(getEncryption).mockResolvedValue({ on: false, storage: 'zfs', locked: false, limit: 'x', notes: ['not set up: `fox encryption setup`'] })
    render(<EncryptionAtRest />)
    expect((await screen.findByTestId('encryption-state')).textContent).toBe('off')
    expect(screen.getByText('not set up: `fox encryption setup`')).toBeTruthy()
    expect(screen.queryByRole('table')).toBeNull()
    cleanup()
    vi.mocked(getEncryption).mockRejectedValue(new Error('only an admin may read the encryption status'))
    render(<EncryptionAtRest />)
    expect(await screen.findByText('only an admin may read the encryption status')).toBeTruthy()
  })
})
