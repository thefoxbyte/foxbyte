// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual, getStatus: vi.fn(), getSDF: vi.fn(), setSDF: vi.fn(), sdfOff: vi.fn(), getTransfers: vi.fn(), giveAuditPack: vi.fn(),
    makeAuditPack: vi.fn(), verifyAuditPack: vi.fn(), setPlaceCountry: vi.fn(), setIndiaOnly: vi.fn(), setRestrictedCountries: vi.fn(),
  }
})

import {
  getSDF, getStatus, getTransfers, giveAuditPack, makeAuditPack, setIndiaOnly, setPlaceCountry, setRestrictedCountries, setSDF, verifyAuditPack,
  type SDFView, type Status, type TransferMap,
} from '../api'
import { ConfirmProvider } from '../confirm'
import Sdf, { SdfWarnings } from './Sdf'

const status = (features: string[]) => ({ edition: 'enterprise', features }) as unknown as Status
const hash = 'a'.repeat(64)
const view: SDFView = {
  on: true, notified: '2027-06-01', reference: 'G.S.R. 1(E)', dpo: 'Asha', auditor: 'Audit LLP',
  current: { n: 2, start: '2028-06-01', end: '2029-06-01', state: 'due', daysLeft: 22, made: 1 },
  unclosed: [{ n: 1, start: '2027-06-01', end: '2028-06-01', state: 'ended', daysLeft: 0, made: 0 }],
  warnings: ['cycle 2 ends on 2029-06-01, in 22 day(s), and no audit pack has been given to the auditor for it (Rule 13(1))'],
  packs: [{ hash, cycle: 2, since: '2028-06-01T00:00:00Z', until: '2029-05-10T00:00:00Z', madeBy: 'admin@acme', madeAt: '2029-05-10T09:00:00Z' }],
}
const map: TransferMap = {
  format: 'fox-transfers/1', generated: '2029-05-10T09:00:00Z', gaps: 1, restricted: [], limits: ['Only the places FoxByte itself sends data are listed.'],
  places: [
    { id: 'install', name: 'This install', what: 'everything', scope: 'install', country: 'IN', gap: false, abroad: false, restricted: false },
    { id: 'backup', name: 'The backup target', what: 'the whole install', scope: 'install', endpoint: 'https://s3.eu-west-1.amazonaws.com s3://acme',
      suggested: 'IE', gap: true, abroad: false, restricted: false },
  ],
  indiaOnly: [{ table: 'public.kyc', reason: 'Rule 13(4)', by: 'a', at: '2029-05-01T00:00:00Z', warnings: ['it goes in the backups, to s3://acme, no country recorded'] }],
  warnings: ['1 place(s) with no country recorded: The backup target'],
}

function page() { render(<MemoryRouter><ConfirmProvider><Sdf /></ConfirmProvider></MemoryRouter>) }

describe('SDF and transfers', () => {
  beforeEach(() => {
    vi.mocked(getStatus).mockResolvedValue(status(['dpdp']))
    vi.mocked(getSDF).mockResolvedValue(view)
    vi.mocked(getTransfers).mockResolvedValue(map)
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('shows the status, the cycle and its warnings, and saves the status', async () => {
    vi.mocked(setSDF).mockResolvedValue(view)
    page()
    expect((await screen.findByTestId('sdf-status')).textContent).toContain('since 2027-06-01 (G.S.R. 1(E))')
    expect(screen.getByTestId('sdf-cycle').textContent).toContain('Cycle 2: 2028-06-01 to 2029-06-01, due, 22 day(s) left; 1 pack(s) made, none given yet')
    expect(screen.getByTestId('sdf-warnings').textContent).toContain('no audit pack has been given')
    fireEvent.change(screen.getByLabelText('Independent data auditor'), { target: { value: 'Other LLP' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save the status' }))
    await waitFor(() => expect(setSDF).toHaveBeenCalledWith({ notified: '2027-06-01', reference: 'G.S.R. 1(E)', dpo: 'Asha', auditor: 'Other LLP' }))
  })

  it('links the DPIA for the period chosen, makes a pack and marks it given', async () => {
    vi.mocked(makeAuditPack).mockResolvedValue({ text: '{}', pack: { format: 'fox-audit-pack/1', body: {}, signature: { algorithm: 'ed25519', hash, keyId: 'k1', publicKey: '', signature: '' } } })
    vi.mocked(giveAuditPack).mockResolvedValue({ ...view.packs[0], givenTo: 'Audit LLP', givenAt: '2029-05-11T00:00:00Z' })
    const createObjectURL = vi.fn(() => 'blob:x')
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() })
    page()
    const dpia = await screen.findByTestId('sdf-dpia')
    expect(dpia.getAttribute('href')).toContain('/api/dpdp/dpia?format=md')
    fireEvent.change(screen.getByLabelText('Period'), { target: { value: '1' } })
    expect(screen.getByTestId('sdf-dpia').getAttribute('href')).toContain('format=md&cycle=1')
    fireEvent.click(screen.getByTestId('sdf-make-pack'))
    await waitFor(() => expect(makeAuditPack).toHaveBeenCalledWith('cycle=1'))
    expect((await screen.findByTestId('sdf-pack-made')).textContent).toContain(hash)
    expect(createObjectURL).toHaveBeenCalled()
    const row = screen.getByTestId(`sdf-pack-${hash.slice(0, 16)}`)
    fireEvent.change(within(row).getByLabelText(`Given to, for ${hash.slice(0, 16)}`), { target: { value: 'Audit LLP' } })
    fireEvent.click(within(row).getByRole('button', { name: 'Mark as given' }))
    await waitFor(() => expect(giveAuditPack).toHaveBeenCalledWith(hash, 'Audit LLP'))
    expect((await screen.findByTestId('sdf-msg')).textContent).toContain('cycle 2 is closed')
  })

  it('checks a pack file as it was saved', async () => {
    vi.mocked(verifyAuditPack).mockResolvedValue({ format: 'fox-audit-pack/1', hash, keyId: 'k1', pinned: true, ok: false, problems: ['the body was changed after it was signed'], notes: [] })
    page()
    const input = await screen.findByLabelText('Pack to check')
    const file = new File(['{"format":"fox-audit-pack/1"}'], 'pack.json', { type: 'application/json' })
    fireEvent.change(input, { target: { files: [file] } })
    expect((await screen.findByTestId('sdf-verify-result')).textContent).toContain('Not intact')
    expect(verifyAuditPack).toHaveBeenCalledWith('{"format":"fox-audit-pack/1"}')
  })

  it('shows the map with its suggestions, records a country, marks India-only and lists restricted countries', async () => {
    vi.mocked(setPlaceCountry).mockResolvedValue({ map, stopped: [] })
    vi.mocked(setIndiaOnly).mockResolvedValue({ map, stopped: ['public.cards'] })
    vi.mocked(setRestrictedCountries).mockResolvedValue(map)
    page()
    const backup = await screen.findByTestId('transfer-backup')
    expect(backup.textContent).toContain('none recorded (suggested IE)')
    expect(screen.getByTestId('transfer-install').textContent).toContain('IN')
    expect(screen.getByTestId('transfers-warnings').textContent).toContain('no country recorded')
    expect(screen.getByTestId('india-only-public.kyc').textContent).toContain('it goes in the backups')
    fireEvent.click(within(backup).getByRole('button', { name: 'Record…' }))
    expect((within(backup).getByLabelText('Country for The backup target') as HTMLInputElement).value).toBe('IE')
    fireEvent.change(within(backup).getByLabelText('Reason for The backup target'), { target: { value: 'eu-west-1' } })
    fireEvent.click(within(backup).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(setPlaceCountry).toHaveBeenCalledWith('backup', 'IE', 'eu-west-1'))

    fireEvent.change(screen.getByLabelText('Table to keep in India'), { target: { value: 'public.cards' } })
    fireEvent.change(screen.getByLabelText('Why it stays in India'), { target: { value: 'RBI storage rule' } })
    fireEvent.click(screen.getByRole('button', { name: 'Mark India-only' }))
    await waitFor(() => expect(setIndiaOnly).toHaveBeenCalledWith('public.cards', 'RBI storage rule'))
    expect((await screen.findByTestId('transfers-stopped')).textContent).toContain('public.cards')

    fireEvent.change(screen.getByLabelText('Restricted countries'), { target: { value: 'kp, IR' } })
    fireEvent.change(screen.getByLabelText('Notification reference for the restriction'), { target: { value: 'G.S.R. 2(E)' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save the list' }))
    await waitFor(() => expect(setRestrictedCountries).toHaveBeenCalledWith(['kp', 'IR'], 'G.S.R. 2(E)'))
  })

  it('is refused without the licence', async () => {
    vi.mocked(getStatus).mockResolvedValue(status([]))
    page()
    expect((await screen.findByTestId('sdf-locked')).textContent).toContain('The SDF documents and the transfers map')
    expect(getSDF).not.toHaveBeenCalled()
  })

  it('warns on the other DPDP pages, and says nothing when there is nothing', async () => {
    render(<MemoryRouter><SdfWarnings /></MemoryRouter>)
    expect((await screen.findByTestId('sdf-banner')).textContent).toContain('Significant Data Fiduciary: cycle 2 ends')
    cleanup()
    vi.mocked(getSDF).mockRejectedValue(new Error('the SDF documents are for admins'))
    render(<MemoryRouter><SdfWarnings /></MemoryRouter>)
    await waitFor(() => expect(getSDF).toHaveBeenCalledTimes(2))
    expect(screen.queryByTestId('sdf-banner')).toBeNull()
  })
})
