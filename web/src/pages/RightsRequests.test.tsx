// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual, getStatus: vi.fn(), getRightsRegister: vi.fn(), getIntakeKeys: vi.fn(), fileRightsRequest: vi.fn(), verifyRightsRequest: vi.fn(),
    extendRightsRequest: vi.fn(), closeRightsRequest: vi.fn(), setRightsPeriod: vi.fn(), setRightsNotify: vi.fn(), rightsNotifyOff: vi.fn(),
    makeIntakeKey: vi.fn(), revokeIntakeKey: vi.fn(),
  }
})

import {
  closeRightsRequest, extendRightsRequest, fileRightsRequest, getIntakeKeys, getRightsRegister, getStatus, makeIntakeKey, verifyRightsRequest,
  type RightsRegister, type RightsRequest, type Status,
} from '../api'
import { ConfirmProvider } from '../confirm'
import RightsRequests, { rightsClockText } from './RightsRequests'

const status = (features: string[]) => ({ edition: 'enterprise', features }) as unknown as Status

const req = (o: Partial<RightsRequest> = {}): RightsRequest => ({
  id: 4, law: 'dpdp', kind: 'grievance', ref: 'TKT-88', identifierKind: 'mobile', identifierLast4: '3210',
  receivedAt: '2026-12-01T09:00:00Z', dueAt: '2027-03-01T09:00:00Z', filedBy: 'intake:portal', filedVia: 'intake:k1', filedAt: '2026-12-01T09:05:00Z',
  note: '', state: 'open', lawName: 'the DPDP Act', what: 'a grievance about the processing',
  clock: { due: '2027-03-01T09:00:00Z', basis: 'a reasonable period not exceeding ninety days (Rule 14(3))', law: true, state: 'due', left: '85 days left' },
  links: null, ...o,
})

const register = (requests: RightsRequest[], kinds: RightsRegister['kinds'] = {
  dpdp: [{ id: 'access', what: 'a summary', basis: 'DPDP Act s.11' }, { id: 'grievance', what: 'a grievance', basis: 'DPDP Act s.13; Rule 14(3)' }],
}): RightsRegister => ({
  requests, kinds, identifiers: ['email', 'mobile', 'customer-id'], methods: ['signed-in', 'code', 'document', 'other'],
  outcomes: ['done', 'refused', 'withdrawn'], settings: { dpdpDays: 90 },
})

const page = () => render(<MemoryRouter><ConfirmProvider><RightsRequests /></ConfirmProvider></MemoryRouter>)

describe('the rights-request register', () => {
  beforeEach(() => {
    vi.mocked(getStatus).mockResolvedValue(status(['dpdp']))
    vi.mocked(getIntakeKeys).mockResolvedValue({ keys: [] })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('says whose deadline it is, and how long is left', () => {
    expect(rightsClockText({ due: '', basis: '', law: true, state: 'due', left: '3 days left' })).toBe('3 days left')
    expect(rightsClockText({ due: '', basis: '', law: true, state: 'met' })).toBe('answered in time')
    expect(rightsClockText({ due: '', basis: '', law: false, state: 'closed late' })).toBe('answered late')
  })

  it('lists open requests by the last four only, and marks FoxByte’s default deadlines', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([
      req(),
      req({ id: 5, kind: 'access', identifierKind: 'email', identifierLast4: '.com', clock: { due: '', basis: "FoxByte's default", law: false, state: 'late', left: 'late by 2 days' } }),
      req({ id: 6, state: 'closed', outcome: 'done' }),
    ]))
    page()
    const table = await screen.findByRole('table', { name: 'Rights requests' })
    expect(within(table).getByTestId('rights-4').textContent).toContain('mobile …3210')
    expect(screen.getByTestId('rights-clock-5').className).toBe('err')
    expect(screen.getByTestId('rights-clock-5').textContent).toContain('*')
    expect(screen.queryByTestId('rights-6')).toBeNull()
    fireEvent.click(screen.getByLabelText('Open requests only'))
    expect(await screen.findByTestId('rights-6')).toBeTruthy()
  })

  it('files a request with the identifier, and shows its deadline', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([]))
    vi.mocked(fileRightsRequest).mockResolvedValue(req({ id: 9 }))
    page()
    await screen.findByTestId('rights-new')
    fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'grievance' } })
    fireEvent.change(screen.getByLabelText('Identifier kind'), { target: { value: 'mobile' } })
    fireEvent.change(screen.getByLabelText('Identifier'), { target: { value: '+91 98765 43210' } })
    fireEvent.change(screen.getByLabelText('Reference'), { target: { value: 'TKT-88' } })
    fireEvent.click(screen.getByLabelText('Already verified'))
    fireEvent.change(screen.getByLabelText('Verified by'), { target: { value: 'the portal' } })
    fireEvent.click(screen.getByRole('button', { name: 'File' }))
    await waitFor(() => expect(fileRightsRequest).toHaveBeenCalled())
    expect(vi.mocked(fileRightsRequest).mock.calls[0][0]).toMatchObject({
      law: undefined, kind: 'grievance', ref: 'TKT-88', identifierKind: 'mobile', identifier: '+91 98765 43210',
      verified: { method: 'signed-in', by: 'the portal' },
    })
    expect((await screen.findByTestId('register-msg')).textContent).toContain('Request #9 is filed')
  })

  it('asks which law when the install follows both', async () => {
    vi.mocked(getStatus).mockResolvedValue(status(['dpdp', 'gdpr']))
    vi.mocked(getRightsRegister).mockResolvedValue(register([], {
      dpdp: [{ id: 'access', what: 'a summary', basis: 'DPDP Act s.11' }],
      gdpr: [{ id: 'portability', what: 'the data', basis: 'GDPR Art. 20' }],
    }))
    page()
    fireEvent.change(await screen.findByLabelText('Law'), { target: { value: 'gdpr' } })
    expect(within(screen.getByLabelText('Kind')).getByText('portability (GDPR Art. 20)')).toBeTruthy()
  })

  it('records the verification, and closes with what the person was told', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([req()]))
    vi.mocked(verifyRightsRequest).mockResolvedValue(req())
    vi.mocked(closeRightsRequest).mockResolvedValue(req({ state: 'closed' }))
    page()
    fireEvent.click(await screen.findByTestId('rights-4'))
    expect(screen.getByTestId('rights-verified').textContent).toContain('not verified yet')
    expect(screen.getByTestId('rights-detail').textContent).toContain('--request 4')
    expect(screen.queryByTestId('rights-extend')).toBeNull()
    fireEvent.change(screen.getByLabelText('Verification method'), { target: { value: 'code' } })
    fireEvent.click(screen.getByRole('button', { name: 'Record the verification' }))
    await waitFor(() => expect(verifyRightsRequest).toHaveBeenCalledWith(4, { method: 'code', by: '', note: '' }))
    const close = screen.getByRole('button', { name: 'Close' }) as HTMLButtonElement
    expect(close.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Outcome'), { target: { value: 'refused' } })
    fireEvent.change(screen.getByLabelText('Outcome note'), { target: { value: 'not a customer' } })
    fireEvent.click(close)
    await waitFor(() => expect(closeRightsRequest).toHaveBeenCalledWith(4, 'refused', 'not a customer'))
  })

  it('extends a GDPR request once, with its reasons', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([req({ law: 'gdpr', lawName: 'the GDPR', kind: 'access' })]))
    vi.mocked(extendRightsRequest).mockResolvedValue(req({ law: 'gdpr', dueAt: '2027-03-01T09:00:00Z' }))
    page()
    fireEvent.click(await screen.findByTestId('rights-4'))
    fireEvent.change(screen.getByLabelText('Extension reasons'), { target: { value: 'five systems' } })
    fireEvent.click(screen.getByRole('button', { name: 'Extend' }))
    await waitFor(() => expect(extendRightsRequest).toHaveBeenCalledWith(4, 2, 'five systems'))
    expect((await screen.findByTestId('register-msg')).textContent).toContain('within the first month')
  })

  it('shows what FoxByte did for a request', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([req({
      verifiedAt: '2026-12-02T09:00:00Z', verifyMethod: 'signed-in', verifiedBy: 'the portal', verifyRecordedBy: 'dpo@x',
      links: [{ action: 'erasure', ref: '12', detail: '2 tables, 3 rows', by: 'dpo@x', at: '2026-12-03T09:00:00Z' }],
    })]))
    page()
    fireEvent.click(await screen.findByTestId('rights-4'))
    expect(screen.getByTestId('rights-links').textContent).toContain('erasure 12: 2 tables, 3 rows')
    expect(screen.getByTestId('rights-verified').textContent).toContain('signed-in, by the portal')
  })

  it('makes an intake key and shows it once', async () => {
    vi.mocked(getRightsRegister).mockResolvedValue(register([]))
    vi.mocked(makeIntakeKey).mockResolvedValue({ key: { id: 'k1', name: 'portal', prefix: 'rqk_ab', created: 0, owner: 'dpo@x' }, secret: 'rqk_secret' })
    page()
    fireEvent.change(await screen.findByLabelText('Intake key name'), { target: { value: 'portal' } })
    fireEvent.click(screen.getByRole('button', { name: 'Make a key' }))
    expect((await screen.findByTestId('intake-secret')).textContent).toContain('rqk_secret')
  })

  it('without the licence, files nothing and still reads', async () => {
    vi.mocked(getStatus).mockResolvedValue(status([]))
    vi.mocked(getRightsRegister).mockResolvedValue(register([req()]))
    page()
    expect(await screen.findByTestId('rights-licence')).toBeTruthy()
    expect(await screen.findByTestId('rights-4')).toBeTruthy()
    expect(screen.queryByTestId('rights-new')).toBeNull()
    expect((screen.getByRole('button', { name: 'Make a key' }) as HTMLButtonElement).disabled).toBe(true)
  })
})
