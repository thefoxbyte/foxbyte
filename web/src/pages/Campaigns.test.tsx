// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual, getCampaigns: vi.fn(), getCampaign: vi.fn(), startCampaign: vi.fn(), decideLine: vi.fn(), signCampaign: vi.fn(),
    listUsers: vi.fn(), enableUser: vi.fn(),
  }
})
vi.mock('../features', () => ({ useFeatures: () => ({ can: () => true, edition: 'enterprise' }), why: () => '' }))
vi.mock('../auth-context', () => ({ useAuth: () => ({ user: { id: 1, email: 'Admin@x.com' } }) }))

import { decideLine, enableUser, getCampaign, getCampaigns, listUsers, signCampaign, startCampaign, type Campaign } from '../api'
import Campaigns, { decisionText } from './Campaigns'

const campaign: Campaign = {
  id: 2, name: 'Q4', createdBy: 'admin@x.com', createdAt: '2026-12-01T09:00:00Z', deadline: '2026-12-15T09:00:00Z', state: 'open',
  lineCount: 4, undecided: 4, revoked: 0, overdue: false,
  lines: [
    { n: 1, kind: 'admin', account: 'admin@x.com', ref: '', what: 'admin on every branch', detail: '', decision: '' },
    { n: 2, kind: 'key', account: 'dev@x.com', ref: 'k1', what: 'api key "ci"', detail: 'last used never', decision: '' },
    { n: 3, kind: 'vault', account: 'dev@x.com', ref: '4', what: 'vault use on pan', detail: '', groupGiven: 'group eng (the directory)', decision: '' },
    { n: 4, kind: 'account', account: 'dev@x.com', ref: '', what: 'the account dev@x.com', detail: 'dormant', decision: '' },
  ],
}

describe('review campaigns', () => {
  beforeEach(() => {
    vi.mocked(getCampaigns).mockResolvedValue({ campaigns: [{ ...campaign, lines: undefined }], lastSigned: null, due: true, overdue: 0, everyDays: 90 })
    vi.mocked(listUsers).mockResolvedValue({ users: [] })
    vi.mocked(getCampaign).mockResolvedValue(campaign)
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('reads a decision', () => {
    expect(decisionText({ ...campaign.lines![0], decision: '' })).toBe('undecided')
    expect(decisionText({ ...campaign.lines![0], decision: 'revoke', outcome: 'the key revoked' })).toBe('revoke: the key revoked')
  })

  it('says one is due, starts one, and opens it', async () => {
    vi.mocked(startCampaign).mockResolvedValue(campaign)
    render(<MemoryRouter><Campaigns /></MemoryRouter>)
    expect((await screen.findByTestId('campaign-due')).textContent).toContain('due every 90 days')
    const f = screen.getByTestId('campaign-new')
    fireEvent.change(within(f).getByLabelText('Campaign name'), { target: { value: 'Q4' } })
    fireEvent.change(within(f).getByLabelText('Days to decide'), { target: { value: '7' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Start' }))
    await waitFor(() => expect(startCampaign).toHaveBeenCalledWith('Q4', 7))
    expect((await screen.findByTestId('campaign-msg')).textContent).toContain('4 line(s)')
    expect(screen.getByTestId('campaign-open')).toBeTruthy()
  })

  it('refuses a deadline out of range without asking', async () => {
    render(<MemoryRouter><Campaigns /></MemoryRouter>)
    const f = await screen.findByTestId('campaign-new')
    fireEvent.change(within(f).getByLabelText('Days to decide'), { target: { value: '400' } })
    // The browser's own check stops a click; a submit past it is refused too.
    fireEvent.submit(f)
    expect((await screen.findByTestId('campaign-err')).textContent).toContain('1 to 365')
    expect(startCampaign).not.toHaveBeenCalled()
  })

  it('keeps your own lines for another admin, revokes a group’s grant only at the group, and signs off when all are decided', async () => {
    vi.mocked(decideLine).mockResolvedValue({ ...campaign.lines![1], decision: 'revoke', outcome: 'the key revoked' })
    render(<MemoryRouter><Campaigns /></MemoryRouter>)
    fireEvent.click(within(await screen.findByTestId('campaign-2')).getByRole('button', { name: 'Open' }))
    await screen.findByTestId('campaign-open')
    expect(screen.getByTestId('line-1').textContent).toContain('another admin decides')
    expect(within(screen.getByTestId('line-1')).queryByRole('button')).toBeNull()
    expect(within(screen.getByTestId('line-3')).queryByRole('button', { name: 'Revoke' })).toBeNull()
    expect(screen.getByTestId('line-3').textContent).toContain('revoke it at the group')
    expect((screen.getByRole('button', { name: 'Sign off' }) as HTMLButtonElement).disabled).toBe(true)
    const l2 = screen.getByTestId('line-2')
    fireEvent.change(within(l2).getByLabelText('Note for line 2'), { target: { value: 'unused' } })
    fireEvent.click(within(l2).getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(decideLine).toHaveBeenCalledWith(2, 2, 'revoke', 'unused'))
    expect((await screen.findByTestId('campaign-msg')).textContent).toContain('the key revoked')

    const done: Campaign = { ...campaign, undecided: 0, lines: campaign.lines!.map(l => ({ ...l, decision: 'approve' as const })) }
    vi.mocked(getCampaign).mockResolvedValue(done)
    vi.mocked(signCampaign).mockResolvedValue({ ...done, state: 'signed', signedBy: 'admin@x.com', signedAt: '2026-12-02T09:00:00Z', digest: 'ab'.repeat(32) })
    fireEvent.click(within(screen.getByTestId('campaign-2')).getByRole('button', { name: 'Open' }))
    await waitFor(() => expect((screen.getByRole('button', { name: 'Sign off' }) as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByRole('button', { name: 'Sign off' }))
    await waitFor(() => expect(signCampaign).toHaveBeenCalledWith(2))
    expect((await screen.findByTestId('campaign-digest')).textContent).toContain('ab'.repeat(32))
  })

  it('enables an account a review disabled', async () => {
    vi.mocked(listUsers).mockResolvedValue({ users: [{ id: 7, email: 'dev@x.com', created: 0, keys: 0, branches: 0, disabled: true,
      mfa: { totp: false, passkeys: [], recovery: 0, required: false, policy: 'none', methods: [] } }] })
    vi.mocked(enableUser).mockResolvedValue({ enabled: 'dev@x.com', wasDisabled: true })
    render(<MemoryRouter><Campaigns /></MemoryRouter>)
    const d = await screen.findByTestId('campaign-disabled')
    fireEvent.click(within(d).getByRole('button', { name: 'Enable' }))
    await waitFor(() => expect(enableUser).toHaveBeenCalledWith(7))
  })
})
