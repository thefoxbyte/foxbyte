// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getBreaches: vi.fn(), openBreach: vi.fn(), updateBreach: vi.fn(), closeBreach: vi.fn(), breachReads: vi.fn(), breachDrafts: vi.fn(), setBreachNotify: vi.fn(), breachNotifyOff: vi.fn() }
})

import { breachDrafts, breachReads, closeBreach, getBreaches, openBreach, setBreachNotify, updateBreach, type Breach } from '../api'
import BreachBanner from '../components/BreachBanner'
import Breaches, { clockText } from './Breaches'

const breach: Breach = {
  id: 3, title: 'Laptop stolen', awareAt: '2026-12-01T09:00:00Z', openedBy: 'dpo@x', openedAt: '2026-12-01T10:00:00Z', nature: '',
  places: ['public.people'], subjects: 0, records: 0, consequences: '', measures: '', authorityRef: '', peopleTold: '', peopleWhy: '',
  state: 'open',
  clocks: [
    { id: 'gdpr-authority', law: 'the GDPR', what: 'Notify the supervisory authority within 72 hours (Art. 33(1))', due: '2026-12-04T09:00:00Z', state: 'due', left: '62h00m left' },
    { id: 'dpdp-board', law: 'the DPDP Act', what: 'Intimate the Data Protection Board without delay (Rule 7(2)(a))', due: '2026-12-01T09:00:00Z', state: 'late', left: 'late by 10h00m' },
    { id: 'gdpr-people', law: 'the GDPR', what: 'Tell the people (Art. 34)', state: 'decide' },
  ],
}

describe('the breach register', () => {
  beforeEach(() => { vi.mocked(getBreaches).mockResolvedValue({ breaches: [breach], notify: '' }) })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('shows each law’s notice drafts with their gaps, and copies one', async () => {
    vi.mocked(breachDrafts).mockResolvedValue({ drafts: [
      { id: 'dpdp-board', law: 'the DPDP Act', rule: 'Rule 7(2)(a)', to: 'The Data Protection Board of India', title: 'Intimation to the Board',
        how: 'Without delay, in the way the Board asks.', text: 'Nature of the breach\n[to fill: what happened]\n', missing: ['what happened'] },
      { id: 'gdpr-people', law: 'the GDPR', rule: 'Art. 34(2)', to: 'Each person affected', title: 'Communication to the people affected',
        how: 'Without undue delay.', text: 'Dear customer\n', missing: [] },
    ] })
    const write = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: write }, configurable: true })
    render(<MemoryRouter><Breaches /></MemoryRouter>)
    const row = await screen.findByTestId('breach-3')
    fireEvent.click(within(row).getByRole('button', { name: 'Show' }))
    fireEvent.click(await screen.findByTestId('breach-drafts-3-open'))
    await waitFor(() => expect(breachDrafts).toHaveBeenCalledWith(3))
    const board = await screen.findByTestId('breach-draft-dpdp-board')
    expect(board.textContent).toContain('Intimation to the Board')
    expect(board.textContent).toContain('Rule 7(2)(a)')
    expect(screen.getByTestId('breach-draft-dpdp-board-gaps').textContent).toBe('1 gap to fill: what happened')
    expect(screen.queryByTestId('breach-draft-gdpr-people-gaps')).toBeNull()
    expect(screen.getByTestId('breach-drafts-3').textContent).toContain('FoxByte sends none of them')
    fireEvent.click(within(board).getByRole('button', { name: 'copy' }))
    expect(write).toHaveBeenCalledWith('Nature of the breach\n[to fill: what happened]\n')
    fireEvent.click(screen.getByTestId('breach-drafts-3-open'))
    expect(screen.queryByTestId('breach-drafts-3')).toBeNull()
  })

  it('reads a clock', () => {
    expect(clockText({ state: 'late', left: 'late by 2h' })).toBe('late by 2h')
    expect(clockText({ state: 'decide' })).toBe('to decide')
  })

  it('records a breach, shows each law’s clocks, marks one met, and asks why before people are not told', async () => {
    vi.mocked(openBreach).mockResolvedValue({ ...breach, id: 4 })
    vi.mocked(updateBreach).mockResolvedValue(breach)
    render(<MemoryRouter><Breaches /></MemoryRouter>)
    const f = await screen.findByTestId('breach-new')
    fireEvent.change(within(f).getByLabelText('Breach title'), { target: { value: 'Backup tape lost' } })
    fireEvent.change(within(f).getByLabelText('Breach places'), { target: { value: 'public.people, public.orders' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Record' }))
    await waitFor(() => expect(openBreach).toHaveBeenCalledWith({ title: 'Backup tape lost', awareAt: undefined, places: ['public.people', 'public.orders'] }))
    expect(screen.getByTestId('clock-3-dpdp-board').textContent).toContain('late by 10h00m')
    expect(screen.getByTestId('clock-3-gdpr-authority').textContent).toContain('62h00m left')
    fireEvent.click(within(screen.getByTestId('breach-3')).getByRole('button', { name: 'Show' }))
    const acts = screen.getByTestId('breach-actions-3')
    fireEvent.click(within(acts).getByRole('button', { name: 'The authority is notified' }))
    await waitFor(() => expect(updateBreach).toHaveBeenCalledWith(3, expect.objectContaining({ authorityAt: expect.stringMatching(/Z$/) })))
    expect((within(acts).getByRole('button', { name: 'Not told (Art. 34(3))' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(within(acts).getByLabelText('Breach why'), { target: { value: 'encrypted: no high risk' } })
    fireEvent.click(within(acts).getByRole('button', { name: 'Not told (Art. 34(3))' }))
    await waitFor(() => expect(updateBreach).toHaveBeenCalledWith(3, { peopleWhy: 'encrypted: no high risk', peopleTold: 'no' }))
  })

  it('shows who read its tables, closes it with a reason, and sets the warnings’ address', async () => {
    vi.mocked(breachReads).mockResolvedValue({ readers: [{ login: 'app', table: 'public.people', reads: 12, writes: 1, first: '2026-11-30T10:00:00Z', last: '2026-12-01T08:00:00Z' }], notes: ['audit log only'] })
    vi.mocked(closeBreach).mockResolvedValue({ ...breach, state: 'closed' })
    vi.mocked(setBreachNotify).mockResolvedValue({ url: 'https://hooks.example/fox', secret: 'ab'.repeat(32) })
    render(<MemoryRouter><Breaches /></MemoryRouter>)
    fireEvent.click(within(await screen.findByTestId('breach-3')).getByRole('button', { name: 'Show' }))
    fireEvent.click(screen.getByRole('button', { name: 'Who read its tables' }))
    expect((await screen.findByTestId('breach-reads-3')).textContent).toContain('app')
    fireEvent.change(screen.getByLabelText('Breach why'), { target: { value: 'authority told, contained' } })
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(closeBreach).toHaveBeenCalledWith(3, 'authority told, contained'))
    fireEvent.change(screen.getByLabelText('Warnings address'), { target: { value: 'https://hooks.example/fox' } })
    fireEvent.click(screen.getByRole('button', { name: 'Send warnings there' }))
    expect((await screen.findByTestId('breach-key')).textContent).toContain('ab'.repeat(32))
  })

  it('puts an open breach’s most pressing clock on every page', async () => {
    render(<MemoryRouter><BreachBanner /></MemoryRouter>)
    const b = await screen.findByTestId('breach-banner')
    expect(b.textContent).toContain('Breach #3: Laptop stolen')
    expect(b.textContent).toContain('Intimate the Data Protection Board without delay: late by 10h00m')
  })

  it('shows nothing when none is open, or the register is not the reader’s', async () => {
    vi.mocked(getBreaches).mockRejectedValue(new Error('the breach register is for admins'))
    render(<MemoryRouter><BreachBanner /></MemoryRouter>)
    await new Promise(r => setTimeout(r, 20))
    expect(screen.queryByTestId('breach-banner')).toBeNull()
  })
})
