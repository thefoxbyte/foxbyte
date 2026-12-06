// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getPrivacyRequests: vi.fn(), restrictPerson: vi.fn(), liftRestriction: vi.fn(), exportRestricted: vi.fn(), rectifyPerson: vi.fn() }
})

import { exportRestricted, getPrivacyRequests, liftRestriction, rectifyPerson, restrictPerson, type PrivacyRequest } from '../api'
import PrivacyRights, { parseValues } from './PrivacyRights'

const grounds = {
  restrictGrounds: [{ value: '18a', label: 'The person contests the data’s accuracy (Art. 18(1)(a))' }, { value: '18d', label: 'The person objected (Art. 18(1)(d))' }],
  useGrounds: [{ value: 'claims', label: 'Legal claims (Art. 18(2))' }, { value: 'consent', label: 'The person’s consent (Art. 18(2))' }],
}
const restriction: PrivacyRequest = {
  id: 4, kind: 'restrict', state: 'active', refs: [{ categories: ['email'], last4: 'e.eu' }], ground: '18a', note: '', places: [],
  branches: [{ branch: 'main', rows: 3, tables: ['public.people'] }, { branch: 'dev', rows: 3, tables: ['public.people'] }], rows: 6,
  createdBy: 'dpo@x', createdAt: '2026-12-01T10:00:00Z',
}

describe('restriction and correction', () => {
  beforeEach(() => { vi.mocked(getPrivacyRequests).mockResolvedValue({ requests: [restriction], ...grounds }) })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('reads the values one a line, a category before a colon', () => {
    expect(parseValues('email:ana@x.eu\n\n 9876543210 ')).toEqual([{ category: 'email', value: 'ana@x.eu' }, { category: '', value: '9876543210' }])
  })

  it('restricts a person on a ground, and corrects one', async () => {
    vi.mocked(restrictPerson).mockResolvedValue(restriction)
    vi.mocked(rectifyPerson).mockResolvedValue({ ...restriction, id: 5, kind: 'rectify', state: 'applied', ground: '', places: ['public.people.phone'], rows: 2 })
    render(<PrivacyRights gdpr />)
    const r = await screen.findByTestId('restrict-form')
    fireEvent.change(within(r).getByLabelText('Values to restrict'), { target: { value: 'email:ana@example.eu' } })
    fireEvent.change(within(r).getByLabelText('Restriction ground'), { target: { value: '18d' } })
    fireEvent.click(within(r).getByRole('button', { name: 'Restrict' }))
    await waitFor(() => expect(restrictPerson).toHaveBeenCalledWith([{ category: 'email', value: 'ana@example.eu' }], '18d', ''))
    expect((await screen.findByTestId('rights-msg')).textContent).toContain('Restricted: 6 row(s) on 2 branch(es).')
    const c = screen.getByTestId('rectify-form')
    fireEvent.change(within(c).getByLabelText('Values to correct'), { target: { value: 'email:ana@example.eu' } })
    fireEvent.change(within(c).getByLabelText('Corrections'), { target: { value: 'public.people.phone=+49 151 0000000\n' } })
    fireEvent.click(within(c).getByRole('button', { name: 'Correct' }))
    await waitFor(() => expect(rectifyPerson).toHaveBeenCalledWith([{ category: 'email', value: 'ana@example.eu' }], ['public.people.phone=+49 151 0000000'], ''))
    expect(screen.getByTestId('privacy-request-4').textContent).toContain('email ending e.eu, 6 row(s) on 2 branch(es)')
  })

  it('uses a restricted person’s rows only on an Article 18(2) ground, with a reason; lifts with one', async () => {
    vi.mocked(exportRestricted).mockResolvedValue({ branch: 'main', made: '', by: 'dpo@x', laws: [], refs: [], tables: [], rows: 3, elsewhere: [], limits: [] })
    vi.mocked(liftRestriction).mockResolvedValue({ ...restriction, state: 'lifted' })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    render(<PrivacyRights gdpr />)
    const row = await screen.findByTestId('privacy-request-4')
    fireEvent.click(within(row).getByRole('button', { name: 'Use under Art. 18(2)…' }))
    const f = screen.getByTestId('request-action')
    expect((within(f).getByRole('button', { name: 'Read #4' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(within(f).getByLabelText('Use ground'), { target: { value: 'consent' } })
    fireEvent.change(within(f).getByLabelText('Why'), { target: { value: 'the person asked, in writing' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Read #4' }))
    await waitFor(() => expect(exportRestricted).toHaveBeenCalledWith(4, 'consent', 'the person asked, in writing', 'main'))
    expect(click).toHaveBeenCalled()
    fireEvent.click(within(screen.getByTestId('privacy-request-4')).getByRole('button', { name: 'Lift…' }))
    fireEvent.change(within(screen.getByTestId('request-action')).getByLabelText('Why'), { target: { value: 'accuracy confirmed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Lift #4' }))
    await waitFor(() => expect(liftRestriction).toHaveBeenCalledWith(4, 'accuracy confirmed'))
    click.mockRestore()
  })

  it('restricts and corrects for a rights request, by its number', async () => {
    vi.mocked(restrictPerson).mockResolvedValue(restriction)
    vi.mocked(rectifyPerson).mockResolvedValue({ ...restriction, id: 5, kind: 'rectify', state: 'applied', ground: '', places: [], rows: 2 })
    render(<PrivacyRights gdpr />)
    const r = await screen.findByTestId('restrict-form')
    fireEvent.change(within(r).getByLabelText('Values to restrict'), { target: { value: 'email:ana@example.eu' } })
    fireEvent.change(within(r).getByLabelText('Rights request for the restriction'), { target: { value: '#12' } })
    fireEvent.click(within(r).getByRole('button', { name: 'Restrict' }))
    await waitFor(() => expect(restrictPerson).toHaveBeenCalledWith([{ category: 'email', value: 'ana@example.eu' }], '18a', '', 12))
    const c = screen.getByTestId('rectify-form')
    fireEvent.change(within(c).getByLabelText('Values to correct'), { target: { value: 'email:ana@example.eu' } })
    fireEvent.change(within(c).getByLabelText('Corrections'), { target: { value: 'public.people.phone=1' } })
    fireEvent.change(within(c).getByLabelText('Rights request for the correction'), { target: { value: '13' } })
    fireEvent.click(within(c).getByRole('button', { name: 'Correct' }))
    await waitFor(() => expect(rectifyPerson).toHaveBeenCalledWith([{ category: 'email', value: 'ana@example.eu' }], ['public.people.phone=1'], '', 13))
  })

  it('offers no restriction where the GDPR is not followed; correction serves the DPDP Act too', async () => {
    render(<PrivacyRights gdpr={false} />)
    expect(await screen.findByTestId('rectify-form')).toBeTruthy()
    expect(screen.queryByTestId('restrict-form')).toBeNull()
  })
})
