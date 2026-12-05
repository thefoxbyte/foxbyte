// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getAccount: vi.fn(), getPrivacy: vi.fn(), setPrivacyLaws: vi.fn(), setPrivacyController: vi.fn(), accessRequest: vi.fn(), getBranches: vi.fn() }
})

import { accessRequest, getAccount, getBranches, getPrivacy, setPrivacyController, setPrivacyLaws, type AccessExport, type PrivacySettings } from '../api'
import Privacy, { accessCSV } from './Privacy'

const ctl = { name: '', contact: '', dpo: '', representative: '', measures: '' }
const settings = (laws: string[]): PrivacySettings => ({ laws, controller: ctl })
const gdpr = { bases: [], conditions: [], special: [], safeguards: [] }
const exp: AccessExport = {
  branch: 'main', made: '', by: 'a@x', laws: ['gdpr'], refs: [{ categories: ['email'], last4: '.com' }], rows: 2,
  tables: [{ schema: 'public', table: 'users', why: 'holds the value in email', depth: 0, rows: [{ id: 7, email: 'asha@x.com', note: '=1+1' }], entry: null },
    { schema: 'public', table: 'orders', why: 'refers to public.users', depth: 1, rows: [{ id: 9, total: 3.5 }], entry: null }],
  elsewhere: [{ branch: 'dev', rows: 1 }, { branch: 'old', rows: -1, note: 'not searched: exited' }], limits: ['a limit'],
  mentions: [{ schema: 'public', table: 'tickets', column: 'body', rows: 1, keyColumns: ['id'], keys: [['7']] }],
}

function page() { render(<MemoryRouter><Privacy /></MemoryRouter>) }

describe('Privacy', () => {
  beforeEach(() => {
    vi.mocked(getAccount).mockResolvedValue({ admin: true })
    vi.mocked(getBranches).mockResolvedValue([])
    vi.mocked(getPrivacy).mockResolvedValue({ settings: settings(['dpdp']), gdpr })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('chooses the laws with a reason, then names the controller for the record', async () => {
    vi.mocked(setPrivacyLaws).mockResolvedValue(settings(['dpdp', 'gdpr']))
    vi.mocked(setPrivacyController).mockResolvedValue(settings(['dpdp', 'gdpr']))
    page()
    const laws = await screen.findByTestId('privacy-laws')
    expect(screen.queryByTestId('privacy-controller')).toBeNull()
    fireEvent.click(within(laws).getByLabelText('The GDPR (EU)'))
    const save = within(laws).getByRole('button', { name: 'Save the laws' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'EU customers' } })
    vi.mocked(getPrivacy).mockResolvedValue({ settings: settings(['dpdp', 'gdpr']), gdpr })
    fireEvent.click(save)
    await waitFor(() => expect(setPrivacyLaws).toHaveBeenCalledWith(['dpdp', 'gdpr'], 'EU customers'))
    const c = await screen.findByTestId('privacy-controller')
    expect(within(c).getByTestId('record-csv').getAttribute('href')).toContain('/privacy/record?format=csv')
    fireEvent.change(within(c).getByLabelText('Controller'), { target: { value: 'Acme Ltd' } })
    fireEvent.change(within(c).getByLabelText('DPO contact'), { target: { value: 'dpo@acme.example' } })
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'the record' } })
    fireEvent.click(within(c).getByRole('button', { name: 'Save the controller' }))
    await waitFor(() => expect(setPrivacyController).toHaveBeenCalledWith(expect.objectContaining({ name: 'Acme Ltd', dpo: 'dpo@acme.example' }), 'the record'))
  })

  it('names who answers for a DPDP-only install, for the breach notices', async () => {
    vi.mocked(setPrivacyController).mockResolvedValue(settings(['dpdp']))
    page()
    const f = await screen.findByTestId('privacy-fiduciary')
    expect(screen.queryByTestId('privacy-controller')).toBeNull()
    fireEvent.change(within(f).getByLabelText('Organisation'), { target: { value: 'Acme Lending' } })
    fireEvent.change(within(f).getByLabelText('Contact for questions'), { target: { value: 'privacy@acme.example' } })
    const save = within(f).getByRole('button', { name: 'Save' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'breach notices' } })
    fireEvent.click(save)
    await waitFor(() => expect(setPrivacyController).toHaveBeenCalledWith(expect.objectContaining({ name: 'Acme Lending', contact: 'privacy@acme.example' }), 'breach notices'))
    expect((await screen.findByTestId('privacy-msg')).textContent).toBe('Breach notices name Acme Lending.')
  })

  it('finds a person’s data, shows the other branches, and keeps nothing on screen once cleared', async () => {
    vi.mocked(accessRequest).mockResolvedValue(exp)
    page()
    const f = await screen.findByTestId('privacy-access')
    fireEvent.change(within(f).getByLabelText('Values'), { target: { value: 'email:asha@x.com\n9876543210' } })
    fireEvent.change(within(f).getByLabelText('Access note'), { target: { value: 'ticket 4711' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Find their data' }))
    await waitFor(() => expect(accessRequest).toHaveBeenCalledWith('main',
      [{ category: 'email', value: 'asha@x.com' }, { category: '', value: '9876543210' }], 'ticket 4711'))
    const r = await screen.findByTestId('access-result')
    expect(r.textContent).toContain('2 row(s) in 2 table(s) on main, for email ending .com')
    expect(screen.getByTestId('access-mentions').textContent).toContain('public.tickets.body: 1 row(s), id 7')
    expect(screen.getByTestId('access-elsewhere').textContent).toContain('dev (1), old (not searched: exited)')
    expect((within(f).getByLabelText('Values') as HTMLTextAreaElement).value).toBe('')
    fireEvent.click(within(r).getByRole('button', { name: 'Clear' }))
    expect(screen.queryByTestId('access-result')).toBeNull()
  })

  it('writes the export as CSV one value a line, a formula made harmless', () => {
    const csv = accessCSV(exp)
    expect(csv).toContain('schema,table,row,column,value')
    expect(csv).toContain('public,users,1,email,asha@x.com')
    expect(csv).toContain("public,users,1,note,'=1+1")
    expect(csv).toContain('public,orders,1,total,3.5')
  })

  it('is an admin’s', async () => {
    vi.mocked(getAccount).mockResolvedValue({ admin: false })
    page()
    expect(await screen.findByTestId('privacy-not-admin')).toBeTruthy()
    expect(getPrivacy).not.toHaveBeenCalled()
  })
})
