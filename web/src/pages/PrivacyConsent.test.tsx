// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, withdrawConsent: vi.fn(), showConsent: vi.fn() }
})

import { showConsent, withdrawConsent, type ConsentOutcome, type RightsRequest } from '../api'
import PrivacyConsent, { splitIDs } from './PrivacyConsent'

const request: RightsRequest = {
  id: 12, law: 'dpdp', kind: 'withdrawal', ref: 'CM-77812', identifierKind: 'email', identifierLast4: 'e.in',
  receivedAt: '2026-12-06T09:00:00Z', dueAt: '2027-03-06T09:00:00Z', filedBy: 'dpo@x', filedVia: 'console', filedAt: '2026-12-06T09:00:00Z',
  note: '', state: 'open', lawName: 'DPDP Act, 2023', what: 'Withdrawal of consent',
  clock: { due: '2027-03-06T09:00:00Z', basis: "FoxByte's default", law: false, state: 'due' }, links: null,
}
const acted: ConsentOutcome = {
  request: { ...request, verifiedAt: '2026-12-06T09:00:00Z' },
  plan: {
    tables: [{ table: 'public.newsletter', consentColumn: 'consent_id', consentIds: ['c-5521'], by: 'consent ID', action: 'delete' }],
    left: [{ table: 'public.kyc', why: 'kept by a law: PMLA s.12' }], readers: [],
  },
  restriction: {
    id: 7, kind: 'restrict', state: 'active', refs: [{ categories: ['email'], last4: 'e.in' }], ground: 'withdrawal', note: '',
    places: ['public.newsletter'], branches: [{ branch: 'main', rows: 2, tables: ['public.newsletter'] }], rows: 2,
    createdBy: 'dpo@x', createdAt: '2026-12-06T09:00:00Z',
  },
  erasure: { id: 31 } as ConsentOutcome['erasure'],
}

function page(laws = ['dpdp']) { render(<MemoryRouter><PrivacyConsent laws={laws} /></MemoryRouter>) }

describe('a consent withdrawn', () => {
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('reads consent IDs one a line or with commas', () => {
    expect(splitIDs('c-1, c-2\n\n c-3 ')).toEqual(['c-1', 'c-2', 'c-3'])
  })

  it('records a verified withdrawal: restricted at once, an erasure made, tables left said why', async () => {
    vi.mocked(withdrawConsent).mockResolvedValue(acted)
    page()
    const f = screen.getByTestId('consent-form')
    const go = within(f).getByRole('button', { name: 'Record the withdrawal' }) as HTMLButtonElement
    expect(go.disabled).toBe(true)
    fireEvent.change(within(f).getByLabelText('Values for the consent'), { target: { value: 'email:asha@example.in' } })
    fireEvent.change(within(f).getByLabelText('Consent IDs'), { target: { value: 'c-5521' } })
    fireEvent.change(within(f).getByLabelText('Consent reference'), { target: { value: 'CM-77812' } })
    fireEvent.click(within(f).getByLabelText('Person verified'))
    fireEvent.change(within(f).getByLabelText('Consent verified by'), { target: { value: 'the app' } })
    fireEvent.click(go)
    await waitFor(() => expect(withdrawConsent).toHaveBeenCalledWith({
      law: undefined, ref: 'CM-77812', note: '', values: [{ category: 'email', value: 'asha@example.in' }], consentIds: ['c-5521'],
      verified: { method: 'signed-in', by: 'the app' },
    }))
    const o = await screen.findByTestId('consent-outcome')
    expect(o.textContent).toContain('#12')
    expect(o.textContent).toContain('withdrawn from public.newsletter: found by consent ID; on erasure, deleted')
    expect(o.textContent).toContain('left: public.kyc, kept by a law: PMLA s.12')
    expect(within(o).getByTestId('consent-restricted').textContent).toContain('2 row(s) on 1 branch(es)')
    expect(within(o).getByTestId('consent-erasure').textContent).toContain('Erasure #31')
  })

  it('acts on a withdrawal filed before, by its number; says why one waits', async () => {
    vi.mocked(withdrawConsent).mockResolvedValue({ request, waiting: 'the person is not verified yet: verify them, then act on it' })
    page(['dpdp', 'gdpr'])
    const f = screen.getByTestId('consent-form')
    expect(within(f).getByLabelText('Consent law')).toBeTruthy()
    fireEvent.change(within(f).getByLabelText('Withdrawal request'), { target: { value: '#12' } })
    expect(within(f).queryByLabelText('Consent law')).toBeNull()
    expect(within(f).queryByLabelText('Person verified')).toBeNull()
    fireEvent.change(within(f).getByLabelText('Values for the consent'), { target: { value: 'asha@example.in' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Act on #12' }))
    await waitFor(() => expect(withdrawConsent).toHaveBeenCalledWith({ request: 12, values: [{ category: '', value: 'asha@example.in' }], consentIds: [] }))
    expect((await screen.findByTestId('consent-waiting')).textContent).toContain('not verified')
  })

  it("shows a person's consent: the IDs their rows hold, the notices, a notice not named", async () => {
    vi.mocked(showConsent).mockResolvedValue({
      refs: [{ categories: ['email'], last4: 'e.in' }],
      tables: [
        { table: 'public.newsletter', rows: 3, consentColumn: 'consent_id', ids: { 'c-5521': 2, '': 1 }, notices: [{ version: 'v3', from: '2026-04-01', ref: '' }] },
        { table: 'public.profile', rows: 1, notices: [] },
      ],
      withdrawals: [], restricted: [], limits: ['A consent ID shows what the row holds, not that the notice was read.'],
    })
    page()
    const f = screen.getByTestId('consent-form')
    fireEvent.change(within(f).getByLabelText('Values for the consent'), { target: { value: 'email:asha@example.in' } })
    fireEvent.click(within(f).getByRole('button', { name: 'Show their consent' }))
    await waitFor(() => expect(showConsent).toHaveBeenCalledWith([{ category: 'email', value: 'asha@example.in' }]))
    const p = await screen.findByTestId('consent-proof')
    const news = within(p).getByTestId('consent-table-public.newsletter')
    expect(news.textContent).toContain('consent_id c-5521: 2 row(s)')
    expect(news.textContent).toContain('consent_id (none): 1 row(s)')
    expect(news.textContent).toContain('v3 from 2026-04-01')
    expect(within(p).getByTestId('consent-table-public.profile').textContent).toContain('No notice version named')
    expect(p.textContent).toContain('not that the notice was read')
  })
})
