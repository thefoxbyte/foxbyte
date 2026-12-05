// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual,
    getMFA: vi.fn(), beginTOTP: vi.fn(), confirmTOTP: vi.fn(), removeTOTP: vi.fn(), newRecoveryCodes: vi.fn(),
    getAccount: vi.fn(), getMFAPolicy: vi.fn(), setMFAPolicy: vi.fn(), listUsers: vi.fn(), resetUserMFA: vi.fn(),
  }
})

import { beginTOTP, confirmTOTP, getAccount, getMFA, getMFAPolicy, listUsers, resetUserMFA, setMFAPolicy, type MFAStatus } from '../api'
import { ConfirmProvider } from '../confirm'
import Security from './Security'
import { decodeQRPath } from '../../tests/qrdecode'

const status = (o: Partial<MFAStatus> = {}): MFAStatus => ({ totp: false, passkeys: [], recovery: 0, required: true, policy: 'admins', methods: [], ...o })

function page(path = '/security') { render(<MemoryRouter initialEntries={[path]}><ConfirmProvider><Security /></ConfirmProvider></MemoryRouter>) }

describe('Security', () => {
  beforeEach(() => {
    vi.mocked(getAccount).mockResolvedValue({ admin: false })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('says the policy requires a factor, sets up an authenticator app, and shows the recovery codes once', async () => {
    vi.mocked(getMFA).mockResolvedValue(status())
    vi.mocked(beginTOTP).mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: 'otpauth://totp/FoxByte:a%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=FoxByte' })
    vi.mocked(confirmTOTP).mockResolvedValue({ recovery: ['abcde-fghij', 'klmno-pqrst'] })
    page('/security?enrol=1')
    expect((await screen.findByTestId('mfa-enrol')).textContent).toContain('must set up a second factor')
    fireEvent.click(screen.getByRole('button', { name: 'Set up an authenticator app' }))
    expect((await screen.findByTestId('mfa-secret')).textContent).toBe('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP')
    expect(screen.getByTestId('mfa-uri').getAttribute('href')).toContain('otpauth://totp/')
    const qr = screen.getByTestId('mfa-qr')
    expect(qr.tagName.toLowerCase()).toBe('svg')
    expect(qr.querySelector('title')?.textContent).toBe('QR code for your authenticator app')
    const paths = qr.querySelectorAll('path')
    expect(decodeQRPath(qr.getAttribute('viewBox') ?? '', paths[paths.length - 1].getAttribute('d') ?? ''))
      .toBe('otpauth://totp/FoxByte:a%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=FoxByte')
    const confirmBtn = screen.getByRole('button', { name: 'Confirm' }) as HTMLButtonElement
    expect(confirmBtn.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Code from the app'), { target: { value: '123456' } })
    vi.mocked(getMFA).mockResolvedValue(status({ totp: true, since: '2026-11-29T10:00:00Z', recovery: 2, methods: ['totp', 'recovery'] }))
    fireEvent.click(confirmBtn)
    await waitFor(() => expect(confirmTOTP).toHaveBeenCalledWith('123456'))
    const codes = await screen.findByTestId('mfa-recovery-codes')
    expect(codes.textContent).toContain('abcde-fghij')
    await waitFor(() => expect(screen.queryByTestId('mfa-enrol')).toBeNull())
    fireEvent.click(within(codes).getByRole('button', { name: 'I have kept them' }))
    expect(screen.queryByTestId('mfa-recovery-codes')).toBeNull()
  })

  it('lets an admin set the policy with a reason, and reset an account’s factor', async () => {
    vi.mocked(getMFA).mockResolvedValue(status({ totp: true, recovery: 10, methods: ['totp', 'recovery'] }))
    vi.mocked(getAccount).mockResolvedValue({ admin: true })
    vi.mocked(getMFAPolicy).mockResolvedValue({ policy: 'admins' })
    vi.mocked(listUsers).mockResolvedValue({ users: [
      { id: 2, email: 'bob@x.com', created: 0, keys: 0, branches: 0, mfa: status({ totp: true, recovery: 9, required: false, methods: ['totp'] }) },
      { id: 3, email: 'cy@x.com', created: 0, keys: 0, branches: 0, mfa: status({ required: true }) },
    ] })
    vi.mocked(setMFAPolicy).mockResolvedValue({ policy: 'everyone' })
    vi.mocked(resetUserMFA).mockResolvedValue({ reset: 'bob@x.com' })
    page()
    const admin = await screen.findByTestId('mfa-admin')
    await waitFor(() => expect(within(admin).getByTestId('mfa-user-cy@x.com').textContent).toContain('yes, none set up'))
    expect(within(within(admin).getByTestId('mfa-user-cy@x.com')).queryByRole('button', { name: 'Reset…' })).toBeNull()
    fireEvent.change(within(admin).getByLabelText('Second-factor policy'), { target: { value: 'everyone' } })
    const save = within(admin).getByRole('button', { name: 'Save' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fireEvent.change(within(admin).getByLabelText('Why the policy changes'), { target: { value: 'audit finding 4' } })
    fireEvent.click(save)
    await waitFor(() => expect(setMFAPolicy).toHaveBeenCalledWith('everyone', 'audit finding 4'))
    const bob = within(admin).getByTestId('mfa-user-bob@x.com')
    fireEvent.click(within(bob).getByRole('button', { name: 'Reset…' }))
    fireEvent.change(within(bob).getByLabelText('Why reset bob@x.com'), { target: { value: 'lost phone' } })
    fireEvent.click(within(bob).getByRole('button', { name: 'Reset' }))
    await waitFor(() => expect(resetUserMFA).toHaveBeenCalledWith(2, 'lost phone'))
  })
})
