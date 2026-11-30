// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, me: vi.fn(), providers: vi.fn(), login: vi.fn(), mfaVerify: vi.fn() }
})

import { login, me, mfaVerify, providers } from '../api'
import { AuthProvider } from '../auth-context'
import Login from './Login'

function page(path = '/login') {
  render(
    <AuthProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/dashboard" element={<p>dashboard</p>} />
          <Route path="/security" element={<p>security page</p>} />
        </Routes>
      </MemoryRouter>
    </AuthProvider>,
  )
}

describe('Log in with a second factor', () => {
  beforeEach(() => {
    vi.mocked(me).mockResolvedValue({ user: null })
    vi.mocked(providers).mockResolvedValue({ github: false, google: false, signup: false, setup: false })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('asks for the second factor after the password, and signs in with it', async () => {
    vi.mocked(login).mockResolvedValue({ mfa: { methods: ['totp', 'recovery'] } })
    vi.mocked(mfaVerify).mockRejectedValueOnce(new Error('that code is not right, or was used already'))
      .mockResolvedValueOnce({ user: { id: 1, email: 'a@x.com' } })
    page()
    fireEvent.change(await screen.findByPlaceholderText('you@example.com'), { target: { value: 'a@x.com' } })
    fireEvent.change(screen.getByPlaceholderText('password'), { target: { value: 'password1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Log in' }))
    const step = await screen.findByTestId('mfa-step')
    expect(step.textContent).toContain('authenticator app')
    expect(step.textContent).toContain('recovery codes')
    expect(step.textContent).toContain('user mfa reset a@x.com')
    fireEvent.change(screen.getByLabelText('Code'), { target: { value: '000000' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText('that code is not right, or was used already')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Code'), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(mfaVerify).toHaveBeenLastCalledWith('123456'))
    expect(await screen.findByText('dashboard')).toBeTruthy()
  })

  it('sends an account the policy requires a factor of to Security', async () => {
    vi.mocked(login).mockResolvedValue({ user: { id: 1, email: 'admin@x.com' }, mfa: { enrol: true } })
    page()
    fireEvent.change(await screen.findByPlaceholderText('you@example.com'), { target: { value: 'admin@x.com' } })
    fireEvent.change(screen.getByPlaceholderText('password'), { target: { value: 'password1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Log in' }))
    expect(await screen.findByText('security page')).toBeTruthy()
  })

  it('a provider’s sign-in comes back asking for the second factor', async () => {
    page('/login?mfa=1')
    expect(await screen.findByTestId('mfa-step')).toBeTruthy()
  })
})

describe('Log in through the company’s provider', () => {
  beforeEach(() => { vi.mocked(me).mockResolvedValue({ user: null }) })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('offers each provider by its label, and says why one came back refused', async () => {
    vi.mocked(providers).mockResolvedValue({ github: false, google: false, signup: false, setup: false, sso: [{ name: 'corp', label: 'Corp staff' }] })
    page('/login?sso=no-account')
    const link = await screen.findByRole('link', { name: 'Sign in with Corp staff' })
    expect(link.getAttribute('href')).toContain('/auth/sso/corp')
    expect(screen.getByText(/There is no FoxByte account for this email/)).toBeTruthy()
  })

  it('offers none when none is set up', async () => {
    vi.mocked(providers).mockResolvedValue({ github: false, google: false, signup: false, setup: false, sso: [] })
    page()
    await screen.findByPlaceholderText('you@example.com')
    expect(screen.queryByTestId('sso-buttons')).toBeNull()
  })
})
