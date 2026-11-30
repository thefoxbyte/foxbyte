// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getAccount: vi.fn(), getSSOProviders: vi.fn(), setSSOProvider: vi.fn(), removeSSOProvider: vi.fn() }
})

import { getAccount, getSSOProviders, removeSSOProvider, setSSOProvider, type SSOProvider } from '../api'
import { ConfirmProvider } from '../confirm'
import SSO from './SSO'

const corp: SSOProvider = {
  name: 'corp', label: 'Corp staff', issuer: 'https://idp.corp.example', clientId: 'fox', domains: ['corp.example'],
  trustMfa: true, hasSecret: true, redirect: 'https://fox.corp.example/auth/sso/corp/callback', created: 0, updated: 0, updatedBy: 'a@corp.example',
}

function page() { render(<MemoryRouter><ConfirmProvider><SSO /></ConfirmProvider></MemoryRouter>) }

describe('Single sign-on', () => {
  beforeEach(() => {
    vi.mocked(getAccount).mockResolvedValue({ admin: true })
    vi.mocked(getSSOProviders).mockResolvedValue({ providers: [], available: true, redirectBase: 'https://fox.corp.example/auth/sso/' })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('adds a provider with a reason, and shows the redirect address to register', async () => {
    vi.mocked(setSSOProvider).mockResolvedValue({ provider: corp })
    page()
    const form = await screen.findByTestId('sso-form')
    fireEvent.change(within(form).getByLabelText('Provider name'), { target: { value: 'corp' } })
    expect(form.textContent).toContain('https://fox.corp.example/auth/sso/corp/callback')
    fireEvent.change(within(form).getByLabelText('Provider label'), { target: { value: 'Corp staff' } })
    fireEvent.change(within(form).getByLabelText('Issuer'), { target: { value: 'https://idp.corp.example' } })
    fireEvent.change(within(form).getByLabelText('Client id'), { target: { value: 'fox' } })
    fireEvent.change(within(form).getByLabelText('Client secret'), { target: { value: 's3cret' } })
    fireEvent.change(within(form).getByLabelText('Email domains'), { target: { value: 'corp.example, corp.in' } })
    const add = within(form).getByRole('button', { name: 'Add' }) as HTMLButtonElement
    expect(add.disabled).toBe(true)
    fireEvent.change(within(form).getByLabelText('Why the providers change'), { target: { value: 'staff sign-in' } })
    vi.mocked(getSSOProviders).mockResolvedValue({ providers: [corp], available: true, redirectBase: 'https://fox.corp.example/auth/sso/' })
    fireEvent.click(add)
    await waitFor(() => expect(setSSOProvider).toHaveBeenCalledWith('corp', {
      label: 'Corp staff', issuer: 'https://idp.corp.example', clientId: 'fox', secret: 's3cret',
      domains: ['corp.example', 'corp.in'], trustMfa: true, reason: 'staff sign-in',
    }))
    expect((await screen.findByTestId('sso-msg')).textContent).toContain('Register https://fox.corp.example/auth/sso/corp/callback')
    expect(screen.getByTestId('sso-corp').textContent).toContain('trusted when used')
  })

  it('edits one keeping its secret, and removes one only with a reason', async () => {
    vi.mocked(getSSOProviders).mockResolvedValue({ providers: [corp], available: true, redirectBase: 'https://fox.corp.example/auth/sso/' })
    vi.mocked(setSSOProvider).mockResolvedValue({ provider: { ...corp, trustMfa: false } })
    vi.mocked(removeSSOProvider).mockResolvedValue({ removed: 'corp' })
    page()
    const row = await screen.findByTestId('sso-corp')
    fireEvent.click(within(row).getByRole('button', { name: 'Edit' }))
    const form = screen.getByTestId('sso-form')
    expect((within(form).getByLabelText('Provider name') as HTMLInputElement).disabled).toBe(true)
    fireEvent.click(within(form).getByLabelText("Trust the provider's second factor"))
    fireEvent.change(within(form).getByLabelText('Why the providers change'), { target: { value: 'ask ours' } })
    fireEvent.click(within(form).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(setSSOProvider).toHaveBeenCalledWith('corp', expect.objectContaining({ secret: '', trustMfa: false, reason: 'ask ours' })))

    fireEvent.click(within(await screen.findByTestId('sso-corp')).getByRole('button', { name: 'Remove…' }))
    expect((await screen.findByTestId('sso-err')).textContent).toContain('Say why it goes first')
    fireEvent.change(screen.getByLabelText('Why the providers change'), { target: { value: 'moved to Entra' } })
    fireEvent.click(within(screen.getByTestId('sso-corp')).getByRole('button', { name: 'Remove…' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removeSSOProvider).toHaveBeenCalledWith('corp', 'moved to Entra'))
  })

  it('says the providers are an admin’s', async () => {
    vi.mocked(getAccount).mockResolvedValue({ admin: false })
    page()
    expect(await screen.findByTestId('sso-not-admin')).toBeTruthy()
    expect(getSSOProviders).not.toHaveBeenCalled()
  })
})
