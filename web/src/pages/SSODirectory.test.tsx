// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual, getGroupMaps: vi.fn(), addGroupMap: vi.fn(), removeGroupMap: vi.fn(), getEnforced: vi.fn(), enforceDomain: vi.fn(),
    unenforceDomain: vi.fn(), getLDAP: vi.fn(), setLDAP: vi.fn(), removeLDAP: vi.fn(), sweepNow: vi.fn(),
  }
})

import { addGroupMap, enforceDomain, getEnforced, getGroupMaps, getLDAP, setLDAP, sweepNow, type LDAPSettings, type SSOProvider } from '../api'
import { ConfirmProvider } from '../confirm'
import SSODirectory from './SSODirectory'

const corp: SSOProvider = {
  name: 'corp', label: 'Corp staff', issuer: 'https://idp.corp.example', clientId: 'fox', domains: ['corp.example'],
  trustMfa: true, hasSecret: true, redirect: '', created: 0, updated: 0, updatedBy: '',
}
const dir: LDAPSettings = {
  url: 'ldaps://dc.corp.example', startTls: false, bindDn: 'cn=fox', base: 'dc=corp,dc=example', userFilter: '(mail={email})',
  disabledFilter: '', groupBase: '', domains: ['corp.example'], updated: 0, updatedBy: '', lastSweep: 0, lastResult: '',
}

function page() { render(<ConfirmProvider><SSODirectory providers={[corp]} licensed /></ConfirmProvider>) }

describe('Groups, enforced domains and the directory', () => {
  beforeEach(() => {
    vi.mocked(getGroupMaps).mockResolvedValue({ groups: [] })
    vi.mocked(getEnforced).mockResolvedValue({ enforced: [] })
    vi.mocked(getLDAP).mockResolvedValue({ ldap: null })
  })
  afterEach(() => { cleanup(); vi.clearAllMocks() })

  it('maps a group to a vault grant, with a reason', async () => {
    vi.mocked(addGroupMap).mockResolvedValue({ group: { id: 1, source: 'corp', group: 'aadhaar-readers', grant: 'vault-detokenise', vaultKind: 'aadhaar', created: 0, createdBy: '' } })
    page()
    const g = await screen.findByTestId('sso-groups')
    fireEvent.change(within(g).getByLabelText('Group name'), { target: { value: 'aadhaar-readers' } })
    fireEvent.change(within(g).getByLabelText('Group grant'), { target: { value: 'vault-detokenise' } })
    fireEvent.change(within(g).getByLabelText('Vault kind'), { target: { value: 'aadhaar' } })
    fireEvent.click(within(g).getByRole('button', { name: 'Add' }))
    expect((await screen.findByTestId('ssod-err')).textContent).toContain('Say why first')
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'the KYC team' } })
    fireEvent.click(within(g).getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(addGroupMap).toHaveBeenCalledWith('corp', 'aadhaar-readers', 'vault-detokenise:aadhaar', 'the KYC team'))
    expect((await screen.findByTestId('ssod-msg')).textContent).toContain('get vault-detokenise:aadhaar at their next sign-in')
  })

  it('enforces a domain only after saying admins are included and how to undo it', async () => {
    vi.mocked(enforceDomain).mockResolvedValue({ domain: 'corp.example' })
    page()
    const e = await screen.findByTestId('sso-enforced')
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'audit finding 12' } })
    fireEvent.change(within(e).getByLabelText('Domain to enforce'), { target: { value: 'Corp.Example' } })
    fireEvent.click(within(e).getByRole('button', { name: 'Enforce…' }))
    expect((await screen.findByText(/admins too, will sign in only through corp/)).textContent).toContain('fox sso enforce off corp.example')
    fireEvent.click(screen.getByRole('button', { name: 'Enforce' }))
    await waitFor(() => expect(enforceDomain).toHaveBeenCalledWith('corp.example', 'corp', 'audit finding 12'))
  })

  it('sets the directory up, and checks it now', async () => {
    vi.mocked(setLDAP).mockResolvedValue({ ldap: dir })
    vi.mocked(sweepNow).mockResolvedValue({ at: '', checked: 3, leavers: ['erin@corp.example'], changes: ['alice@corp.example: admin, by group fox-admins (the directory)'], problems: [] })
    page()
    const l = await screen.findByTestId('sso-ldap')
    fireEvent.change(screen.getByLabelText('Why it changes'), { target: { value: 'leavers' } })
    fireEvent.change(within(l).getByLabelText('Directory address'), { target: { value: 'ldaps://dc.corp.example' } })
    fireEvent.change(within(l).getByLabelText('Service account DN'), { target: { value: 'cn=fox' } })
    fireEvent.change(within(l).getByLabelText('Service account password'), { target: { value: 'pw' } })
    fireEvent.change(within(l).getByLabelText('Directory base'), { target: { value: 'dc=corp,dc=example' } })
    fireEvent.change(within(l).getByLabelText('Directory domains'), { target: { value: 'corp.example' } })
    vi.mocked(getLDAP).mockResolvedValue({ ldap: dir })
    fireEvent.click(within(l).getByRole('button', { name: 'Set the directory up' }))
    await waitFor(() => expect(setLDAP).toHaveBeenCalledWith(expect.objectContaining({ url: 'ldaps://dc.corp.example', password: 'pw', domains: ['corp.example'], reason: 'leavers' })))
    expect((await screen.findByTestId('sso-ldap-now')).textContent).toContain('Not swept yet')
    fireEvent.click(within(l).getByRole('button', { name: 'Check now' }))
    const sw = await screen.findByTestId('sso-sweep')
    expect(sw.textContent).toContain('erin@corp.example has left')
    expect(sw.textContent).toContain('admin, by group fox-admins')
  })
})
