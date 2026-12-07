// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Verify on the Blackbox page: the hash chain, then the newest entry against
// the record kept outside the database (review B2), which catches entries
// removed from the end — a chain that still verifies.
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import type { BlackboxHeadCheck, LedgerVerify } from '../api'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual,
    getLedger: vi.fn(async () => ({ columns: [], rows: [] })),
    getBranches: vi.fn(async () => [{ name: 'main', primary: true, agent: false, state: 'running', used: '1G', refer: '1G', connections: 0, port: '5432' }]),
    verifyLedger: vi.fn(),
    checkBlackboxHead: vi.fn(),
    branchBeforeEntry: vi.fn(),
  }
})

import Ledger from './Ledger'
import { checkBlackboxHead, verifyLedger } from '../api'

const mockVerify = vi.mocked(verifyLedger)
const mockHead = vi.mocked(checkBlackboxHead)
const LIMIT = "the record is unsigned: it holds against the database's own users, not against root on this machine"
const intact: LedgerVerify = { legacy: 0, chained: 12, broken: 0, firstBroken: '' }
const head = (over: Partial<BlackboxHeadCheck> = {}): BlackboxHeadCheck => ({
  branch: 'main', record: { id: 12, hash: 'ab', at: '', since: '' }, limit: LIMIT, ...over,
})

const verify = async () => {
  render(<MemoryRouter><Ledger /></MemoryRouter>)
  fireEvent.click(await screen.findByRole('button', { name: 'Verify' }))
}

// jsdom has no IntersectionObserver, which the page's endless scroll uses.
class NoObserver { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal('IntersectionObserver', NoObserver)

beforeEach(() => {
  mockVerify.mockReset(); mockHead.mockReset()
  mockVerify.mockResolvedValue(intact)
})
afterEach(cleanup)

it('says the newest entry matches the record outside the database', async () => {
  mockHead.mockResolvedValue(head())
  await verify()
  expect(await screen.findByText(/Newest entry #12 matches the record outside/)).toBeTruthy()
  expect(screen.getByText(/Hash chain intact on main/)).toBeTruthy()
  expect(mockHead).toHaveBeenCalledWith('main')
})

it('says when it started the record', async () => {
  mockHead.mockResolvedValue(head({ started: true }))
  await verify()
  expect(await screen.findByText(/Newest entry #12 recorded outside/)).toBeTruthy()
})

it('reports entries removed from the end though the chain verifies, and how to accept it', async () => {
  mockHead.mockResolvedValue(head({ problem: 'entries removed: the record kept outside the database (2026-12-07 10:00:00Z) has entry #14 as the newest, and the Blackbox now ends at #12' }))
  await verify()
  const box = await screen.findByTestId('blackbox-head-problem')
  expect(box.textContent).toMatch(/verifies, but the record kept outside the database disagrees: entries removed/)
  expect(box.textContent).toContain('fox blackbox head accept main --reason')
  expect(box.textContent).toContain('not against root on this machine')
  expect(screen.queryByText(/Hash chain intact/)).toBeNull()
})

it('says a record it could not check, without undoing the chain', async () => {
  mockHead.mockRejectedValue(new Error('HTTP 500'))
  await verify()
  expect(await screen.findByText(/could not be checked: HTTP 500/)).toBeTruthy()
  expect(screen.getByText(/Hash chain intact on main/)).toBeTruthy()
})

it('says a busy branch was not checked', async () => {
  mockHead.mockResolvedValue(head({ skipped: 'the branch is busy with another command' }))
  await verify()
  expect(await screen.findByText(/was not checked: the branch is busy/)).toBeTruthy()
})

it('does not ask for the record when the chain is broken', async () => {
  mockVerify.mockResolvedValue({ legacy: 0, chained: 12, broken: 2, firstBroken: '7' })
  await verify()
  expect(await screen.findByText(/2 entries fail verification/)).toBeTruthy()
  expect(mockHead).not.toHaveBeenCalled()
})
