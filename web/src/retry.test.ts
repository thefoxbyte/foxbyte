// SPDX-License-Identifier: AGPL-3.0-or-later
//
// F12: a finding's samples asked once more when the browser lost the request
// (a TypeError, "Failed to fetch"), and never when the engine answered.
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { ApiError, checkBlackboxHead, getFinding, getOnceMore, getPipelineHistory, getSamples, retryWaitMs } from './api'

const realFetch = globalThis.fetch
const ok = (body: unknown) => ({ ok: true, status: 200, text: async () => JSON.stringify(body) })

beforeEach(() => { retryWaitMs.value = 0 })
afterEach(() => { globalThis.fetch = realFetch })

it('asks for the samples once more when the first request is lost', async () => {
  const f = vi.fn()
    .mockRejectedValueOnce(new TypeError('Failed to fetch'))
    .mockResolvedValueOnce(ok({ read: 1, as: 'owner@example.com', samples: [{ masked: 'a***', matches: true }] }))
  globalThis.fetch = f as unknown as typeof fetch
  const s = await getSamples('main', 7)
  expect(s.samples).toHaveLength(1)
  expect(f).toHaveBeenCalledTimes(2)
  expect(String(f.mock.calls[1][0])).toContain('/personal-data/findings/7/samples?n=5')
})

it('the finding itself too', async () => {
  const f = vi.fn()
    .mockRejectedValueOnce(new TypeError('Failed to fetch'))
    .mockResolvedValueOnce(ok({ decisions: [] }))
  globalThis.fetch = f as unknown as typeof fetch
  await expect(getFinding('main', 7)).resolves.toEqual({ decisions: [] })
  expect(f).toHaveBeenCalledTimes(2)
})

it("a pipeline's kept branch history too", async () => {
  const f = vi.fn()
    .mockRejectedValueOnce(new TypeError('Failed to fetch'))
    .mockResolvedValueOnce(ok({ runs: [] }))
  globalThis.fetch = f as unknown as typeof fetch
  await expect(getPipelineHistory('p1')).resolves.toEqual({ runs: [] })
  expect(String(f.mock.calls[1][0])).toContain('/api/pipelines/p1/history')
})

it("the Blackbox's record outside the database too", async () => {
  const f = vi.fn()
    .mockRejectedValueOnce(new TypeError('Failed to fetch'))
    .mockResolvedValueOnce(ok({ branch: 'b', limit: 'unsigned' }))
  globalThis.fetch = f as unknown as typeof fetch
  await expect(checkBlackboxHead('b')).resolves.toEqual({ branch: 'b', limit: 'unsigned' })
  expect(String(f.mock.calls[1][0])).toContain('/api/branches/b/ledger/head')
})

it('asks only once more: a second loss is shown', async () => {
  const f = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'))
  globalThis.fetch = f as unknown as typeof fetch
  await expect(getSamples('main', 7)).rejects.toThrow('Failed to fetch')
  expect(f).toHaveBeenCalledTimes(2)
})

it('never asks again when the engine answered, even with an error', async () => {
  const f = vi.fn().mockResolvedValue({ ok: false, status: 403, text: async () => JSON.stringify({ error: 'your role cannot read this location' }) })
  globalThis.fetch = f as unknown as typeof fetch
  await expect(getSamples('main', 7)).rejects.toThrow(ApiError)
  expect(f).toHaveBeenCalledTimes(1)
})

it('waits before asking again', async () => {
  retryWaitMs.value = 40
  let n = 0
  const t0 = Date.now()
  await expect(getOnceMore(async () => { if (n++ === 0) throw new TypeError('Failed to fetch'); return 'ok' })).resolves.toBe('ok')
  expect(Date.now() - t0).toBeGreaterThanOrEqual(35)
})
