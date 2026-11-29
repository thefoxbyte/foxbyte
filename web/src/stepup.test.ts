// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A step-up (point 15): a request refused with {stepup: true} asks the
// registered handler for a fresh second factor and is sent again once; one
// the handler declines is refused as it was.
import { afterEach, expect, it, vi } from 'vitest'
import { ApiError, onStepUp, unmaskAccount } from './api'

const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch; onStepUp(null) })

function replies(...rs: { status: number; body: unknown }[]) {
  const f = vi.fn()
  for (const r of rs) {
    f.mockResolvedValueOnce({ ok: r.status < 300, status: r.status, text: async () => JSON.stringify(r.body) })
  }
  globalThis.fetch = f as unknown as typeof fetch
  return f
}

it('asks for a step-up and sends the request again', async () => {
  const f = replies({ status: 403, body: { error: 'confirm it is you', stepup: true } }, { status: 200, body: { ok: true } })
  const ask = vi.fn(async () => true)
  onStepUp(ask)
  await expect(unmaskAccount('alice@x.com', 'main', false)).resolves.toEqual({ ok: true })
  expect(ask).toHaveBeenCalledTimes(1)
  expect(f).toHaveBeenCalledTimes(2)
})

it('a declined step-up is refused, and asked once only', async () => {
  replies({ status: 403, body: { error: 'confirm it is you', stepup: true } })
  const ask = vi.fn(async () => false)
  onStepUp(ask)
  await expect(unmaskAccount('alice@x.com', 'main', false)).rejects.toThrow(ApiError)
  expect(ask).toHaveBeenCalledTimes(1)
})
