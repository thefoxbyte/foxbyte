// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getPipelineCDC: vi.fn(), setupPipelineCDC: vi.fn(), teardownPipelineCDC: vi.fn() }
})

import { getPipelineCDC, setupPipelineCDC, teardownPipelineCDC, type PipelineCDC } from '../api'
import PipelineCDCPanel, { humanSize } from './PipelineCDC'
import { tablesFromRows } from './LoadModes'

afterEach(() => { cleanup(); vi.clearAllMocks(); vi.restoreAllMocks() })

const plan = {
  publication: 'fox_pl_shop', slot: 'fox_pl_shop', tables: ['orders'], exists: false,
  sql: ['CREATE PUBLICATION fox_pl_shop FOR TABLE public.orders;', "SELECT pg_create_logical_replication_slot('fox_pl_shop', 'pgoutput');"],
}
const base: PipelineCDC = { branch: 'shop', setup: null, teardown_sql: ['DROP PUBLICATION IF EXISTS fox_pl_shop;'], max_retained_wal: 4 * 2 ** 30, max_idle: '72h0m0s' }
const setup = {
  branch: 'shop', slot: 'fox_pl_shop', publication: 'fox_pl_shop', tables: ['orders'], max_retained_wal: 2 ** 30, max_idle_ns: 0,
  created: 1, created_by: 'a@b.c', last_read: 1, dropped: 0,
}

describe('change data capture (point 2.3)', () => {
  it('stores a cdc table with its key and nothing an incremental one uses', () => {
    expect(tablesFromRows([{ table: 'orders', mode: 'cdc', key: ['id'], watermark: 'x', soft_delete: 'deleted_at', compare_keys: 3, lookback: '1m' }]))
      .toEqual({ orders: { mode: 'cdc', key: ['id'] } })
  })

  it('shows the SQL before setting up, and runs it only once confirmed', async () => {
    vi.mocked(getPipelineCDC).mockResolvedValue({ ...base, plan })
    vi.mocked(setupPipelineCDC).mockResolvedValue({ plan, applied: true })
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
    render(<PipelineCDCPanel id="7" />)
    expect((await screen.findByLabelText('setup sql')).textContent).toContain('CREATE PUBLICATION fox_pl_shop')
    expect(screen.getByText(/more than 4.0 GB/)).toBeTruthy()
    fireEvent.click(screen.getByText('Set up on the source'))
    expect(setupPipelineCDC).not.toHaveBeenCalled()
    fireEvent.click(screen.getByText('Set up on the source'))
    await waitFor(() => expect(setupPipelineCDC).toHaveBeenCalledWith('7'))
    expect(confirm.mock.calls[1][0]).toContain('pg_create_logical_replication_slot')
  })

  it('says why the source is not ready, with nothing to press', async () => {
    vi.mocked(getPipelineCDC).mockResolvedValue({ ...base, plan: { ...plan, problems: ["the source's wal_level is replica"] } })
    render(<PipelineCDCPanel id="7" />)
    expect(await screen.findByText(/wal_level is replica/)).toBeTruthy()
    expect(screen.queryByText('Set up on the source')).toBeNull()
  })

  it('shows the slot, a drop and its reason, and removes it once confirmed', async () => {
    vi.mocked(getPipelineCDC).mockResolvedValue({
      ...base, setup,
      status: { ...setup, idle_for: '5m0s', slot_state: { exists: true, lost: false, confirmed: '0/16B3', retained_wal: 3 * 2 ** 20, active: false } },
    })
    vi.mocked(teardownPipelineCDC).mockResolvedValue({})
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<PipelineCDCPanel id="7" />)
    expect((await screen.findByLabelText('slot state')).textContent).toContain('Keeps 3.0 MB')
    fireEvent.click(screen.getByText('Remove from the source'))
    await waitFor(() => expect(teardownPipelineCDC).toHaveBeenCalledWith('7', false))
    cleanup()
    vi.mocked(getPipelineCDC).mockResolvedValue({
      ...base, setup: { ...setup, dropped: 9, dropped_why: 'it kept 2.0 GB' },
      status: { ...setup, dropped_why: 'it kept 2.0 GB', idle_for: '1h0m0s', slot_state: { exists: false, lost: false, confirmed: '', retained_wal: 0, active: false } },
    })
    render(<PipelineCDCPanel id="7" />)
    expect((await screen.findByLabelText('slot state')).textContent).toContain('Dropped to protect the source: it kept 2.0 GB')
  })

  it('offers to forget a setup whose source cannot be reached', async () => {
    vi.mocked(getPipelineCDC).mockResolvedValue({ ...base, setup, status: { ...setup, idle_for: '0s', error: 'timeout', slot_state: { exists: false, lost: false, confirmed: '', retained_wal: 0, active: false } } })
    vi.mocked(teardownPipelineCDC).mockResolvedValue({})
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<PipelineCDCPanel id="7" />)
    fireEvent.click(await screen.findByText('Forget it'))
    await waitFor(() => expect(teardownPipelineCDC).toHaveBeenCalledWith('7', true))
  })

  it('sizes', () => {
    expect([humanSize(10), humanSize(2048), humanSize(5 * 2 ** 20), humanSize(2 ** 31)]).toEqual(['10 bytes', '2.0 kB', '5.0 MB', '2.0 GB'])
  })
})
