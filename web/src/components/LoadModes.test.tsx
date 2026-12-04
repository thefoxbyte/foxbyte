// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useState } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, rollbackPipeline: vi.fn() }
})

import { rollbackPipeline, type PipelineHistory } from '../api'
import LoadModes, { rowsFromTables, tablesFromRows, type LoadRow } from './LoadModes'
import PipelineHistoryPanel from './PipelineHistory'

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('load modes (point 2.2)', () => {
  it('stores only what each mode uses, and leaves out a row with no table', () => {
    expect(tablesFromRows([
      { table: 'orders', mode: 'incremental', watermark: ' updated_at ', key: ['id'], soft_delete: 'deleted_at', compare_keys: 10, lookback: '10m' },
      { table: 'regions', mode: 'full', watermark: 'ignored', compare_keys: 5 },
      { table: '  ', mode: 'incremental' },
    ])).toEqual({
      orders: { mode: 'incremental', watermark: 'updated_at', key: ['id'], soft_delete: 'deleted_at', compare_keys: 10, lookback: '10m' },
      regions: { mode: 'full' },
    })
    expect(tablesFromRows([])).toBeUndefined()
    expect(rowsFromTables({ orders: { mode: 'incremental', watermark: 'updated_at' } }))
      .toEqual([{ table: 'orders', mode: 'incremental', watermark: 'updated_at' }])
  })

  it('asks for a watermark only for an incremental table', () => {
    const Host = () => {
      const [rows, setRows] = useState<LoadRow[]>([{ table: 'regions', mode: 'full' }])
      return <><LoadModes rows={rows} onChange={setRows} /><pre data-testid="out">{JSON.stringify(tablesFromRows(rows))}</pre></>
    }
    render(<Host />)
    expect(screen.queryByLabelText('watermark column')).toBeNull()
    fireEvent.change(screen.getByLabelText('load mode'), { target: { value: 'incremental' } })
    fireEvent.change(screen.getByLabelText('watermark column'), { target: { value: 'updated_at' } })
    fireEvent.change(screen.getByLabelText('compare keys every'), { target: { value: '7' } })
    expect(JSON.parse(screen.getByTestId('out').textContent || '{}'))
      .toEqual({ regions: { mode: 'incremental', watermark: 'updated_at', compare_keys: 7 } })
  })
})

const history: PipelineHistory = {
  branch: 'shop', kept: true,
  runs: [
    { id: 2, started: '2026-12-04T10:00:00Z', mode: 'incremental', status: 'success', notes: [], tests: [], undo: true,
      counts: [{ name: 'orders', kind: 'table', mode: 'incremental', inserted: 1, updated: 2, deleted: 3, unchanged: 40, compared: true },
        { name: 'daily', kind: 'model', mode: 'incremental', inserted: 0, updated: 1, deleted: 0, unchanged: 9 }] },
    { id: 1, started: '2026-12-04T09:00:00Z', mode: 'first', status: 'success', notes: [], tests: [], undo: false,
      counts: [{ name: 'orders', kind: 'table', mode: 'loaded', inserted: 45, updated: 0, deleted: 0, unchanged: 0 }] },
  ],
  watermarks: [{ table: 'orders', mode: 'incremental', column: 'updated_at', from: '2026-12-04 09:59:00', sinceCompare: 0, lastCompare: 2 }],
}

describe('a kept branch’s runs (points 2.2, 2.4)', () => {
  it('shows each run’s counts, where the next run reads from, and undoes a run once confirmed', async () => {
    vi.mocked(rollbackPipeline).mockResolvedValue({ branch: 'shop', run: 2, snapshots: [] })
    const changed = vi.fn()
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
    render(<PipelineHistoryPanel id="p1" history={history} onChanged={changed} />)
    const run2 = screen.getByLabelText('run 2')
    expect(run2.textContent).toContain('incremental, keys compared')
    expect(run2.textContent).toMatch(/orders.*1.*2.*3.*40/)
    expect(screen.getByLabelText('run 1').textContent).not.toContain('Undo')
    expect(screen.getByText(/updated_at at or after 2026-12-04 09:59:00, keys last compared in run #2/)).toBeTruthy()

    fireEvent.click(screen.getByText('Undo this run and later'))
    expect(rollbackPipeline).not.toHaveBeenCalled()
    fireEvent.click(screen.getByText('Undo this run and later'))
    await waitFor(() => expect(rollbackPipeline).toHaveBeenCalledWith('p1', 2))
    await waitFor(() => expect(screen.getByText('shop is as it was before run #2.')).toBeTruthy())
    expect(changed).toHaveBeenCalled()
    expect(confirm).toHaveBeenCalledTimes(2)
  })

  it('shows nothing for a branch made again each run', () => {
    const { container } = render(<PipelineHistoryPanel id="p1" history={{ ...history, kept: false }} onChanged={() => {}} />)
    expect(container.textContent).toBe('')
  })
})
