// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Incremental pipelines (points 2.2 and 2.4), in a browser, against a real
// engine: a pipeline whose table is incremental, set up in the editor; a run
// that merges only what changed, its counts shown; the kept branch's runs,
// each with an undo; and a rollback that puts the rows back.
//
// The source is a Postgres of its own that integration_ui.sh starts; the test
// changes its rows with docker exec, as it runs on the same machine. Starting or
// stopping a container changes the host's network interfaces, which makes
// Chromium abort every request in flight. The first run makes the pipeline's
// branch and a rollback restarts it, so both are sent from the test's own HTTP
// client with the page on about:blank. The runs between them only snapshot the
// branch and read through docker exec, and are clicked in the console.
import { execFileSync } from 'node:child_process'
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const source = process.env.FOX_E2E_PL_SOURCE ?? 'postgresql://postgres:plsrcpw@uiplsrc:5432/postgres'
const sourceContainer = process.env.FOX_E2E_PL_SOURCE_CONTAINER ?? 'uiplsrc'
const src = (sql: string) =>
  execFileSync('sudo', ['docker', 'exec', sourceContainer, 'psql', '-U', 'postgres', '-h', '127.0.0.1', '-q', '-v', 'ON_ERROR_STOP=1', '-c', sql])

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('an incremental table merges only what changed, shows its counts, and a run can be undone', async ({ page }) => {
  test.setTimeout(600_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const name = `e2e incremental ${n}`
  const target = `e2e-incremental-${n}`
  const post = async (url: string, data?: unknown) => {
    const r = await page.request.post(url, { ...(data === undefined ? {} : { data }), timeout: 300_000 })
    expect(r.ok(), `POST ${url}: ${await r.text()}`).toBeTruthy()
    return r
  }
  const rows = async (sql: string) => {
    const j = await (await post(`/api/branches/${target}/query`, { sql })).json()
    expect(j.error, `${sql}: ${j.error}`).toBeUndefined()
    return j.rows
  }
  let id = ''
  try {
    src(`TRUNCATE public.pl_orders; INSERT INTO public.pl_orders VALUES (1, 10, '2026-01-01', NULL), (2, 20, '2026-01-02', NULL), (3, 30, '2026-01-03', NULL)`)

    // The editor: one incremental table, its soft deletes, a model merged by key.
    await page.goto('/pipelines/new', { waitUntil: 'domcontentloaded' })
    await page.getByLabel('Pipeline name').fill(name)
    await page.getByLabel('Source connection string').fill(source)
    await page.getByPlaceholder('model name (e.g. stg_orders)').fill('order_totals')
    await page.getByLabel('materialized').selectOption('incremental')
    await page.getByLabel('unique key').fill('id')
    await page.getByLabel('deletes from').fill('pl_orders')
    await page.getByPlaceholder("SELECT … FROM {{ source('collection') }}").fill("SELECT id, total * 2 AS doubled FROM {{ changed('pl_orders') }}")
    await page.getByRole('button', { name: '+ Add a load mode' }).click()
    await page.getByLabel('source table').fill('pl_orders')
    await expect(page.getByLabel('load mode', { exact: true })).toHaveValue('incremental')
    await page.getByLabel('watermark column').fill('updated_at')
    await page.getByLabel('soft-delete column').fill('deleted_at')
    await page.getByLabel('snapshots kept').fill('2')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    // Saved, the editor moves from /pipelines/new to the pipeline's own address.
    await expect(page).toHaveURL(/\/pipelines\/(?!new$)[^/]+$/, { timeout: 30_000 })
    id = page.url().split('/').pop() || ''
    expect(id).not.toBe('new')
    const saved = JSON.parse((await (await page.request.get(`/api/pipelines/${id}`)).json()).spec)
    expect(saved.tables).toEqual({ pl_orders: { mode: 'incremental', watermark: 'updated_at', soft_delete: 'deleted_at' } })
    expect(saved.keep_snapshots).toBe(2)

    // The first run makes the branch: from the test's own client.
    await page.goto('about:blank')
    const first = await (await post(`/api/pipelines/${id}/run`)).text()
    expect(first, first).toContain('"mode":"first"')

    // Run 2, clicked: one updated, one soft-deleted, one new.
    src(`UPDATE public.pl_orders SET total = 11, updated_at = '2026-02-01' WHERE id = 1;
      UPDATE public.pl_orders SET deleted_at = now(), updated_at = '2026-02-01' WHERE id = 2;
      INSERT INTO public.pl_orders VALUES (4, 40, '2026-02-01', NULL)`)
    await page.goto(`/pipelines/${id}`, { waitUntil: 'domcontentloaded' })
    const kept = page.getByLabel('kept branch history')
    await expect(kept.getByLabel('run 1', { exact: true })).toContainText('first', { timeout: 30_000 })
    await expect(kept).toContainText('updated_at at or after 2026-01-03')
    await page.getByRole('button', { name: 'Run pipeline' }).click()
    await expect(page.locator('b', { hasText: 'Pipeline complete' })).toBeVisible({ timeout: 300_000 })
    await expect(page.getByText(/Run #2 \(incremental\)/)).toBeVisible()
    const run2 = kept.getByLabel('run 2', { exact: true })
    await expect(run2).toBeVisible({ timeout: 30_000 })
    const counts = (row: string) => run2.locator('tr', { has: page.getByText(row, { exact: true }) })
    await expect(counts('pl_orders')).toContainText(/incremental\s*1\s*1\s*1\s*1/)
    await expect(counts('order_totals')).toContainText(/incremental\s*1\s*1\s*1\s*0/)
    expect(await rows(`SELECT string_agg(id || ':' || doubled, ',' ORDER BY id) FROM public.order_totals`)).toEqual([['1:22,3:60,4:80']])

    // A row deleted outright, found by comparing keys this run.
    src(`DELETE FROM public.pl_orders WHERE id = 3`)
    await page.getByLabel('Compare keys with the source this run').check()
    await page.getByRole('button', { name: 'Run pipeline' }).click()
    await expect(page.getByText(/Run #3 \(incremental\)/)).toBeVisible({ timeout: 300_000 })
    await expect(kept.getByLabel('run 3', { exact: true })).toContainText('incremental, keys compared', { timeout: 30_000 })
    await expect(page.getByLabel('Compare keys with the source this run')).not.toBeChecked()

    // The undo button asks first; declined, nothing happens.
    let asked = ''
    page.once('dialog', d => { asked = d.message(); void d.dismiss() })
    await kept.getByLabel('run 3', { exact: true }).getByRole('button', { name: 'Undo this run and later' }).click()
    await expect.poll(() => asked).toContain('as it was before run #3')
    expect(await rows(`SELECT count(*) FROM raw.pl_orders WHERE id = 3`)).toEqual([[0]])

    // Undone, from the test's own client: the row is back, run 3 gone.
    await page.goto('about:blank')
    const undone = await (await post(`/api/pipelines/${id}/rollback`, { run: 3 })).json()
    expect(undone.run).toBe(3)
    expect(await rows(`SELECT count(*) FROM raw.pl_orders WHERE id = 3`)).toEqual([[1]])
    // The restart's network change can still abort the page's first requests
    // (the history among them, and the page then shows the plain run list), so
    // it is loaded again until the history is there.
    await expect(async () => {
      await page.goto(`/pipelines/${id}`, { waitUntil: 'domcontentloaded' })
      await expect(kept.getByLabel('run 2', { exact: true })).toBeVisible({ timeout: 5_000 })
    }).toPass({ timeout: 60_000 })
    await expect(kept.getByLabel('run 3', { exact: true })).toHaveCount(0)
  } finally {
    await page.goto('about:blank').catch(() => {})
    if (id) await page.request.delete(`/api/pipelines/${id}`).catch(() => {})
    await page.request.delete(`/api/branches/${target}`).catch(() => {})
  }
})
