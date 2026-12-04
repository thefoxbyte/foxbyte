// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Change data capture (point 2.3), in a browser, against a real engine: a
// table whose load mode is cdc, set up in the editor; the SQL it runs on the
// source shown before the button that runs it; a run that applies only what
// the slot holds, deletes included, its counts shown; and the setup removed.
//
// The source is the Postgres integration_ui.sh starts for the pipelines, at
// wal_level=logical. Setting up and removing run psql through docker exec, and
// start nothing. The first run makes the pipeline's branch, which starts a
// container, so it is sent from the test's own client with the page on
// about:blank, as pipelines-incremental.spec.ts does.
import { execFileSync } from 'node:child_process'
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const source = process.env.FOX_E2E_PL_SOURCE ?? 'postgresql://postgres:plsrcpw@uiplsrc:5432/postgres'
const sourceContainer = process.env.FOX_E2E_PL_SOURCE_CONTAINER ?? 'uiplsrc'
const src = (sql: string) =>
  execFileSync('sudo', ['docker', 'exec', sourceContainer, 'psql', '-U', 'postgres', '-h', '127.0.0.1', '-q', '-tA', '-v', 'ON_ERROR_STOP=1', '-c', sql]).toString().trim()

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a cdc table is set up with its SQL shown first, applies what the slot holds, and is removed', async ({ page }) => {
  test.setTimeout(600_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const name = `e2e cdc ${n}`
  const target = `e2e-cdc-${n}`
  const slot = `fox_pl_e2e_cdc_${n}`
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
    src(`TRUNCATE public.pl_cdc; INSERT INTO public.pl_cdc VALUES (1, 10), (2, 20), (3, 30)`)

    await page.goto('/pipelines/new', { waitUntil: 'domcontentloaded' })
    await page.getByLabel('Pipeline name').fill(name)
    await page.getByLabel('Source connection string').fill(source)
    await page.getByPlaceholder('model name (e.g. stg_orders)').fill('cdc_totals')
    await page.getByPlaceholder("SELECT … FROM {{ source('collection') }}").fill("SELECT sum(total) AS s FROM {{ source('pl_cdc') }}")
    await page.getByRole('button', { name: '+ Add a load mode' }).click()
    await page.getByLabel('source table').fill('pl_cdc')
    await page.getByLabel('load mode', { exact: true }).selectOption('cdc')
    await expect(page.getByLabel('watermark column')).toHaveCount(0)
    await page.getByLabel('max retained WAL').fill('2GB')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page).toHaveURL(/\/pipelines\/(?!new$)[^/]+$/, { timeout: 30_000 })
    id = page.url().split('/').pop() || ''
    const saved = JSON.parse((await (await page.request.get(`/api/pipelines/${id}`)).json()).spec)
    expect(saved.tables).toEqual({ pl_cdc: { mode: 'cdc' } })
    expect(saved.cdc).toEqual({ max_retained_wal: '2GB' })

    // The SQL is on the page before the button; the confirm repeats it.
    const panel = page.getByLabel('change data capture')
    await expect(panel.getByLabel('setup sql')).toContainText(`CREATE PUBLICATION "${slot}" FOR TABLE public."pl_cdc";`, { timeout: 30_000 })
    await expect(panel).toContainText('more than 2.0 GB')
    expect(src(`SELECT count(*) FROM pg_replication_slots WHERE slot_name = '${slot}'`)).toBe('0')
    let asked = ''
    page.once('dialog', d => { asked = d.message(); void d.accept() })
    await panel.getByRole('button', { name: 'Set up on the source' }).click()
    await expect(panel.getByLabel('slot state')).toContainText('Keeps', { timeout: 30_000 })
    expect(asked).toContain('pg_create_logical_replication_slot')
    expect(src(`SELECT plugin FROM pg_replication_slots WHERE slot_name = '${slot}'`)).toBe('pgoutput')

    // The first run lands the table in full: from the test's own client.
    await page.goto('about:blank')
    const first = await (await post(`/api/pipelines/${id}/run`)).text()
    expect(first, first).toContain('"mode":"first"')

    // Run 2, clicked: what the slot holds, a delete among it.
    src(`UPDATE public.pl_cdc SET total = 11 WHERE id = 1; DELETE FROM public.pl_cdc WHERE id = 2; INSERT INTO public.pl_cdc VALUES (4, 40)`)
    // The first run started the branch's container, whose network change can
    // still abort the page's first requests (the history among them: the page
    // then shows the plain run list), so it is loaded again until it is there.
    const kept = page.getByLabel('kept branch history')
    await expect(async () => {
      await page.goto(`/pipelines/${id}`, { waitUntil: 'domcontentloaded' })
      await expect(kept).toContainText('pl_cdc: what changed on the source after', { timeout: 5_000 })
    }).toPass({ timeout: 60_000 })
    await page.getByRole('button', { name: 'Run pipeline' }).click()
    await expect(page.locator('b', { hasText: 'Pipeline complete' })).toBeVisible({ timeout: 300_000 })
    const run2 = kept.getByLabel('run 2', { exact: true })
    await expect(run2).toBeVisible({ timeout: 30_000 })
    await expect(run2.locator('tr', { has: page.getByText('pl_cdc', { exact: true }) })).toContainText(/cdc\s*1\s*1\s*1\s*0/)
    expect(await rows(`SELECT string_agg(id || ':' || total, ',' ORDER BY id) FROM raw.pl_cdc`)).toEqual([['1:11,3:30,4:40']])
    expect(await rows(`SELECT s::int FROM public.cdc_totals`)).toEqual([[81]])

    // Removed, after asking: nothing is left on the source, and setup is offered again.
    page.once('dialog', d => { asked = d.message(); void d.accept() })
    await panel.getByRole('button', { name: 'Remove from the source' }).click()
    await expect(panel.getByRole('button', { name: 'Set up on the source' })).toBeVisible({ timeout: 30_000 })
    expect(asked).toContain(`DROP PUBLICATION IF EXISTS "${slot}"`)
    expect(src(`SELECT count(*) FROM pg_replication_slots WHERE slot_name = '${slot}'`)).toBe('0')
    expect(src(`SELECT count(*) FROM pg_publication WHERE pubname = '${slot}'`)).toBe('0')
  } finally {
    await page.goto('about:blank').catch(() => {})
    if (id) {
      await page.request.delete(`/api/pipelines/${id}/cdc?forget=1`).catch(() => {})
      await page.request.delete(`/api/pipelines/${id}`).catch(() => {})
    }
    await page.request.delete(`/api/branches/${target}`).catch(() => {})
    try { src(`SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = '${slot}'; DROP PUBLICATION IF EXISTS "${slot}"`) } catch { /* gone */ }
  }
})
