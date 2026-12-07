// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Review B2: the Blackbox's newest entry, recorded outside the database. Its
// hash chain cannot see entries removed from the end — what is left is still
// a whole chain — so Verify on the Blackbox page checks the newest entry
// against the record too, in every edition, and says when they disagree.
import { execFileSync } from 'node:child_process'
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
// As a branch's superuser does, inside its container: the triggers that keep
// the Blackbox append-only are off in replica mode.
const asSuperuser = (branch: string, sql: string) =>
  execFileSync('sudo', ['docker', 'exec', `pg-${branch}`, 'psql', '-U', 'dbadmin', '-d', 'appdb', '-q', '-v', 'ON_ERROR_STOP=1', '-c', sql])

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('Verify finds Blackbox entries removed from the end, which the hash chain cannot', async ({ page }) => {
  test.setTimeout(300_000)
  await signIn(page)
  const branch = `e2e-bbhead-${Date.now().toString().slice(-6)}`
  const post = async (url: string, data?: unknown) => {
    const r = await page.request.post(url, { ...(data === undefined ? {} : { data }), timeout: 120_000 })
    expect(r.ok(), `POST ${url}: ${await r.text()}`).toBeTruthy()
    return r
  }
  try {
    await post('/api/branches', { name: branch, from: 'main' })
    for (const t of ['bbh_a', 'bbh_b']) {
      const j = await (await post(`/api/branches/${branch}/query`, { sql: `CREATE TABLE ${t} (x int)` })).json()
      expect(j.error, j.error).toBeUndefined()
    }

    await page.goto('/blackbox', { waitUntil: 'domcontentloaded' })
    await page.getByRole('combobox').first().selectOption(branch)
    await page.getByRole('button', { name: 'Verify' }).click()
    // Started by this verify, or by the control plane's minute check before it.
    await expect(page.getByText(/Newest entry #\d+ (recorded|matches the record) outside\s+the database \(unsigned\)/)).toBeVisible({ timeout: 30_000 })
    await expect(page.getByText(/Hash chain intact on/)).toBeVisible()

    // The newest entry removed: the chain still verifies; the record does not.
    asSuperuser(branch, 'SET session_replication_role = replica; DELETE FROM bb.schema_ledger WHERE id = (SELECT max(id) FROM bb.schema_ledger)')
    const chain = await (await page.request.get(`/api/branches/${branch}/ledger/verify`)).json()
    expect(Number(chain.rows[0][chain.columns.indexOf('broken')])).toBe(0)

    await page.getByRole('button', { name: 'Verify' }).click()
    const found = page.getByTestId('blackbox-head-problem')
    await expect(found).toBeVisible({ timeout: 30_000 })
    await expect(found).toContainText('verifies, but the record kept outside the database disagrees: entries removed')
    await expect(found).toContainText(`fox blackbox head accept ${branch} --reason`)
    await expect(found).toContainText('not against root on this machine')
    await expect(page.getByText(/Hash chain intact on/)).toHaveCount(0)

    // The Integrity page's report says the same, and the security log has it once.
    const rep = await (await page.request.get(`/api/branches/${branch}/ledger/integrity`)).json()
    expect(rep.intact).toBe(false)
    expect(rep.problems.join('\n')).toContain('entries removed')
    await page.goto('/integrity', { waitUntil: 'domcontentloaded' })
    await page.getByRole('combobox').first().selectOption(branch)
    await expect(page.getByText(/entries removed: the record kept outside the database/).first()).toBeVisible({ timeout: 30_000 })
    const log = await (await page.request.get('/api/audit?limit=200')).json()
    const mine = log.events.filter((e: { kind: string; subject: string; detail: string }) =>
      e.kind === 'blackbox.head' && e.subject === branch && e.detail.startsWith('found: entries removed'))
    expect(mine).toHaveLength(1)
  } finally {
    await page.request.delete(`/api/branches/${branch}`).catch(() => {})
  }
})
