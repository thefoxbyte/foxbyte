// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Embeddings by lineage (point 4.4), in a browser, against a real engine: a
// vector traced to the text beside it and confirmed on the Personal data page,
// a summary said there to be built from that text, and both erased with it.
//
// On a branch of its own, as freetext.spec.ts is and for the same reasons. The
// vector is an array of numbers, so the branch needs no extension.
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a vector and a summary are traced to the text they were built from, and erased with it', async ({ page }) => {
  test.setTimeout(600_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const branch = `el-e2e-${n}`
  const notes = `el_notes_${n}`
  const sums = `el_sums_${n}`
  const person = `asha.${n}@example.in`
  const api = async (url: string, data: unknown) => {
    const r = await page.request.post(url, { data })
    expect(r.ok(), `POST ${url}: ${await r.text()}`).toBeTruthy()
    return r.json()
  }
  const sql = (q: string) => api(`/api/branches/${branch}/query`, { sql: q })
  try {
    await api('/api/branches', { name: branch })
    await sql(`CREATE TABLE public.${notes} (id int PRIMARY KEY, email text, body text, embedding real[])`)
    await sql(`INSERT INTO public.${notes} VALUES (1, '${person}', 'asked for a call', '{0.25,0.5,0.75}'), (2, 'ravi.${n}@example.in', 'all well', '{0.1,0.2,0.3}')`)
    await sql(`CREATE TABLE public.${sums} (id int PRIMARY KEY, note int, summary text)`)
    await sql(`INSERT INTO public.${sums} VALUES (1, 1, 'wants a call'), (2, 2, 'fine')`)
    const rep = await api(`/api/branches/${branch}/personal-data/scan`, {})
    for (const f of rep.findings.filter((f: { table: string; category: string }) => f.table === notes && f.category === 'email')) {
      await api(`/api/branches/${branch}/personal-data/findings/${f.id}/mark`, { state: 'confirmed', note: '' })
    }

    await page.goto('/personal-data', { waitUntil: 'domcontentloaded' })
    await page.getByLabel('Branch', { exact: true }).selectOption(branch)
    const found = page.getByRole('table', { name: 'Personal data found' })
    const row = found.locator('tr', { has: page.getByText(`public.${notes}.embedding`, { exact: true }) })
    await expect(row).toContainText('Built from other data', { timeout: 30_000 })
    await row.getByRole('button', { name: /^Review/ }).click()
    const dlg = page.getByRole('dialog', { name: `Review public.${notes}.embedding` })
    await expect(dlg).toContainText(`seems to be built from public.${notes}.body`)
    await expect(dlg.getByRole('list', { name: 'Masked samples' })).toContainText('a vector of 3 numbers', { timeout: 30_000 })
    expect(await dlg.innerText()).not.toContain('0.25')
    await dlg.getByRole('button', { name: 'Confirm', exact: true }).click()
    await expect(dlg).toContainText('erased with it, and hidden wherever it is masked')
    await dlg.getByRole('button', { name: 'Close' }).click()

    // A summary, which no scan would guess, in a table with no foreign key.
    await page.getByRole('button', { name: 'Add derived data…' }).click()
    const add = page.getByRole('dialog', { name: 'Add derived data' })
    await add.getByLabel('Column', { exact: true }).fill(`public.${sums}.summary`)
    await add.getByLabel('Built from', { exact: true }).fill(`public.${notes}.body`)
    await add.getByRole('button', { name: 'Save and confirm' }).click()
    await expect(add).toContainText('no foreign key')
    await add.getByLabel(/^Linked by/).fill('note = id')
    await add.getByRole('button', { name: 'Save and confirm' }).click()
    const said = page.getByRole('dialog', { name: `Review public.${sums}.summary` })
    await expect(said).toContainText(`public.${notes}.body (note = id)`, { timeout: 30_000 })
    await said.getByRole('button', { name: 'Close' }).click()

    const made = await api('/api/dpdp/erasures', { values: [{ category: 'email', value: person }], note: `el e2e ${n}` })
    await api(`/api/dpdp/erasures/${made.id}/apply`, { values: [{ value: person }] })
    const left = await sql(`SELECT (SELECT string_agg(id::text, ',') FROM public.${notes} WHERE embedding IS NOT NULL), (SELECT string_agg(id::text, ',') FROM public.${sums} WHERE summary IS NOT NULL)`)
    expect(left.rows?.[0]).toEqual(['2', '2'])
  } finally {
    await page.request.delete(`/api/branches/${branch}`).catch(() => {})
  }
})
