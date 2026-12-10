// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Free text (point 4.3), in a browser, against a real engine: a notes column
// scored as a risk on the Personal data page, reviewed from samples that show
// what was recognised and none of the words around it, then, confirmed, its
// rows that mention an erased person listed on the request, left as they are,
// and what was done about them recorded from the page.
//
// On a branch of its own, so no scan of main hands its baseline to the suites
// after. The scan and the request go through the APIs: each can start a
// container, and Chromium, in the same VM, drops a request in flight when the
// network changes under it (see erasure.spec.ts).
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

test('free text is reviewed as a risk, and the rows that mention an erased person wait for a person', async ({ page }) => {
  test.setTimeout(600_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const branch = `ft-e2e-${n}`
  const people = `ft_people_${n}`
  const notes = `ft_notes_${n}`
  const person = `asha.${n}@example.in`
  const api = async (url: string, data: unknown) => {
    const r = await page.request.post(url, { data })
    expect(r.ok(), `POST ${url}: ${await r.text()}`).toBeTruthy()
    return r.json()
  }
  const sql = (q: string) => api(`/api/branches/${branch}/query`, { sql: q })
  try {
    await api('/api/branches', { name: branch })
    await sql(`CREATE TABLE public.${people} (id int PRIMARY KEY, email text)`)
    await sql(`INSERT INTO public.${people} VALUES (1, '${person}')`)
    await sql(`CREATE TABLE public.${notes} (id int PRIMARY KEY, body text)`)
    await sql(`INSERT INTO public.${notes} VALUES (1, 'the box was damaged on the way'), (7, 'her sister (${person}) is in hospital')`)
    const rep = await api(`/api/branches/${branch}/personal-data/scan`, {})
    for (const f of rep.findings.filter((f: { table: string }) => f.table === people)) {
      await api(`/api/branches/${branch}/personal-data/findings/${f.id}/mark`, { state: 'confirmed', note: '' })
    }

    await page.goto('/personal-data', { waitUntil: 'domcontentloaded' })
    await page.getByLabel('Branch', { exact: true }).selectOption(branch)
    const found = page.getByRole('table', { name: 'Personal data found' })
    const row = found.locator('tr', { has: page.getByText(`public.${notes}.body`, { exact: true }) })
    await expect(row).toContainText('Free text', { timeout: 30_000 })
    await expect(row).toContainText('high')
    await row.getByRole('button', { name: /^Review/ }).click()
    const dlg = page.getByRole('dialog', { name: `Review public.${notes}.body` })
    await expect(dlg).toContainText('1 of 2 sampled texts mention email (1)')
    // On the dialog first, so a failure prints what it said instead (an error,
    // "Reading…", nothing to show): once, it showed no list, and the run kept
    // nothing that said why.
    await expect(dlg).toContainText('email a***@example.in', { timeout: 30_000 })
    await expect(dlg.getByRole('list', { name: 'Masked samples' })).toContainText('email a***@example.in')
    expect(await dlg.innerText()).not.toMatch(/hospital|sister|asha/)
    await dlg.getByRole('button', { name: 'Confirm' }).click()
    await expect(dlg.getByRole('list', { name: 'Decisions' })).toContainText(`confirmed by ${email}`)
    await dlg.getByRole('button', { name: 'Close' }).click()

    const made = await api('/api/dpdp/erasures', { values: [{ category: 'email', value: person }], note: `ft e2e ${n}` })
    await api(`/api/dpdp/erasures/${made.id}/apply`, { values: [{ value: person }] })
    const left = await sql(`SELECT count(*) FROM public.${notes} WHERE body LIKE '%${person}%'`)
    expect(String(left.rows?.[0]?.[0])).toBe('1')

    await page.goto('/erasure-requests', { waitUntil: 'domcontentloaded' })
    await page.getByRole('table', { name: 'Erasure requests' }).locator('tr')
      .filter({ has: page.locator('td', { hasText: new RegExp(`^${made.id}$`) }) }).getByRole('button', { name: 'Open' }).click()
    const box = page.getByTestId('erasure-mentions')
    await expect(box).toContainText(`public.${notes}.body: 1 row(s), id 7`)
    await expect(page.getByTestId('erasure-outcome-text')).toContainText('Never, as things stand', { timeout: 30_000 })
    await box.getByLabel('What was done', { exact: true }).fill('the note edited by hand')
    await box.getByRole('button', { name: 'Record it' }).click()
    await expect(page.getByTestId('erasure-decided')).toContainText(`Decided by ${email}`)
    await expect(page.getByTestId('erasure-outcome-text')).toContainText('Met', { timeout: 30_000 })
  } finally {
    await page.request.delete(`/api/branches/${branch}`).catch(() => {})
  }
})
