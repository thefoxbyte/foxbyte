// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Access review campaigns in a browser (point 4.9), against a real engine. A
// second account, e2e-review (integration_ui.sh makes it, with no grants),
// signs in and makes a key. The suite's admin starts a campaign from the
// page: its own lines wait for another admin; revoking e2e-review's key takes
// it away at once; revoking the account ends its session and refuses its
// sign-in; the page then enables it again. The campaign stays open (the
// admin's own lines are another admin's to decide): its sign-off is in
// integration_test.sh §11bm, where the operator decides every line.
import { test, expect, request, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const other = 'e2e-review@foxbyte.dev'
const baseURL = process.env.FOX_E2E_URL ?? 'https://localhost:8080'

test.use({ actionTimeout: 15_000 })

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a campaign is decided line by line: a revoke takes effect at once, and your own lines wait for another admin', async ({ page }) => {
  test.setTimeout(120_000)
  const them = await request.newContext({ baseURL, ignoreHTTPSErrors: true })
  try {
    expect((await them.post('/auth/login', { data: { email: other, password } })).ok()).toBeTruthy()
    const made = await them.post('/api/keys', { data: { name: 'campaigns-spec' } })
    expect(made.ok()).toBeTruthy()
    expect((await them.get('/api/keys')).ok()).toBeTruthy()

    await signIn(page)
    await page.getByRole('link', { name: 'Review campaigns', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Review campaigns', exact: true })).toBeVisible()
    const form = page.getByTestId('campaign-new')
    const name = `campaigns.spec ${Date.now()}`
    await form.getByLabel('Campaign name').fill(name)
    await form.getByRole('button', { name: 'Start' }).click()
    await expect(page.getByTestId('campaign-msg')).toContainText('started')
    const open = page.getByTestId('campaign-open')
    await expect(open).toContainText(name)

    // Your own lines are another admin's.
    const mine = open.getByTestId(/^line-\d+$/).filter({ hasText: 'admin on every branch' }).filter({ hasText: email }).first()
    await expect(mine).toContainText('another admin decides')
    await expect(open.getByRole('button', { name: 'Sign off' })).toBeDisabled()

    // Revoking its key takes the key away now.
    const key = open.getByTestId(/^line-\d+$/).filter({ hasText: 'campaigns-spec' }).first()
    await key.getByPlaceholder('note').fill('not needed')
    await key.getByRole('button', { name: 'Revoke' }).click()
    await expect(page.getByTestId('campaign-msg')).toContainText('the key revoked')
    await expect(key).toContainText('not needed')

    // Revoking the account ends its session and refuses its sign-in.
    const acct = open.getByTestId(/^line-\d+$/).filter({ hasText: `the account ${other}` }).first()
    await acct.getByRole('button', { name: 'Revoke' }).click()
    await expect(page.getByTestId('campaign-msg')).toContainText('disabled')
    expect((await them.get('/api/keys')).status()).toBe(401)
    const refused = await them.post('/auth/login', { data: { email: other, password } })
    expect(refused.status()).toBe(403)
    expect((await refused.json()).error).toContain('disabled by an access review')

    // And the page enables it again.
    const disabled = page.getByTestId('campaign-disabled')
    await expect(disabled).toContainText(other)
    await disabled.locator('li', { hasText: other }).getByRole('button', { name: 'Enable' }).click()
    await expect(page.getByTestId('campaign-msg')).toContainText(`${other} can sign in again`)
    expect((await them.post('/auth/login', { data: { email: other, password } })).ok()).toBeTruthy()
  } finally {
    // Whatever happened, e2e-review can sign in for the next run.
    const r = await page.request.get('/api/users')
    if (r.ok()) {
      for (const u of (await r.json()).users as { id: number; email: string; disabled?: boolean }[]) {
        if (u.email === other && u.disabled) await page.request.post(`/api/users/${u.id}/enable`)
      }
    }
    await them.dispose()
  }
})
