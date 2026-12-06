// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The rights-request register in a browser (review follow-up A2), against a
// real engine on a DPDP install: an admin files a grievance, which runs on the
// law's ninety days and keeps only the number's last four; records how the
// person was verified; makes an intake key, with which "the customer's
// application" files a request of its own and reads back only that; then
// closes both with what the person was told, and revokes the key. Anything
// left open is closed, and the key revoked, before the test ends.
import { test, expect, request, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const KEY = 'rights.spec portal'
const baseURL = process.env.FOX_E2E_URL ?? 'https://localhost:8080'

test.use({ actionTimeout: 15_000 })

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a rights request is filed, verified and closed; an intake key files and reads only its own', async ({ page }) => {
  test.setTimeout(120_000)
  await signIn(page)
  try {
    await page.getByRole('link', { name: 'Rights requests', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Rights requests', exact: true })).toBeVisible()

    const form = page.getByTestId('rights-new')
    await form.getByLabel('Kind', { exact: true }).selectOption('grievance')
    await form.getByLabel('Reference').fill('TKT-rights.spec')
    await form.getByLabel('Identifier kind').selectOption('mobile')
    await form.getByLabel('Identifier', { exact: true }).fill('+91 98765 43210')
    await form.getByRole('button', { name: 'File' }).click()
    const msg = page.getByTestId('register-msg')
    await expect(msg).toContainText('is filed; it is due')
    await expect(msg).toContainText('Rule 14(3)')

    const row = page.getByTestId(/^rights-\d+$/).filter({ hasText: 'TKT-rights.spec' }).first()
    await expect(row).toContainText('mobile …3210')
    await expect(row).not.toContainText('98765')
    await expect(row).toContainText('days left')

    // Opening it shows it is not verified; the verification is recorded.
    const detail = page.getByTestId('rights-detail')
    if (!(await detail.isVisible())) await row.click()
    await expect(detail.getByTestId('rights-verified')).toContainText('not verified yet')
    await expect(detail).toContainText('--request')
    await detail.getByLabel('Verification method').selectOption('code')
    await detail.getByLabel('Verification by').fill('support desk')
    await detail.getByRole('button', { name: 'Record the verification' }).click()
    await expect(msg).toContainText("the person's verification is recorded")
    await expect(detail.getByTestId('rights-verified')).toContainText('code, by support desk')

    // The customer's application, with an intake key and nothing else.
    const keys = page.getByTestId('intake-keys')
    await keys.getByLabel('Intake key name').fill(KEY)
    await keys.getByRole('button', { name: 'Make a key' }).click()
    const secret = (await keys.getByTestId('intake-secret').locator('code').textContent()) ?? ''
    expect(secret.startsWith('rqk_')).toBe(true)
    // Its own client, with no session: the browser's cookie would sign the
    // calls in as the admin, since a session is tried before a key.
    const appClient = await request.newContext({ baseURL, ignoreHTTPSErrors: true })
    const as = { Authorization: `Bearer ${secret}` }
    const filed = await appClient.post('/api/intake/rights', {
      headers: as, data: { kind: 'access', ref: 'APP-rights.spec', identifierKind: 'email', identifier: 'asha@example.com' },
    })
    expect(filed.status()).toBe(201)
    const own = await filed.json()
    expect(own.identifierLast4).toBe('asha@')
    expect(own.verified).toBe(false)
    const list = await (await appClient.get('/api/intake/rights', { headers: as })).json()
    expect(list.requests.map((r: { ref: string }) => r.ref)).toEqual(['APP-rights.spec'])
    // It opens nothing else.
    expect((await appClient.get('/api/branches', { headers: as, failOnStatusCode: false })).status()).toBe(401)

    await page.reload()
    const app = page.getByTestId(/^rights-\d+$/).filter({ hasText: 'APP-rights.spec' }).first()
    await expect(app).toContainText('email …asha@')
    await expect(app).toContainText('*') // FoxByte's default: no rule sets access's period

    // Both closed with what the person was told; the key revoked.
    for (const ref of ['TKT-rights.spec', 'APP-rights.spec']) {
      await page.getByTestId(/^rights-\d+$/).filter({ hasText: ref }).first().click()
      const d = page.getByTestId('rights-detail')
      await expect(d).toContainText(ref)
      await d.getByLabel('Outcome', { exact: true }).selectOption(ref.startsWith('TKT') ? 'done' : 'withdrawn')
      await d.getByLabel('Outcome note').fill('rights.spec: answered')
      await d.getByRole('button', { name: 'Close' }).click()
      await expect(msg).toContainText('is closed')
    }
    await expect(page.getByTestId(/^rights-\d+$/).filter({ hasText: 'rights.spec' })).toHaveCount(0)
    await keys.getByRole('row').filter({ hasText: KEY }).getByRole('button', { name: 'Revoke' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click()
    await expect(msg).toContainText('is revoked')
    expect((await appClient.get('/api/intake/rights', { headers: as, failOnStatusCode: false })).status()).toBe(401)
    await appClient.dispose()
  } finally {
    const r = await page.request.get('/api/privacy/rights')
    if (r.ok()) {
      for (const q of (await r.json()).requests as { id: number; ref: string; state: string }[]) {
        if (q.state === 'open' && q.ref.includes('rights.spec')) {
          await page.request.post(`/api/privacy/rights/${q.id}/close`, { data: { outcome: 'withdrawn', note: 'rights.spec cleanup' } })
        }
      }
    }
    const k = await page.request.get('/api/privacy/intake-keys')
    if (k.ok()) {
      for (const key of (await k.json()).keys as { id: string; name: string }[]) {
        if (key.name === KEY) await page.request.delete(`/api/privacy/intake-keys/${key.id}`)
      }
    }
  }
})
