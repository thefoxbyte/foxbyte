// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Privacy in a browser (points 16.1, 16.2), against a real engine: an admin
// chooses the GDPR beside the DPDP Act on the Privacy page and names the
// controller; the inventory page then asks the GDPR's fields and offers the
// record of processing; a person's access request finds their data and
// downloads it, keeping nothing; a restriction is made, used under Article
// 18(2) and lifted, and a correction made (16.3). Nothing is left restricted
// and the laws go back to the DPDP Act alone before the test ends.
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const branch = process.env.FOX_E2E_BRANCH ?? 'e2eui'

test.use({ actionTimeout: 15_000 })

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('the GDPR chosen, the controller named, the record offered, a person’s data found and downloaded, restricted, used, lifted and corrected', async ({ page }) => {
  test.setTimeout(240_000)
  await signIn(page)
  try {
    await page.getByRole('link', { name: 'Privacy', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Privacy', exact: true })).toBeVisible()
    const laws = page.getByTestId('privacy-laws')
    await laws.getByLabel('The GDPR (EU)').check()
    await page.getByLabel('Why it changes').fill('privacy.spec')
    await laws.getByRole('button', { name: 'Save the laws' }).click()
    await expect(page.getByTestId('privacy-msg')).toContainText('This install follows: India’s DPDP Act, 2023, The GDPR (EU).')

    const ctl = page.getByTestId('privacy-controller')
    await ctl.getByLabel('Controller', { exact: true }).fill('Acme EU GmbH')
    await ctl.getByLabel('DPO contact').fill('dpo@acme.example')
    await page.getByLabel('Why it changes').fill('privacy.spec controller')
    await ctl.getByRole('button', { name: 'Save the controller' }).click()
    await expect(page.getByTestId('privacy-msg')).toContainText('The record names Acme EU GmbH as the controller.')
    const record = await page.request.get(`/api/branches/main/privacy/record?format=json`)
    expect(record.ok()).toBe(true)
    expect((await record.json()).controller.name).toBe('Acme EU GmbH')

    // The inventory asks the GDPR's fields beside the DPDP Act's.
    await page.goto('/dpdp-inventory')
    await expect(page.getByTestId('record-link')).toHaveAttribute('href', /\/privacy\/record\?format=csv/)

    // A person's request: found, shown, downloaded, cleared.
    await page.goto('/privacy')
    const access = page.getByTestId('privacy-access')
    await access.getByLabel('Access branch').selectOption(branch)
    await access.getByLabel('Values').fill('email:a@example.com')
    await access.getByLabel('Access note').fill('privacy.spec')
    await access.getByRole('button', { name: 'Find their data' }).click()
    const result = page.getByTestId('access-result')
    await expect(result).toContainText(`on ${branch}, for email ending`)
    const [dl] = await Promise.all([page.waitForEvent('download'), result.getByRole('button', { name: 'Download JSON' }).click()])
    expect(dl.suggestedFilename()).toBe(`access-${branch}.json`)
    await result.getByRole('button', { name: 'Clear' }).click()
    await expect(result).toHaveCount(0)

    // A restriction (16.3): made on a ground, used under Article 18(2) with
    // a reason (a download), lifted with one.
    const restrict = page.getByTestId('restrict-form')
    await restrict.getByLabel('Values to restrict').fill('email:a@example.com')
    await restrict.getByLabel('Restriction ground').selectOption('18a')
    await restrict.getByRole('button', { name: 'Restrict' }).click()
    await expect(page.getByTestId('rights-msg')).toContainText('Restricted:')
    const req = page.locator('[data-testid^="privacy-request-"]').first()
    await expect(req).toContainText('restriction, active')
    await req.getByRole('button', { name: 'Use under Art. 18(2)…' }).click()
    const action = page.getByTestId('request-action')
    await action.getByLabel('Use ground').selectOption('claims')
    await action.getByLabel('Why').fill('privacy.spec legal claim')
    const [restricted] = await Promise.all([page.waitForEvent('download'), action.getByRole('button', { name: /^Read #/ }).click()])
    expect(restricted.suggestedFilename()).toMatch(/^restricted-\d+\.json$/)
    await expect(page.getByTestId('rights-msg')).toContainText('read under claims, and recorded')
    await req.getByRole('button', { name: 'Lift…' }).click()
    await page.getByTestId('request-action').getByLabel('Why').fill('privacy.spec accuracy confirmed')
    await page.getByTestId('request-action').getByRole('button', { name: /^Lift #/ }).click()
    await expect(page.getByTestId('rights-msg')).toContainText('is lifted.')
    await expect(req).toContainText('lifted: privacy.spec accuracy confirmed')

    // A correction: recorded with its place, no value.
    const rectify = page.getByTestId('rectify-form')
    await rectify.getByLabel('Values to correct').fill('email:a@example.com')
    await rectify.getByLabel('Corrections').fill('public.pii_people.status=reviewed')
    await rectify.getByRole('button', { name: 'Correct' }).click()
    await expect(page.getByTestId('rights-msg')).toContainText('Corrected:')
    await expect(page.locator('[data-testid^="privacy-request-"]').first()).toContainText('public.pii_people.status')
    await expect(page.getByTestId('privacy-requests')).not.toContainText('reviewed')
  } finally {
    // Nothing left restricted, and the DPDP Act alone again, for the specs after this one.
    const rs = await page.request.get('/api/privacy/requests')
    if (rs.ok()) {
      for (const r of (await rs.json()).requests as { id: number; kind: string; state: string }[]) {
        if (r.kind === 'restrict' && r.state === 'active') {
          await page.request.post(`/api/privacy/requests/${r.id}/lift`, { data: { reason: 'privacy.spec cleanup' } })
        }
      }
    }
    await page.request.put('/api/privacy/laws', { data: { laws: ['dpdp'], reason: 'privacy.spec cleanup' } })
  }
})
