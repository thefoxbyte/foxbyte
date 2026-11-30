// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Privacy in a browser (points 16.1, 16.2), against a real engine: an admin
// chooses the GDPR beside the DPDP Act on the Privacy page and names the
// controller; the inventory page then asks the GDPR's fields and offers the
// record of processing; a person's access request finds their data and
// downloads it, keeping nothing. The laws go back to the DPDP Act alone
// before the test ends, whatever happens.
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

test('the GDPR chosen, the controller named, the record offered, and a person’s data found and downloaded', async ({ page }) => {
  test.setTimeout(120_000)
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
  } finally {
    await page.request.put('/api/privacy/laws', { data: { laws: ['dpdp'], reason: 'privacy.spec cleanup' } })
  }
})
