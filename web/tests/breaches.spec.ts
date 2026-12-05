// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The breach register in a browser (point 16.5), against a real engine: an
// admin records a breach, every page then shows it with its most pressing
// clock (the DPDP Act's, which the UI suite follows: the Board is intimated
// without delay), the Board is marked intimated, and the breach is closed with
// a reason, which takes the banner away. Anything left open is closed before
// the test ends, whatever happens.
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'

test.use({ actionTimeout: 15_000 })

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a breach recorded is on every page until its clocks are met and it is closed', async ({ page }) => {
  test.setTimeout(120_000)
  await signIn(page)
  try {
    // A DPDP-only install names who answers for it, for the notices (Rule 7(1)(e)).
    await page.goto('/privacy')
    const who = page.getByTestId('privacy-fiduciary')
    await who.getByLabel('Organisation').fill('Acme Lending (breaches.spec)')
    await who.getByLabel('Contact for questions').fill('privacy@acme.example')
    await page.getByLabel('Why it changes').fill('breaches.spec: named in notices')
    await who.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByTestId('privacy-msg')).toContainText('Breach notices name Acme Lending (breaches.spec).')

    await page.getByRole('link', { name: 'Breaches', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Breaches', exact: true })).toBeVisible()
    const form = page.getByTestId('breach-new')
    await form.getByLabel('Breach title').fill('Backup tape lost (breaches.spec)')
    await form.getByLabel('Breach places').fill('public.pii_people')
    await form.getByRole('button', { name: 'Record' }).click()
    await expect(page.getByTestId('breach-msg')).toContainText('is recorded; its clocks run from')
    const card = page.getByTestId(/^breach-\d+$/).filter({ hasText: 'Backup tape lost (breaches.spec)' }).first()
    await expect(card).toContainText('Intimate the Data Protection Board without delay')

    // Every page says so.
    await page.goto('/dashboard')
    const banner = page.getByTestId('breach-banner')
    await expect(banner).toContainText('Backup tape lost (breaches.spec)')
    await expect(banner).toContainText('Intimate the Data Protection Board without delay')

    await page.goto('/breaches')
    await card.getByRole('button', { name: 'Show' }).click()
    await card.getByRole('button', { name: 'The Board is intimated' }).click()
    await expect(page.getByTestId('breach-msg')).toContainText('the Board was intimated')

    // Each law's notices, drafted from the entry, with its gaps marked; none sent.
    await card.getByRole('button', { name: 'Notice drafts' }).click()
    const drafts = card.getByTestId(/^breach-drafts-\d+$/)
    await expect(drafts).toContainText('FoxByte sends none of them')
    const board = drafts.getByTestId('breach-draft-dpdp-board')
    await expect(board).toContainText('Intimation to the Board')
    await expect(board.locator('pre')).toContainText('Location of occurrence')
    await expect(board.locator('pre')).toContainText('the database tables public.pii_people')
    await expect(board.locator('pre')).toContainText('Data Fiduciary: Acme Lending (breaches.spec)')
    await expect(drafts.getByTestId('breach-draft-dpdp-people').locator('pre')).toContainText('contact privacy@acme.example')
    await expect(drafts.getByTestId('breach-draft-dpdp-board-gaps')).toContainText('to fill')
    await expect(drafts.getByTestId('breach-draft-dpdp-people')).toContainText('Rule 7(1)')
    await expect(drafts.getByTestId('breach-draft-dpdp-report')).toContainText('(vi) The intimations given to the people affected')
    await card.getByRole('button', { name: 'Hide the notice drafts' }).click()
    await expect(drafts).toHaveCount(0)
    await card.getByLabel('Breach why').fill('breaches.spec: contained')
    await card.getByRole('button', { name: 'Close' }).click()
    await expect(page.getByTestId('breach-msg')).toContainText('is closed.')
    await page.goto('/dashboard')
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
    await expect(page.getByTestId('breach-banner')).toHaveCount(0)
  } finally {
    const r = await page.request.get('/api/privacy/breaches')
    if (r.ok()) {
      for (const b of (await r.json()).breaches as { id: number; state: string }[]) {
        if (b.state === 'open') await page.request.post(`/api/privacy/breaches/${b.id}/close`, { data: { reason: 'breaches.spec cleanup' } })
      }
    }
  }
})
