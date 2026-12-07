// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The Vault page's backups and standby (review follow-up B1), in a browser,
// against a real engine and a real vault. scripts/integration_ui.sh sets the
// vault up and takes a base backup of it. The component tests prove the
// section's logic against mocks; this proves the page reads the real state,
// and that Verify now really restores the vault's backup from the bucket into
// a throwaway copy, opens it with the keys and reads a probe back.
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

test('the vault: backed up off the machine, and Verify now proves the restore with the keys', async ({ page }) => {
  // A restore: seconds to a minute or two in the VM.
  test.setTimeout(6 * 60_000)
  await signIn(page)
  await page.getByRole('link', { name: 'Vault', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Backups and standby' })).toBeVisible()

  const backups = page.getByTestId('vault-backups')
  await expect(backups).toContainText('Backed up:')
  await expect(backups).toContainText(/s3:\/\/[^ ]+\/vault\/[0-9]+/)
  await expect(backups).toContainText('Newest base backup base_')
  await expect(page.getByTestId('vault-standby')).toContainText('Standby')

  // Verify now. The schedule's own rehearsal may be running: then the page
  // says so, and the button is pressed again once it is done.
  const restore = page.getByTestId('vault-restore')
  for (let i = 0; i < 20; i++) {
    await page.getByTestId('vault-verify').click()
    await expect(page.getByTestId('vault-verify')).toHaveText('Verify now', { timeout: 5 * 60_000 })
    const err = page.getByTestId('vault-backups-err')
    if (!(await err.isVisible()) || !(await err.textContent())?.includes('running already')) break
    await page.waitForTimeout(5_000)
  }
  await expect(page.getByTestId('vault-verify-note')).toContainText(/^The vault restores: base backup base_[0-9A-F]+ restored from the bucket, opened with the software token [0-9a-f]+, the probe read back/)
  await expect(restore).toContainText('Restore: proven')
  await expect(restore).toContainText(/restored \d+s ago/)

  // Its probe went through the vault as the rehearsal's own caller: the
  // access log, read again, shows it put in and removed.
  await page.getByRole('button', { name: 'Refresh' }).click()
  const log = page.getByRole('table', { name: 'Vault access log' })
  await expect(log.getByRole('row').filter({ hasText: 'fox:restore-check' }).first()).toBeVisible()
})
