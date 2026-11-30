// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Single sign-on in a browser (point 14.1), against a real engine and the UI
// suite's own Keycloak (scripts/lib/keycloak.sh; synthetic people only). An
// admin adds the provider from its page; the sign-in page then offers it; an
// account an admin made (alice, no password) signs in through Keycloak's own
// form; someone in another domain is refused, and told why; the provider is
// removed from its page.
import { test, expect, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const issuer = 'http://localhost:8180/realms/fox'

test.use({ actionTimeout: 15_000 })

async function adminSignIn(page: Page) {
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

// keycloak signs in on Keycloak's own page, which the button went to.
async function keycloak(page: Page, user: string) {
  await expect(page).toHaveURL(new RegExp('^' + issuer.replace(/[.]/g, '\\.')))
  await page.locator('#username').fill(user)
  await page.locator('#password').fill('kc-password-1')
  await page.locator('#kc-login').click()
}

test('an admin adds the company’s provider; an account an admin made signs in through it; another domain is refused', async ({ page }) => {
  test.setTimeout(180_000)
  await adminSignIn(page)
  await page.getByRole('link', { name: 'Single sign-on', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Single sign-on' })).toBeVisible()
  const form = page.getByTestId('sso-form')
  await form.getByLabel('Provider name').fill('kcui')
  await expect(form).toContainText('https://localhost:8080/auth/sso/kcui/callback')
  await form.getByLabel('Provider label').fill('Corp staff')
  await form.getByLabel('Issuer').fill(issuer)
  await form.getByLabel('Client id').fill('fox')
  await form.getByLabel('Client secret').fill('fox-sso-test-secret')
  await form.getByLabel('Email domains').fill('corp.example')
  await form.getByLabel('Why the providers change').fill('sso.spec')
  await form.getByRole('button', { name: 'Add' }).click()
  await expect(page.getByTestId('sso-msg')).toContainText('Corp staff is added. Register https://localhost:8080/auth/sso/kcui/callback')
  await expect(page.getByTestId('sso-kcui')).toContainText('corp.example')
  await expect(page.getByTestId('sso-kcui')).not.toContainText('fox-sso-test-secret')

  // The sign-in page offers it; alice signs in through Keycloak's form.
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByRole('link', { name: 'Sign in with Corp staff' }).click()
  await keycloak(page, 'alice@corp.example')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect((await (await page.request.get('/auth/me')).json()).user.email).toBe('alice@corp.example')

  // Someone in another domain is refused, and the sign-in page says why.
  // Keycloak's own session (and FoxByte's) go with the cookies.
  await page.context().clearCookies()
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByRole('link', { name: 'Sign in with Corp staff' }).click()
  await keycloak(page, 'carol@other.example')
  await expect(page).toHaveURL(/\/login\?sso=domain/)
  await expect(page.getByText('This email is not one the provider signs in here')).toBeVisible()

  // The admin removes it, with a reason; the sign-in page no longer offers it.
  await adminSignIn(page)
  await page.goto('/sso')
  await page.getByLabel('Why the providers change').fill('sso.spec cleanup')
  await page.getByTestId('sso-kcui').getByRole('button', { name: 'Remove…' }).click()
  await page.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(page.getByTestId('sso-msg')).toContainText('Corp staff is removed.')
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await expect(page.getByPlaceholder('you@example.com')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Sign in with Corp staff' })).toHaveCount(0)
})
