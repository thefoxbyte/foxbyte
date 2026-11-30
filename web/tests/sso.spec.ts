// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Single sign-on in a browser (point 14.1), against a real engine and the UI
// suite's own Keycloak (scripts/lib/keycloak.sh; synthetic people only). An
// admin adds the provider from its page; the sign-in page then offers it; an
// account an admin made (alice, no password) signs in through Keycloak's own
// form, made an admin by her Keycloak group (point 14.3); someone in another
// domain is refused, and told why; the domain is enforced from the page, so
// a password is refused, and enforcing stopped; the mapping and the provider
// are removed from the page.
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

  // Keycloak's fox-admins group gives admin (point 14.3).
  const groups = page.getByTestId('sso-groups')
  await page.getByLabel('Why it changes').fill('sso.spec groups')
  await groups.getByLabel('Group name').fill('fox-admins')
  await groups.getByRole('button', { name: 'Add' }).click()
  await expect(page.getByTestId('ssod-msg')).toContainText('Members of fox-admins get admin at their next sign-in.')
  await expect(groups).toContainText('fox-admins (kcui) gives admin')

  // The sign-in page offers it; alice signs in through Keycloak's form.
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByRole('link', { name: 'Sign in with Corp staff' }).click()
  await keycloak(page, 'alice@corp.example')
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  expect((await (await page.request.get('/auth/me')).json()).user.email).toBe('alice@corp.example')
  // The control plane's answer on who is an admin follows a grant within a second.
  await expect.poll(async () => (await (await page.request.get('/api/account')).json()).admin, { timeout: 10_000 }).toBe(true)

  // Someone in another domain is refused, and the sign-in page says why.
  // Keycloak's own session (and FoxByte's) go with the cookies.
  await page.context().clearCookies()
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByRole('link', { name: 'Sign in with Corp staff' }).click()
  await keycloak(page, 'carol@other.example')
  await expect(page).toHaveURL(/\/login\?sso=domain/)
  await expect(page.getByText('This email is not one the provider signs in here')).toBeVisible()

  // The domain enforced from the page: a password in it is refused, said
  // before any password is checked; then enforcing is stopped.
  await adminSignIn(page)
  await page.goto('/sso')
  const enforced = page.getByTestId('sso-enforced')
  await page.getByLabel('Why it changes').fill('sso.spec enforce')
  await enforced.getByLabel('Domain to enforce').fill('corp.example')
  await enforced.getByRole('button', { name: 'Enforce…' }).click()
  await expect(page.getByText(/admins too, will sign in only through kcui/)).toBeVisible()
  await page.getByRole('button', { name: 'Enforce', exact: true }).click()
  await expect(page.getByTestId('enforced-corp.example')).toContainText('through kcui')
  const refused = await page.request.post('/auth/login', { data: { email: 'alice@corp.example', password: 'anything' } })
  expect(refused.status()).toBe(403)
  expect((await refused.json()).sso).toBe('kcui')
  await page.getByLabel('Why it changes').fill('sso.spec enforce off')
  await page.getByTestId('enforced-corp.example').getByRole('button', { name: 'Stop enforcing' }).click()
  await expect(page.getByTestId('ssod-msg')).toContainText('corp.example may sign in with a password again.')
  await page.getByLabel('Why it changes').fill('sso.spec groups off')
  await groups.getByRole('button', { name: 'Remove…' }).click()
  await page.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(page.getByTestId('ssod-msg')).toContainText('fox-admins no longer gives admin.')

  // The admin removes the provider, with a reason; the sign-in page no longer offers it.
  await page.getByLabel('Why the providers change').fill('sso.spec cleanup')
  await page.getByTestId('sso-kcui').getByRole('button', { name: 'Remove…' }).click()
  await page.getByRole('button', { name: 'Remove', exact: true }).click()
  await expect(page.getByTestId('sso-msg')).toContainText('Corp staff is removed.')
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await expect(page.getByPlaceholder('you@example.com')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Sign in with Corp staff' })).toHaveCount(0)
})
