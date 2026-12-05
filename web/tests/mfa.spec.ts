// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A second factor, in a browser, against a real engine (point 15). As an admin
// of its own (scripts/integration_ui.sh makes e2e-mfa@foxbyte.dev and resets its
// factor each run; the policy is none for the other specs): an authenticator
// app set up on the Security page, its recovery codes shown once; signing in
// again asks for a code; once the step-up has lapsed (FOX_MFA_STEPUP=8s
// here), a sensitive action opens the step-up dialog and goes through after a
// fresh code; a recovery code signs in. Then a passkey, on Chromium's virtual
// authenticator: added after a step-up, it signs in and steps up on its own,
// and is removed. The policy is put back to none before each test ends,
// whatever happens.
import { createHmac } from 'node:crypto'
import { test, expect, type Page } from '@playwright/test'
import { decodeQRPath } from './qrdecode'

test.describe.configure({ mode: 'serial' })
// A step that cannot act fails in seconds, leaving the test's time for its
// cleanup: the policy must be none for the specs after this one.
test.use({ actionTimeout: 15_000 })

const email = 'e2e-mfa@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'

function base32(s: string): Buffer {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of s.replace(/[\s=]/g, '').toUpperCase()) bits += abc.indexOf(c).toString(2).padStart(5, '0')
  const out: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(out)
}

function totp(secret: string, at = Date.now()): string {
  const step = Math.floor(at / 1000 / 30)
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(step))
  const h = createHmac('sha1', base32(secret)).update(msg).digest()
  const o = h[h.length - 1] & 15
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0')
}

// A code is used once a step: wait for the next one.
async function nextStep(page: Page) {
  const s = Math.floor(Date.now() / 30000)
  while (Math.floor(Date.now() / 30000) === s) await page.waitForTimeout(500)
}

// The authenticator app's secret, set by the first test for the second.
let secret = ''

async function password1(page: Page) {
  await page.request.post('/auth/logout')
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
}

test('a second factor: set up, asked at sign-in, a step-up before a sensitive action, a recovery code', async ({ page }) => {
  test.setTimeout(240_000)
  try {
    await password1(page)
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()

    // Set it up on the Security page.
    await page.getByRole('link', { name: 'Security', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Security', exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Set up an authenticator app' }).click()
    secret = ((await page.getByTestId('mfa-secret').textContent()) ?? '').replace(/\s/g, '')
    expect(secret).toMatch(/^[A-Z2-7]{32}$/)
    await expect(page.getByTestId('mfa-uri')).toHaveAttribute('href', /^otpauth:\/\/totp\//)
    // The QR code says the same address, so scanning it gives the same key.
    const qr = page.getByTestId('mfa-qr')
    await expect(qr).toBeVisible()
    const scanned = decodeQRPath((await qr.getAttribute('viewBox')) ?? '', (await qr.locator('path').last().getAttribute('d')) ?? '')
    expect(scanned).toBe(await page.getByTestId('mfa-uri').getAttribute('href'))
    expect(new URL(scanned ?? '').searchParams.get('secret')).toBe(secret)
    // The library's notices ship with the console, as its licence asks.
    const notice = await page.request.get('/licenses/qrcode.react-LICENSE.txt')
    expect(notice.ok()).toBe(true)
    expect(await notice.text()).toContain('Project Nayuki')
    await page.getByLabel('Code from the app').fill(totp(secret))
    await page.getByRole('button', { name: 'Confirm' }).click()
    const codes = page.getByTestId('mfa-recovery-codes')
    await expect(codes).toBeVisible()
    const recovery = ((await codes.locator('pre').textContent()) ?? '').split('\n').map(s => s.trim()).filter(Boolean)
    expect(recovery).toHaveLength(10)
    // Readable on their dark box in both themes: in the light one they were
    // dark text on the dark box. WCAG AA asks 4.5:1 for text this size.
    for (const theme of ['light', 'dark']) {
      const ratio = await codes.locator('pre').evaluate((el, t) => {
        const root = document.documentElement
        const was = root.getAttribute('data-theme')
        root.setAttribute('data-theme', t)
        const cs = getComputedStyle(el)
        const lum = (c: string) => {
          const [r, g, b] = (c.match(/[\d.]+/g) ?? []).slice(0, 3).map(v => {
            const x = Number(v) / 255
            return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4
          })
          return 0.2126 * r + 0.7152 * g + 0.0722 * b
        }
        const a = lum(cs.color), b = lum(cs.backgroundColor)
        if (was === null) root.removeAttribute('data-theme'); else root.setAttribute('data-theme', was)
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
      }, theme)
      expect(ratio, `recovery codes' contrast in the ${theme} theme`).toBeGreaterThan(4.5)
    }
    await codes.getByRole('button', { name: 'I have kept them' }).click()
    await expect(codes).toHaveCount(0)
    await expect(page.getByTestId('mfa-app')).toContainText('Set up since')

    // Signing in again asks for a code.
    await password1(page)
    const step = page.getByTestId('mfa-step')
    await expect(step).toBeVisible()
    await page.getByLabel('Code').fill('000000')
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(step.locator('.err')).toContainText('not right')
    await nextStep(page)
    await page.getByLabel('Code').fill(totp(secret))
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()

    // The step-up lapses after 8 seconds here: a policy change then asks.
    await page.goto('/security')
    const admin = page.getByTestId('mfa-admin')
    await expect(admin).toBeVisible()
    await page.waitForTimeout(9_000)
    await admin.getByLabel('Second-factor policy').selectOption('grants')
    await admin.getByLabel('Why the policy changes').fill('mfa.spec step-up')
    await admin.getByRole('button', { name: 'Save' }).click()
    const dialog = page.getByTestId('stepup')
    await expect(dialog).toBeVisible()
    await nextStep(page)
    await dialog.getByLabel('Step-up code').fill(totp(secret))
    await dialog.getByRole('button', { name: 'Confirm' }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('The policy is now: Admins, and accounts that may read values back')
    // Back to none, inside the step-up's window: no dialog this time.
    await admin.getByLabel('Second-factor policy').selectOption('none')
    await admin.getByLabel('Why the policy changes').fill('back for the other specs')
    await admin.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('The policy is now: Nobody is required')

    // A recovery code signs in, once.
    await password1(page)
    await expect(page.getByTestId('mfa-step')).toBeVisible()
    await page.getByLabel('Code').fill(recovery[0])
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
    await page.goto('/security')
    await expect(page.getByTestId('mfa-recovery')).toContainText('9 unused')
  } finally {
    await policyNone(page)
  }
})

// The other specs' admin has no factor: the policy must be none after each test.
async function policyNone(page: Page) {
  const p = await page.request.get('/api/mfa/policy')
  if (p.ok() && (await p.json()).policy !== 'none' && secret) {
    await nextStep(page)
    await page.request.post('/api/mfa/stepup', { data: { code: totp(secret) } })
    await page.request.put('/api/mfa/policy', { data: { policy: 'none', reason: 'mfa.spec cleanup' } })
  }
}

test('a passkey: added after a step-up, it signs in and steps up, and is removed', async ({ page }) => {
  test.setTimeout(240_000)
  test.skip(!secret, 'needs the authenticator app the first test set up')
  // Chromium's virtual authenticator answers navigator.credentials as a
  // platform passkey would, user verified, with no prompt.
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
  try {
    await nextStep(page)
    await password1(page)
    await expect(page.getByTestId('mfa-step')).toBeVisible()
    await page.getByLabel('Code').fill(totp(secret))
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()

    // Adding a factor to an account that has one asks for a step-up once the
    // sign-in's has lapsed.
    await page.goto('/security')
    const keys = page.getByTestId('mfa-passkeys')
    await expect(keys).toContainText('None.')
    await page.waitForTimeout(9_000)
    await keys.getByLabel('Passkey name').fill('Virtual key')
    await keys.getByRole('button', { name: 'Add a passkey' }).click()
    const dialog = page.getByTestId('stepup')
    await expect(dialog).toBeVisible()
    await nextStep(page)
    await dialog.getByLabel('Step-up code').fill(totp(secret))
    await dialog.getByRole('button', { name: 'Confirm' }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('Passkey “Virtual key” added.')
    await expect(page.getByTestId('passkey-Virtual key')).toBeVisible()

    // The passkey signs in on its own.
    await password1(page)
    await expect(page.getByTestId('mfa-step')).toBeVisible()
    await page.getByRole('button', { name: 'Use a passkey' }).click()
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()

    // …and steps up: a policy change once the step-up has lapsed.
    await page.goto('/security')
    const admin = page.getByTestId('mfa-admin')
    await expect(admin).toBeVisible()
    await page.waitForTimeout(9_000)
    await admin.getByLabel('Second-factor policy').selectOption('grants')
    await admin.getByLabel('Why the policy changes').fill('mfa.spec passkey step-up')
    await admin.getByRole('button', { name: 'Save' }).click()
    await expect(dialog).toBeVisible()
    await dialog.getByRole('button', { name: 'Use a passkey' }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('The policy is now: Admins, and accounts that may read values back')
    await admin.getByLabel('Second-factor policy').selectOption('none')
    await admin.getByLabel('Why the policy changes').fill('back for the other specs')
    await admin.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('The policy is now: Nobody is required')

    // Removed, still inside the step-up's window.
    await page.getByTestId('passkey-Virtual key').getByRole('button', { name: 'Remove…' }).click()
    await page.getByRole('button', { name: 'Remove', exact: true }).click()
    await expect(page.getByTestId('mfa-msg')).toContainText('Virtual key is removed.')
    await expect(keys).toContainText('None.')
  } finally {
    await policyNone(page)
  }
})
