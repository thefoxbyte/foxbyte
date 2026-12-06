// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A consent withdrawn, in a browser (review follow-up A3), against a real
// engine on a DPDP install. A table on main keeps each row's consent ID: the
// person's newsletter row rests on one consent and their product-updates row
// on another. From the inventory page an admin names the consent column and
// the notice versions; on the Privacy page the person's consent is shown, and
// a withdrawal of one consent ID is recorded unverified, so it waits. The
// verification is recorded in the Rights requests register, and the
// withdrawal is acted on by its number: the newsletter row is restricted, the
// other is not, and the erasure made covers that row alone. The customer's
// application then relays one with an intake key. Everything made is lifted,
// withdrawn, closed or dropped before the test ends.
//
// Acting on a withdrawal restricts on main and every branch, which starts the
// branches' containers; that changes the test VM's network, and Chromium,
// running in that VM, drops a request in flight when it does
// (net::ERR_NETWORK_CHANGED). So that step goes through the API, and the
// browser reads its outcome; PrivacyConsent.test.tsx proves the form's own
// call.
import { test, expect, request, type Page } from '@playwright/test'

const email = process.env.FOX_E2E_EMAIL ?? 'e2e@foxbyte.dev'
const password = process.env.FOX_E2E_PASSWORD ?? 'password123'
const baseURL = process.env.FOX_E2E_URL ?? 'https://localhost:8080'

test.use({ actionTimeout: 15_000 })

async function signIn(page: Page) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' })
  await page.getByPlaceholder('you@example.com').fill(email)
  await page.getByPlaceholder('password').fill(password)
  await page.getByRole('button', { name: /log in/i }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
}

test('a consent withdrawn: the notice named, the proof shown, verified first, its rows restricted and its erasure narrowed', async ({ page }) => {
  test.setTimeout(420_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const t = `cs_e2e_${n}`
  const where = `public.${t}`
  const person = `asha.${n}@example.in`
  const other = `ravi.${n}@example.org`
  const KEY = `consent.spec ${n}`
  const api = async (method: 'get' | 'post' | 'put', url: string, data?: unknown) => {
    const r = method === 'get' ? await page.request.get(url) : method === 'put' ? await page.request.put(url, { data }) : await page.request.post(url, { data })
    expect(r.ok(), `${method} ${url}: ${await r.text()}`).toBeTruthy()
    return r.json()
  }
  const sql = (q: string) => api('post', '/api/branches/main/query', { sql: q })
  // The console's session is the user's own role, not a superuser: a
  // restriction hides the person's rows from it as from every SQL session.
  const ids = async () => String((await sql(`SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM ${where}`)).rows?.[0]?.[0] ?? '')
  try {
    await sql(`CREATE TABLE ${where} (id int PRIMARY KEY, email text, consent_id text, topic text)`)
    await sql(`INSERT INTO ${where} VALUES (1, '${person}', 'c-${n}-1', 'newsletter'), (2, '${person}', 'c-${n}-2', 'product updates'), (3, '${other}', 'c-${n}-3', 'newsletter')`)
    const rep = await api('post', '/api/branches/main/personal-data/scan', {})
    for (const f of (rep.findings ?? []).filter((f: { table: string; state: string }) => f.table === t && f.state === 'suggested')) {
      await api('post', `/api/branches/main/personal-data/findings/${f.id}/mark`, { state: 'confirmed', note: 'consent e2e' })
    }

    // The inventory: an entry resting on consent with no notice is a gap; the
    // consent column and the notice versions are set from the page.
    await page.goto('/dpdp-inventory')
    const card = page.getByTestId(`dpdp-table-${where}`)
    await card.getByRole('button', { name: 'Set entry…' }).click()
    let form = card.getByTestId('dpdp-form')
    await form.getByLabel('Basis').selectOption('consent')
    await form.getByLabel('Purpose').fill('Newsletters and product updates')
    await form.getByLabel('On erasure').selectOption('delete')
    await form.getByRole('button', { name: 'Save entry' }).click()
    await expect(card.getByTestId('consent-gap')).toContainText('names no version of the notice')
    await card.getByRole('button', { name: 'Edit entry…' }).click()
    form = card.getByTestId('dpdp-form')
    await form.getByLabel('Consent column').fill('consent_id')
    await form.getByLabel('Notice versions').fill('v3: 2026-04-01: https://example.in/notice/v3')
    await form.getByRole('button', { name: 'Save entry' }).click()
    await expect(card.getByTestId('consent-notices')).toHaveText('v3 from 2026-04-01')
    await expect(card).toContainText('Consent ID in: consent_id')
    await expect(card.getByTestId('consent-gap')).toHaveCount(0)

    // The proof: the consent IDs the person's rows hold, and the notice.
    await page.goto('/privacy')
    const cf = page.getByTestId('consent-form')
    await cf.getByLabel('Values for the consent').fill(`email:${person}`)
    await cf.getByRole('button', { name: 'Show their consent' }).click()
    const proof = page.getByTestId('consent-proof').getByTestId(`consent-table-${where}`)
    await expect(proof).toContainText(`consent_id c-${n}-1: 1 row(s)`)
    await expect(proof).toContainText(`consent_id c-${n}-2: 1 row(s)`)
    await expect(proof).toContainText('v3 from 2026-04-01 (https://example.in/notice/v3)')

    // Recorded unverified, it is filed and waits; nothing is restricted.
    await cf.getByLabel('Values for the consent').fill(`email:${person}`)
    await cf.getByLabel('Consent IDs').fill(`c-${n}-1`)
    await cf.getByLabel('Consent reference').fill(`CM-${n}`)
    await cf.getByRole('button', { name: 'Record the withdrawal' }).click()
    const out = page.getByTestId('consent-outcome')
    await expect(out.getByTestId('consent-waiting')).toContainText('not verified')
    const rid = Number((await out.locator('b').first().textContent())?.replace('#', ''))
    expect(rid).toBeGreaterThan(0)
    expect(await ids()).toBe('1,2,3')

    // The register shows it as a withdrawal; the verification is recorded there.
    await page.goto('/rights-requests')
    const row = page.getByTestId(/^rights-\d+$/).filter({ hasText: `CM-${n}` }).first()
    await expect(row).toContainText('withdrawal')
    const detail = page.getByTestId('rights-detail')
    if (!(await detail.isVisible())) await row.click()
    await expect(detail.getByTestId('rights-withdrawal-hint')).toContainText('A consent withdrawn')
    await detail.getByLabel('Verification method').selectOption('code')
    await detail.getByLabel('Verification by').fill('support desk')
    await detail.getByRole('button', { name: 'Record the verification' }).click()
    await expect(page.getByTestId('register-msg')).toContainText("the person's verification is recorded")

    // Acted on by its number: the newsletter row restricted, the other not.
    const acted = await api('post', '/api/privacy/consent/withdraw', { request: rid, values: [{ category: 'email', value: person }], consentIds: [`c-${n}-1`] })
    expect(acted.restriction.rows).toBeGreaterThanOrEqual(1)
    expect(await ids()).toBe('2,3')
    const eid = acted.erasure.id as number
    await page.goto('/privacy')
    await expect(page.getByTestId(`privacy-request-${acted.restriction.id}`)).toContainText('consent withdrawn')
    await page.goto('/erasure-requests', { waitUntil: 'domcontentloaded' })
    await page.getByRole('table', { name: 'Erasure requests' }).locator('tr')
      .filter({ has: page.locator('td', { hasText: new RegExp(`^${eid}$`) }) }).getByRole('button', { name: 'Open' }).click()
    await expect(page.getByTestId('erasure-scope')).toContainText(`for a consent withdrawn: only ${where}`)
    const plan = await api('get', `/api/dpdp/erasures/${eid}`)
    expect(JSON.stringify(plan)).not.toContain(`c-${n}-1`) // kept as a hash
    expect(plan.plan.limits.join(' ')).toContain(`In ${where} only the person's rows whose consent_id holds a consent ID withdrawn are erased`)

    // The customer's application relays one with an intake key, verified by
    // its own sign-in. Its own client, with no session: the browser's cookie
    // would sign it in as the admin.
    const made = await api('post', '/api/privacy/intake-keys', { name: KEY })
    const app = await request.newContext({ baseURL, ignoreHTTPSErrors: true })
    const relayed = await app.post('/api/intake/consent', {
      headers: { Authorization: `Bearer ${made.secret}` },
      data: { ref: `APP-${n}`, identifierKind: 'email', identifier: other, values: [{ category: 'email', value: other }], verified: { method: 'signed-in', by: 'the app' } },
    })
    expect(relayed.status()).toBe(201)
    const back = await relayed.json()
    expect(back.restricted).toBe(true)
    expect(back.plan).toBeUndefined()
    expect(await ids()).toBe('2')
    await app.dispose()
  } finally {
    const reqs = await page.request.get('/api/privacy/requests')
    if (reqs.ok()) {
      for (const r of (await reqs.json()).requests as { id: number; state: string; ground: string; note: string }[]) {
        if (r.state === 'active' && r.ground === 'withdrawal') await page.request.post(`/api/privacy/requests/${r.id}/lift`, { data: { reason: 'consent.spec cleanup' } })
      }
    }
    const ers = await page.request.get('/api/dpdp/erasures')
    if (ers.ok()) {
      const list = await ers.json()
      for (const e of (Array.isArray(list) ? list : list.requests ?? []) as { id: number; state: string; note: string }[]) {
        if (e.state === 'planned' && e.note.startsWith('consent withdrawn')) await page.request.post(`/api/dpdp/erasures/${e.id}/withdraw`, { data: {} })
      }
    }
    const rr = await page.request.get('/api/privacy/rights')
    if (rr.ok()) {
      for (const q of (await rr.json()).requests as { id: number; ref: string; state: string }[]) {
        if (q.state === 'open' && (q.ref === `CM-${n}` || q.ref === `APP-${n}`)) {
          await page.request.post(`/api/privacy/rights/${q.id}/close`, { data: { outcome: 'withdrawn', note: 'consent.spec cleanup' } })
        }
      }
    }
    const k = await page.request.get('/api/privacy/intake-keys')
    if (k.ok()) {
      for (const key of (await k.json()).keys as { id: string; name: string }[]) {
        if (key.name === KEY) await page.request.delete(`/api/privacy/intake-keys/${key.id}`)
      }
    }
    await page.request.delete(`/api/branches/main/dpdp/entries?schema=public&table=${t}`)
    await page.request.post('/api/branches/main/query', { data: { sql: `SET bb.allow_destructive = on; DROP TABLE IF EXISTS ${where}` } })
  }
})
