// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A Significant Data Fiduciary and where data goes, in a browser (review
// follow-up A4), against a real engine. On the SDF and transfers page an admin
// records the notification date so that cycle 1 has ended with no pack and
// cycle 2 is within 30 days of its end; makes cycle 1's audit pack, which
// downloads signed; checks it on the page, intact, then with one date changed,
// not intact; downloads the DPIA; marks the pack given, which closes cycle 1;
// records the install in another country, marks a table of its own
// India-only and sees the warning; lists a restricted country and clears it;
// unmarks the table and turns the status off. Everything recorded is cleared
// before the test ends, as scripts/integration_test.sh runs on this install
// after it.
//
// The notification date is twenty days short of two years ago: §11bt of the
// integration suite uses ten, so the two never share a cycle's start and the
// pack given here cannot close a cycle that suite expects open.
import { test, expect, type Page } from '@playwright/test'
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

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

function notifiedDate(): string {
  const d = new Date()
  d.setUTCHours(12, 0, 0, 0)
  d.setUTCFullYear(d.getUTCFullYear() - 2)
  d.setUTCDate(d.getUTCDate() + 20)
  return d.toISOString().slice(0, 10)
}

test('the SDF status and its cycles, the audit pack signed, checked and given, the DPIA, the transfers map and an India-only table', async ({ page }) => {
  test.setTimeout(300_000)
  await signIn(page)
  const n = Date.now().toString().slice(-6)
  const table = `public.sdf_e2e_${n}`
  const dir = mkdtempSync(join(tmpdir(), 'sdf-e2e-'))
  const sql = async (q: string) => {
    const r = await page.request.post('/api/branches/main/query', { data: { sql: q } })
    expect(r.ok(), await r.text()).toBeTruthy()
  }
  try {
    await sql(`CREATE TABLE ${table} (id int PRIMARY KEY, note text)`)
    await page.getByRole('link', { name: 'SDF and transfers' }).click()
    await expect(page.getByRole('heading', { name: 'The status' })).toBeVisible()

    // The status: cycle 1 ended with no pack, cycle 2 due.
    await page.getByLabel('Notification date').fill(notifiedDate())
    await page.getByLabel('Notification reference', { exact: true }).fill(`G.S.R. e2e-${n}(E)`)
    await page.getByLabel('Data Protection Officer').fill('Asha, dpo@example.in')
    await page.getByLabel('Independent data auditor').fill(`Audit LLP ${n}`)
    await page.getByRole('button', { name: 'Save the status' }).click()
    await expect(page.getByTestId('sdf-msg')).toHaveText('The SDF status is recorded.')
    await expect(page.getByTestId('sdf-status')).toContainText(`G.S.R. e2e-${n}(E)`)
    await expect(page.getByTestId('sdf-cycle')).toContainText('Cycle 2')
    await expect(page.getByTestId('sdf-cycle')).toContainText('due')
    await expect(page.getByTestId('sdf-warnings')).toContainText('cycle 1 ended on')

    // Cycle 1's audit pack: downloaded, signed.
    await page.getByLabel('Period').selectOption({ label: 'Cycle 1' })
    // The pack is built and signed before it downloads: on the nightly's
    // runner that took 18 to 20 s (the inventory's history, the safeguards
    // evidence, the security log, the Blackbox on every branch), past 15.
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 90_000 }),
      page.getByTestId('sdf-make-pack').click(),
    ])
    expect(download.suggestedFilename()).toMatch(/^audit-pack-[0-9a-f]{12}\.json$/)
    const packPath = join(dir, 'pack.json')
    await download.saveAs(packPath)
    const text = readFileSync(packPath, 'utf8')
    const pack = JSON.parse(text)
    expect(pack.format).toBe('fox-audit-pack/1')
    expect(pack.body.period.cycle).toBe(1)
    expect(pack.signature.algorithm).toBe('ed25519')
    expect(text).not.toMatch(/"ip"\s*:/)
    const hash: string = pack.signature.hash
    await expect(page.getByTestId('sdf-pack-made')).toContainText(hash)
    const row = page.getByTestId(`sdf-pack-${hash.slice(0, 16)}`)
    await expect(row).toBeVisible()

    // Checked on the page: intact, then with one date changed, not.
    await page.getByLabel('Pack to check').setInputFiles(packPath)
    await expect(page.getByTestId('sdf-verify-result')).toContainText('Intact')
    pack.body.period.since = '2001-01-01T00:00:00Z'
    const tampered = join(dir, 'tampered.json')
    writeFileSync(tampered, JSON.stringify(pack))
    await page.getByLabel('Pack to check').setInputFiles(tampered)
    await expect(page.getByTestId('sdf-verify-result')).toContainText('Not intact')
    await expect(page.getByTestId('sdf-verify-result')).toContainText('changed after it was signed')

    // The DPIA for cycle 1, as Markdown, the DPO's part marked.
    const [dpia] = await Promise.all([
      page.waitForEvent('download', { timeout: 90_000 }),
      page.getByTestId('sdf-dpia').click(),
    ])
    const md = readFileSync((await dpia.path())!, 'utf8')
    expect(md).toContain('(cycle 1)')
    expect(md).toContain('## 6. For the DPO')
    expect(md).toContain('**For the DPO.**')

    // Given to the auditor: cycle 1 is closed.
    await row.getByLabel(`Given to, for ${hash.slice(0, 16)}`).fill(`Audit LLP ${n}`)
    await row.getByRole('button', { name: 'Mark as given' }).click()
    await expect(row).toContainText(`Audit LLP ${n}`)
    await expect(page.getByTestId('sdf-warnings')).not.toContainText('cycle 1 ended on')

    // Where data goes: the install recorded abroad, a table India-only.
    const install = page.getByTestId('transfer-install')
    await install.getByRole('button', { name: 'Record…' }).click()
    await install.getByLabel('Country for This install').fill('US')
    await install.getByLabel('Reason for This install').fill('e2e: a data centre abroad')
    await install.getByRole('button', { name: 'Save' }).click()
    await expect(install).toContainText('US')
    await page.getByLabel('Table to keep in India').fill(table)
    await page.getByLabel('Why it stays in India').fill('Rule 13(4), e2e')
    await page.getByRole('button', { name: 'Mark India-only' }).click()
    await expect(page.getByTestId(`india-only-${table}`)).toBeVisible()
    await expect(page.getByTestId('transfers-warnings')).toContainText(`${table} is India-only: the install itself is in US`)

    // s.16(1): a country listed, the place in it warned of, the list cleared.
    await page.getByLabel('Restricted countries').fill('US')
    await page.getByLabel('Notification reference for the restriction').fill(`G.S.R. e2e-16-${n}(E)`)
    await page.getByRole('button', { name: 'Save the list' }).click()
    await expect(page.getByTestId('transfers-warnings')).toContainText('a country restricted under s.16(1)')
    await expect(install).toContainText('(restricted)')
    await page.getByLabel('Restricted countries').fill('')
    await page.getByLabel('Notification reference for the restriction').fill(`G.S.R. e2e-17-${n}(E)`)
    await page.getByRole('button', { name: 'Save the list' }).click()
    await expect(install).not.toContainText('(restricted)')

    // Unmarked, and the status turned off.
    const io = page.getByTestId(`india-only-${table}`)
    await io.getByRole('button', { name: 'Unmark…' }).click()
    await io.getByLabel(`Why ${table} may leave India`).fill('e2e done')
    await io.getByRole('button', { name: 'Unmark', exact: true }).click()
    await expect(page.getByTestId(`india-only-${table}`)).toHaveCount(0)
    await page.getByLabel('Why it is no longer an SDF').fill('e2e done')
    await page.getByRole('button', { name: 'Turn off…' }).click()
    await page.getByRole('button', { name: 'Turn off', exact: true }).click()
    await expect(page.getByTestId('sdf-status')).toContainText('turned off (e2e done)')
  } finally {
    await page.request.put('/api/dpdp/india-only', { data: { table, reason: 'sdf.spec cleanup', off: true } })
    await page.request.put('/api/dpdp/transfers/restricted', { data: { countries: [], reference: 'sdf.spec cleanup' } })
    await page.request.put('/api/dpdp/transfers/places/install', { data: { country: '', reason: 'sdf.spec cleanup' } })
    await page.request.post('/api/dpdp/sdf/off', { data: { reason: 'sdf.spec cleanup' } })
    await page.request.post('/api/branches/main/query', { data: { sql: `SET bb.allow_destructive = on; DROP TABLE IF EXISTS ${table}` } })
  }
})
