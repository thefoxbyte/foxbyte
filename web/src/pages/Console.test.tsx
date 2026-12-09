// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The contract the end-to-end suite depends on.
//
// On 3 October a nightly failed four console tests at once. None of the four
// was a product bug: the tests were looking for a heading that a redesign had
// removed, a button renamed from "Run query" to "Run", and the first cell of a
// result row, which had become the JSON expander. Every one of them passed
// gofmt, go vet, go test, tsc and the production build, because the only thing
// that exercises the console is Playwright against a live stack, and that runs
// nightly.
//
// So these are not a second copy of the end-to-end tests. They assert the
// handful of things those tests reach for — the selectors and the accessible
// names — in a jsdom render that needs no stack and finishes in a second. If a
// rename or a restructure breaks the contract, it breaks here, on the pull
// request, with the reason attached.
import { render, screen, waitFor, fireEvent, cleanup, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { QueryResult } from '../api'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return {
    ...actual,
    getBranches: vi.fn(async () => [{ name: 'main', primary: true, agent: false, state: 'running', used: '1G', refer: '1G', connections: 1, port: '5432' }]),
    getAdmins: vi.fn(async () => ({ admins: ['a@b.c'], you: 'a@b.c', you_are_admin: true })),
    runQuery: vi.fn(async () => ({ columns: [], rows: [], command: 'SELECT 0' }) as QueryResult),
    getCatalog: vi.fn(async () => ({ objects: [] })),
    getObject: vi.fn(async () => ({ kind: 'table', oid: 0, name: '', ddl: '' })),
    saveRows: vi.fn(async () => ({ inserted: 0, updated: 1, deleted: 0 })),
    getTracking: vi.fn(async () => ({ settings: { track_new: false, created: 'created_at', updated: 'updated_at', by: 'last_modified_by' }, tables: [] })),
  }
})

import Console, { messagesFor, took } from './Console'
import { getBranches, getCatalog, getObject, runQuery, saveRows } from '../api'

const mockQuery = vi.mocked(runQuery)

// The schema rail asks for the table list on mount; everything else is a
// deliberate answer set by the test.
const SCHEMA: QueryResult = { columns: ['table_schema', 'table_name', 'table_type'], rows: [['public', 'invoices', 'BASE TABLE']], command: 'SELECT 1' }

// The branch's columns, which the console reads beside its table list for
// suggestions (point 9), are answered by what is asked rather than by turn, so
// the answers queued here still go to the statements a test runs.
let COLUMNS: QueryResult = { columns: [], rows: [], command: 'SELECT 0' }
function answer(...results: (QueryResult | Promise<QueryResult>)[]) {
  const queue = [SCHEMA, ...results]
  mockQuery.mockReset()
  mockQuery.mockImplementation(async (_branch: string, sql: string) => {
    if (sql.includes('pg_attribute')) return COLUMNS
    return queue.length ? queue.shift()! : { columns: [], rows: [], command: 'SELECT 0' }
  })
}

async function open() {
  render(<MemoryRouter><Console /></MemoryRouter>)
  await screen.findByRole('button', { name: /^run/i })
}

const editor = () => document.querySelector('textarea.editor') as HTMLTextAreaElement
const type = (sql: string) => fireEvent.change(editor(), { target: { value: sql } })
const run = () => fireEvent.click(screen.getByRole('button', { name: /^run/i }))

beforeEach(() => { COLUMNS = { columns: [], rows: [], command: 'SELECT 0' }; answer() })
afterEach(cleanup)

describe('what the end-to-end suite reaches for', () => {
  // The branch list failing after the first render used to crash the page
  // (React error #300): the offline message returned before one of the hooks,
  // so that render called one hook fewer than the one before it.
  it('says the API cannot be reached when the branch list fails, and recovers when it answers', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(getBranches).mockRejectedValueOnce(new Error('Failed to fetch'))
      render(<MemoryRouter><Console /></MemoryRouter>)
      expect(await screen.findByText(/Can.t reach the API/)).toBeTruthy()
      await vi.advanceTimersByTimeAsync(4000)
      expect(await screen.findByRole('button', { name: /^run/i })).toBeTruthy()
      expect(screen.queryByText(/Can.t reach the API/)).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  it('finds the editor, the Run button and a gutter line per line', async () => {
    await open()
    expect(editor()).toBeTruthy()
    // `getByRole(button, /^run/i)` is how the suite clicks it. The name was
    // "Run query" until the toolbar redesign, and the suite went on looking
    // for that for two weeks.
    expect(screen.getByRole('button', { name: /^run/i })).toBeTruthy()

    type('SELECT 1;\nSELECT 2;\nSELECT 3;')
    await waitFor(() => expect(document.querySelectorAll('.wb-gutter > div')).toHaveLength(3))
  })

  it('does not let the expander cell pass as the first value', async () => {
    answer({ columns: ['n'], rows: [['42']], command: 'SELECT 1' })
    await open()
    type('SELECT 42 AS n')
    run()
    await waitFor(() => expect(document.querySelectorAll('.res-body td').length).toBeGreaterThan(0))

    // Every row opens with a `{ }` button that expands it as JSON. A suite that
    // takes `.res-body td` first gets that button, compares it to a number and
    // fails in a way that reads like a product bug. It did, in two tests.
    expect(document.querySelector('.res-body td')!.textContent).toBe('{ }')
    expect(document.querySelector('.res-body td:not(.expand-col)')!.textContent).toBe('42')
  })

  it('gives a script one tab per statement', async () => {
    answer({
      results: [
        { command: 'CREATE TABLE' },
        { command: 'INSERT 0 2' },
        { columns: ['count'], rows: [['2']], command: 'SELECT 1' },
      ],
    } as QueryResult)
    await open()
    type('CREATE TABLE t (id int); INSERT INTO t VALUES (1),(2); SELECT count(*) FROM t;')
    run()
    await waitFor(() => expect(document.querySelectorAll('.res-tab')).toHaveLength(3))
  })

  it('stops taking edits while a query is in flight', async () => {
    let release: (r: QueryResult) => void = () => {}
    answer(new Promise<QueryResult>(r => { release = r }))
    await open()
    type('SELECT pg_sleep(2)')
    run()
    await waitFor(() => expect(editor().readOnly).toBe(true))
    release({ columns: [], rows: [], command: 'SELECT 0' })
    await waitFor(() => expect(editor().readOnly).toBe(false))
  })

  it('says nothing was applied even when only one statement completed', async () => {
    // The shape that hid the bug: a two-statement script failing on the second
    // comes back with ONE completed result, so it takes the single-result path.
    // The note lived only on the tabbed path, and the case where it matters
    // most — did my INSERT stick? — was the case that never showed it.
    answer({
      error: 'relation "no_such_table" does not exist',
      note: 'nothing was applied: Postgres runs a multi-statement script in one transaction unless the script opens its own',
      results: [{ command: 'INSERT 0 1' }],
    } as QueryResult)
    await open()
    type('INSERT INTO t VALUES (3); SELECT * FROM no_such_table;')
    run()
    await screen.findByText(/nothing was applied/i)
  })

  it('marks the line a syntax error is on', async () => {
    answer({ error: 'syntax error at or near "SELCT"', position: 21 } as QueryResult)
    await open()
    type('SELECT 1;\nSELECT 2;\nSELCT 3;\nSELECT 4;')
    run()
    await waitFor(() => {
      const bad = document.querySelectorAll('.wb-gutter .bad')
      expect(bad).toHaveLength(1)
      expect(bad[0].textContent).toBe('3')
    })
    expect(document.querySelector('.err-at')!.textContent).toMatch(/line 3/)
  })
})

// Point 9: suggestions in the editor, as the page wires them.
describe('query suggestions', () => {
  const invoices: QueryResult = {
    columns: ['nspname', 'relname', 'kind', 'attname', 'type', 'pk'],
    rows: [['public', 'invoices', 'table', 'id', 'integer', true], ['public', 'invoices', 'table', 'amount', 'numeric', false]],
    command: 'SELECT 2',
  }
  // Typing as a person does: the text so far, the caret at its end, and the
  // character just typed.
  // React keeps its own copy of the value, so a test sets it through the
  // element's native setter, as typing does, before the input event.
  const setNative = (ed: HTMLTextAreaElement, v: string) =>
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(ed, v)
  const typeChar = (before: string, ch: string) => {
    const ed = editor()
    setNative(ed, before + ch)
    ed.setSelectionRange(ed.value.length, ed.value.length)
    ed.dispatchEvent(new InputEvent('input', { bubbles: true, data: ch, inputType: 'insertText' }))
  }

  it('offers the table after FROM and its columns after the alias, and Enter takes one', async () => {
    COLUMNS = invoices
    answer()
    await open()
    await waitFor(() => expect(mockQuery.mock.calls.some(c => String(c[1]).includes('pg_attribute'))).toBe(true))
    typeChar('SELECT * FROM in', 'v')
    const list = await screen.findByRole('listbox', { name: 'Suggestions' })
    expect(within(list).getAllByRole('option').map(o => o.textContent)).toEqual(['tinvoicestable'])
    fireEvent.keyDown(editor(), { key: 'Enter' })
    expect(editor().value).toBe('SELECT * FROM invoices')
    expect(screen.queryByRole('listbox')).toBeNull()

    typeChar('SELECT i', '.')
    // Nothing named i: no columns, and nothing offered.
    expect(screen.queryByRole('listbox')).toBeNull()
    setNative(editor(), 'SELECT i. FROM invoices i')
    fireEvent.change(editor(), { target: { value: 'SELECT i. FROM invoices i' } })
    editor().setSelectionRange(9, 9)
    fireEvent.keyDown(editor(), { key: ' ', ctrlKey: true })
    const cols = await screen.findByRole('listbox', { name: 'Suggestions' })
    expect(within(cols).getAllByRole('option').map(o => o.querySelector('.l')?.textContent)).toEqual(['id', 'amount'])
    fireEvent.keyDown(editor(), { key: 'ArrowDown' })
    fireEvent.keyDown(editor(), { key: 'Tab' })
    expect(editor().value).toBe('SELECT i.amount FROM invoices i')
  })

  it('Escape closes the list, and ⌘↵ still runs', async () => {
    COLUMNS = invoices
    answer({ columns: ['n'], rows: [[1]], command: 'SELECT 1' })
    await open()
    await waitFor(() => expect(mockQuery.mock.calls.some(c => String(c[1]).includes('pg_attribute'))).toBe(true))
    fireEvent.change(editor(), { target: { value: 'SELECT * FROM ' } })
    editor().setSelectionRange(14, 14)
    fireEvent.keyDown(editor(), { key: ' ', ctrlKey: true })
    await screen.findByRole('listbox', { name: 'Suggestions' })
    fireEvent.keyDown(editor(), { key: 'Escape' })
    expect(screen.queryByRole('listbox')).toBeNull()
    type('SELECT 1')
    fireEvent.keyDown(editor(), { key: 'Enter', metaKey: true })
    await waitFor(() => expect(mockQuery.mock.calls.some(c => c[1] === 'SELECT 1')).toBe(true))
  })

  it('offers "did you mean" under an error, and fixes it where Postgres pointed', async () => {
    answer(
      { error: 'relation "invoces" does not exist', position: 15, suggestion: { kind: 'table', wrong: 'invoces', right: 'invoices', insert: 'invoices' } },
      { columns: ['n'], rows: [[3]], command: 'SELECT 1' },
    )
    await open()
    type('SELECT * FROM invoces')
    run()
    expect(await screen.findByText(/did you mean/i)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Fix and run' }))
    expect(editor().value).toBe('SELECT * FROM invoices')
    await waitFor(() => expect(mockQuery.mock.calls.some(c => c[1] === 'SELECT * FROM invoices')).toBe(true))
  })

  it('puts a table\'s snippet in the editor', async () => {
    COLUMNS = invoices
    answer()
    await open()
    await waitFor(() => expect(mockQuery.mock.calls.some(c => String(c[1]).includes('pg_attribute'))).toBe(true))
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    fireEvent.click(await screen.findByRole('button', { name: /snippets/i }))
    const menu = screen.getByRole('menu', { name: 'Snippets for invoices' })
    expect(within(menu).getAllByRole('menuitem').map(m => m.textContent)).toEqual(['Select rows', 'Count rows', 'Insert a row', 'Update a row', 'Delete a row'])
    fireEvent.click(within(menu).getByRole('menuitem', { name: 'Delete a row' }))
    expect(editor().value).toBe('DELETE FROM invoices\nWHERE id = NULL;')
  })
})

// Point 12.1: the rest of what a branch holds, and each object's CREATE script.
describe('the object browser', () => {
  const objects = [
    { kind: 'table', oid: 10, schema: 'public', name: 'invoices' },
    { kind: 'function', oid: 20, schema: 'public', name: 'total', args: 'id integer' },
    { kind: 'function', oid: 21, schema: 'bb', name: 'record_dml', args: '', system: true },
    { kind: 'sequence', oid: 30, schema: 'shop', name: 'invoice_no' },
    { kind: 'type', oid: 40, schema: 'public', name: 'status', sub: 'enum' },
    { kind: 'schema', oid: 50, name: 'public' },
    { kind: 'extension', oid: 60, schema: 'public', name: 'dblink', sub: '1.2' },
  ] as const
  const detail = (kind: string, oid: number) => {
    if (oid === 20) return { ...objects[1], facts: [['returns', 'numeric']], ddl: 'CREATE OR REPLACE FUNCTION public.total(id integer) …;\n' }
    if (oid === 40) return { ...objects[4], values: ['new', 'paid'], ddl: "CREATE TYPE public.status AS ENUM ('new', 'paid');\n" }
    return { ...objects[0], kind, oid, constraints: [{ name: 'invoices_pkey', kind: 'primary key', def: 'PRIMARY KEY (id)' }],
      triggers: [{ name: 'bb_record_dml', def: 'CREATE TRIGGER bb_record_dml …', system: true }],
      ddl: 'CREATE TABLE public.invoices (\n    id integer NOT NULL\n);\n' }
  }
  beforeEach(() => {
    vi.mocked(getCatalog).mockResolvedValue({ objects: objects.map(o => ({ ...o })) } as never)
    vi.mocked(getObject).mockImplementation(async (_b, kind, oid) => detail(kind, oid) as never)
  })

  it("lists the other kinds, folded, with FoxByte's own left out", async () => {
    await open()
    const fn = await screen.findByRole('button', { name: /^Functions 1$/ })
    expect(fn.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByText('total(id integer)')).toBeNull()
    fireEvent.click(fn)
    expect(screen.getByText('total(id integer)')).toBeTruthy()
    expect(screen.queryByText(/record_dml/)).toBeNull()
    for (const g of [/^Sequences 1$/, /^Types 1$/, /^Schemas 1$/, /^Extensions 1$/]) expect(screen.getByRole('button', { name: g })).toBeTruthy()
  })

  it('a search opens the groups it matches', async () => {
    await open()
    await screen.findByRole('button', { name: /^Functions 1$/ })
    fireEvent.change(screen.getByPlaceholderText(/filter tables/i), { target: { value: 'invoice' } })
    expect(screen.getByText('shop.invoice_no')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^Functions/ })).toBeNull()
  })

  it('opens an object: what it is, and its CREATE script into the editor', async () => {
    await open()
    fireEvent.click(await screen.findByRole('button', { name: /^Types 1$/ }))
    fireEvent.click(screen.getByRole('button', { name: /status/ }))
    expect(await screen.findByText('paid')).toBeTruthy()
    expect(screen.getByLabelText('CREATE script').textContent).toBe("CREATE TYPE public.status AS ENUM ('new', 'paid');\n")
    fireEvent.click(screen.getByRole('button', { name: 'Open in editor' }))
    expect(editor().value).toBe("CREATE TYPE public.status AS ENUM ('new', 'paid');\n")
  })

  it('gives a table its constraints, triggers and CREATE script', async () => {
    await open()
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Constraints' }))
    expect(await screen.findByText('PRIMARY KEY (id)')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Triggers' }))
    expect(await screen.findByText('FoxByte')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'CREATE script' }))
    expect((await screen.findByLabelText('CREATE script')).textContent).toMatch(/^CREATE TABLE public.invoices/)
  })
})

// Point 12.2: a table's rows sorted, filtered and edited.
describe('the data grid', () => {
  const columns: QueryResult = {
    columns: ['nspname', 'relname', 'kind', 'attname', 'type', 'pk'],
    rows: [['public', 'invoices', 'table', 'id', 'integer', true], ['public', 'invoices', 'table', 'amount', 'numeric', false]],
    command: 'SELECT 2',
  }
  const sqlRun = () => mockQuery.mock.calls.map(c => String(c[1]))
  beforeEach(() => {
    vi.mocked(getCatalog).mockResolvedValue({ objects: [] })
    mockQuery.mockReset()
    mockQuery.mockImplementation(async (_b: string, sql: string) => {
      if (sql.includes('pg_attribute')) return columns
      if (sql.includes('information_schema.tables')) return SCHEMA
      if (sql.startsWith('SELECT count(*)')) return { columns: ['count'], rows: [[2]], command: 'SELECT 1' }
      if (sql.startsWith('SELECT * FROM "public"."invoices"')) return { columns: ['id', 'amount'], rows: [[1, 5], [2, 7]], command: 'SELECT 2' }
      return { columns: [], rows: [], command: 'SELECT 0' }
    })
  })

  it('pages in key order, sorts on a header click, and filters', async () => {
    await open()
    await waitFor(() => expect(sqlRun().some(q => q.includes('pg_attribute'))).toBe(true))
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    await waitFor(() => expect(sqlRun()).toContain('SELECT * FROM "public"."invoices" ORDER BY "id" LIMIT 100 OFFSET 0'))
    fireEvent.click(await screen.findByRole('button', { name: 'amount' }))
    await waitFor(() => expect(sqlRun()).toContain('SELECT * FROM "public"."invoices" ORDER BY "amount" ASC NULLS LAST, "id" LIMIT 100 OFFSET 0'))
    expect(screen.getByRole('columnheader', { name: /amount/ }).getAttribute('aria-sort')).toBe('ascending')
    fireEvent.change(screen.getByLabelText('Filter column'), { target: { value: 'amount' } })
    fireEvent.change(screen.getByLabelText('Filter value'), { target: { value: '5' } })
    fireEvent.click(screen.getByRole('button', { name: 'Filter' }))
    await waitFor(() => expect(sqlRun()).toContain(`SELECT * FROM "public"."invoices" WHERE "amount" = '5' ORDER BY "amount" ASC NULLS LAST, "id" LIMIT 100 OFFSET 0`))
    expect(sqlRun()).toContain(`SELECT count(*) FROM "public"."invoices" WHERE "amount" = '5'`)
  })

  it('leaves the editor writable when a table is left before its rows arrive', async () => {
    let release: (r: QueryResult) => void = () => {}
    mockQuery.mockImplementation(async (_b: string, sql: string) => {
      if (sql.includes('pg_attribute')) return columns
      if (sql.includes('information_schema.tables')) return SCHEMA
      if (sql.startsWith('SELECT * FROM "public"."invoices"')) return new Promise<QueryResult>(r => { release = r })
      return { columns: [], rows: [], command: 'SELECT 0' }
    })
    await open()
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    await screen.findByText('Loading…')
    fireEvent.click(screen.getByRole('button', { name: /SQL query/ }))
    expect(editor().readOnly).toBe(false)
    expect((screen.getByRole('button', { name: /^run/i }) as HTMLButtonElement).disabled).toBe(false)
    release({ columns: ['id'], rows: [[1]], command: 'SELECT 1' })
    await waitFor(() => expect(editor().readOnly).toBe(false))
  })

  it('names each row by its key even when the catalog gives no columns', async () => {
    vi.mocked(getCatalog).mockResolvedValue({ objects: [{ kind: 'table', oid: 10, schema: 'public', name: 'invoices' }] })
    vi.mocked(getObject).mockResolvedValue({ kind: 'table', oid: 10, name: 'invoices', ddl: '' })
    await open()
    await waitFor(() => expect(sqlRun().some(q => q.includes('pg_attribute'))).toBe(true))
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    const edit = await screen.findByRole('button', { name: 'Edit rows' })
    await waitFor(() => expect((edit as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(edit)
    await screen.findByText(/click a cell to change it/i)
    fireEvent.click(screen.getByRole('button', { name: 'Delete row 1' }))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(saveRows).toHaveBeenLastCalledWith('main', 'public', 'invoices', [{ op: 'delete', key: { id: '1' } }]))
  })

  it('edits rows and saves them together through the engine', async () => {
    await open()
    await waitFor(() => expect(sqlRun().some(q => q.includes('pg_attribute'))).toBe(true))
    fireEvent.click(await screen.findByRole('button', { name: /invoices/ }))
    const edit = await screen.findByRole('button', { name: 'Edit rows' })
    await waitFor(() => expect((edit as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(edit)
    await screen.findByText(/click a cell to change it/i)
    const amount = screen.getAllByRole('row')[1].querySelectorAll('td')[2]
    fireEvent.click(amount)
    fireEvent.change(screen.getByLabelText('Value for amount'), { target: { value: '6' } })
    fireEvent.keyDown(screen.getByLabelText('Value for amount'), { key: 'Enter' })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(saveRows).toHaveBeenCalledWith('main', 'public', 'invoices',
      [{ op: 'update', key: { id: '1' }, values: { amount: '6' }, old: { amount: '5' } }]))
    expect(await screen.findByText('Saved: 1 changed.')).toBeTruthy()
  })
})

// The restyle (Dec 2026): Results and Messages, the empty state, Analyse as a
// chip that is still a checkbox, and the New table / New function cards.
describe('the output area', () => {
  it('opens on an empty state, with no messages yet', async () => {
    await open()
    expect(screen.getByRole('tab', { name: 'Results' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByText('Run a query to view results')).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: 'Messages' }))
    expect(screen.getByText(/No messages yet/)).toBeTruthy()
  })

  it('lists each run in Messages: what every statement did, and the error with its line', async () => {
    answer({ columns: ['n'], rows: [['1']], command: 'SELECT 1' }, { error: 'relation "nope" does not exist', position: 15 } as QueryResult)
    await open()
    type('SELECT 1 AS n')
    run()
    await waitFor(() => expect(document.querySelectorAll('.res-body td:not(.expand-col)').length).toBe(1))
    type('SELECT * FROM nope')
    run()
    await screen.findByText(/relation "nope" does not exist/)
    fireEvent.click(screen.getByRole('tab', { name: /Messages/ }))
    const items = document.querySelectorAll('.msg-item')
    expect(items).toHaveLength(2)
    expect(items[0].textContent).toMatch(/relation "nope" does not exist \(line 1, column 15\)/)
    expect(items[0].className).toMatch(/bad/)
    expect(items[1].textContent).toMatch(/SELECT 1 · 1 row returned/)
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByText(/No messages yet/)).toBeTruthy()
  })

  it('keeps one expander, in the strip above the statement tabs', async () => {
    answer({ results: [{ command: 'CREATE TABLE' }, { columns: ['n'], rows: [['1']], command: 'SELECT 1' }] } as QueryResult)
    await open()
    type('CREATE TABLE t (id int); SELECT 1;')
    run()
    await waitFor(() => expect(document.querySelectorAll('.res-tab')).toHaveLength(2))
    expect(document.querySelectorAll('.res-tabs .wb-icon')).toHaveLength(1)
    expect(document.querySelectorAll('.wb-icon[aria-pressed]')).toHaveLength(1)
  })

  it('Analyse is still a checkbox, and the New table and New function cards keep their names', async () => {
    await open()
    const a = screen.getByRole('checkbox', { name: 'Analyse' }) as HTMLInputElement
    expect(a.checked).toBe(false)
    fireEvent.click(a)
    expect(a.checked).toBe(true)
    expect(a.closest('.toggle-chip')!.className).toMatch(/\bon\b/)
    expect(await screen.findByRole('button', { name: 'New table…' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'New function…' })).toBeTruthy()
  })

  it('words each statement of a script, and how long a run took', () => {
    const lines = messagesFor({ results: [{ command: 'INSERT 0 2' }, { columns: ['c'], rows: [['2']], command: 'SELECT 1' }] } as QueryResult,
      'INSERT INTO t VALUES (1),(2); SELECT count(*) FROM t;')
    expect(lines).toEqual([
      { ok: true, text: 'INSERT INTO t VALUES (1),(2): INSERT 0 2' },
      { ok: true, text: 'SELECT count(*) FROM t: SELECT 1 · 1 row returned' },
    ])
    expect([took(4.4), took(999.6), took(1234)]).toEqual(['4 ms', '1.00 s', '1.23 s'])
  })
})
