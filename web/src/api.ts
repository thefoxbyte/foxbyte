// Typed client for the FoxByte control-plane API (cookie/session auth).
// When the UI is served by the control-plane itself (the embedded production
// build sets VITE_API_URL=""), API is "" — i.e. same-origin, relative requests.
// The dev server (`make web-dev`, VITE_API_URL unset) falls back to :8080.
import { splitFrames } from './sse'

export const API = (import.meta.env.VITE_API_URL as string | undefined) ?? 'http://localhost:8080'
export const AGENT_API = (import.meta.env.VITE_AGENT_API_URL as string | undefined) ?? 'http://localhost:8088'

export type User = { id: number; email: string }
export type HAState = { enabled: boolean; standby: string; streaming: boolean; primary: string }
export type StorageInfo = { used: string; avail: string }
// Which paid features this engine can serve. A Standard build reports none, and
// so does an Enterprise build with no licence — so a page asks `features` rather
// than `edition` before deciding it may load, and uses `edition` only to explain
// why something is locked.
export type Feature =
  | 'realtime'
  | 'anchors'
  | 'policy'
  | 'impact'
  | 'promotion'
  | 'export'
  | 'pipelines'
  | 'personal-data'
  | 'access-review'
  | 'hardening'
  | 'masking'
  | 'vault'
  | 'dpdp'
  | 'sso'
  | 'gdpr'
  | 'encryption'

export type Status = {
  mainReady: boolean
  branches: number
  agents: number
  edition: 'standard' | 'enterprise'
  features: Feature[]
  ha: HAState
  storage: StorageInfo
  servers: { gateway: boolean; api: boolean }
}

// has answers "may this run here?". Older engines predate these fields, so an
// absent list means no paid features rather than a crash.
export const has = (s: Status | null | undefined, f: Feature) => !!s?.features?.includes(f)
export type Branch = {
  name: string; primary: boolean; agent: boolean; state: string
  used: string; refer: string; connections: number; port: string
  // A masked branch's state (masking step 5): being made, open, or failed and closed.
  masked?: 'making' | 'open' | 'failed'
  // Present when its confirmed personal data reaches its readers as real
  // values (as you read it; an agent's branch as its agent does). Branches are
  // unmasked by default; summary is the engine's sentence, with what to do.
  personalData?: { unmasked: number; summary: string }
}
// One statement's outcome. `results` always holds at least one, so a caller can
// read one shape whether the SQL was a single statement or a script; the fields
// beside it are the last statement's, kept for callers that predate scripts.
export type StatementResult = {
  columns?: string[]
  rows?: unknown[][]
  command?: string
  error?: string
  // Where Postgres says the trouble is: a 1-based character offset into the SQL
  // that was sent. Absent when it could not locate it — a deadlock has no
  // position, and sending 0 would point at line 1 and be wrong.
  position?: number
  detail?: string
  hint?: string
  // The name probably meant, when the error is a table or a column that does
  // not exist (point 9.2): insert is how to write it.
  suggestion?: Suggestion
}
export type Suggestion = { kind: 'table' | 'column'; wrong: string; right: string; insert: string }
export type QueryResult = StatementResult & {
  results?: StatementResult[]
  // Set when a script failed: Postgres runs one in a single transaction unless
  // the script opens its own, so nothing it did survives.
  note?: string
}
// kind is empty for an account key; 'agent' for a key to give an AI agent, which
// the Gateway logs in as an agent and the console refuses; 'realtime' for a
// change-feed key. scope names the one branch a scoped key opens.
export type ApiKey = { id: string; name: string; prefix: string; created: number; kind?: string; scope?: string }
export type Providers = { github: boolean; google: boolean; signup: boolean; setup?: boolean; sso?: { name: string; label: string }[] }

export class ApiError extends Error {
  status: number
  constructor(status: number, msg: string) {
    super(msg)
    this.status = status
  }
}

// A step-up (point 15): a sensitive action a console session may do only
// after a fresh second factor. StepUpProvider registers how to ask for one;
// a refused request is then sent again, once.
type StepUpAsk = () => Promise<boolean>
let stepUpAsk: StepUpAsk | null = null
export function onStepUp(fn: StepUpAsk | null) { stepUpAsk = fn }

async function req(method: string, url: string, body?: unknown, retried = false): Promise<unknown> {
  const r = await fetch(url, {
    method,
    credentials: 'include',
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  })
  const text = await r.text()
  let data: unknown = {}
  let parsed = true
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      parsed = false
    }
  }
  if (!r.ok) {
    // Session expired mid-use → bounce to login (except when probing /auth/me).
    if (r.status === 401 && !url.endsWith('/auth/me') && !url.includes('/auth/mfa/') && !url.includes('/api/mfa/stepup')) {
      if (location.pathname !== '/login') location.assign('/login')
    }
    const d = data as { stepup?: boolean; mfa?: string }
    if (r.status === 403 && d?.stepup && stepUpAsk && !retried) {
      if (await stepUpAsk()) return req(method, url, body, true)
    }
    if (r.status === 403 && d?.mfa === 'enrol' && location.pathname !== '/security') {
      location.assign('/security?enrol=1')
    }
    throw new ApiError(r.status, (data && (data as any).error) || `HTTP ${r.status}`)
  }
  // A 200 whose body is not JSON is not a success, and must not be handed back
  // as an empty object.
  //
  // This used to be `r.json().catch(() => ({}))`, and the empty object it
  // produced was indistinguishable from a real response with missing fields.
  // When a route is absent — a Standard build, where the paid routes are not
  // compiled in — the request falls through to the console's own catch-all and
  // comes back as index.html with status 200. Every caller then read undefined
  // out of `{}`: the Realtime page crashed on `rows.length`, having been handed
  // `undefined` where an array was promised, and the error named a property
  // rather than the missing route.
  //
  // An empty body stays `{}`, which is what a handler that writes nothing
  // means. Only a non-empty body that is not JSON is an error.
  if (!parsed) {
    throw new ApiError(r.status, `${url} did not return JSON — the route may not exist on this engine`)
  }
  return data
}

// --- auth ---
export const me = () => req('GET', `${API}/auth/me`) as Promise<{ user: User | null; mfa?: { enrol: boolean; has: boolean } }>
export const providers = () => req('GET', `${API}/auth/providers`) as Promise<Providers>
// A sign-in answers with the user, or, for an account with a second factor,
// with the factors it may give (mfa.methods) and no session yet.
export type SignInAnswer = { user?: User; mfa?: { methods?: string[]; enrol?: boolean } }
export const login = (email: string, password: string) => req('POST', `${API}/auth/login`, { email, password }) as Promise<SignInAnswer>
export const register = (email: string, password: string, setup_token?: string) => req('POST', `${API}/auth/register`, { email, password, setup_token }) as Promise<{ user: User }>
export const logout = () => req('POST', `${API}/auth/logout`)
export const oauthUrl = (provider: 'github' | 'google') => `${API}/auth/oauth/${provider}`
// The company's own provider (point 14.1).
export const ssoUrl = (name: string) => `${API}/auth/sso/${encodeURIComponent(name)}`

// --- api keys ---
export const changePassword = (current: string, next: string) =>
  req('POST', `${API}/api/account/password`, { current, new: next }) as Promise<{ status: string; note: string }>
export const listKeys = () => req('GET', `${API}/api/keys`) as Promise<{ keys: ApiKey[] }>
export const createKey = (name: string, kind: '' | 'agent' = '') =>
  req('POST', `${API}/api/keys`, kind ? { name, kind } : { name }) as Promise<{ key: string; info: ApiKey }>
export const revokeKey = (id: string) => req('DELETE', `${API}/api/keys/${encodeURIComponent(id)}`)

// --- the change feed (Enterprise) ---

// One event from the feed. Values are Postgres text, so a bigint and a numeric
// survive the trip; null means SQL NULL, and a column missing from `new` means
// it was a large value the update did not touch — leave your own copy alone
// rather than treating it as null. `unchanged` names those explicitly.
export type RealtimeRow = Record<string, string | null>
export type RealtimeEvent =
  | { type: 'schema'; table: string; columns: { name: string; type_oid: number; key: boolean }[] }
  | {
      type: 'change'; table: string; action: 'insert' | 'update' | 'delete' | 'truncate'
      // The transaction's commit position, shared by every change in it, and
      // the only safe place to resume from. `lsn` is the record's own position,
      // for ordering within the transaction.
      commit_lsn: string; lsn?: string; xid?: number
      identity: RealtimeRow
      new?: RealtimeRow; old?: RealtimeRow; changed?: string[]; unchanged?: string[]
    }
  // The frames around a transaction, sent only when asked for with
  // transactions: true. Without them a subscriber cannot tell two changes that
  // belong to one commit from two unrelated ones.
  | { type: 'begin'; xid: number; commit_lsn: string; at?: string }
  | { type: 'commit'; xid: number; commit_lsn: string; at?: string; changes: number }
  | { type: 'resync' | 'error'; code?: string; detail?: string }

// --- what can stream, and making it so (Enterprise) ---

// A table as the catalog describes it, and what that means for streaming.
//
// `status` is the verdict in words — streaming, ready, needs changes, cannot
// stream — and is what the console renders. `fixes` are exact statements; a
// fix with a `cost` has an ongoing price rather than a one-off one, and is the
// only kind a person must be shown before it runs.
export type RealtimeTable = {
  schema: string; name: string; kind: string
  has_primary_key: boolean; rls_enabled: boolean
  client_can_select: boolean; client_can_use_schema: boolean
  is_system: boolean; is_extension_owned: boolean
  unique_index?: string
  inserts: number; updates: number; deletes: number
  stats_days: number; avg_row_bytes: number
}
export type RealtimeFix = { sql: string; why: string; cost?: string }
export type RealtimeVerdict = {
  table: RealtimeTable
  status: 'streaming' | 'ready' | 'needs changes' | 'cannot stream'
  fixes?: RealtimeFix[]
  alternatives?: string[]
  reason?: string
}

// The front door, not /api/ — the same endpoint an application calls, so the
// console cannot drift from what a subscriber is told. A session is accepted
// there; reading verdicts needs only Use.
export const listRealtimeTables = (name: string) =>
  req('GET', `${API}/realtime/v1/branches/${encodeURIComponent(name)}/tables`) as
    Promise<{ branch: string; tables: RealtimeVerdict[]; withheld: number }>

export const enableRealtimeTable = (
  name: string, t: { schema: string; table: string; events?: string[]; full_identity?: boolean },
) => req('POST', `${API}/api/branches/${encodeURIComponent(name)}/realtime/enable`, t) as
  Promise<{ table?: RealtimeVerdict; ok?: boolean }>

export const disableRealtimeTable = (name: string, t: { schema: string; table: string }) =>
  req('POST', `${API}/api/branches/${encodeURIComponent(name)}/realtime/disable`, t) as
    Promise<{ table?: RealtimeVerdict; ok?: boolean }>

// apply defaults to false on the server, so calling this without it shows the
// statements instead of running them.
export const prepareRealtimeTable = (
  name: string, t: { schema: string; table: string; apply?: boolean },
) => req('POST', `${API}/api/branches/${encodeURIComponent(name)}/realtime/prepare`, t) as
  Promise<{ applied: boolean; statements: RealtimeFix[]; table: RealtimeVerdict }>

// --- what staying warm has cost (Enterprise) ---

// A branch with a subscriber attached is never suspended — that is what makes
// the feed continuous, and it is not free. This is where that bill is legible.
//
// `measured` is absent until two readings exist: the counters are cumulative,
// so a single one cannot say how much work happened. `transactions` rather than
// queries, because without pg_stat_statements loaded that is what Postgres
// counts. `notes` carries the caveats a number would otherwise hide.
export type RealtimeSlotLag = {
  slot: string; active: boolean; status: string
  held_bytes: number
  // How much further the bookmark may fall behind before Postgres drops it.
  safe_bytes: number
}
export type RealtimeMeasured = {
  from: string; to: string; over: string
  transactions: number; rows_returned: number
  transactions_per_day: number; samples: number
}
export type RealtimeActivity = {
  branch: string; warm: boolean
  warm_since?: string; warm_for?: string
  subscribers: number; events_delivered: number; peak_subscribers: number
  tables_streaming: number
  measured?: RealtimeMeasured
  slots?: RealtimeSlotLag[]
  notes?: string[]
}

export const getRealtimeActivity = (name: string, window = '24h') =>
  req('GET', `${API}/api/branches/${encodeURIComponent(name)}/realtime/activity?window=${encodeURIComponent(window)}`) as
    Promise<{ activity: RealtimeActivity; cost: string; max_subscribers: number }>

// --- realtime keys (Enterprise) ---

// A stream-only credential for one branch. `prefix` is the visible head of the
// key, which is all that is kept — the secret is hashed, and `url` below is the
// only time it exists outside the subscriber's own configuration.
export type RealtimeKey = { id: string; name: string; prefix: string; created: number; scope: string; kind: string }

export const listRealtimeKeys = (name: string) =>
  req('GET', `${API}/api/branches/${encodeURIComponent(name)}/realtime/keys`) as Promise<{ keys: RealtimeKey[] }>

// The response carries the whole connection string, key included, once.
export const createRealtimeKey = (name: string, label: string) =>
  req('POST', `${API}/api/branches/${encodeURIComponent(name)}/realtime/keys`, { name: label }) as
    Promise<{ key: RealtimeKey; url: string }>

export const revokeRealtimeKey = (name: string, id: string) =>
  req('DELETE', `${API}/api/branches/${encodeURIComponent(name)}/realtime/keys/${encodeURIComponent(id)}`) as
    Promise<{ revoked: string }>

// streamChanges opens the feed and calls onEvent for each one, until the
// returned function is called or the stream ends.
//
// A fetch reader rather than EventSource, for the same reason consumeSSE is
// one: EventSource cannot set a request header, which would force the API key
// into the URL where it lands in logs and history.
export function streamChanges(
  name: string,
  onEvent: (e: RealtimeEvent) => void,
  opts: { since?: string; transactions?: boolean; onClose?: (reason?: string) => void } = {},
): () => void {
  const ctrl = new AbortController()
  const q = new URLSearchParams()
  if (opts.since) q.set('since', opts.since)
  if (opts.transactions) q.set('transactions', '1')
  const url = `${API}/api/branches/${encodeURIComponent(name)}/realtime`
    + (q.size ? `?${q}` : '')
  ;(async () => {
    let reason: string | undefined
    try {
      // Cookie/session auth, like every other call here. A branch-scoped
      // API key reaches this route too, but that is for a program using
      // the API directly; the console is a signed-in person.
      const res = await fetch(url, { credentials: 'include', signal: ctrl.signal })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        throw new ApiError(res.status, (data as { error?: string }).error || `HTTP ${res.status}`)
      }
      const reader = res.body!.getReader()
      const dec = new TextDecoder()
      let buf = ''
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        buf += dec.decode(value, { stream: true })
        const { frames, rest } = splitFrames(buf)
        buf = rest
        for (const f of frames) {
          if (!f.data) continue
          try { onEvent(JSON.parse(f.data) as RealtimeEvent) } catch { /* not ours */ }
        }
      }
    } catch (e) {
      if ((e as Error).name !== 'AbortError') reason = (e as Error).message
    } finally {
      opts.onClose?.(reason)
    }
  })()
  return () => ctrl.abort()
}

// --- control plane ---
export const getStatus = () => req('GET', `${API}/api/status`) as Promise<Status>

// What the engine is honouring, and why. /api/status says which features are
// usable; this says what to do when they are not. The fields after `action` are
// admin-only, because who bought the licence and which machine it is tied to
// are the account's details rather than the product's.
export type License = {
  edition: 'standard' | 'enterprise'
  present: boolean                                   // is a licence installed at all
  state: 'active' | 'warning' | 'lapsed' | 'invalid'
  unlocks: boolean                                   // are the paid features usable right now
  features: Feature[]
  reason: string                                     // empty when there is nothing wrong
  action: string                                     // what would fix it
  you_are_admin?: boolean                            // may this viewer activate one (absent on an older engine)
  expires?: string                                   // RFC 3339
  id?: string
  customer?: string
  licensed?: Feature[]                               // what the licence names, vs what this build serves
  issuedAt?: string
  issuedFor?: string
  boundTo?: string
  rebinds?: number
}
export const getLicense = () => req('GET', `${API}/api/license`) as Promise<License>

// What came back from activating one. `notes` is what is still left to do and
// is empty when there is nothing. Every engine process now picks a licence up by
// itself, so the one note left is for macOS and Windows: only the VM's copy was
// written, and the host keeps its own at the next `fox start`.
export type LicenseActivation = {
  activated: string
  customer: string
  edition: 'standard' | 'enterprise'
  state: License['state']
  unlocks: boolean
  reason: string
  action: string
  notes?: string[]
}

/** Activate a licence. Admin only; the engine refuses a forgery outright. */
export const activateLicense = (text: string) =>
  req('POST', `${API}/api/license`, { license: text }) as Promise<LicenseActivation>

// The Upgrade modal's Install button: the engine switches itself to the other
// edition in the background, and says how it went (admins only).
export interface EditionSwitch {
  state: 'none' | 'running' | 'done' | 'failed'
  edition: string
  by?: string
  started_at?: string
  finished_at?: string
  error?: string
  log?: string[]
}
export const startEditionSwitch = (edition: 'enterprise' | 'standard', acceptLicense: boolean) =>
  req('POST', `${API}/api/edition/switch`, { edition, accept_license: acceptLicense }) as Promise<{ state: string }>
export const getEditionSwitch = () => req('GET', `${API}/api/edition/switch`) as Promise<EditionSwitch>
export const getBranches = () => req('GET', `${API}/api/branches`) as Promise<Branch[]>
// from: the branch to copy (default main). warnings is said when the copy
// holds personal data you and whoever you hand it to read unmasked, or it has
// never been scanned; the branch is made either way.
export type CreatedBranch = { name: string; from?: string; status: string; warnings?: string[] }
export const createBranch = (name: string, from?: string, masked?: boolean) =>
  req('POST', `${API}/api/branches`, { name, ...(from ? { from } : {}), ...(masked ? { masked: true } : {}) }) as Promise<CreatedBranch>
// A masked branch (step 5): how far its making got, and what verifying found.
export type MaskedBranch = {
  name: string; from: string; by: string; started: string; finished?: string
  state: 'making' | 'open' | 'failed'; step?: string; error?: string; problems?: string[]
  fork: number; tables: number; rows: number; inherited?: boolean
}
export const getMaskedBranches = () => req('GET', `${API}/api/masking/branches`) as Promise<MaskedBranch[]>
export const deleteBranch = (name: string) => req('DELETE', `${API}/api/branches/${name}`)
export const suspendBranch = (name: string) => req('POST', `${API}/api/branches/${name}/suspend`)
export const resumeBranch = (name: string) => req('POST', `${API}/api/branches/${name}/resume`)
// allowDestructive applies SET bb.allow_destructive=on to this one run. The
// query runs as the signed-in user, so it counts only for admins of the branch.
// allowRules applies SET bb.policy_allow: the per-rule override for a Blackbox
// policy block (BBX01), which allowDestructive does not cover.
// history: false keeps the query out of the signed-in user's query history
// (point 8.1): the console's own reads of a table, which nobody typed.
export const runQuery = (name: string, sql: string, opts: { allowDestructive?: boolean; allowRules?: string[]; history?: boolean } = {}) =>
  req('POST', `${API}/api/branches/${name}/query`, {
    sql,
    ...(opts.allowDestructive ? { allow_destructive: true } : {}),
    ...(opts.allowRules?.length ? { allow_rules: opts.allowRules } : {}),
    ...(opts.history === false ? { history: false } : {}),
  }) as Promise<QueryResult>

// Query history (points 8.1, 8.3): your own, and the switches. The engine
// keeps the SQL, branch, time, duration, row count and outcome, never a result.
export type HistoryEntry = {
  id: number; branch: string; source: 'console' | 'api' | 'cli'; kind: 'query' | 'export'
  sql: string; truncated?: boolean; at: number; duration_ms: number; rows: number; ok: boolean; error?: string
}
export type HistorySettings = { enabled: boolean; retention_days: number; mine: boolean; count: number; admin: boolean }
export const listHistory = (opts: { branch?: string; limit?: number; before?: number; q?: string; failed?: boolean } = {}) => {
  const q = new URLSearchParams()
  if (opts.branch) q.set('branch', opts.branch)
  if (opts.limit) q.set('limit', String(opts.limit))
  if (opts.before) q.set('before', String(opts.before))
  if (opts.q) q.set('q', opts.q)
  if (opts.failed) q.set('failed', '1')
  const qs = q.toString()
  return req('GET', `${API}/api/history${qs ? `?${qs}` : ''}`) as Promise<{ entries: HistoryEntry[] }>
}
export const historySettings = () => req('GET', `${API}/api/history/settings`) as Promise<HistorySettings>
export const setHistorySettings = (p: { mine?: boolean; enabled?: boolean; retention_days?: number }) =>
  req('PUT', `${API}/api/history/settings`, p) as Promise<HistorySettings>
export const deleteMyHistory = () => req('DELETE', `${API}/api/history`) as Promise<{ deleted: number }>
export const deleteHistoryEntry = (id: number) => req('DELETE', `${API}/api/history/${id}`)
// The object browser (point 12.1): what a branch holds, read as you, and each
// object's CREATE script.
export type CatalogKind = 'schema' | 'table' | 'view' | 'sequence' | 'function' | 'procedure' | 'type' | 'extension'
export type CatalogObject = {
  kind: CatalogKind; oid: number; schema?: string; name: string; args?: string; sub?: string; system?: boolean
}
export type TriggerInfo = {
  timing: string; events: string[]; columns?: string[]; forEach: string; when?: string; function: string; args?: string; referencing?: string; constraint?: boolean
}
export type CatalogPart = { name: string; kind?: string; def: string; constraint?: boolean; system?: boolean; disabled?: boolean; trigger?: TriggerInfo; key?: KeyInfo }
// A table constraint, part by part (point 12.3).
export type KeyInfo = {
  type: string; columns?: string[]; refSchema?: string; refTable?: string; refColumns?: string[]
  onDelete?: string; onUpdate?: string; match?: string
  deferrable?: boolean; deferred?: boolean; notValid?: boolean; noInherit?: boolean; check?: string; editable?: boolean
}
// A function or procedure, attribute by attribute (point 12.3).
export type RoutineInfo = {
  arguments: string; identity: string; returns?: string; language: string; body: string; atomic?: boolean
  volatility: string; strict?: boolean; definer?: boolean; leakproof?: boolean; window?: boolean
  parallel: string; cost: number; rows?: number; set?: string[]; trigger?: boolean
}
export type CatalogCol = { name: string; type: string; not_null?: boolean; default?: string; identity?: string; generated?: string; comment?: string }
export type ObjectDetail = CatalogObject & {
  comment?: string; columns?: CatalogCol[]; constraints?: CatalogPart[]; indexes?: CatalogPart[]; triggers?: CatalogPart[]
  facts?: [string, string][]; values?: string[]; members?: { Kind: string; Name: string }[]; ddl: string
  // A function's or a procedure's arguments, in order (point 12.4).
  params?: FuncParam[]
  routine?: RoutineInfo
}
export type FuncParam = { name?: string; type: string; mode: 'in' | 'out' | 'inout' | 'variadic' | 'table'; default?: boolean }
export const getCatalog = (branch: string) =>
  req('GET', `${API}/api/branches/${branch}/schema`) as Promise<{ objects: CatalogObject[] | null }>
export const getObject = (branch: string, kind: CatalogKind, oid: number) =>
  req('GET', `${API}/api/branches/${branch}/schema/${kind}/${oid}`) as Promise<ObjectDetail>

// Row tracking (points 5.1, 6.1): who changed each row and when, kept by
// Postgres on the tables someone chose. Changing it is the branch owner's.
export type TrackOptions = { created: string; updated: string; by: string; for: string; label_existing?: boolean }
export type TrackedTable = { schema: string; name: string; created: string; updated: string; by: string; for?: string }
export type Tracking = { settings: { track_new: boolean; created: string; updated: string; by: string; for?: string }; tables: TrackedTable[] }
export const getTracking = (branch: string) => req('GET', `${API}/api/branches/${branch}/tracking`) as Promise<Tracking>
export const trackTable = (branch: string, schema: string, table: string, o: TrackOptions) =>
  req('PUT', `${API}/api/branches/${branch}/tracking/tables/${encodeURIComponent(schema)}/${encodeURIComponent(table)}`, o) as Promise<Tracking>
export const untrackTable = (branch: string, schema: string, table: string) =>
  req('DELETE', `${API}/api/branches/${branch}/tracking/tables/${encodeURIComponent(schema)}/${encodeURIComponent(table)}`) as Promise<Tracking>
export const setTrackNew = (branch: string, on: boolean, o: Omit<TrackOptions, 'label_existing'>) =>
  req('PUT', `${API}/api/branches/${branch}/tracking/new`, { on, ...o }) as Promise<Tracking>

// Personal-data discovery (point 4.1). A finding says where and what, never a
// value: the engine keeps none.
export type PIISkip = { object: string; reason: string }
export type PIIScan = {
  id: number
  started: string
  finished: string
  actor: string
  sample: number
  tables: number
  columns: number
  newOnly?: boolean
  skipped: PIISkip[] | null
  limits: string[] | null
}
export type PIIFinding = {
  id: number
  schema: string
  table: string
  column: string
  path: string
  category: string
  rule: 'name' | 'value' | 'name+value'
  confidence: 'high' | 'medium' | 'low'
  why: string
  matched: number
  sampled: number
  state: 'suggested' | 'confirmed' | 'rejected'
  firstScan: number
  lastScan: number
  lastSeen: string
  decidedBy?: string
  decidedAt?: string | null
  note?: string
  source?: PIISource // what a derived column was built from (4.4)
}
// What an embedding, a summary or a chunk was built from (point 4.4): columns
// of one table; on, how its row names theirs, when they are in two tables.
export type PIISource = { schema: string; table: string; columns: string[]; on?: { column: string; source: string }[] }
export type PersonalData = {
  branch: string
  scan: PIIScan | null
  findings: PIIFinding[] | null
  fullScan?: number // the latest scan that read every table
  unclassified?: number // new places since the first scan, not reviewed (4.7)
}
export const getPersonalData = (branch: string) =>
  req('GET', `${API}/api/branches/${branch}/personal-data`) as Promise<PersonalData>
export const scanPersonalData = (branch: string, sample?: number, newOnly?: boolean) =>
  req('POST', `${API}/api/branches/${branch}/personal-data/scan`, { ...(sample ? { sample } : {}), ...(newOnly ? { newOnly } : {}) }) as Promise<PersonalData>

// Review (point 4.6): a reviewer decides what each finding is, from masked
// samples read as their own role.
export type PIIDecision = { id: number; state: PIIFinding['state']; actor: string; note: string; at: string }
// auditMarked: confirming the finding marked its table for the audit log (F6
// step 6, Enterprise); auditMarkError: why it could not.
export type PIIFindingDetail = { finding: PIIFinding; decisions: PIIDecision[] | null; auditMarked?: string; auditMarkError?: string; hidden?: string[]; hideError?: string }
export type PIISamples = { finding: PIIFinding; samples: { masked: string; matches: boolean }[] | null; read: number; as: string }
const findingURL = (branch: string, id: number) => `${API}/api/branches/${branch}/personal-data/findings/${id}`

// A read the browser could not send or hear back from ("Failed to fetch", a
// TypeError, never an answer from the engine) is asked once more after a
// moment. Opening a finding can start the branch's container, and Chromium
// drops requests in flight when the VM's network changes as one starts: the
// review dialog then said "Failed to fetch" with nothing wrong (F12). Only
// reads: a change might have arrived before its answer was lost.
export const retryWaitMs = { value: 750 }
export async function getOnceMore<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read()
  } catch (e) {
    if (!(e instanceof TypeError)) throw e
    await new Promise(r => setTimeout(r, retryWaitMs.value))
    return read()
  }
}

export const getFinding = (branch: string, id: number) =>
  getOnceMore(() => req('GET', findingURL(branch, id))) as Promise<PIIFindingDetail>
export const markFinding = (branch: string, id: number, state: PIIFinding['state'], note: string) =>
  req('POST', `${findingURL(branch, id)}/mark`, { state, note }) as Promise<PIIFindingDetail>
export const declareSource = (branch: string, column: string, from: string[], on: { column: string; source: string }[]) =>
  req('POST', `${API}/api/branches/${branch}/personal-data/sources`, { column, from, on }) as Promise<PIIFindingDetail>
export const getSamples = (branch: string, id: number, n = 5) =>
  getOnceMore(() => req('GET', `${findingURL(branch, id)}/samples?n=${n}`)) as Promise<PIISamples>

// Keeping it current (point 4.7): what appeared after a branch's first scan
// and no one has reviewed yet. Names only.
export type PIIColumn = {
  id: number
  schema: string
  table: string
  column: string
  path: string
  status: 'known' | 'unclassified' | 'reviewed'
  firstScan: number
  lastScan: number
  firstSeen: string
  reviewedBy: string
  reviewedAt: string | null
  note: string
  findings: number
  undecided: number
}
export const getUnclassified = (branch: string) =>
  req('GET', `${API}/api/branches/${branch}/personal-data/unclassified`) as Promise<{ branch: string; columns: PIIColumn[] | null }>
export const acceptColumn = (branch: string, id: number, note = '') =>
  req('POST', `${API}/api/branches/${branch}/personal-data/columns/${id}/accept`, note ? { note } : {}) as Promise<PIIColumn>

// The Aadhaar exposure report (point 4.5): every row read for Aadhaar
// numbers; each place kept by its row's key and the number's last four digits,
// grouped by person, never the number.
export type AadhaarRun = {
  id: number
  started: string
  finished: string
  actor: string
  tables: number
  columns: number
  rows: number
  numbers: number
  people: number
  listed: number
  skipped: { object: string; reason: string }[] | null
  limits: string[] | null
}
export type AadhaarColumn = {
  schema: string
  table: string
  column: string
  path: string
  numbers: number
  rows: number
  listed: number
  capped: boolean
  since: string | null
}
export type AadhaarPerson = {
  person: number
  masked: string
  places: number
  since: string
  where: string[] | null
  logs?: Partial<Record<AadhaarLogSource, number>> // places in each log, with the logs part
}
export type AadhaarReport = {
  branch: string
  run: AadhaarRun | null
  columns: AadhaarColumn[] | null
  people: AadhaarPerson[] | null
  peopleListed: number
  gone: number
  logs?: AadhaarLogs // the logs part (4.5b): admins only, once a run has read them
}

// The logs part (point 4.5b): the branch's query history, the audit log's
// statement text and its Blackbox, read with its tables. Admins only.
export type AadhaarLogSource = 'history' | 'audit' | 'blackbox'
export const aadhaarLogName: Record<AadhaarLogSource, string> = { history: 'query history', audit: 'audit log', blackbox: 'Blackbox' }
export type AadhaarLogRun = {
  id: number
  branch: string
  branchRun: number
  started: string
  finished: string
  actor: string
  read: Partial<Record<AadhaarLogSource, number>> | null
  numbers: number
  people: number
  linked: number
  listed: number
  skipped: { source: AadhaarLogSource; reason: string }[] | null
  limits: string[] | null
}
export type AadhaarLogs = {
  run: AadhaarLogRun
  linked: boolean // read with the latest run of the tables: its people are the report's
  sources: { source: AadhaarLogSource; entries: number; places: number; since: string | null }[] | null
  people: AadhaarPerson[] | null
  gone: number
}
export type AadhaarLogPlace = {
  id: number
  source: AadhaarLogSource
  entry: number
  field: string
  last4: string
  masked: string
  actor: string
  at: string
  person: number
  firstSeen: string
  lastSeen: string
  gone: boolean
}
export type AadhaarLogFilter = { person?: number; source?: AadhaarLogSource; gone?: boolean; limit?: number }
export type AadhaarPlace = {
  id: number
  schema: string
  table: string
  column: string
  path: string
  row: string
  last4: string
  masked: string
  person: number
  firstSeen: string
  lastSeen: string
  rowCreated: string | null
  since: string
  gone: boolean
}
export type AadhaarPlaceFilter = { person?: number; column?: string; gone?: boolean; limit?: number }
const aadhaarURL = (branch: string) => `${API}/api/branches/${branch}/personal-data/aadhaar`
export const getAadhaar = (branch: string) => req('GET', aadhaarURL(branch)) as Promise<AadhaarReport>
export const runAadhaar = (branch: string, tableTimeout?: number, logs?: boolean) =>
  req('POST', `${aadhaarURL(branch)}/run`, { ...(tableTimeout ? { tableTimeout } : {}), ...(logs ? { logs } : {}) }) as Promise<AadhaarReport>
export const getAadhaarPlaces = (branch: string, f: AadhaarPlaceFilter) => {
  const q = new URLSearchParams()
  if (f.person) q.set('person', String(f.person))
  if (f.column) q.set('column', f.column)
  if (f.gone) q.set('gone', '1')
  if (f.limit) q.set('limit', String(f.limit))
  const qs = q.toString()
  return req('GET', `${aadhaarURL(branch)}/places${qs ? '?' + qs : ''}`) as Promise<{ branch: string; places: AadhaarPlace[] | null }>
}
export const getAadhaarLogPlaces = (branch: string, f: AadhaarLogFilter) => {
  const q = new URLSearchParams()
  if (f.person) q.set('person', String(f.person))
  if (f.source) q.set('source', f.source)
  if (f.gone) q.set('gone', '1')
  if (f.limit) q.set('limit', String(f.limit))
  const qs = q.toString()
  return req('GET', `${aadhaarURL(branch)}/log-places${qs ? '?' + qs : ''}`) as Promise<{ branch: string; places: AadhaarLogPlace[] | null }>
}
// Whether the signed-in account is an admin (GET /api/account).
export const getAccount = () => req('GET', `${API}/api/account`) as Promise<{ admin: boolean }>

// The vault (point 13): sensitive values, Aadhaar first, encrypted in an HSM;
// reference keys in their place. Admins; Enterprise.
export type VaultKey = {
  label: string; role: 'data' | 'index'; current: boolean; destroyed: boolean; uses: number; records: number
  sensitive: boolean; extractable: boolean; always_sensitive: boolean; never_extractable: boolean; local: boolean
  // 13.4: absent from a service older than image revision 4.
  gen?: number; created?: string; destroyed_at?: string
}
export type VaultKindStatus = {
  name: string; prefix: string; rules: string; hsm_required: boolean; compliant: string; records: number; keys: VaultKey[]
}
export type VaultServiceStatus = {
  token: { label: string; maker: string; model: string; serial: string; software: boolean }
  kinds: VaultKindStatus[]
  log: { entries: number; broken_at: number; head: string }
}
export type VaultState = {
  set_up: boolean
  config?: { set_up_at: string; subnet: string; db_addr: string; service_addr: string; pg_major: string; token: string; hsm?: { dir: string; lib: string } }
  database_running: boolean
  service_running: boolean
  image?: string
  status?: VaultServiceStatus
  status_error?: string
  anchor: { recorded?: string; holds: boolean; note: string }
}
export type VaultKind = { name: string; prefix: string; check: string; legacy?: string; rules?: string; hsm_required: boolean }
export type VaultReply = { refs?: string[]; new?: boolean[]; results?: string[]; error?: string }
export const getVault = () => req('GET', `${API}/api/vault`) as Promise<VaultState>
export const getVaultKinds = () => req('GET', `${API}/api/vault/kinds`) as Promise<VaultKind[]>
export const vaultTokenise = (kind: string, values: string[], format?: 'opaque' | 'legacy') =>
  req('POST', `${API}/api/vault/tokenise`, { kind, values, ...(format ? { format } : {}) }) as Promise<VaultReply>
export const vaultFind = (kind: string, values: string[]) =>
  req('POST', `${API}/api/vault/find`, { kind, values }) as Promise<VaultReply>
// 13.2: grants, what the caller may do, reading values back, the access log.
export type VaultGrant = {
  id: number; email: string; kind: string; permission: 'use' | 'detokenise'; per_hour: number
  expires?: string; granted_by: string; granted_at: string; revoked_by?: string; revoked_at?: string; last_used?: string
  used_last_hour: number
}
export type VaultMine = { set_up: boolean; admin: boolean; grants: VaultGrant[]; kinds: VaultKind[] }
export type VaultLogEntry = { seq: number; at: string; actor: string; action: string; kind: string; refs: string[]; n: number; purpose: string; result: string }
export type VaultReadReply = { values?: string[]; results?: string[]; error?: string }
export const getVaultMine = () => req('GET', `${API}/api/vault/mine`) as Promise<VaultMine>
export const getVaultGrants = (all = false) => req('GET', `${API}/api/vault/grants${all ? '?all=1' : ''}`) as Promise<VaultGrant[]>
export const grantVault = (g: { email: string; kind: string; permission: 'use' | 'detokenise'; per_hour?: number; expires?: string }) =>
  req('POST', `${API}/api/vault/grants`, g) as Promise<VaultGrant>
export const revokeVaultGrant = (id: number) => req('DELETE', `${API}/api/vault/grants/${id}`) as Promise<VaultGrant>
export const getVaultLog = (limit = 50) => req('GET', `${API}/api/vault/log?limit=${limit}`) as Promise<{ entries: VaultLogEntry[] }>
export const vaultDetokenise = (kind: string, refs: string[], purpose: string) =>
  req('POST', `${API}/api/vault/detokenise`, { kind, refs, purpose }) as Promise<VaultReadReply>
// 13.4: admins only. A rotation answers when every record has moved.
export const vaultRotate = (kind: string, key: 'data' | 'index') =>
  req('POST', `${API}/api/vault/rotate`, { kind, key }) as Promise<VaultReply>
export const vaultDelete = (kind: string, refs: string[], purpose: string) =>
  req('POST', `${API}/api/vault/delete`, { kind, refs, purpose }) as Promise<VaultReply>
export const vaultUpdate = (kind: string, refs: string[], values: string[], purpose: string) =>
  req('POST', `${API}/api/vault/update`, { kind, refs, values, purpose }) as Promise<VaultReply>
// 13.4b: the evidence, rule by rule, and the customer's declarations. Admins.
export type VaultDeclaration = { id: number; kind: string; item: string; value: string; declared_by: string; declared_at: string }
export type VaultDeclItem = { item: string; para: string; asks: string }
export type VaultCheck = { what: string; ok: boolean; basis: 'checked' | 'built in'; detail: string }
export type VaultRule = {
  para: string; requirement: string; whose: string; verdict: 'met' | 'not met' | 'open' | 'not applicable'
  checks: VaultCheck[]; items?: string[]; declared?: VaultDeclaration[]; note?: string
}
export type VaultBranchExposure = {
  branch: string; state: string; run?: number; ran?: string; numbers: number; people: number
  logs_ran?: string; log_numbers: number; flag?: string
}
export type VaultKindEvidence = {
  kind: string; rules: string; hsm_required: boolean; records: number; keys: VaultKey[]
  activity: { calls: Record<string, number>; values: Record<string, number>; refused: number; changed_since_data_key: number; data_key_made?: string }
  grants: VaultGrant[]; rows: VaultRule[]; summary: Record<string, number>; branches?: VaultBranchExposure[]
}
export type VaultEvidence = {
  format: string; generated: string; by: string; product: string; version: string; edition: string; since: string
  token: { label: string; maker: string; model: string; serial: string; software: boolean }
  log: { entries: number; broken_at: number; head: string; anchor: { recorded?: string; holds: boolean; note: string } }
  kinds: VaultKindEvidence[]; limits: string[]
}
// B1: the vault database backed up off the machine, its restore rehearsed with
// the keys, its standby. Admins.
export type VaultBackupInfo = { name: string; finished: string; bytes?: number }
export type VaultBackupStatus = {
  target: string; own_target: boolean; root: string; encrypted: boolean; newest?: VaultBackupInfo
  interval: string; retain: number; last_mirror?: string; mirror_error?: string; backup_error?: string
  archiver: { last_archived_wal?: string; last_archived_at?: string; last_failed_wal?: string; last_failed_at?: string; failing: boolean }
  database_running: boolean; backed_up: boolean; problems: string[] | null; mirror_within: string
}
export type VaultStandbyStatus = {
  configured: boolean; mode?: string; addr?: string; since?: string; running: boolean; streaming: boolean; lag_bytes: number
  replayed_at?: string; replay_lsn?: string; segments_behind?: number; last_pull?: string; pull_error?: string
  last_failover?: { at: string; from: string; to: string; base_backup?: string; mode?: string }
  problem?: string; healthy: boolean
}
export type VaultTokenExport = { software: boolean; exported: boolean; exported_at?: string; current: boolean; fingerprint?: string; advice?: string }
export type VaultBackups = {
  status: VaultBackupStatus; backups: VaultBackupInfo[]; backups_error?: string; standby: VaultStandbyStatus; token?: VaultTokenExport
}
export type VaultRestoreCheck = {
  at: string; ok: boolean; step: string; error?: string; base_backup?: string; seconds: number; keys: string; target?: string
}
export type VaultRestoreState = { last?: VaultRestoreCheck; proven: boolean; advice?: string }
export const getVaultBackups = () => req('GET', `${API}/api/vault/backups`) as Promise<VaultBackups>
export const getVaultRestore = () => req('GET', `${API}/api/vault/backups/verify`) as Promise<VaultRestoreState>
export const verifyVaultRestore = () => req('POST', `${API}/api/vault/backups/verify`) as Promise<VaultRestoreCheck>
export const vaultBackupNow = () => req('POST', `${API}/api/vault/backups`) as Promise<VaultBackupInfo>
export const getVaultEvidence = (kind: string, since = '90d') =>
  req('GET', `${API}/api/vault/evidence?kind=${encodeURIComponent(kind)}&since=${encodeURIComponent(since)}`) as Promise<VaultEvidence>
export const vaultEvidenceUrl = (kind: string, since = '90d', entries = false) =>
  `${API}/api/vault/evidence?kind=${encodeURIComponent(kind)}&since=${encodeURIComponent(since)}${entries ? '&entries=1' : ''}`
export const getVaultDeclarations = (kind: string) =>
  req('GET', `${API}/api/vault/declarations?kind=${encodeURIComponent(kind)}`) as Promise<{ items: VaultDeclItem[]; declarations: VaultDeclaration[] }>
export const declareVault = (kind: string, item: string, value: string) =>
  req('POST', `${API}/api/vault/declarations`, { kind, item, value }) as Promise<VaultDeclaration>
// 13.3: a branch's Aadhaar numbers moved into the vault, keys left where they
// stood; main only after a branch made from main has moved the same columns.
export type VaultMigrateColumn = {
  schema: string; table: string; column: string; type: string; format: string; skipped?: string
  rows: number; numbers: number; replaced: number; left: number; left_why?: Record<string, number>
}
export type VaultMigration = {
  id: number; branch: string; kind: string; actor: string; dry: boolean; state: 'running' | 'done' | 'failed'
  started: string; finished?: string; error?: string; format?: string
  columns: VaultMigrateColumn[]; distinct: number; made: number; reused: number; passes: number
  vacuumed?: string[]; rehearsals?: number[]; limits: string[]
}
export type VaultOrphan = {
  run: number; branch: string; actor: string; ran: string; why: string
  keys: { made: number; pending: number; deleted: number; kept: number }
}
export const migrateToVault = (branch: string, o: { columns?: string[]; format?: 'opaque' | 'legacy'; dryRun?: boolean }) =>
  req('POST', `${aadhaarURL(branch)}/migrate`, o) as Promise<VaultMigration>
export const getVaultMigrations = (branch: string) => req('GET', `${aadhaarURL(branch)}/migrations`) as Promise<VaultMigration[]>
export const getVaultOrphans = () => req('GET', `${API}/api/vault/orphans`) as Promise<VaultOrphan[]>
export const deleteVaultOrphans = (run?: number) =>
  req('POST', `${API}/api/vault/orphans/delete`, run ? { run } : {}) as Promise<{ runs: number[]; deleted: number; kept: number }>
// A run moved every column it planned, with nothing left.
export const migrationClean = (m: VaultMigration) =>
  !m.dry && m.state === 'done' && m.columns.length > 0 && m.columns.every(c => !c.skipped && c.left === 0)

// The data grid's save (point 12.2): rows added, changed and deleted, applied
// together as you, or not at all.
export const saveRows = (branch: string, schema: string, table: string, changes: import('./gridquery').RowChange[]) =>
  req('POST', `${API}/api/branches/${branch}/rows`, { schema, table, changes }) as Promise<{ inserted: number; updated: number; deleted: number }>

// Saved queries (point 8.2): a statement kept under a name until you delete it.
export type SavedQuery = { id: number; name: string; sql: string; created: number; updated: number }
export const listSaved = (q = '') =>
  req('GET', `${API}/api/saved-queries${q ? `?q=${encodeURIComponent(q)}` : ''}`) as Promise<{ queries: SavedQuery[] }>
export const saveQuery = (name: string, sql: string) => req('POST', `${API}/api/saved-queries`, { name, sql }) as Promise<SavedQuery>
export const updateSaved = (id: number, p: { name?: string; sql?: string }) =>
  req('PUT', `${API}/api/saved-queries/${id}`, p) as Promise<SavedQuery>
export const deleteSaved = (id: number) => req('DELETE', `${API}/api/saved-queries/${id}`)
// exportQuery is the whole result of one statement as a file (point 1.3), not
// the 1,000 rows a run holds. The server streams it as the signed-in user, read
// only, and records it in the security log. A failure before the first row is
// a JSON error; one part way through ends the connection, which arrives here
// as a failed read, so a short file is never handed back as a whole one.
export const exportQuery = async (name: string, sql: string, format: 'csv' | 'json' | 'xlsx', safe: boolean): Promise<Blob> => {
  const r = await fetch(`${API}/api/branches/${name}/export`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sql, format, safe }),
  })
  if (!r.ok) {
    if (r.status === 401 && location.pathname !== '/login') location.assign('/login')
    let msg = `HTTP ${r.status}`
    try { msg = (await r.json()).error || msg } catch { /* not JSON */ }
    throw new ApiError(r.status, msg)
  }
  try {
    return await r.blob()
  } catch {
    throw new Error('the export stopped part way, so nothing was saved: run it again')
  }
}
// Recomputes the Blackbox hash chain (GET …/ledger/verify).
export type LedgerVerify = { legacy: number; chained: number; broken: number; firstBroken: string }
export const verifyLedger = async (name: string): Promise<LedgerVerify> => {
  const r = await getOnceMore(() => req('GET', `${API}/api/branches/${name}/ledger/verify`)) as QueryResult
  if (r.error) throw new Error(r.error)
  const row = r.rows?.[0] ?? []
  const at = (c: string) => row[(r.columns ?? []).indexOf(c)]
  return { legacy: Number(at('legacy') ?? 0), chained: Number(at('chained') ?? 0), broken: Number(at('broken') ?? 0), firstBroken: String(at('first_broken') ?? '') }
}

// The Blackbox's newest entry against the record of it kept outside the
// database (GET …/ledger/head, review B2): catches entries removed from the
// end, which leave a whole chain. Unsigned; limit says what it holds against.
export type BlackboxHeadCheck = {
  branch: string
  record: { id: number; hash: string; at: string; since: string; problem?: string; problem_at?: string }
  started?: boolean; problem?: string; skipped?: string; limit: string
}
// Both asked once more if the browser loses them (getOnceMore): Verify said
// "could not be checked: Failed to fetch" once in the UI suite (11 Dec).
export const checkBlackboxHead = (name: string) =>
  getOnceMore(() => req('GET', `${API}/api/branches/${name}/ledger/head`)) as Promise<BlackboxHeadCheck>

// Base backups in object storage: what a point-in-time restore can start from.
export type Backup = {
  name: string; started_at?: string; finished_at: string; size_bytes?: number; newest?: boolean
}
export const listBackups = () => req('GET', `${API}/api/backups`) as Promise<Backup[]>

// Continuous imports (logical replication into a branch).
export type Replication = {
  branch: string; replicating: boolean; tables: number; tables_ready: number
  last_message_at?: string; received_lsn?: string
}
export const listReplication = () => req('GET', `${API}/api/replication`) as Promise<Replication[]>
export const cutoverReplication = (branch: string) =>
  req('POST', `${API}/api/branches/${branch}/replication/cutover`) as Promise<{ branch: string; status: string; tables: number }>

export const getLedger = (name: string, filters: Record<string, string> = {}) => {
  const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString()
  return req('GET', `${API}/api/branches/${name}/ledger${qs ? '?' + qs : ''}`) as Promise<QueryResult>
}
// --- Blackbox integrity (Blackbox 2.0) ---
export type IntegrityReport = {
  intact: boolean; rows: number; chained_rows: number; legacy_rows: number
  checkpoints: number; anchored_rows: number; unanchored_rows: number
  first_broken_id?: number; problems: string[]; notes: string[]
}
export type Checkpoint = {
  checkpoint_id: number; from_id: number; to_id: number; entry_count: number
  merkle_root: string; prev_root: string; last_row_hash: string; created_at: string
}
export const getIntegrity = (name: string) =>
  req('GET', `${API}/api/branches/${name}/ledger/integrity`) as Promise<IntegrityReport>
export const createCheckpoint = (name: string) =>
  req('POST', `${API}/api/branches/${name}/ledger/checkpoint`) as Promise<{ checkpoint: Checkpoint | null; anchor_path?: string; status: string }>
export const exportLedgerUrl = (name: string) => `${API}/api/branches/${name}/ledger/export`
export type LedgerEntry = {
  id: number; at: string; actor: string; command_tag: string; object_identity: string; status: string; risk: string
}
export const getLedgerEntries = (name: string, limit = 50) =>
  req('GET', `${API}/api/branches/${name}/ledger/entries?limit=${limit}`) as Promise<LedgerEntry[]>
export type BranchBeforeResult = {
  branch: string; source: string; entry_id: number; command_tag: string; object_identity: string
  statement: string; target_kind: 'xid' | 'time'; target: string; base_backup: string
  last_ledger_id: number; seconds: number
  reapplied?: ReapplyDone[] // erasure requests applied again before it opened (F4 step 4)
}
// after is an admin's decision for a copy from before an erasure: the
// request is applied to the new branch again, by its row keys, before it opens.
export const branchBeforeEntry = (source: string, entryId: number, name?: string, after?: { reason: string }) =>
  req('POST', `${API}/api/branches/${source}/ledger/${entryId}/branch`, {
    ...(name ? { name } : {}), ...(after ? { afterErasure: 'reapply', reason: after.reason } : {}),
  }) as Promise<BranchBeforeResult>

// --- Change requests: a branch's schema changes, offered for review ---
export type RequestEntry = {
  id: number; at: string; actor: string; kind: string
  command: string; object: string; sql: string; risk?: string
  // same_run: the earlier entry whose statement this one shares (one run of
  // several statements); its text runs once, there.
  same_run?: number
}
export type ChangeRequest = {
  id: number; source: string; target: string; created_by: string; created: string
  status: 'open' | 'approved' | 'rejected' | 'failed'
  fork_after_id: number; decided_by?: string; decided?: string; note?: string
  applied: number; entries: RequestEntry[]
  // self_approved: approved by the account that asked, which the server allows
  // only where nobody else manages the target (F35).
  self_approved?: boolean
}
export const listRequests = (status = '') =>
  req('GET', `${API}/api/requests${status ? '?status=' + status : ''}`) as Promise<ChangeRequest[]>
export const getRequest = (id: number) =>
  req('GET', `${API}/api/requests/${id}`) as Promise<ChangeRequest>
export const createRequest = (source: string, target: string) =>
  req('POST', `${API}/api/branches/${source}/request`, { target }) as Promise<ChangeRequest>
export const decideRequest = (id: number, decision: 'approve' | 'reject', note?: string) =>
  req('POST', `${API}/api/requests/${id}/${decision}`, note ? { note } : {}) as Promise<ChangeRequest>

// --- Blackbox policy gate (docs/policy-errors.md) ---
export type PolicyAction = 'warn' | 'block'
export type PolicyRule = {
  rule_id: string; command_tag: string; pattern: string | null; action: PolicyAction; reason: string
  hint: string | null; enabled: boolean; builtin: boolean; updated_at: string; updated_by: string | null
}
export type PolicyMatch = {
  v: number; rule_id: string; action: PolicyAction; command: string; matched: string | null; reason: string
  hint: string; override: string | null; evaluation_id: number | null; blackbox_id: number | null
}
export type PolicyCheckResult = { command: string; matches: PolicyMatch[] }
export type PolicyEvaluation = {
  id: number; at: string; xid: number | null; rule_id: string; action: 'warn' | 'block' | 'allowed'
  command_tag: string | null; actor: string | null; blackbox_id: number | null
}
const policies = (branch: string) => `${API}/api/branches/${branch}/policies`
export const getPolicyRules = (branch: string) => req('GET', policies(branch)) as Promise<PolicyRule[]>
export const addPolicyRule = (branch: string, rule: Pick<PolicyRule, 'rule_id' | 'command_tag' | 'pattern' | 'action' | 'reason' | 'hint'>) =>
  req('POST', policies(branch), rule)
export const updatePolicyRule = (branch: string, rule: string, change: { action?: PolicyAction; enabled?: boolean }) =>
  req('PUT', `${policies(branch)}/${encodeURIComponent(rule)}`, change)
export const removePolicyRule = (branch: string, rule: string) =>
  req('DELETE', `${policies(branch)}/${encodeURIComponent(rule)}`)
export const checkPolicy = (branch: string, sql: string) =>
  req('POST', `${policies(branch)}/check`, { sql }) as Promise<PolicyCheckResult>
export const getPolicyEvaluations = (branch: string, limit = 20) =>
  req('GET', `${policies(branch)}/evaluations?limit=${limit}`) as Promise<PolicyEvaluation[]>

// Who may override blocking rules (db_admin) on a branch. Anyone signed in may
// read it; granting and revoking need db_admin there.
export type BranchAdmins = { admins: string[]; you: string; you_are_admin: boolean }
const admins = (branch: string) => `${API}/api/branches/${branch}/admins`
export const getAdmins = (branch: string) => req('GET', admins(branch)) as Promise<BranchAdmins>
export const grantAdmin = (branch: string, email: string) => req('POST', admins(branch), { email })
export const revokeAdmin = (branch: string, email: string) =>
  req('DELETE', `${admins(branch)}/${encodeURIComponent(email)}`)

// --- migration (streamed as Server-Sent Events) ---
export type ImportResult = { status: string; target: string; tables: number }
export type ImportEvent =
  | { type: 'log'; line: string }
  | { type: 'progress'; done: number; total: number; label: string }
  | { type: 'done'; status: string; target: string; tables: number }
  | { type: 'error'; message: string }

// consumeSSE reads a text/event-stream response, dispatching each event and
// resolving with the final `done` payload (or rejecting on `error`).
async function consumeSSE(res: Response, onEvent: (e: ImportEvent) => void): Promise<ImportResult> {
  if (!res.ok) {
    if (res.status === 401 && location.pathname !== '/login') location.assign('/login')
    const data = await res.json().catch(() => ({}))
    throw new ApiError(res.status, (data as { error?: string }).error || `HTTP ${res.status}`)
  }
  const reader = res.body!.getReader()
  const dec = new TextDecoder()
  let buf = '', result: ImportResult | null = null, errMsg: string | null = null
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buf += dec.decode(value, { stream: true })
    let idx: number
    while ((idx = buf.indexOf('\n\n')) >= 0) {
      const chunk = buf.slice(0, idx); buf = buf.slice(idx + 2)
      let event = 'message', dataStr = ''
      for (const ln of chunk.split('\n')) {
        if (ln.startsWith('event:')) event = ln.slice(6).trim()
        else if (ln.startsWith('data:')) dataStr += ln.slice(5).trim()
      }
      let data: Record<string, unknown> = {}
      try { data = JSON.parse(dataStr) } catch { /* ignore keep-alives */ }
      if (event === 'log') onEvent({ type: 'log', line: String(data.line ?? '') })
      else if (event === 'progress') onEvent({ type: 'progress', done: Number(data.done), total: Number(data.total), label: String(data.label ?? '') })
      else if (event === 'done') { result = data as unknown as ImportResult; onEvent({ type: 'done', ...(data as any) }) }
      else if (event === 'error') { errMsg = String(data.message ?? 'migration failed'); onEvent({ type: 'error', message: errMsg }) }
    }
  }
  if (errMsg) throw new Error(errMsg)
  if (!result) throw new Error('the migration ended without a result')
  return result
}

export const importDBStream = async (source: string, target: string, continuous: boolean, onEvent: (e: ImportEvent) => void) => {
  const res = await fetch(`${API}/api/import`, {
    method: 'POST', credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source, target, continuous }),
  })
  return consumeSSE(res, onEvent)
}

export const importFileStream = async (file: File, target: string, onEvent: (e: ImportEvent) => void) => {
  const fd = new FormData()
  fd.append('file', file)
  if (target) fd.append('target', target)
  const res = await fetch(`${API}/api/import/file`, { method: 'POST', credentials: 'include', body: fd })
  return consumeSSE(res, onEvent)
}

// --- ETL pipelines ---
export type PipelineModel = { name: string; sql: string; materialized?: string; unique_key?: string[]; deletes_from?: string }
// How one source table is loaded (point 2.2); a table not named is loaded in full.
export type PipelineTable = { mode?: string; watermark?: string; key?: string[]; soft_delete?: string; compare_keys?: number; lookback?: string }
export type PipelineTest = { name?: string; model?: string; type: string; column?: string; values?: string[]; min?: number; sql?: string }
export type PipelineCDCLimits = { max_retained_wal?: string; max_idle?: string }
export type PipelineSpec = {
  source: string; models: PipelineModel[]; tests: PipelineTest[]; tables?: Record<string, PipelineTable>; keep_snapshots?: number
  cdc?: PipelineCDCLimits
}
export type Pipeline = { id: string; name: string; spec: string; created: number; updated: number }
export type TestResult = { name: string; passed: boolean; detail?: string }
export type PipelineRun = { id: string; pipeline_id: string; status: string; started: number; finished: number; tables: number; tests: string }
export type PipelineCount = {
  name: string; kind: string; mode: string; inserted: number; updated: number; deleted: number; unchanged: number
  from?: string; to?: string; compared?: boolean; note?: string
}
export type PipelineRunResult = ImportResult & {
  tests?: TestResult[]; failed?: boolean; run?: number; mode?: string; snapshot?: string; counts?: PipelineCount[]; notes?: string[]
}
export type PipelineRunRecord = {
  id: number; started: string; finished?: string; mode: string; status: string; by?: string
  notes: string[]; tests: TestResult[]; counts: PipelineCount[]; undo: boolean
}
export type PipelineWatermark = { table: string; mode: string; column?: string; from?: string; sinceCompare: number; lastCompare?: number }
export type PipelineHistory = { branch: string; kept: boolean; runs: PipelineRunRecord[]; watermarks: PipelineWatermark[] }
export type PipelineRollback = { branch: string; run: number; anchors?: string[]; keptIn?: string; snapshots: number[] }

export const listPipelines = () => req('GET', `${API}/api/pipelines`) as Promise<{ pipelines: Pipeline[] }>
export const getPipeline = (id: string) => req('GET', `${API}/api/pipelines/${encodeURIComponent(id)}`) as Promise<Pipeline>
export const createPipeline = (name: string, spec: PipelineSpec) =>
  req('POST', `${API}/api/pipelines`, { name, spec }) as Promise<Pipeline>
export const updatePipeline = (id: string, name: string, spec: PipelineSpec) =>
  req('PUT', `${API}/api/pipelines/${encodeURIComponent(id)}`, { name, spec })
export const deletePipeline = (id: string) =>
  req('DELETE', `${API}/api/pipelines/${encodeURIComponent(id)}`)
export const listPipelineRuns = (id: string) =>
  req('GET', `${API}/api/pipelines/${encodeURIComponent(id)}/runs`) as Promise<{ runs: PipelineRun[] }>
export const runPipelineStream = async (id: string, onEvent: (e: ImportEvent) => void, opts: { rebuild?: boolean; compare?: boolean } = {}) => {
  const q = new URLSearchParams()
  if (opts.rebuild) q.set('rebuild', '1')
  if (opts.compare) q.set('compare', '1')
  const qs = q.toString() ? `?${q}` : ''
  const res = await fetch(`${API}/api/pipelines/${encodeURIComponent(id)}/run${qs}`, { method: 'POST', credentials: 'include' })
  return consumeSSE(res, onEvent) as Promise<PipelineRunResult>
}
// Asked once more if the browser loses it (getOnceMore): a run starts the
// pipeline's branch container, and the page opened after it lost its history
// and showed the plain run list (UI suite, 11 Dec).
export const getPipelineHistory = (id: string) =>
  getOnceMore(() => req('GET', `${API}/api/pipelines/${encodeURIComponent(id)}/history`)) as Promise<PipelineHistory>
export const rollbackPipeline = (id: string, run: number) =>
  req('POST', `${API}/api/pipelines/${encodeURIComponent(id)}/rollback`, { run }) as Promise<PipelineRollback>

// Change data capture (point 2.3): its setup on the source, shown as SQL first.
export type CDCPlan = { publication: string; slot: string; tables: string[]; sql: string[]; problems?: string[]; exists: boolean }
export type CDCSetup = {
  branch: string; slot: string; publication: string; tables: string[]; max_retained_wal: number; max_idle_ns: number
  created: number; created_by: string; last_read: number; dropped: number; dropped_why?: string
}
export type CDCSlotState = { exists: boolean; lost: boolean; confirmed: string; retained_wal: number; active: boolean }
export type CDCStatus = CDCSetup & { slot_state: CDCSlotState; error?: string; dropped_now?: string; warning?: string; idle_for: string }
export type PipelineCDC = {
  branch: string; setup: CDCSetup | null; status?: CDCStatus; plan?: CDCPlan; plan_error?: string
  teardown_sql: string[]; max_retained_wal: number; max_idle: string
}
export const getPipelineCDC = (id: string) =>
  req('GET', `${API}/api/pipelines/${encodeURIComponent(id)}/cdc`) as Promise<PipelineCDC>
export const setupPipelineCDC = (id: string) =>
  req('POST', `${API}/api/pipelines/${encodeURIComponent(id)}/cdc`, { yes: true }) as Promise<{ plan: CDCPlan; applied: boolean }>
export const teardownPipelineCDC = (id: string, forget = false) =>
  req('DELETE', `${API}/api/pipelines/${encodeURIComponent(id)}/cdc${forget ? '?forget=1' : ''}`)

// The access review report (point 4.8): admins only.
export type ReviewAccount = {
  id: number
  email: string
  created: string
  admin: boolean
  reaches: string
  owns: string[] | null
  overrideOn: string[] | null
  keys: number
  unmasked: string
  // What it may do in the vault (point 13.2); "" for nothing.
  vault?: string
  // Single sign-on (point 14): the providers it is joined to, its last
  // sign-in through one, what groups gave it, and whether the company
  // directory says it has left.
  sso?: string[]
  lastSso?: string | null
  byGroups?: string[]
  leaver?: boolean
  lastSignIn: string | null
  lastKeyUse: string | null
  lastQuery: string | null
  lastActive: string | null
  dormant: boolean
}
export type ReviewKey = {
  id: string
  name: string
  prefix: string
  owner: string
  kind: 'account' | 'agent' | 'realtime'
  identity: string
  reach: string
  created: string
  lastUsed: string | null
  ageDays: number
  stale: boolean
  why?: string
}
export type ReviewBranch = { name: string; state: string; owner: string; admins: string[] | null; asked: boolean }
export type ReviewAppKey = {
  kid: string
  created: string
  ageDays: number
  active: boolean
  revoked: string | null
  compromisedSince: string | null
  records: Record<string, number> | null
  sessions: Record<string, number> | null
  lastAsserted: string | null
}
export type ReviewApp = {
  name: string
  account: string
  created: string
  maxLifeSeconds: number
  onInvalid: 'none' | 'refuse'
  keys: ReviewAppKey[] | null
  findings: string[] | null
}
export type ReviewVaultGrant = {
  id: number; email: string; kind: string; permission: 'use' | 'detokenise'; perHour: number
  expires: string | null; grantedBy: string; grantedAt: string; lastUsed: string | null; unused: boolean
}
export type AccessReview = {
  generated: string
  dormantDays: number
  summary: {
    accounts: number; admins: number; dormant: number; keys: number; agentKeys: number; staleKeys: number; branches: number; unowned: number
    applications?: number; appsWithFindings?: number; vaultGrants?: number
  }
  accounts: ReviewAccount[] | null
  keys: ReviewKey[] | null
  branches: ReviewBranch[] | null
  applications?: ReviewApp[] | null
  vaultGrants?: ReviewVaultGrant[] | null
  limits: string[] | null
}
export const getAccessReview = (dormant: number) =>
  req('GET', `${API}/api/access-review?dormant=${dormant}`) as Promise<AccessReview>
// The DPDP personal-data inventory (point 11.1): for each table holding
// personal data a reviewer confirmed, its basis under the DPDP Act, purpose,
// whose data it is and how long it is kept. Reading is free; setting and
// removing entries are Enterprise ('dpdp').
export type DPDPChoice = { value: string; label: string }
export type DPDPVocabulary = { bases: DPDPChoice[]; principals: DPDPChoice[]; units: DPDPChoice[]; from: DPDPChoice[]; reasons: DPDPChoice[] }
export type DPDPKeep = { count: number; unit: string; from: string; reason: string; citation: string }
export type DPDPEntry = {
  schema: string
  table: string
  column: string // '' for the table's entry
  basis: string
  purpose: string
  principals: string[]
  keep: DPDPKeep
  note: string
  // What an erasure request does to the person's rows (F4): 'clear' their
  // personal columns, the default, or 'delete' the row. A table's entry only.
  onErasure?: string
  // A column's entry: what a NOT NULL column with no default is cleared to.
  clearTo?: string | null
  // The GDPR's fields (point 16.1), for an install that follows it.
  gdprBasis?: string
  gdprCondition?: string
  gdprSpecial?: string[]
  recipients?: string[]
  transfers?: GDPRTransfer[]
  // A table resting on consent (review follow-up A3): the column holding
  // each row's consent ID, and the versions of the notice consent was given on.
  consentColumn?: string
  notices?: ConsentNotice[]
  setBy?: string
  setAt?: string
}
export type ConsentNotice = { version: string; from: string; ref: string }
export type GDPRTransfer = { country: string; safeguard: string }
export type GDPRVocabulary = { bases: DPDPChoice[]; conditions: DPDPChoice[]; special: DPDPChoice[]; safeguards: DPDPChoice[] }
export type DPDPColumn = { column: string; categories: string[]; paths: string[]; by: 'column' | 'table' | ''; override: DPDPEntry | null }
export type DPDPTable = { schema: string; table: string; entry: DPDPEntry | null; columns: DPDPColumn[]; gaps: number; notices: string[]
  consentGap?: string }
export type DPDPInventory = {
  branch: string
  tables: DPDPTable[]
  gapColumns: number
  gapTables: number
  // Tables resting on consent that name no version of the notice (A3).
  consentGaps?: number
  stale: DPDPEntry[]
  undecided: number
  scanned: string | null
  limits: string[]
  vocabulary: DPDPVocabulary
  // The laws the install follows (point 16), and the GDPR's words when it follows it.
  laws?: string[]
  gdpr?: GDPRVocabulary
}
export type DPDPChange = { id: number; action: 'set' | 'removed'; entry: DPDPEntry; actor: string; at: string }
const dpdpURL = (branch: string) => `${API}/api/branches/${encodeURIComponent(branch)}/dpdp`
const placeQuery = (schema: string, table: string, column = '') =>
  `schema=${encodeURIComponent(schema)}&table=${encodeURIComponent(table)}${column ? `&column=${encodeURIComponent(column)}` : ''}`
export const getDPDPInventory = (branch: string) => req('GET', `${dpdpURL(branch)}/inventory`) as Promise<DPDPInventory>
export const dpdpInventoryCsvUrl = (branch: string) => `${dpdpURL(branch)}/inventory?format=csv`
export const setDPDPEntry = (branch: string, e: DPDPEntry) => req('PUT', `${dpdpURL(branch)}/entries`, e) as Promise<DPDPEntry>
export const removeDPDPEntry = (branch: string, schema: string, table: string, column = '') =>
  req('DELETE', `${dpdpURL(branch)}/entries?${placeQuery(schema, table, column)}`)
export const getDPDPHistory = (branch: string, schema: string, table: string, column = '') =>
  req('GET', `${dpdpURL(branch)}/history?${placeQuery(schema, table, column)}`) as Promise<DPDPChange[]>

// Erasure requests (point 11.2, F4, Gate 1 step 1): one person's rows on main,
// found from the values given, planned, then applied in one transaction. A
// request keeps no value, so planning again and applying ask for them again.
// Admins only; making and applying are Enterprise ('dpdp'), reading is free.
export type ErasureValue = { category: string; value: string }
export type ErasureRef = { categories: string[]; last4: string }
export type ErasureColumn = { column: string; path?: string; categories: string[]; to: string }
export type ErasureException = { column: string; citation: string; keep: DPDPKeep; ends?: string; text: string }
export type ErasureTable = {
  schema: string
  table: string
  why: string
  depth: number
  rows: number
  action: 'clear' | 'delete' | 'cascade' | 'set-null' | 'keep' | 'kept' | 'refers-to'
  columns: ErasureColumn[]
  entry: DPDPEntry | null
  default: boolean
  exceptions: ErasureException[]
  problems: string[]
  notes: string[]
  keyed: boolean
  size: number
  rewrite: '' | 'apply' | 'later'
  rewriteWhy?: string
}
export type ErasurePlan = {
  branch: string
  made: string
  by: string
  refs: ErasureRef[]
  tables: ErasureTable[]
  matched: number
  rows: number
  blocked: boolean
  searched: number
  limits: string[]
  review: string
  blackbox?: { redact: number; flagged: number; originals: number }
  copies?: ErasureCopies
  mentions?: ErasureMention[]
  textSearched?: number
  // A consent's withdrawal (A3): the tables resting on that consent alone.
  scope?: string[]
}
// Other rows whose confirmed free text mentions the person (point 4.3), by
// key: FoxByte leaves them as they are, for a person to decide.
export type ErasureMention = {
  schema: string; table: string; column: string; path?: string
  rows: number; keyColumns?: string[]; keys?: unknown[][]; note?: string
  rebuild?: string[] // built from this text: built again once it is edited (4.4)
}
// What the install keeps of the person beside the branches (F4 step 3b).
export type ErasureCopies = {
  history: number
  saved: { id: number; owner: string; name: string }[]
  forensic: number
  rawAudit: number
  rawUntil?: string
  requests: number
  openRequests: number[]
  vault: number
  notes: string[]
}
export type ErasureRewrite = { schema: string; table: string; size: number; state: 'done' | 'pending' | 'failed'; at?: string; why?: string; error?: string }
export type ErasureResult = {
  applied: string
  by: string
  tables: { schema: string; table: string; action: string; rows: number; keyColumns?: string[]; keys?: unknown[] }[]
  rows: number
  verified: boolean
  vacuumed?: string
  rewrites: ErasureRewrite[]
  statistics?: string
  blackbox?: { redacted: number; flagged: number[]; entry?: number; originals: number }
  aadhaarPlaces?: number
  mentions?: ErasureMention[]
  textSearched?: number
  decided?: { at: string; by: string; note: string }
  copies?: { history: number; forensic: number; requests: number; vault: number; vaultKept: number; logPlaces: number; notes: string[] }
  notes: string[]
}
// Every branch but main (F4 step 2): planned with the request, applied with
// it, a skipped one applied on its own; and those made before the erasure,
// to remake or delete.
export type ErasureBranch = {
  branch: string
  parent: string
  made?: string
  masked: boolean
  state: 'planned' | 'applied' | 'skipped' | 'listed' | 'gone'
  why?: string
  plan?: ErasurePlan
  fingerprint?: string
  result?: ErasureResult
  done?: string
  doneBy?: string
  doneAt?: string
}
export type ErasureStale = { branch: string; parent: string; made?: string; owner?: string; why: string }
export type BranchAge = { branch: string; made: string; days: number; personal?: boolean | null }
export type ErasureRequest = {
  id: number
  // The GDPR's Article 17(1) ground (point 16.4), on an install that follows it.
  ground?: string
  groundLabel?: string
  branch: string
  state: 'planned' | 'applying' | 'applied' | 'withdrawn'
  note: string
  fingerprint: string
  createdBy: string
  created: string
  plannedBy: string
  planned: string
  appliedBy?: string
  appliedAt?: string
  withdrawnBy?: string
  withdrawnAt?: string
  refs: ErasureRef[]
  events: Record<string, string>
  plan: ErasurePlan
  result?: ErasureResult
  branches?: ErasureBranch[]
  madeBefore?: ErasureStale[]
  old?: BranchAge[]
  restores?: ErasureRestore[]
}
// A restore past a request an admin decided (F4 step 4): the copy was
// closed until the erasure was applied to it again. detail is the engine's
// JSON of what that did (ReapplyDone).
export type ErasureRestore = {
  id: number; request: number; door: string; source: string; target: string; point: string
  by: string; reason: string; at: string; state: 'reapplying' | 'done' | 'failed'; detail: string; error?: string; done?: string
}
export type ReapplyDone = { request: number; keys: string; result: { rows: number; blackbox?: { redacted: number; originals: number } }; blackbox: boolean; notes: string[] }
const erasureURL = `${API}/api/dpdp/erasures`
export const listErasures = () => req('GET', erasureURL) as Promise<ErasureRequest[]>
export const getErasure = (id: number) => req('GET', `${erasureURL}/${id}`) as Promise<ErasureRequest>
// ground is the GDPR's Article 17(1) ground, asked of an install that follows it (point 16.4).
// request is a rights request's number (review A2): the erasure is refused unless that request is open, verified and the same person's.
export const newErasure = (values: ErasureValue[], note: string, events: Record<string, string>, ground?: string, request?: number) =>
  req('POST', erasureURL, { values, note, events, ...(ground ? { ground } : {}), ...(request ? { request } : {}) }) as Promise<ErasureRequest>
export const ART17_GROUNDS: { value: string; label: string }[] = [
  { value: '17a', label: 'No longer necessary for the purposes collected for (Art. 17(1)(a))' },
  { value: '17b', label: 'The person withdrew consent, and there is no other basis (Art. 17(1)(b))' },
  { value: '17c', label: 'The person objected, and there are no overriding grounds (Art. 17(1)(c))' },
  { value: '17d', label: 'Processed unlawfully (Art. 17(1)(d))' },
  { value: '17e', label: 'A legal obligation to erase (Art. 17(1)(e))' },
  { value: '17f', label: 'Collected for an information society service offered to a child (Art. 17(1)(f))' },
]
export const replanErasure = (id: number, values: ErasureValue[]) =>
  req('POST', `${erasureURL}/${id}/plan`, { values }) as Promise<ErasureRequest>
export const applyErasure = (id: number, values: ErasureValue[], branch = '') =>
  req('POST', `${erasureURL}/${id}/apply`, branch ? { values, branch } : { values }) as Promise<ErasureRequest>
export const rewriteErasure = (id: number, tables: string[] = [], branch = '') =>
  req('POST', `${erasureURL}/${id}/rewrite`, branch ? { tables, branch } : { tables }) as Promise<ErasureRequest>
export const remakeErasureBranch = (id: number, branch: string) =>
  req('POST', `${erasureURL}/${id}/branches/${encodeURIComponent(branch)}/remake`) as Promise<ErasureRequest>
export const deleteErasureBranch = (id: number, branch: string) =>
  req('POST', `${erasureURL}/${id}/branches/${encodeURIComponent(branch)}/delete`) as Promise<ErasureRequest>
export const getBranchAges = () => req('GET', `${API}/api/dpdp/branch-ages`) as Promise<{ maxAgeHours: number; branches: BranchAge[] }>
export const decideMentions = (id: number, note: string) =>
  req('POST', `${erasureURL}/${id}/mentions`, { note }) as Promise<ErasureRequest>
export const withdrawErasure = (id: number) => req('POST', `${erasureURL}/${id}/withdraw`) as Promise<ErasureRequest>

// A request's outcomes and its one date (F4 step 5): read now, never stored.
// check searches every branch again by the request's row keys (Enterprise).
export type ErasureOutcome = {
  key: string; name: string
  state: 'met' | 'pending' | 'never' | 'lost' | 'kept' | 'not traced' | 'not applicable' | 'outside'
  date?: string; estimated?: boolean; why?: string; evidence: string[]
}
export type ErasureCopyOut = { kind: string; what: string; at?: string; branch?: string; warn?: boolean }
export type ErasureOutcomes = {
  request: number; checked: string; outcomes: ErasureOutcome[]; clearsOn?: string
  never: string[]; unknown: string[]; outside: ErasureCopyOut[]; notes: string[]
  recheck?: { checked: string; branches: { branch: string; error?: string; tables: { schema: string; table: string; found: number }[] }[] }
}
export const getErasureOutcomes = (id: number) => req('GET', `${erasureURL}/${id}/outcomes`) as Promise<ErasureOutcomes>
export const checkErasure = (id: number) => req('POST', `${erasureURL}/${id}/check`) as Promise<ErasureOutcomes>
// The evidence for an auditor, as a JSON download: counts only, or with the
// row keys, which identify the person (the security log records which).
export const erasureEvidenceUrl = (id: number, keys = false) =>
  `${erasureURL}/${id}/evidence?download=1${keys ? '&keys=1' : ''}`

// Access review campaigns (point 4.9): each line approved or revoked, a
// revoke applied when it is decided, then signed off.
export type CampaignLine = {
  n: number; kind: 'account' | 'admin' | 'key' | 'vault' | 'unmask'; account: string; ref: string; what: string; detail: string
  groupGiven?: string; decision: '' | 'approve' | 'revoke'; decidedBy?: string; decidedAt?: string; note?: string; outcome?: string
}
export type Campaign = {
  id: number; name: string; createdBy: string; createdAt: string; deadline: string; state: 'open' | 'signed'
  signedBy?: string; signedAt?: string; digest?: string; lines?: CampaignLine[]; lineCount: number; undecided: number; revoked: number; overdue: boolean
}
const campaignURL = `${API}/api/access-review/campaigns`
export const getCampaigns = () => req('GET', campaignURL) as Promise<{ campaigns: Campaign[]; lastSigned: string | null; due: boolean; overdue: number; everyDays: number }>
export const startCampaign = (name: string, days: number) => req('POST', campaignURL, { name, days }) as Promise<Campaign>
export const getCampaign = (id: number) => req('GET', `${campaignURL}/${id}`) as Promise<Campaign>
export const decideLine = (id: number, n: number, decision: 'approve' | 'revoke', note: string) =>
  req('POST', `${campaignURL}/${id}/lines/${n}`, { decision, note }) as Promise<CampaignLine>
export const signCampaign = (id: number) => req('POST', `${campaignURL}/${id}/sign`) as Promise<Campaign>
export const campaignCsvUrl = (id: number) => `${campaignURL}/${id}?format=csv`
export const enableUser = (id: number) => req('POST', `${API}/api/users/${id}/enable`) as Promise<{ enabled: string; wasDisabled: boolean }>

export const accessReviewCsvUrl = (dormant: number, section: 'accounts' | 'keys' | 'branches' | 'applications' | 'vault') =>
  `${API}/api/access-review?dormant=${dormant}&format=csv&section=${section}`

// Application identity (F1): the applications that may say which of their
// users a transaction acts for. Admins only.
export type AppKey = {
  kid: string
  public_key: string
  created: number
  revoked?: number | null
  compromised_since?: number | null
}
export type RegisteredApp = {
  name: string
  user_id: number
  account: string
  created: number
  max_life_seconds: number
  on_invalid: 'none' | 'refuse'
  keys: AppKey[]
}
export type AppsReply = {
  install_id: string
  apps: RegisteredApp[] | null
  readiness: Record<string, string> | null
}
export type AppChange = { app?: RegisteredApp; key?: AppKey; unsynced?: Record<string, string> | null }
export const listApps = () => req('GET', `${API}/api/apps`) as Promise<AppsReply>

// The databases' audit log (F6): GET /api/audit-log, admins only.
export type AuditLogReply = {
  on: boolean
  mode?: 'default'
  root: string
  used: number
  quota: number
  pending: string[] | null
  setup: string
  off: string
  findings?: AuditFinding[] | null
  forensic?: Record<string, ForensicGrant> | null
  retention?: { days: number; forensic_days: number }
  forward?: AuditForward | null
  anchors?: AuditAnchors
}
// The chain's anchors outside the store (F6 step 6): writes is whether this
// install writes them (Enterprise); checking them is free.
export type AuditAnchors = { anchors: number; anchored: number; unanchored: number; writes: boolean; locked: number }
// Forwarding to a SIEM (F6 step 5b). The token and CA bundle are never sent back.
export type AuditForward = {
  url: string; text?: boolean; ca?: boolean; token?: boolean; by: string; since: string
  host?: string; position: number; head: number; waiting: number; sent: number; skipped?: number
  last_ok?: string; last_err?: string; err_since?: string
}
export type ForwardSettings = { url: string; token?: string; ca_pem?: string; text?: boolean; from_start?: boolean }
export const setAuditForward = (s: ForwardSettings) =>
  req('PUT', `${API}/api/audit-log/forward`, s) as Promise<{ forward: AuditForward | null }>
export const stopAuditForward = () => req('DELETE', `${API}/api/audit-log/forward`) as Promise<{ forward: null }>
export const sendAuditForward = () =>
  req('POST', `${API}/api/audit-log/forward/send`) as Promise<{ sent: number; waiting: number; skipped: number; error?: string; forward: AuditForward | null }>
export type ForensicGrant = { by: string; reason: string; since: string }
export const setAuditMode = (forensic: boolean, branch: string, reason: string) =>
  req('PUT', `${API}/api/audit-log/mode`, { forensic, branch, reason }) as Promise<{ forensic: Record<string, ForensicGrant> | null; reached: string[] }>
export const setAuditRetention = (days: number, forensic: boolean) =>
  req('PUT', `${API}/api/audit-log/retention`, { days, forensic }) as Promise<{ days: number; forensic_days: number }>
export const purgeAuditText = (user: string) => req('POST', `${API}/api/audit-log/purge`, { user }) as Promise<{ purged: number }>
export type AuditFinding = { kind: 'space' | 'collector' | 'heartbeat' | 'gap' | 'mark' | 'forward' | 'definer'; branch?: string; detail: string; since?: string }
export const getAuditLog = () => req('GET', `${API}/api/audit-log`) as Promise<AuditLogReply>

// The hardening report (point 3.2): admins only, every edition. FoxByte's own
// checks, not the CIS Benchmark.
export type HardeningStatus = 'pass' | 'fail' | 'manual' | 'n/a'
export type HardeningCheck = {
  id: string; section: string; level: 'basic' | 'strict'; title: string
  status: HardeningStatus; evidence: string; why: string; fix?: string
  fixable?: boolean // a fix can be made here, after a preview (Enterprise)
}
export type HardeningReport = {
  branch: string; generated: string; postgres: string; basis: string
  summary: Record<HardeningStatus, number>; checks: HardeningCheck[]; limits: string[]
  profile?: { profile: string; by: string; at: string } | null
}
// Encryption at rest (B3): admins, every edition, read-only. Setting it up,
// migrating and rotating are CLI steps (`fox encryption`).
export type EncryptionDataset = { name: string; encryption: string; encryptionRoot: string; keyStatus: string; mounted: boolean; inScope: boolean }
export type EncryptionStatus = {
  on: boolean; storage: string; locked: boolean; bootFile?: string; provider?: string; describe?: string; keyId?: string
  createdAt?: string; rotatedAt?: string; migratedAt?: string; lastUnlock?: string
  roots?: string[]; plainCopies?: string[]; datasets?: EncryptionDataset[]; problems?: string[]; notes?: string[]
  limit: string; zfsLimit?: string
  // The optional recovery copy (`fox encryption recovery export`), and a
  // machine without encryption following an encrypted primary.
  recoveryExportedAt?: string; recoveryCurrent?: boolean; plainStandby?: boolean
}
export const getEncryption = () => req('GET', `${API}/api/encryption`) as Promise<EncryptionStatus>
// Fixes and profiles (points 3.3, 3.4): admins, Enterprise.
export type HardeningFix = { id: string; title: string; level: string; changes: string[]; sql: string[] | null; note?: string }
export type HardeningFixResult = { fix: HardeningFix; before: HardeningCheck; after: HardeningCheck; error?: string }
export const planHardeningFix = (branch: string, check: string) =>
  req('POST', `${API}/api/hardening/fix`, { branch, check, apply: false }) as Promise<{ fix: HardeningFix }>
export const applyHardeningFix = (branch: string, check: string) =>
  req('POST', `${API}/api/hardening/fix`, { branch, check, apply: true }) as Promise<{ result: HardeningFixResult }>
export const planHardeningProfile = (branch: string, profile: string) =>
  req('POST', `${API}/api/hardening/profile`, { branch, profile, apply: false }) as Promise<{ fixes: HardeningFix[]; manual: HardeningCheck[] }>
export const applyHardeningProfile = (branch: string, profile: string) =>
  req('POST', `${API}/api/hardening/profile`, { branch, profile, apply: true }) as Promise<{ results: HardeningFixResult[] }>
// Masking (F5, point 4.6): admins only. Reading where it stands is free;
// setting it up, rules and masked accounts are Enterprise.
export type MaskRuleName = 'partial' | 'hash' | 'fake' | 'empty'
export type MaskRule = { schema: string; table: string; column: string; path?: string; rule: MaskRuleName; category: string; by: string; at: string }
export type MaskedAccount = { email: string; by: string; at: string }
export type UnmaskGrant = { email: string; branch: string; by: string; at: string }
export type MaskLookup = { at: string; who: string; table: string; column: string; found: number }
export type MaskStatus = {
  on: boolean; pending: string[]; branch: string; rules: MaskRule[]; ready: string[]; accounts: MaskedAccount[]; writes: boolean
  unmasks: UnmaskGrant[]; lookups: MaskLookup[]; auditOn: boolean
  // The paths around the masks (step 4): definer functions that can return
  // real values to a masked caller, and what the guard closed to masked accounts.
  definers?: { function: string; owner: string; tables: string[] }[]
  unhidden?: string[] // vectors that seem built from a masked column, not reviewed (4.4)
  closed?: { relation: string; kind: 'reads' | 'refs'; privs: string; at: string }[]
}
export type MaskPlace = { schema: string; table: string; column: string; path?: string }
export const getMasking = (branch: string) => req('GET', `${API}/api/masking?branch=${encodeURIComponent(branch)}`) as Promise<MaskStatus>
export const planMaskSetup = (branch: string) =>
  req('POST', `${API}/api/masking/setup`, { branch, apply: false }) as Promise<{ branch: string; restart: boolean; keyDir: string }>
export const applyMaskSetup = (branch: string) =>
  req('POST', `${API}/api/masking/setup`, { branch, apply: true }) as Promise<{ branch: string; restarted: boolean }>
export const planMaskRule = (branch: string, at: MaskPlace, rule: MaskRuleName | '') =>
  req('POST', `${API}/api/masking/rule`, { branch, ...at, rule, apply: false }) as Promise<{ where: string; cost: string }>
export const setMaskRule = (branch: string, at: MaskPlace, rule: MaskRuleName | '') =>
  req('POST', `${API}/api/masking/rule`, { branch, ...at, rule, apply: true }) as Promise<{ set: string }>
export const dropMaskRule = (branch: string, at: MaskPlace) =>
  req('POST', `${API}/api/masking/rule`, { branch, ...at, off: true }) as Promise<{ off: string }>
export const maskAccount = (email: string, off: boolean) =>
  req('POST', `${API}/api/masking/account`, { email, off }) as Promise<{ email: string; masked: boolean }>
export const unmaskAccount = (email: string, branch: string, off: boolean) =>
  req('POST', `${API}/api/masking/unmask`, { email, branch, off }) as Promise<{ email: string; branch: string; unmasked: boolean; auditOn: boolean }>
// Masking keys (F5 step 2): about the keys, never a key.
export type MaskTableKey = { branch: string; schema: string; table: string; domain: string; gen: number; keyed: boolean }
export type MaskKeyUse = {
  domain: string; gen: number; made: string; by: string; rotated?: string; rotatedBy?: string
  next: boolean; tables: MaskTableKey[]; stale: MaskTableKey[]
}
export type MaskKeysStatus = { keys: MaskKeyUse[]; stopped: string[]; writes: boolean }
export type MaskKeyAction = 'create' | 'rotate' | 'drop' | 'use'
export const getMaskKeys = () => req('GET', `${API}/api/masking/keys`) as Promise<MaskKeysStatus>
export const maskKey = (action: MaskKeyAction, domain: string, apply: boolean, at?: { branch: string; schema: string; table: string }) =>
  req('POST', `${API}/api/masking/key`, { action, domain, apply, ...(at ?? {}) }) as Promise<{ cost?: string; done?: string[] }>

const hardeningURL = (branch: string) => `${API}/api/hardening?branch=${encodeURIComponent(branch)}`
export const getHardening = (branch: string) => req('GET', hardeningURL(branch)) as Promise<HardeningReport>
export const hardeningJsonUrl = hardeningURL
// The evidence export (F6 step 6b): a file to save, admins only, Enterprise.
// since and until are days back (90d), a date, or RFC 3339.
export const auditEvidenceUrl = (since: string, until: string, records: boolean) => {
  const p = new URLSearchParams({ since })
  if (until) p.set('until', until)
  if (records) p.set('records', '1')
  return `${API}/api/audit-log/evidence?${p}`
}

// Tables marked for the audit log (F6 step 2): their writes, and reads if
// marked so, are logged by pgAudit.
export type AuditMark = { schema: string; name: string; writes: boolean; reads: boolean }
// definers: SECURITY DEFINER functions naming marked tables, whose statements
// pgAudit does not see (step 6).
export type DefinerFunc = { function: string; owner: string; tables: string[] }
export type AuditMarks = { audit_on: boolean; tables: AuditMark[]; definers?: DefinerFunc[] | null; marked?: string[] | null; personal_unmarked?: string[] | null }
const markPath = (branch: string, schema: string, table: string) =>
  `${API}/api/branches/${branch}/audit/tables/${encodeURIComponent(schema)}/${encodeURIComponent(table)}`
export const getAuditMarks = (branch: string) => req('GET', `${API}/api/branches/${branch}/audit/tables`) as Promise<AuditMarks>
export const markAudited = (branch: string, schema: string, table: string, reads: boolean) =>
  req('PUT', markPath(branch, schema, table), { reads }) as Promise<AuditMarks>
export const unmarkAudited = (branch: string, schema: string, table: string) =>
  req('DELETE', markPath(branch, schema, table)) as Promise<AuditMarks>
// Tables with confirmed personal data whose writes are not audited (the
// branch's owner or an admin), and marking them all (Enterprise).
export const getUnauditedPersonal = (branch: string) =>
  req('GET', `${API}/api/branches/${branch}/personal-data/unaudited`) as Promise<{ tables: string[]; audit_on: boolean }>
export const markPersonalTables = (branch: string) =>
  req('POST', `${API}/api/branches/${branch}/audit/tables/personal-data`) as Promise<AuditMarks>
// The audit log's records (F6 step 3), newest first. Admins only.
export type AuditFor = { state: string; issuer?: string; actor?: string }
export type AuditEntry = {
  seq: number; time: string; branch: string; login?: string; kind: 'statement' | 'outcome'
  audit?: string; class?: string; command?: string; object_type?: string; object?: string
  session?: string; vxid?: string; outcome?: string; sqlstate?: string; text?: string
  txn_outcome?: string; txn_for?: AuditFor | null; error?: string
  text_sha?: string; text_gone?: boolean
}
export type AuditQuery = { branch?: string; table?: string; user?: string; since?: string; limit?: number; errors?: boolean }
export const getAuditRecords = (q: AuditQuery) => {
  const p = new URLSearchParams()
  if (q.branch) p.set('branch', q.branch)
  if (q.table) p.set('table', q.table)
  if (q.user) p.set('user', q.user)
  if (q.since) p.set('since', q.since)
  if (q.limit) p.set('limit', String(q.limit))
  if (q.errors) p.set('errors', '1')
  return req('GET', `${API}/api/audit-log/records?${p}`) as Promise<{ records: AuditEntry[] }>
}
/** markOf is one table's mark, if it has one. */
export const markOf = (m: AuditMarks | null, schema: string, name: string) =>
  m?.tables.find(t => t.schema === schema && t.name === name) ?? null
export const registerApp = (a: { name: string; account: string; max_life_seconds?: number; on_invalid?: string; public_key?: string; kid?: string }) =>
  req('POST', `${API}/api/apps`, a) as Promise<AppChange>
export const removeApp = (name: string) =>
  req('DELETE', `${API}/api/apps/${encodeURIComponent(name)}`) as Promise<AppChange>
export const addAppKey = (name: string, public_key: string, kid = '') =>
  req('POST', `${API}/api/apps/${encodeURIComponent(name)}/keys`, { public_key, kid }) as Promise<AppChange>
export const revokeAppKey = (name: string, kid: string, compromised_since = '') =>
  req('POST', `${API}/api/apps/${encodeURIComponent(name)}/keys/${encodeURIComponent(kid)}/revoke`,
    compromised_since ? { compromised_since } : {}) as Promise<AppChange>

// Sessions and upkeep (point 12.5).
export type DbSession = {
  pid: number; user: string; app: string; state: string; wait: string
  started: string; since: string; xact: string; query: string; blockedBy: number[]; engine: boolean
}
export type SessionsList = { branch: string; all: boolean; sessions: DbSession[] }
export const getSessions = (branch: string) =>
  req('GET', `${API}/api/branches/${encodeURIComponent(branch)}/sessions`) as Promise<SessionsList>
export const signalSession = (branch: string, pid: number, end: boolean) =>
  req('POST', `${API}/api/branches/${encodeURIComponent(branch)}/sessions/${pid}/${end ? 'end' : 'cancel'}`)
export type TableUpkeepStats = {
  schema: string; table: string; live: number; dead: number; bytes: number
  lastVacuum: string; lastAutoVacuum: string; lastAnalyze: string; lastAutoAnalyze: string; vacuums: number; analyzes: number
}
export type MaintenanceOp = 'vacuum' | 'analyze' | 'vacuum-analyze'
export const getUpkeep = (branch: string, schema: string, table: string) =>
  req('GET', `${API}/api/branches/${encodeURIComponent(branch)}/maintenance?schema=${encodeURIComponent(schema)}&table=${encodeURIComponent(table)}`) as Promise<{ branch: string; tables: TableUpkeepStats[] }>
export const runMaintenance = (branch: string, schema: string, table: string, op: MaintenanceOp) =>
  req('POST', `${API}/api/branches/${encodeURIComponent(branch)}/maintenance`, { schema, table, op }) as Promise<{ branch: string; op: MaintenanceOp; ms: number; table: TableUpkeepStats }>

// Retention acted on (point 11.3): each table with a period in main's
// inventory, its date column, armed or not; a run notices the rows past the
// period and erases them after the notice period, as erasure requests.
// Admins; acting is Enterprise.
export type RetentionSettings = { on: boolean; notify: string; by: string; since: string; lastRun?: string; lastSummary?: string }
export type RetentionView = {
  schema: string; table: string; keep: DPDPKeep; column: string; armed: boolean; armedBy?: string
  cutoff?: string; raised: boolean; due: number; undated: number; noticed: number; why?: string
}
export type RetentionStatus = { settings: RetentionSettings; notice: string; tables: RetentionView[]; limits: string[] }
export type RetentionDue = {
  schema: string; table: string; column: string; keyColumns: string[]; cutoff: string; total: number; undated: number
  rows: { key: string; since: string }[]
}
export type RetentionRunTable = { table: string; due: number; noticed: number; waiting: number; renewed: number; erased: number; request?: number; error?: string }
export type RetentionRun = { at: string; by: string; tables: RetentionRunTable[]; notes: string[] }
export type RetentionNotice = {
  id: number; schema: string; table: string; key: string; since: string; noticed: string; eraseAfter: string
  state: 'noticed' | 'erased' | 'renewed' | 'failed'; request?: number; error?: string; updated: string
}
const retentionURL = `${API}/api/dpdp/retention`
const tableURL = (t: string) => `${retentionURL}/tables/${encodeURIComponent(t)}`
export const getRetention = () => req('GET', retentionURL) as Promise<RetentionStatus>
export const setRetention = (on: boolean, notify = '') =>
  req('POST', retentionURL, on ? { on, notify } : { on }) as Promise<{ on: boolean; secret?: string; header?: string }>
export const setRetentionColumn = (table: string, column: string) => req('POST', `${tableURL(table)}/column`, { column }) as Promise<RetentionDue>
export const previewRetention = (table: string) => req('GET', `${tableURL(table)}/preview`) as Promise<RetentionDue>
export const armRetention = (table: string, reason: string) => req('POST', `${tableURL(table)}/arm`, { reason }) as Promise<RetentionDue>
export const disarmRetention = (table: string) => req('POST', `${tableURL(table)}/disarm`) as Promise<{ armed: boolean }>
export const runRetention = () => req('POST', `${retentionURL}/run`) as Promise<RetentionRun>
export const getRetentionNotices = (open = false) => req('GET', `${retentionURL}/notices${open ? '?open=1' : ''}`) as Promise<RetentionNotice[]>

// The safeguards evidence (point 11.4): Rule 6, clause by clause. Admins;
// Enterprise.
export type SafeguardCheck = { what: string; ok: boolean; basis: 'checked' | 'built in'; detail: string }
export type SafeguardRule = {
  clause: string; requirement: string; verdict: 'met' | 'not met' | 'open'; checks: SafeguardCheck[]
  items: string[]; declared: VaultDeclaration[]; guards: string; notAgainst: string; notes?: string[]
}
export type SafeguardItem = { item: string; clause: string; asks: string }
export type SafeguardsEvidence = {
  format: string; generated: string; by: string; product: string; version: string; edition: string
  rule: string; inForce: string; rules: SafeguardRule[]; summary: Record<string, number>; items: SafeguardItem[]; limits: string[]
}
export const getSafeguards = () => req('GET', `${API}/api/dpdp/evidence`) as Promise<SafeguardsEvidence>
export const safeguardsUrl = `${API}/api/dpdp/evidence?download=1`
export const getSafeguardDeclarations = () =>
  req('GET', `${API}/api/dpdp/declarations`) as Promise<{ items: SafeguardItem[]; declarations: VaultDeclaration[] }>
export const declareSafeguard = (item: string, value: string) => req('POST', `${API}/api/dpdp/declarations`, { item, value }) as Promise<VaultDeclaration>

// A Significant Data Fiduciary and where data goes (review A4): the status
// and its twelve-month cycles (Rule 13(1)), the DPIA prefilled, the signed
// audit pack, the transfers map and India-only tables. Admins; setting is
// Enterprise, reading the map and verifying a pack are free.
export type SDFPack = {
  hash: string; cycle: number; since: string; until: string; madeBy: string; madeAt: string
  givenTo?: string; givenBy?: string; givenAt?: string
}
export type SDFCycle = {
  n: number; start: string; end: string; state: 'upcoming' | 'running' | 'due' | 'ended' | 'closed'; daysLeft: number; given?: SDFPack; made: number
}
export type SDFView = {
  on: boolean; notified?: string; reference?: string; dpo?: string; auditor?: string; by?: string; at?: string; offReason?: string
  current?: SDFCycle; unclosed: SDFCycle[]; warnings: string[]; packs: SDFPack[]
}
export type SDFSetBody = { notified?: string; reference?: string; dpo?: string; auditor?: string }
export const getSDF = () => req('GET', `${API}/api/dpdp/sdf`) as Promise<SDFView>
export const setSDF = (b: SDFSetBody) => req('PUT', `${API}/api/dpdp/sdf`, b) as Promise<SDFView>
export const sdfOff = (reason: string) => req('POST', `${API}/api/dpdp/sdf/off`, { reason }) as Promise<SDFView>
// periodQuery is ?cycle=… or ?since=…&until=…, or nothing for the current cycle.
export const periodQuery = (p: { cycle?: string; since?: string; until?: string }) => {
  const q = new URLSearchParams()
  if (p.cycle) q.set('cycle', p.cycle)
  if (p.since) q.set('since', p.since)
  if (p.until) q.set('until', p.until)
  return q.toString()
}
export const dpiaUrl = (period: string) => `${API}/api/dpdp/dpia?format=md${period ? '&' + period : ''}`
export type SignedPack = {
  format: string; body: unknown
  signature: { algorithm: string; hash: string; keyId: string; publicKey: string; signature: string }
}
export type PackCheck = { format: string; hash: string; keyId: string; pinned: boolean; ok: boolean; problems: string[]; notes: string[] }
// The pack travels as the server wrote it, never parsed and written again:
// what is downloaded and what is checked are the bytes that were signed.
async function rawPack(method: string, url: string, body?: string): Promise<string> {
  const r = await fetch(url, { method, credentials: 'include', headers: body ? { 'Content-Type': 'application/json' } : {}, body })
  const text = await r.text()
  if (!r.ok) {
    let msg = `HTTP ${r.status}`
    try { msg = (JSON.parse(text) as { error?: string }).error || msg } catch { /* not JSON */ }
    throw new ApiError(r.status, msg)
  }
  return text
}
export const makeAuditPack = async (period: string): Promise<{ text: string; pack: SignedPack }> => {
  const text = await rawPack('GET', `${API}/api/dpdp/audit-pack${period ? '?' + period : ''}`)
  return { text, pack: JSON.parse(text) as SignedPack }
}
export const verifyAuditPack = async (text: string): Promise<PackCheck> =>
  JSON.parse(await rawPack('POST', `${API}/api/dpdp/audit-pack/verify`, text)) as PackCheck
export const giveAuditPack = (hash: string, to: string) =>
  req('POST', `${API}/api/dpdp/audit-packs/${encodeURIComponent(hash)}/given`, { to }) as Promise<SDFPack>
export type TransferPlace = {
  id: string; name: string; what: string; scope: 'install' | 'tables' | 'metadata' | 'inbound'; endpoint?: string; region?: string
  suggested?: string; country?: string; implied?: boolean; reason?: string; by?: string; at?: string; tables?: string[]
  gap: boolean; abroad: boolean; restricted: boolean; notes?: string[]
}
export type IndiaOnlyTable = { table: string; reason: string; by: string; at: string; warnings: string[] }
export type TransferMap = {
  format: string; generated: string; places: TransferPlace[]; indiaOnly: IndiaOnlyTable[]; restricted: string[]; restrictedRef?: string
  gaps: number; warnings: string[]; limits: string[]
}
export const getTransfers = () => req('GET', `${API}/api/dpdp/transfers`) as Promise<TransferMap>
export const setPlaceCountry = (place: string, country: string, reason: string) =>
  req('PUT', `${API}/api/dpdp/transfers/places/${encodeURIComponent(place)}`, { country, reason }) as Promise<{ map: TransferMap; stopped: string[] }>
export const setRestrictedCountries = (countries: string[], reference: string) =>
  req('PUT', `${API}/api/dpdp/transfers/restricted`, { countries, reference }) as Promise<TransferMap>
export const setIndiaOnly = (table: string, reason: string, off = false) =>
  req('PUT', `${API}/api/dpdp/india-only`, { table, reason, off }) as Promise<{ map: TransferMap; stopped: string[] }>

// A second factor (point 15): an authenticator app (TOTP), passkeys, ten
// recovery codes; the policy; the step-up; an admin's reset.
export type Passkey = { id: string; name: string; created: string; lastUsed?: string }
export type MFAStatus = { totp: boolean; since?: string; passkeys: Passkey[]; recovery: number; required: boolean; policy: string; methods: string[] }
export type MFAPolicy = 'none' | 'admins' | 'grants' | 'everyone'
export type AccountWithMFA = { id: number; email: string; created: number; keys: number; branches: number; mfa: MFAStatus; disabled?: boolean }
const mfaURL = `${API}/api/mfa`
export const getMFA = () => req('GET', mfaURL) as Promise<MFAStatus>
export const beginTOTP = () => req('POST', `${mfaURL}/totp`) as Promise<{ secret: string; uri: string }>
export const confirmTOTP = (code: string) => req('POST', `${mfaURL}/totp/confirm`, { code }) as Promise<{ recovery: string[] }>
export const removeTOTP = () => req('DELETE', `${mfaURL}/totp`) as Promise<MFAStatus>
export const newRecoveryCodes = () => req('POST', `${mfaURL}/recovery`) as Promise<{ recovery: string[] }>
export const passkeyBegin = () => req('POST', `${mfaURL}/passkeys/begin`) as Promise<unknown>
export const passkeyFinish = (name: string, credential: unknown) =>
  req('POST', `${mfaURL}/passkeys/finish?name=${encodeURIComponent(name)}`, credential) as Promise<{ passkey: Passkey; recovery?: string[] }>
export const removePasskey = (id: string) => req('DELETE', `${mfaURL}/passkeys/${encodeURIComponent(id)}`) as Promise<MFAStatus>
export const stepUp = (code: string) => req('POST', `${mfaURL}/stepup`, { code }) as Promise<{ until: string }>
export const stepUpPasskeyBegin = () => req('POST', `${mfaURL}/stepup/passkey/begin`) as Promise<unknown>
export const stepUpPasskeyFinish = (credential: unknown) => req('POST', `${mfaURL}/stepup/passkey/finish`, credential) as Promise<{ until: string }>
export const getMFAPolicy = () => req('GET', `${mfaURL}/policy`) as Promise<{ policy: MFAPolicy }>
export const setMFAPolicy = (policy: MFAPolicy, reason: string) => req('PUT', `${mfaURL}/policy`, { policy, reason }) as Promise<{ policy: MFAPolicy }>
export const mfaVerify = (code: string) => req('POST', `${API}/auth/mfa/verify`, { code }) as Promise<{ user: User }>
export const mfaPasskeyBegin = () => req('POST', `${API}/auth/mfa/passkey/begin`) as Promise<unknown>
export const mfaPasskeyFinish = (credential: unknown) => req('POST', `${API}/auth/mfa/passkey/finish`, credential) as Promise<{ user: User }>
export const listUsers = () => req('GET', `${API}/api/users`) as Promise<{ users: AccountWithMFA[] }>
export const resetUserMFA = (id: number, reason: string) => req('POST', `${API}/api/users/${id}/mfa/reset`, { reason }) as Promise<{ reset: string }>

// --- single sign-on (point 14.1) ---
export type SSOProvider = {
  name: string; label: string; issuer: string; clientId: string; domains: string[]
  trustMfa: boolean; hasSecret: boolean; redirect: string; created: number; updated: number; updatedBy: string
}
export type SSOProviderSet = {
  label: string; issuer: string; clientId: string; secret: string; domains: string[]; trustMfa: boolean; reason: string
}
export const getSSOProviders = () =>
  req('GET', `${API}/api/sso/providers`) as Promise<{ providers: SSOProvider[]; available: boolean; redirectBase: string }>
export const setSSOProvider = (name: string, p: SSOProviderSet) =>
  req('PUT', `${API}/api/sso/providers/${encodeURIComponent(name)}`, p) as Promise<{ provider: SSOProvider }>
export const removeSSOProvider = (name: string, reason: string) =>
  req('DELETE', `${API}/api/sso/providers/${encodeURIComponent(name)}`, { reason }) as Promise<{ removed: string }>

// --- groups, enforcement and the directory (points 14.3, 14.4) ---
export type GroupMap = { id: number; source: string; group: string; grant: 'admin' | 'vault-use' | 'vault-detokenise'; vaultKind?: string; created: number; createdBy: string }
export type EnforcedDomain = { domain: string; provider: string; at: number; by: string }
export type LDAPSettings = {
  url: string; startTls: boolean; bindDn: string; base: string; userFilter: string; disabledFilter: string; groupBase: string
  domains: string[]; updated: number; updatedBy: string; lastSweep: number; lastResult: string
}
export type LDAPSet = {
  url: string; startTls: boolean; bindDn: string; password: string; base: string; userFilter: string; disabledFilter: string; groupBase: string
  domains: string[]; reason: string
}
export type SweepResult = { at: string; checked: number; leavers: string[]; changes: string[]; problems: string[] }
export const getGroupMaps = () => req('GET', `${API}/api/sso/groups`) as Promise<{ groups: GroupMap[] }>
export const addGroupMap = (source: string, group: string, grant: string, reason: string) =>
  req('POST', `${API}/api/sso/groups`, { source, group, grant, reason }) as Promise<{ group: GroupMap }>
export const removeGroupMap = (id: number, reason: string) => req('DELETE', `${API}/api/sso/groups/${id}`, { reason }) as Promise<{ removed: number }>
export const getEnforced = () => req('GET', `${API}/api/sso/enforced`) as Promise<{ enforced: EnforcedDomain[] }>
export const enforceDomain = (domain: string, provider: string, reason: string) =>
  req('PUT', `${API}/api/sso/enforced/${encodeURIComponent(domain)}`, { provider, reason }) as Promise<{ domain: string }>
export const unenforceDomain = (domain: string, reason: string) =>
  req('DELETE', `${API}/api/sso/enforced/${encodeURIComponent(domain)}`, { reason }) as Promise<{ removed: string }>
export const getLDAP = () => req('GET', `${API}/api/sso/ldap`) as Promise<{ ldap: LDAPSettings | null }>
export const setLDAP = (c: LDAPSet) => req('PUT', `${API}/api/sso/ldap`, c) as Promise<{ ldap: LDAPSettings }>
export const removeLDAP = (reason: string) => req('DELETE', `${API}/api/sso/ldap`, { reason }) as Promise<{ removed: boolean }>
export const sweepNow = () => req('POST', `${API}/api/sso/check`) as Promise<SweepResult>

// --- privacy laws, the GDPR's record, access requests (points 16.1, 16.2) ---
export type PrivacyController = { name: string; contact: string; dpo: string; representative: string; measures: string }
export type PrivacySettings = { laws: string[]; controller: PrivacyController; setBy?: string; setAt?: string }
export type AccessTable = { schema: string; table: string; why: string; depth: number; rows: Record<string, unknown>[]; entry: DPDPEntry | null }
export type AccessExport = {
  branch: string; made: string; by: string; laws: string[]; refs: { categories: string[]; last4: string }[]
  tables: AccessTable[]; rows: number; elsewhere: { branch: string; rows: number; mentions?: number; note?: string }[]
  mentions?: ErasureMention[]; limits: string[]
}
export const getPrivacy = () => req('GET', `${API}/api/privacy`) as Promise<{ settings: PrivacySettings; gdpr: GDPRVocabulary }>
export const setPrivacyLaws = (laws: string[], reason: string) => req('PUT', `${API}/api/privacy/laws`, { laws, reason }) as Promise<PrivacySettings>
export const setPrivacyController = (c: PrivacyController, reason: string) =>
  req('PUT', `${API}/api/privacy/controller`, { ...c, reason }) as Promise<PrivacySettings>
export const privacyRecordUrl = (branch: string, format: 'csv' | 'json') =>
  `${API}/api/branches/${encodeURIComponent(branch)}/privacy/record?format=${format}`
export const accessRequest = (branch: string, values: ErasureValue[], note: string, request?: number) =>
  req('POST', `${API}/api/branches/${encodeURIComponent(branch)}/privacy/access`, { values, format: 'json', note, ...(request ? { request } : {}) }) as Promise<AccessExport>

// --- a person's restriction and correction (point 16.3) ---
export type PrivacyBranch = { branch: string; rows: number; tables: string[]; skipped?: string[]; note?: string }
export type PrivacyRequest = {
  id: number; kind: 'restrict' | 'rectify'; state: 'active' | 'lifted' | 'applied'
  refs: { categories: string[]; last4: string }[]; ground: string; note: string; places: string[]
  branches: PrivacyBranch[]; rows: number; createdBy: string; createdAt: string
  liftedBy?: string; liftedAt?: string; liftWhy?: string
}
export const getPrivacyRequests = () =>
  req('GET', `${API}/api/privacy/requests`) as Promise<{ requests: PrivacyRequest[]; restrictGrounds: DPDPChoice[]; useGrounds: DPDPChoice[] }>
export const restrictPerson = (values: ErasureValue[], ground: string, note: string, request?: number) =>
  req('POST', `${API}/api/privacy/restrictions`, { values, ground, note, ...(request ? { request } : {}) }) as Promise<PrivacyRequest>
export const liftRestriction = (id: number, reason: string) =>
  req('POST', `${API}/api/privacy/requests/${id}/lift`, { reason }) as Promise<PrivacyRequest>
export const exportRestricted = (id: number, ground: string, reason: string, branch: string) =>
  req('POST', `${API}/api/privacy/requests/${id}/export`, { ground, reason, branch, format: 'json' }) as Promise<AccessExport>
export const rectifyPerson = (values: ErasureValue[], sets: string[], note: string, request?: number) =>
  req('POST', `${API}/api/privacy/rectifications`, { values, sets, note, ...(request ? { request } : {}) }) as Promise<PrivacyRequest>

// --- a consent's withdrawal (review follow-up A3) ---
export type ConsentMatch = { table: string; consentColumn?: string; consentIds?: string[]; by: string; action: string }
export type ConsentPlan = { tables: ConsentMatch[]; left: { table: string; why: string }[]; readers: string[] }
export type ConsentOutcome = {
  request: RightsRequest; plan?: ConsentPlan; restriction?: PrivacyRequest; erasure?: ErasureRequest; waiting?: string
}
export type ConsentWithdrawalBody = {
  law?: string; ref?: string; identifierKind?: string; identifier?: string; receivedAt?: string; note?: string
  verified?: RightsVerification; values: ErasureValue[]; consentIds?: string[]; request?: number
}
export type ConsentRows = { table: string; rows: number; consentColumn?: string; ids?: Record<string, number>; notices: ConsentNotice[] }
export type ConsentProof = {
  refs: { categories: string[]; last4: string }[]; tables: ConsentRows[]; withdrawals: RightsRequest[]
  restricted: PrivacyRequest[]; limits: string[]
}
export const withdrawConsent = (b: ConsentWithdrawalBody) =>
  req('POST', `${API}/api/privacy/consent/withdraw`, b) as Promise<ConsentOutcome>
export const showConsent = (values: ErasureValue[]) =>
  req('POST', `${API}/api/privacy/consent/show`, { values }) as Promise<ConsentProof>

// --- the breach register (point 16.5) ---
export type BreachClock = { id: string; law: string; what: string; due?: string; done?: string; state: 'met' | 'due' | 'late' | 'decide'; left?: string }
export type Breach = {
  id: number; title: string; awareAt: string; openedBy: string; openedAt: string; nature: string; places: string[]
  subjects: number; records: number; consequences: string; measures: string; authorityAt?: string; authorityRef: string
  peopleTold: '' | 'yes' | 'no'; peopleWhy: string; boardAt?: string; boardReportAt?: string; state: 'open' | 'closed'
  closedBy?: string; closedAt?: string; closedWhy?: string; clocks: BreachClock[]
}
export type BreachUpdate = Partial<{
  authorityAt: string; authorityRef: string; boardAt: string; boardReportAt: string; peopleTold: 'yes' | 'no'; peopleWhy: string
  nature: string; places: string[]; subjects: number; records: number; consequences: string; measures: string
}>
export type BreachReader = { login: string; table: string; reads: number; writes: number; first: string; last: string }
// A notice a law asks for, drafted from the entry; gaps are marked [to fill: …]. Nothing is sent.
export type BreachDraft = { id: string; law: string; rule: string; to: string; title: string; how: string; text: string; missing: string[] }
export const getBreaches = () => req('GET', `${API}/api/privacy/breaches`) as Promise<{ breaches: Breach[]; notify: string }>
export const openBreach = (b: { title: string; awareAt?: string; nature?: string; places?: string[]; subjects?: number; records?: number }) =>
  req('POST', `${API}/api/privacy/breaches`, b) as Promise<Breach>
export const updateBreach = (id: number, u: BreachUpdate) => req('POST', `${API}/api/privacy/breaches/${id}`, u) as Promise<Breach>
export const closeBreach = (id: number, reason: string) => req('POST', `${API}/api/privacy/breaches/${id}/close`, { reason }) as Promise<Breach>
export const breachReads = (id: number, branch = 'main') =>
  req('GET', `${API}/api/privacy/breaches/${id}/reads?branch=${encodeURIComponent(branch)}`) as Promise<{ readers: BreachReader[]; notes: string[] }>
export const breachDrafts = (id: number) =>
  req('GET', `${API}/api/privacy/breaches/${id}/drafts`) as Promise<{ drafts: BreachDraft[] }>
export const setBreachNotify = (url: string) => req('PUT', `${API}/api/privacy/breach-notify`, { url }) as Promise<{ url: string; secret: string }>
export const breachNotifyOff = () => req('DELETE', `${API}/api/privacy/breach-notify`) as Promise<{ off: boolean }>
// --- the rights-request register (review follow-up A2) ---
export type RightsKind = { id: string; what: string; basis: string }
export type RightsClock = { due: string; basis: string; law: boolean; state: 'due' | 'soon' | 'late' | 'met' | 'closed late'; left?: string }
export type RightsLink = { action: string; ref: string; detail: string; by: string; at: string }
export type RightsRequest = {
  id: number; law: string; kind: string; ref: string; identifierKind: string; identifierLast4: string; receivedAt: string; dueAt: string
  filedBy: string; filedVia: string; filedAt: string; note: string; verifiedAt?: string; verifiedBy?: string; verifyMethod?: string
  verifyNote?: string; verifyRecordedBy?: string; extendedAt?: string; extendWhy?: string; state: 'open' | 'closed'
  outcome?: string; outcomeNote?: string; closedBy?: string; closedAt?: string
  lawName: string; what: string; clock: RightsClock; links: RightsLink[] | null
}
export type RightsVerification = { method: string; by?: string; note?: string; at?: string }
export type RightsFiling = {
  law?: string; kind: string; ref?: string; identifierKind: string; identifier: string; receivedAt?: string; note?: string
  verified?: RightsVerification
}
export type RightsRegister = {
  requests: RightsRequest[]; kinds: Record<string, RightsKind[]>; identifiers: string[]; methods: string[]; outcomes: string[]
  settings: { dpdpDays: number; notify?: string; setBy?: string }
}
export type IntakeKey = { id: string; name: string; prefix: string; created: number; kind?: string; owner: string; lastUsed?: number }
export const getRightsRegister = () => req('GET', `${API}/api/privacy/rights`) as Promise<RightsRegister>
export const fileRightsRequest = (f: RightsFiling) => req('POST', `${API}/api/privacy/rights`, f) as Promise<RightsRequest>
export const verifyRightsRequest = (id: number, v: RightsVerification) =>
  req('POST', `${API}/api/privacy/rights/${id}/verify`, v) as Promise<RightsRequest>
export const extendRightsRequest = (id: number, months: number, reason: string) =>
  req('POST', `${API}/api/privacy/rights/${id}/extend`, { months, reason }) as Promise<RightsRequest>
export const closeRightsRequest = (id: number, outcome: string, note: string) =>
  req('POST', `${API}/api/privacy/rights/${id}/close`, { outcome, note }) as Promise<RightsRequest>
export const setRightsPeriod = (days: number) => req('PUT', `${API}/api/privacy/rights/period`, { days }) as Promise<{ dpdpDays: number }>
export const setRightsNotify = (url: string) => req('PUT', `${API}/api/privacy/rights/notify`, { url }) as Promise<{ url: string; secret: string }>
export const rightsNotifyOff = () => req('DELETE', `${API}/api/privacy/rights/notify`) as Promise<{ off: boolean }>
export const getIntakeKeys = () => req('GET', `${API}/api/privacy/intake-keys`) as Promise<{ keys: IntakeKey[] }>
export const makeIntakeKey = (name: string) => req('POST', `${API}/api/privacy/intake-keys`, { name }) as Promise<{ key: IntakeKey; secret: string }>
export const revokeIntakeKey = (id: string) => req('DELETE', `${API}/api/privacy/intake-keys/${encodeURIComponent(id)}`) as Promise<{ revoked: boolean }>
export const privacySecurityUrl = () => `${API}/api/privacy/security`
