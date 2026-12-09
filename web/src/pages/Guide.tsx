import { useState } from 'react'

function Code({ children }: { children: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <pre>
      <code>{children}</code>
      <button
        className="copy"
        onClick={() => {
          navigator.clipboard?.writeText(children)
          setCopied(true)
          setTimeout(() => setCopied(false), 1200)
        }}
      >
        {copied ? 'copied' : 'copy'}
      </button>
    </pre>
  )
}

// A small theme-aware connection diagram: App -> gateway -> branches.
function ConnectDiagram() {
  return (
    <div className="guide-diagram" aria-label="Your app connects to the Gateway, which serves each branch by name">
      <div className="gd-box">
        <div className="gd-title">Your app</div>
        <div className="gd-sub">any Postgres driver or ORM</div>
        <div className="gd-sub"><code>DATABASE_URL</code> → :6432</div>
      </div>
      <div className="gd-arrow" aria-hidden>→</div>
      <div className="gd-box gd-gateway">
        <div className="gd-title">FoxByte Gateway</div>
        <div className="gd-sub">one endpoint · :6432</div>
        <div className="gd-sub">database name = branch</div>
      </div>
      <div className="gd-arrow" aria-hidden>→</div>
      <div className="gd-branches">
        <div className="gd-box gd-branch"><b>/main</b><span className="gd-sub">primary</span></div>
        <div className="gd-box gd-branch"><b>/feature-x</b><span className="gd-sub">dev and test</span></div>
        <div className="gd-box gd-branch"><b>/agent-bob</b><span className="gd-sub">one per agent</span></div>
      </div>
    </div>
  )
}

// The sections, for the contents at the top: the page is long, and somebody
// coming back for one thing should not have to scroll to find it.
const SECTIONS: [string, string][] = [
  ['run', 'Run FoxByte'], ['schema', 'Branch and schema'], ['connect', 'Connect'], ['crud', 'CRUD'],
  ['branches', 'A branch per feature'], ['undo', 'Undo a change'], ['bring-back', 'Bring changes back'],
  ['agents', 'AI agents'], ['reference', 'Quick reference'], ['locked-out', 'Locked out'],
]
const Sec = ({ id, n, children }: { id: string; n?: number; children: React.ReactNode }) => (
  <h2 id={id} className="guide-h">{n !== undefined && <span className="guide-num" aria-hidden>{n}</span>}{children}</h2>
)

export default function Guide() {
  return (
    <div className="fade-up guide">
      <div className="guide-top">
        <div>
          <h1 style={{ marginBottom: 4 }}>Developer Guide</h1>
          <p className="lead" style={{ margin: 0 }}>Build an app on FoxByte — set up locally, create a schema, connect, and do CRUD.</p>
        </div>
        <a className="btn ghost" href="/foxbyte-developer-guide.pdf" target="_blank" rel="noreferrer">Download PDF</a>
      </div>

      <nav className="guide-toc" aria-label="On this page">
        <span className="section-label">On this page</span>
        {SECTIONS.map(([id, label]) => <a key={id} href={'#' + id}>{label}</a>)}
      </nav>

      <p>FoxByte is <strong>PostgreSQL</strong> with three superpowers — instant branches,
        time-travel, and per-agent databases. It speaks the native Postgres wire protocol, so your
        existing driver, ORM, and SQL work unchanged.</p>

      <div className="guide-idea">
        <strong>The one idea to hold onto:</strong> FoxByte gives your app one stable endpoint —{' '}
        <code>localhost:6432</code> — and the <strong>database name you connect to is the branch name</strong>.
        Use <code>/main</code> for your primary data, or <code>/feature-x</code> for an instant, isolated copy.
      </div>

      <ConnectDiagram />

      <Sec id="run" n={1}>Run FoxByte on your machine</Sec>
      <p>Install the <code>fox</code> command — it sets up the rest (the local Linux VM on macOS,
        Docker, ZFS, the storage pool, and the image).</p>
      <p><strong>macOS</strong> (installs <a href="https://lima-vm.io" target="_blank" rel="noreferrer">Lima</a> if needed, then runs <code>fox setup</code>):</p>
      <Code>{`curl -fsSL https://get.thefoxbyte.com/install.sh | sh`}</Code>
      <p><strong>Linux</strong></p>
      <Code>{`curl -fsSL https://get.thefoxbyte.com/install.sh | sh
sudo fox start`}</Code>
      <p><strong>Windows</strong> (needs <a href="https://learn.microsoft.com/windows/wsl/install" target="_blank" rel="noreferrer">WSL2</a> —
        enable it once with <code>wsl --install</code> in an <strong>Administrator</strong> PowerShell, then reboot).
        Run the commands below <strong>in PowerShell</strong> (not Command Prompt) — <code>irm</code>/<code>iex</code> are
        PowerShell commands:</p>
      <Code>{`irm https://get.thefoxbyte.com/install.ps1 | iex
fox setup`}</Code>
      <p className="muted">Seeing <code>irm : not recognized</code>? You're in Command Prompt — open <strong>PowerShell</strong>{' '}
        and retry. If scripts are blocked, run <code>Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass</code> first.
        After install, open a <strong>new</strong> terminal so <code>fox</code> is on your PATH.</p>
      <p className="muted">The engine runs inside a dedicated <code>fox</code> WSL2 distro (the analog of
        the macOS VM); your other WSL distros and Docker Desktop are left untouched. Full steps &amp; troubleshooting:{' '}
        <a href="https://github.com/thefoxbyte/foxbyte/blob/main/docs/windows-setup.md" target="_blank" rel="noreferrer">Windows setup guide</a>.</p>
      <p>Your app connects at <code>localhost:6432</code>; the web console &amp; dashboard are served by{' '}
        <code>fox start</code> at <code>https://localhost:8080</code> (all platforms) — the same engine,
        no separate web server to run.</p>

      <p>Nothing is started with a key of its own: create your account at <code>https://localhost:8080</code>{' '}
        (the first account on an install becomes the admin of <code>main</code>), then make a key on the{' '}
        <a href="/keys">API keys</a> page — or with <code>fox apikey create &lt;email&gt; &lt;name&gt;</code> — and use it as
        the password everywhere below. <code>fox start</code> opens this console for you on a first run, with the
        one-time setup token already in the link; <code>FOX_NO_BROWSER=1</code> if you would rather it did not.</p>

      <p><code>main</code> starts with three small sample tables — <code>users</code>, <code>projects</code> and{' '}
        <code>events</code>, five rows each — so the SQL console and the Blackbox have something in them from the
        first minute. <code>fox demo seed &lt;branch&gt;</code> puts them on another branch,{' '}
        <code>fox demo drop</code> removes them, and <code>FOX_NO_DEMO=1</code> starts empty.</p>

      <p>If something is not working, ask the install itself rather than guessing — every failing line says which
        command fixes it:</p>
      <Code>{`fox check`}</Code>

      <Sec id="schema" n={2}>Create a branch &amp; your schema</Sec>
      <p>Work on <code>main</code>, or make an instant isolated branch. Either is a normal Postgres
        database — use plain SQL or your migration tool.</p>
      <Code>{`fox branch create dev          # copy-on-write branch of main; prints its connection string
fox branch list                # branches + their copy-on-write size
fox connect dev                # that connection string again, then a psql shell on the branch`}</Code>
      <Code>{`psql "postgres://dbadmin:<API_KEY>@localhost:6432/dev?sslmode=require"

CREATE TABLE notes (
  id          serial PRIMARY KEY,
  title       text NOT NULL,
  body        text,
  created_at  timestamptz DEFAULT now()
);`}</Code>
      <p className="muted">Prefer migrations? Point Prisma, Alembic, golang-migrate, Flyway, etc. at the
        same <code>postgres://dbadmin:&lt;API_KEY&gt;@localhost:6432/&lt;branch&gt;?sslmode=require</code> URL.</p>

      <Sec id="connect" n={3}>Connect from your application</Sec>
      <p>Put the connection string in an env var and use your language's standard Postgres library.</p>
      <Code>{`# .env
DATABASE_URL=postgres://dbadmin:<API_KEY>@localhost:6432/dev?sslmode=require`}</Code>
      <p className="muted"><strong>Why <code>postgres://</code>?</strong> Because FoxByte <em>is</em> PostgreSQL —
        the scheme tells your driver to speak the standard protocol, so every Postgres client and ORM connects with no changes.</p>
      <p className="muted"><strong>The password is your API key.</strong> The Gateway (<code>:6432</code>) requires a valid
        key — create one on the <a href="/keys">API keys</a> page (or <code>fox apikey create &lt;email&gt;</code>) and use it as the password.</p>

      <h3>Node.js — <code>pg</code></h3>
      <Code>{`import { Pool } from 'pg'
const pool = new Pool({ connectionString: process.env.DATABASE_URL })

const { rows } = await pool.query('SELECT now()')
console.log(rows[0])`}</Code>

      <h3>Python — <code>psycopg</code> (v3)</h3>
      <Code>{`import os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT now()")
        print(cur.fetchone())`}</Code>

      <h3>Go — <code>pgx</code></h3>
      <Code>{`conn, err := pgx.Connect(ctx, os.Getenv("DATABASE_URL"))
if err != nil { log.Fatal(err) }
defer conn.Close(ctx)`}</Code>
      <p className="muted">ORMs (Prisma, Drizzle, SQLAlchemy, Django, GORM, ActiveRecord) — set their
        database URL to the same value. To FoxByte they're ordinary Postgres clients.</p>

      <Sec id="crud" n={4}>Create · Read · Update · Delete</Sec>
      <h3>SQL</h3>
      <Code>{`INSERT INTO notes (title, body) VALUES ('First', 'hello') RETURNING id;   -- Create
SELECT * FROM notes ORDER BY id;                                         -- Read
UPDATE notes SET body = 'edited' WHERE id = 1;                           -- Update
DELETE FROM notes WHERE id = 1;                                          -- Delete`}</Code>
      <h3>Node.js (<code>pg</code>) — use parameterized queries</h3>
      <Code>{`// Create
const { rows } = await pool.query(
  'INSERT INTO notes(title, body) VALUES($1, $2) RETURNING *', ['First', 'hello'])
// Read
await pool.query('SELECT * FROM notes')
// Update
await pool.query('UPDATE notes SET body=$1 WHERE id=$2', ['edited', rows[0].id])
// Delete
await pool.query('DELETE FROM notes WHERE id=$1', [rows[0].id])`}</Code>
      <p className="muted">Always use <code>$1, $2…</code> placeholders — never concatenate user input into SQL.</p>

      <Sec id="branches" n={5}>The superpower: a branch per feature or test</Sec>
      <p>A branch is an instant, isolated, full copy of your database (copy-on-write — seconds, almost
        no disk). Point your app or CI at it, do anything, throw it away. <code>main</code> is never touched.</p>
      <Code>{`fox branch create feature-x                 # seconds, near-zero disk
# in your app / CI:
DATABASE_URL=postgres://dbadmin:<API_KEY>@localhost:6432/feature-x?sslmode=require
# …run migrations, tests, a demo, anything…
fox branch delete feature-x                 # throw it away; main is untouched`}</Code>
      <ul>
        <li><strong>Every pull request</strong> — a preview database with production-like data.</li>
        <li><strong>CI / integration tests</strong> — a fresh branch per run, deleted after.</li>
        <li><strong>Risky migrations</strong> — try on a branch first; if it breaks, delete and retry.</li>
      </ul>

      <Sec id="undo" n={6}>Undo a change you should not have made</Sec>
      <p>The Blackbox records every schema change with the transaction that made it, and <code>main</code> archives
        its write-ahead log — so the record is also a way back. Point at an entry and get a{' '}
        <strong>new branch holding <code>main</code> exactly as it was just before that change</strong>.{' '}
        <code>main</code> is left alone.</p>
      <Code>{`fox blackbox entries                       # the newest entries with their ids
fox blackbox branch-before 42              # a branch of main as it was just before entry 42
fox blackbox branch-before 42 --as before-the-drop`}</Code>
      <p>Or open the <a href="/blackbox">Blackbox</a> page, expand the change, and choose{' '}
        <em>Branch from before this change</em> — the same action, on the row where you spotted the problem.</p>
      <p className="muted">It restores a base backup and replays WAL, so it takes a few minutes and needs a base
        backup taken before the change. <code>main</code> is the only branch it works from: it is the only one that
        archives WAL. A change the guardrail refused never happened, so there is nothing to go back to.</p>

      <Sec id="bring-back" n={7}>Bring a branch's changes back</Sec>
      <p>A branch is only half a workflow if nothing can come back from it. Offer its schema changes for review,
        and whoever can manage the target applies them — <strong>schema only, no data is moved</strong>.</p>
      <Code>{`fox branch request dev --to main   # what dev has that main does not; nothing is applied yet
fox request show 3                 # the statements, in the order they ran on dev
fox request approve 3              # applied to main in one transaction`}</Code>
      <p>What is applied is the Blackbox's record of what actually ran on <code>dev</code>, so <code>main</code>{' '}
        ends up holding the same statements, each attributed to whoever wrote it and the approver named beside it.
        The <a href="/requests">Requests</a> page does the same in the console.</p>
      <p className="muted">Refused if both branches changed the same object since they split, if the target's
        policy gate would block a statement, or if there is nothing to promote. An agent can ask for a review and
        cannot approve its own request — approving needs the right to manage the target.</p>

      <Sec id="agents" n={8}>One database per AI agent</Sec>
      <p>Give each agent its own disposable database over HTTP (these endpoints need an API key —
        create one with <code>fox apikey create &lt;email&gt;</code>):</p>
      <Code>{`curl -H "Authorization: Bearer $FOX_KEY" -X POST   https://localhost:8088/agents/alice/branch
# -> { "dsn": "postgres://…:PORT/foxbyte" }  — the agent connects to that dsn
curl -H "Authorization: Bearer $FOX_KEY" -X DELETE https://localhost:8088/agents/alice/branch`}</Code>
      <p className="muted">The agent API serves TLS with a self-signed certificate, so add <code>-k</code> to curl
        (or trust the certificate). Agent frameworks can skip HTTP entirely and speak{' '}
        <a href="https://github.com/thefoxbyte/foxbyte/blob/main/docs/mcp.md" target="_blank" rel="noreferrer">MCP</a>{' '}
        instead: <code>fox mcp</code>, which takes an API key of its own (<code>FOX_API_KEY</code>) and acts as that account.</p>

      <Sec id="reference">Quick reference</Sec>
      <table>
        <thead><tr><th>Task</th><th>Command / value</th></tr></thead>
        <tbody>
          <tr><td>Start / stop everything</td><td><code>fox start</code> · <code>fox stop</code></td></tr>
          <tr><td>Is this install healthy?</td><td><code>fox check</code></td></tr>
          <tr><td>Reach a branch (string, then psql)</td><td><code>fox connect &lt;branch&gt;</code></td></tr>
          <tr><td>Sample tables</td><td><code>fox demo seed|drop &lt;branch&gt;</code></td></tr>
          <tr><td>Connection string</td><td><code>postgres://dbadmin:&lt;API_KEY&gt;@localhost:6432/&lt;branch&gt;?sslmode=require</code></td></tr>
          <tr><td>Create / list / delete a branch</td><td><code>fox branch create|list|delete &lt;name&gt;</code></td></tr>
          <tr><td>Time-travel (PITR)</td><td><code>fox backup create</code> · <code>fox restore --to latest</code></td></tr>
          <tr><td>Undo a schema change</td><td><code>fox blackbox branch-before &lt;id&gt;</code></td></tr>
          <tr><td>Bring a branch's changes back</td><td><code>fox branch request &lt;source&gt;</code> · <code>fox request approve &lt;id&gt;</code></td></tr>
          <tr><td>Web console &amp; dashboard</td><td><code>fox start</code> → <code>localhost:8080</code></td></tr>
          <tr><td>Forgotten password</td><td><code>fox user passwd &lt;email&gt;</code></td></tr>
        </tbody>
      </table>

      <Sec id="locked-out">Locked out</Sec>
      <p>
        A password cannot be recovered. Only a hash of it is stored, so nobody can read
        it back — not an admin, not us. What you can do is set a new one, from the
        machine FoxByte runs on:
      </p>
      <pre><code>fox user passwd you@example.com</code></pre>
      <p>
        That signs the account out everywhere and is recorded in the security log
        (<code>fox audit</code>). It needs no sign-in, only access to the machine, which
        is what owning an install means. If someone else administers your install, ask
        them to run it. On macOS and Windows it is the same command — the launcher
        passes it into the VM.
      </p>

      <p className="muted" style={{ marginTop: 18 }}>
        Want the printable version with diagrams? <a href="/foxbyte-developer-guide.pdf" target="_blank" rel="noreferrer">Download the PDF guide</a>.
      </p>
    </div>
  )
}
