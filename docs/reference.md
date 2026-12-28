# FoxByte reference

This is the long-form reference that used to be the whole README: the Blackbox
in detail, install edge cases, the command list, security defaults, and how a
release is signed. The short introduction is the [README](../README.md).

Paths in backticks (`cmd/fox`, `deploy/install.sh`) are from the repository root.

## Blackbox

The differentiator: **Blackbox**, the database's own flight recorder for schema
changes (formerly called the Schema Ledger — `fox ledger …`, the `/ledger` API
routes and the original MCP tool names all still work). Three Postgres event triggers, installed into `main` and
inherited by every branch, capture **every** schema change and attribute it:

- **who** — the actor (a human email, or `agent-alice`) and whether it was a
  human or an agent;
- **for whom** — where an application said so, the user it acted for:
  `asserted by shop` when the application vouched with a token signed by its
  key, or `claimed` when a client only said so;
- **what** — the command, the object, and the full statement;
- **context** — the tool (`application_name`, e.g. `cursor/opus`), the branch,
  and the session;
- **a guardrail** — destructive commands (`DROP TABLE`, `DROP SCHEMA`,
  `TRUNCATE`) are blocked by policy unless an admin overrides them, and blocked
  attempts are recorded too. A session's own temporary tables are its own to
  drop; a `DROP TABLE` with anything else in it is still blocked;
- **data changes by agents** — every `UPDATE` and `DELETE` an agent runs is
  recorded with its table and statement (people's are not, to keep ordinary
  writes fast), and every `TRUNCATE` from anyone;
- **limits on agents' changes** — an agent's `UPDATE` or `DELETE` is refused
  once it has changed more rows of a table than that table's limit (100 by
  default, whatever its `WHERE` says), and refused outright with no `WHERE` at
  all, and over time each agent may change at most 1,000 rows of a table per
  hour across all its statements. `fox guardrail limit` and `fox guardrail
  budget` change them, per table if needed; an admin can let one statement
  through. An agent's transactions on one table take turns with the budget,
  so holding several open at once does not multiply it.

**Who can read it.** Every client login can read who changed what, when, and
the hashes. The statement text can hold the values a change wrote, so a client
reads only the text of its own entries (`bb.ledger_statement(id)`, for a
per-user or per-agent login); the superuser and admins (`fox admin grant`)
read all of it, and `bb.ledger_verify()` checks the chain for anyone. The text
is part of the hash chain, so it cannot be erased later: an application that
writes personal data with bind parameters keeps the values out of it, and
[docs/data-subject-requests.md](data-subject-requests.md#the-blackbox-keeps-statement-text)
says what that means for an erasure request.

```bash
fox blackbox            # every schema change on this branch, most recent first
fox blackbox verify     # check the hash chain: an edited or deleted entry breaks it,
                        # and the newest entry against the record kept outside the database
fox blackbox head       # that record, per branch, and anything it found
```

**It cannot be quietly rewritten.** The table is append-only, and each row is
hash-chained to the one before it, so a deleted or edited entry breaks the chain
and `fox blackbox verify` catches it. The chain cannot see the newest entries
removed from the end, since what is left is still a whole chain, so the newest
entry is also **recorded outside the database**, in every edition: each branch's
newest entry id and hash, written beside the anchors (under `FOX_ANCHOR_DIR` when
set) by the control plane every minute and at every verify. An entry the record
names that is gone, or has another hash, makes `fox blackbox verify`, the
integrity report, the console's Verify and `fox check` fail, and is written once
to the security log (`blackbox.head`). It stands until an admin who has found
out why accepts the Blackbox as it is:
`fox blackbox head accept <branch> --reason "…"`, also recorded there.
FoxByte's own commands that move a Blackbox back move the record with them and
say so in the security log: a pipeline rollback, an HA failover and failback, a
PostgreSQL upgrade rolled back; a branch deleted, reset or remade takes its
record with it. The record is unsigned. It holds against the database's own
users, who cannot reach the file, but not against root on the machine, who can
rewrite it along with the database. A database superuser could rewrite rows
*and* recompute every hash after them; that is what **anchors** are for. Every
few minutes the engine writes a checkpoint of the chain to a file outside the
database, signed with a key the database cannot read, and
`fox blackbox integrity` (or the standalone `fox-verify --pubkey`) checks the
rows against them. **Writing** those anchors for a branch's Blackbox is an
Enterprise feature; **checking** them is not, in any edition — an independent
verifier you have to buy is not much of an independent verifier, and an install
that anchored before upgrading keeps every anchor it has and can still prove it.
The security log's own anchors are free as well: that is the accountability
trail, and safety stays free. Keep anchors off the machine and give the
public key (`fox blackbox anchor-key`) to whoever audits; someone with root on
the machine itself holds the key too, so for them anchors held elsewhere are
the proof. `fox blackbox anchor-target set s3://bucket …` copies every anchor to
a bucket of its own, ideally one the database administrators do not control,
locked in Object Lock's COMPLIANCE mode for a year so nobody can remove or
rewrite it; `fox check` warns while there is none. And
because the gateway logs each client in as a **per-user Postgres role**, the
recorded actor is the login the session authenticated as, and no `SET` in the
session changes it: a person's own role, an agent key's agent role
(`agent:<email>`), an agent branch's role (`agent-<id>`), and for MCP the key's
account's agent role. A database superuser is outside that, as for any record a
database keeps about itself: they can attribute anything to anyone, which is
what anchors held where they cannot reach are for. There is a **Blackbox** page
in the web console too.

**Who a change was for.** An application that serves many people through one
account can say, per transaction, which of its users a change is for. Register
it once (`fox app register shop --account shop-svc@example.com --key shop.pub`),
sign a short-lived token per user with its private key, and pass it with the
change (`SELECT bb.act_for($1)`, or `withActor` in the clients). The record then
shows `alice, asserted by shop`. That means the application vouched for alice,
with a key only it holds and from its own login, not that alice was present:
the application, or whoever holds both its key and its credentials, can assert
anyone, which is why a key can be revoked and reported compromised from a given
moment. A value a client sets by hand is never taken for an assertion.

**And what the event triggers miss.** The record is written by event triggers,
and a database superuser can stop them (`SET event_triggers = off`, `SET
session_replication_role = replica`, `ALTER EVENT TRIGGER … DISABLE`); roles,
role memberships, databases and settings never reach them at all. So every five
minutes the engine compares the catalogue with what it saw last time, and writes
what no entry accounts for into the Blackbox: `UNRECORDED` for a change made
with the triggers stopped, `OBSERVED` for a role, a membership or a setting, and
risk `kill-switch` for one that switches the record off. Who made such a change
is unknown, but it is on the record. `fox blackbox scan` runs it now, and
[docs/blackbox-coverage.md](blackbox-coverage.md) lists exactly what the
Blackbox records and what it does not.

**Undo a change you should not have made.** Because every entry carries the
transaction that made it, and `main` archives its write-ahead log, the record is
not only evidence — it is a way back. Point at an entry and get a **new branch
holding `main` exactly as it was just before that change**, with `main` left
alone:

```bash
fox blackbox entries            # the newest entries with their ids
fox blackbox branch-before 42   # a branch of main as it was just before entry 42
fox blackbox branch-before 42 --as before-the-drop   # …under a name you choose
```

It restores a base backup and replays WAL, so it takes a few minutes and needs a
base backup taken before the change. Inspect the new branch, copy what you need
back, and throw it away — or point your application at it. The same action is on
every row of the **Blackbox** page in the console, and at
`POST /api/branches/main/ledger/{id}/branch`. `main` is the only branch this
works from: it is the only one that archives WAL.

**Bring a branch's changes back.** Branching was half a workflow until this: you
could copy the database, change it, and prove what changed — and then there was
no way to apply it to `main`. A **change request** offers a branch's recorded
statements for review, and someone who can manage the target applies them:

```bash
fox branch request dev --to main   # what dev has that main does not; nothing is applied
fox request show 3                 # the statements, in the order they ran on dev
fox request approve 3              # applied to main in one transaction
```

What is applied is the Blackbox's own record of what ran on `dev`, so `main` ends
up holding the same statements, each attributed to whoever wrote it, with the
approver beside it. It is refused if both branches changed the same object since
they split, if `main`'s policy gate would block a statement, or if there is
nothing to promote. **Schema only, unless you ask.** The Blackbox records an
agent's data changes too, and on its branch those are usually test rows, so a
request leaves out every INSERT, UPDATE, DELETE, MERGE, TRUNCATE and COPY and
lists what it left out; a statement that would change rows inside a schema
change's text is refused. `fox branch request dev --include-data` (API and MCP:
`include_data`) carries them, and the request says so in capitals to whoever
approves it.

A request is applied once. The apply writes the request's id into the target's
own `bb.applied_requests` in the same transaction as the changes, and an id
already there is refused; the transaction also checks again that the target has
not changed the same objects since the fork. If the changes committed but
recording the outcome failed, the next request from that branch reads the
target's record and marks the request applied rather than offering its
statements again. Asking twice for exactly the same changes while a request is
open returns the open one. Approving, rejecting and applying are each written to
the security log before they happen and again with the outcome; if the first
write fails, nothing is decided.

An agent can ask (MCP `request_changes`) and cannot approve its own: approving
needs the right to manage the target. There is a **Requests** page in the
console.

An approval is a second person's check. The account that made a request may
not approve it while another account could: the target's owner, off main, or
any other admin. It is refused (403), with the refusal in the security log, and
the asker may still reject their own request. Where nobody else manages the
target, as on an install with one admin, the asker may approve it; the request
is then marked **self-approved** (`self_approved` in the API, in `fox request
list` and `show`, and on the Requests page), and the decision's entry in the
security log says so. `fox request approve` at the server is the host
operator's own path and is not counted as an account.

Beside it, a **security log** records what happens at the doors — sign-ins and
failed ones, sign-ups, API keys made and revoked, password changes, deleted
accounts, admin grants and every refused request — chained and anchored the
same way: `fox audit`, `fox audit verify`, and `GET /api/audit` for admins.

It keeps everything until you say otherwise. **Set `FOX_SECURITY_LOG_RETENTION`
(for example `400d`) to the period your own policy requires**; there is no
default, because how long sign-in records are kept is your decision to make.
Older events are removed after they are anchored, and the log records where it
now starts, so `fox audit verify` still checks everything that is left. When an
account is deleted — by an admin, by `fox user delete`, or by its holder from
`DELETE /api/account` — its email and the addresses it signed in from are
replaced in the log by a keyed pseudonym, without breaking the chain. Account
holders can download their own data from `GET /api/account/export`. For access
and erasure requests about people in your databases, see
[docs/data-subject-requests.md](data-subject-requests.md).

---

## Install

One command installs the `fox` CLI; a second brings everything up. On macOS and
Windows the Linux engine (ZFS/btrfs + Docker + Postgres) runs transparently
inside a managed VM, so day-to-day you only ever type `fox …`.

Every install pulls the **latest** engine build and (re)installs it, so re-running
setup always updates you to the newest version rather than reusing an old one.

### macOS

```bash
curl -fsSL https://get.thefoxbyte.com/install.sh | sh
```

That one command does the lot. It installs `fox`, installs
[Lima](https://lima-vm.io) for the local Linux VM if it isn't there (with
Homebrew when you have it, otherwise Lima's own release, checked against
checksums the installer carries), and runs `fox setup`, which creates a dedicated
Lima VM, installs Docker + ZFS in it, and brings the stack up. The first setup
downloads Ubuntu (a few minutes); after that it's fast.

`fox setup` runs only from a terminal, and only when there is no FoxByte VM
yet: re-running the installer to update leaves a running VM as it is (run
`fox setup` to bring the engine inside it up to date), and a Lima VM of your own
named `default` is never used without you choosing it. `FOX_SETUP=1` runs setup
anyway (unattended provisioning, or an existing VM), `FOX_LIMA=skip` leaves Lima
to you, and `FOX_NO_SETUP=1` stops after installing. Lima is installed on macOS
13 or later.

### Linux

The engine runs directly (no VM). ZFS and Docker must be installed first:
`fox start` checks for them and stops with a message if either is missing, but
does not install them, since on a server that is the owner's choice. On Debian
or Ubuntu:

```bash
sudo apt-get install -y zfsutils-linux docker.io
curl -fsSL https://get.thefoxbyte.com/install.sh | sh
sudo fox start
```

The first start creates the storage pool (a 30G file at
`/var/lib/dbpool-zpool.img`, or a disk of your own with
`FOX_ZPOOL_DEVICE=/dev/…`, which it erases), pulls the Postgres image and brings
the stack up. A disk of its own is the better choice on a server: a pool in a
file shares the system disk, and a full system disk stops the pool.

To keep everything in a ZFS pool you already have instead, set
`FOX_ZFS_DATASET` to a dataset inside it, such as `tank/foxbyte`. The first
start creates that dataset, mounted at `/dbpool`, and never creates or destroys a
pool. This is how FoxByte runs in a container given one delegated dataset: `fox
check` reads the pool's health when the container can see the pool, and `fox
uninstall` destroys only that dataset. The dataset is FoxByte's alone. If it
already exists, it has to be mounted at `/dbpool`. Set it in the environment of
every `fox` command, as with the other settings here.

The services listen on `127.0.0.1` only. To reach them from other machines, set
`FOX_LISTEN=0.0.0.0` — TLS is then required, so give it a real certificate with
`FOX_TLS_CERT`/`FOX_TLS_KEY` — and put a firewall in front (see
[Security defaults](#security-defaults)).

### Windows

Run **in PowerShell** (not Command Prompt — `irm`/`iex` are PowerShell commands).
Needs Windows 10 21H2+/11 with virtualization enabled; everything else is handled
for you. The engine runs in a dedicated **WSL2** distro that stores branches on
**btrfs**, so it works on any WSL kernel — nothing kernel-specific to build.

```powershell
irm https://get.thefoxbyte.com/install.ps1 | iex
```

That installs WSL if absent (no Linux distribution of your own needed —
FoxByte brings its own dedicated distro), downloads FoxByte, puts it on your
PATH, and runs `fox setup`. If Windows needs a reboot to finish enabling WSL, it
says so and resumes automatically afterwards. Your other WSL distros and Docker
Desktop are untouched. Full prerequisites and troubleshooting:
**[docs/windows-setup.md](windows-setup.md)**.

### From source (contributors)

```bash
make build       # host binary -> ./bin/fox
make vm-build    # build the Linux engine into the Lima VM (macOS)
```

Set `FOX_NO_REFRESH=1` when running `fox setup` from a source build, so it
keeps your locally-built engine instead of downloading a release.

### Verifying a release

Every release's `SHA256SUMS` is signed with the FoxByte release key
(`SHA256SUMS.sig`, Ed25519). `install.sh` checks the signature against the key
it carries wherever `openssl` can do Ed25519 (OpenSSL 3). `fox update` checks it
on every update, `fox setup` on the engine it downloads, and neither installs a
release that fails. The Windows distro image, built by its own workflow, has
its own signed `SHA256SUMS.distro`.

Releases can also carry a second signature, `SHA256SUMS.p256.sig` (ECDSA P-256
over SHA-256), because macOS's LibreSSL and Windows PowerShell cannot check
Ed25519. `install.sh` tries Ed25519 first and then P-256; `install.ps1` checks
P-256. Until the P-256 key is made (below), those machines install on checksums
alone and say so (`FOX_REQUIRE_SIGNATURE=1` refuses instead on macOS). Once it
is made, they refuse a release they cannot check, unless `FOX_ALLOW_UNSIGNED=1`.

The signed `SHA256SUMS` also names the release it belongs to, in a first line
that older verifiers read as the checksum of a file nobody asks for:

```
0000000000000000000000000000000000000000000000000000000000000000  VERSION=v2.3.0
```

fox and both installers refuse a release whose line names a different tag (an
old release republished under a newer tag), and, from v2.3.0 on, a release with
no line at all. Older releases never had it and still install when you name
them (`FOX_VERSION=v2.2.1`). `fox update` never moves to an older version;
going back is a reinstall with the installer and `FOX_VERSION`.

To check a download by hand, `sha256sum -c --ignore-missing SHA256SUMS` passes
over the version line, and the signatures check with
`openssl pkeyutl -verify -rawin` (Ed25519) or `openssl dgst -sha256 -verify`
(P-256). Each file also has a GitHub build attestation and the release an SBOM
(`foxbyte-sbom.spdx.json`):

```bash
gh attestation verify fox-darwin-arm64 --repo thefoxbyte/foxbyte
gh attestation verify oci://ghcr.io/thefoxbyte/postgres-walg:18 --repo thefoxbyte/foxbyte
```

The one-line installers come from the latest release (`install.sh` and
`install.ps1` are release assets, listed in the signed `SHA256SUMS`), not from
`main`: `get.thefoxbyte.com` redirects to them. See `deploy/get/README.md`.

### Release signing (maintainers)

The Ed25519 key's private half is the `FOX_RELEASE_SIGNING_KEY` secret (and a
password manager); `make release-key` made it once, and replacing it would stop
released builds from updating. The Actions are pinned by commit and the images
by digest; Dependabot proposes Action and module updates, and
`scripts/check-image-digests.sh` reports image pins that have fallen behind
their tags.

**Turning on the P-256 signature.** Nothing in the repository holds that key
yet: `internal/update/signing.go`, `deploy/install.sh` and `deploy/install.ps1`
carry an empty one, and releases go out without `SHA256SUMS.p256.sig` until it
is made. To make it, once:

```sh
go run ./cmd/releasesign generate-p256 --write
gh secret set FOX_RELEASE_SIGNING_KEY_P256 --env release < release-signing-p256.key
# put release-signing-p256.key in the password manager, then delete it
git add internal/update/signing.go deploy/install.sh deploy/install.ps1   # the public key
```

Set the secret before the commit is released: from then on the release
workflow fails rather than publish a release without the P-256 signature,
because installers carrying the key would refuse it. Releases cut before that
have no P-256 signature, so installing one of them on a Mac with LibreSSL or on
Windows needs `FOX_ALLOW_UNSIGNED=1` once the key is in the installer.

**GitHub settings, by hand.** The workflows do what code can do: the signing
jobs (`release` in release.yml, `distro` in wsl-distro.yml) run only for a `v*`
tag, in an environment named `release`, and a manual run must be started from
the tag ("Use workflow from" → Tags). Only release.yml makes the GitHub
release, after its nightly gate passes; wsl-distro.yml waits for it and
publishes nothing for a tag the gate refused, so rerun it from the tag once
the release exists. The rest is repository settings:

1. **Environment.** Settings → Environments → New environment `release`. Add
   required reviewers (a maintainer other than the one tagging, where there is
   one), and under Deployment branches and tags choose "Selected branches and
   tags" with the tag rule `v*`.
2. **Secrets into the environment.** Add `FOX_RELEASE_SIGNING_KEY` (and
   `FOX_RELEASE_SIGNING_KEY_P256`) as environment secrets of `release`, then
   delete the repository secrets of the same name, so no other job or branch
   can read them.
3. **Tags.** Settings → Rules → Rulesets → New tag ruleset targeting `v*`:
   restrict creation, updates and deletion to maintainers, and block force
   pushes. A tag that can be moved can be re-pointed at other code after the
   review.
4. **main.** A branch ruleset (or branch protection) on `main`: pull requests
   with a review, required status checks, no force pushes or deletion. The
   installers' pinned keys and the workflows live there.
5. **Workflow token.** Settings → Actions → General → Workflow permissions:
   "Read repository contents". Jobs that publish ask for `contents: write`
   themselves; any other workflow then cannot upload release assets, which
   matters now that the install host serves the installers from them.
6. **Vercel.** The install host's project deploys `deploy/get` from `main`.
   Before that change reaches it, upload the installers to the current latest
   release (`gh release upload <tag> deploy/install.sh deploy/install.ps1`), or
   the one-liner 404s until the next release.

---

### What the installer actually brings up

The one-liner is the usage line in [`deploy/install.sh`](../deploy/install.sh),
served from the host described in
[`deploy/get/README.md`](../deploy/get/README.md). There is **no Compose
file**. The engine image is
[`docker/postgres/Dockerfile`](../docker/postgres/Dockerfile)
(`ARG PG_MAJOR=18`) and is published as `ghcr.io/thefoxbyte/postgres-walg:18`
(`internal/branch/images.go`). `fox setup` and `fox start` are what pull it and
bring the stack up.

The first run opens **https://localhost:8080** with a one-time setup token in
the link. `fox setup-token` prints it again. The first account is the admin.
Nothing is hardcoded, and no API key is minted for you.

### Containers and AppArmor

On a host with AppArmor (the macOS VM, Ubuntu), FoxByte's containers run under
its own AppArmor profile, `fox-default`, rather than Docker's `docker-default`.
The profile is Docker's own, as Docker now generates it upstream, so a
container is confined exactly as before. It adds one pair of rules: a
container's processes may signal and trace each other when the kernel labels
them `fox-default//&unconfined`.

Ubuntu's kernels from 7.0.0-42 on label container processes that way, because
`kernel.apparmor_restrict_unprivileged_unconfined` turns Docker's switch into a
profile into a stack. Under Docker 29.1's `docker-default`, nothing in a
container can then signal anything else. The postgres image's entrypoint hangs
in `gosu` at 99% CPU with an empty log, Postgres cannot wake or stop its own
workers, and `fox setup` fails with `psql: … Connection refused`.

- `fox setup` and `fox start` write the profile to `/etc/apparmor.d/fox-default`,
  so it loads at boot before Docker restarts anything, and load it with
  `apparmor_parser`.
- A container an earlier fox made under `docker-default` is made again from its
  own data by `fox start`, and by a branch's next wake.
- `fox check` has a **container profile** line. It shows the profile in use, or
  why there is none, and warns about containers still under Docker's profile.
- Where there is no AppArmor (WSL, a host without it), nothing changes.
  `FOX_APPARMOR=off` turns the profile off; containers then get Docker's.

---

## Quickstart

After `fox setup` (macOS/Windows) or `fox start` (Linux), **the console opens by
itself** at <https://localhost:8080>, with the one-time **setup token** already
in the link — choose an email and a password and you are in. (`fox setup-token`
prints the token if you need it; `fox user create <email>` works too, and
`FOX_NO_BROWSER=1` leaves the browser alone.) The first account on an install can
override the destructive-change guardrail, which is why it needs the token.

`main` already has three small sample tables — `users`, `projects` and `events`,
with five rows each — so there is something to query, alter and branch straight
away. `FOX_NO_DEMO=1` starts empty; `fox demo drop` removes them later.

Then make an API key on the API keys page (or `fox apikey create <email> <name>`;
it is shown once) and use it as the password in the connection string below:

```bash
fox check                        # is this install healthy? each failure says what to run
fox status                       # servers, primary readiness, branches
fox branch create qa             # copy-on-write branch of main; prints its connection string
fox connect qa                   # that string again, then a psql shell on the branch
fox psql qa                      # straight to a psql shell on a branch (default 'main')
fox sql --branch qa "SELECT 1"   # run SQL and print the result
fox sql --format csv "SELECT …" > out.csv   # or tsv, markdown, json, insert --table <t>
fox sql --format xlsx "SELECT …" > out.xlsx # an Excel workbook
fox export "SELECT …" > all.csv             # every row, streamed (csv, tsv, json, xlsx); read only
fox history                                 # the SQL you ran (never results), kept 90 days
fox history --search orders                 # find one; then: fox history run <id>, show <id>, save <name> --from <id>
fox schema                                  # what a branch holds; fox schema orders [--ddl] for one, with its CREATE script
fox track orders                            # keep created_at, updated_at and last_modified_by on every row
fox pii scan                                # where personal data is (Aadhaar, PAN, mobile, card…); never the values (Enterprise)
fox pii source docs.embedding --from docs.body  # what a vector, chunk or summary was built from: masked and erased with it
```

Connect any Postgres client through the gateway — the **database name is the
branch**, and the **password is your API key**:

```bash
psql "postgresql://dbadmin:<API_KEY>@localhost:6432/qa?sslmode=require"
```

```sql
CREATE TABLE notes (id serial PRIMARY KEY, body text, created_at timestamptz DEFAULT now());
INSERT INTO notes(body) VALUES ('hello');
```

```bash
fox blackbox qa                  # see that CREATE TABLE, attributed to you
fox branch delete qa             # throw it away; main is untouched
```

Mint more keys with `fox apikey create <email>` (or on the web *API keys* page).

---

## The web console

`fox start` serves the console at **https://localhost:8080** (a self-signed cert,
so your browser shows a one-time "not private" warning to accept; point
`FOX_TLS_CERT`/`_KEY` at a real pair to avoid it). It has:

- a **dashboard** (live status + branch create/suspend/resume/delete),
- a **SQL console** (run queries against any branch, expand rows as JSON),
- a **Blackbox** viewer (filter by actor, table, risk, kind),
- **import** and **pipelines** pages, and **API keys**.

> The web app is embedded in the engine binary and served same-origin — there is
> no separate dev server to run.

---

## Usage

```bash
fox start        # bring EVERYTHING up in the background: stack + gateway + APIs
fox status       # servers, main readiness, backups, HA, branches
fox logs gateway # tail a background server's log
fox stop         # stop servers and containers (data preserved)
```

**After a reboot.** On Linux with systemd (a server, the macOS VM, the Windows
WSL distro), `fox start` installs and turns on one systemd unit,
`dbpool-stack.service`, which runs `fox start` at boot as the account that ran
it, with the `FOX_` settings it ran with (kept in `~/.fox/boot.env`, mode 0600).
So the stack comes back on its own after the machine restarts. `fox stop` turns
it off, so a stack you stopped stays stopped across a reboot; the next
`fox start` turns it on again, and `fox uninstall` removes it. `fox check` says
which. `FOX_BOOT_SERVICE=off` skips it for one start. Without systemd, run
`fox start` after each reboot.

**Branching**

```bash
fox branch create qa            # instant copy-on-write branch of main
fox branch list                 # branches and their containers
fox branch reset qa             # re-clone from parent, discarding changes
fox branch diff main qa         # schema changes distinguishing two branches (from Blackbox)
fox branch suspend qa           # stop a branch (data preserved); wakes on connect
fox branch resume qa
fox branch delete qa
fox branch owner qa you@example.com  # hand a CLI-made branch to an account (shows the owner without an email)
```

**Blackbox** (`fox ledger …` works too)

```bash
fox blackbox [branch] [--limit N] # captured DDL — attributed and policy-checked
fox blackbox verify [branch]    # verify the tamper-evident hash chain, and the newest entry
                                # against the record kept outside the database
fox blackbox head [branch] [--json]               # that record, and what it found
fox blackbox head accept <branch> --reason "…"    # accept the Blackbox as it is, once looked into
fox blackbox revert --to <ts>   # point-in-time restore of main on :5433 (like fox restore)
```

**Durability / time travel**

> **Send the backups off the machine before you rely on them.** By default the
> write-ahead-log archive and every base backup go to the object store beside
> `main`, on the same disk — so one disk or host failure takes the database and
> every backup of it at the same moment, and there is nothing left to restore
> from. `fox check` says so until a remote target is set. One command fixes it,
> and a bucket with Object Lock means nothing written there can be deleted
> before its retention ends.

```bash
fox backup create               # base backup -> object storage
fox backup list
fox backup target               # where backups go (the local store, or a bucket)
fox backup target set s3://my-bucket/fox --endpoint https://s3.eu-west-1.amazonaws.com \
    --access-key AKIA… --region eu-west-1   # asks for the secret key; encrypted client-side
fox backup key export           # the backup encryption key: keep it off this machine and the bucket
fox backup prune --keep 7       # delete all but the newest 7 full backups
fox restore --to latest         # PITR into a disposable container on port 5433
fox restore --to '2026-08-24 15:07:00+00'
fox backup export               # portable copy of every branch, on this machine
fox backup restore <file> --as <new-branch>
```

**The object store's images come from FoxByte's own registry.** MinIO's images
left Docker Hub, and then quay.io stopped serving them without credentials, so
they are mirrored to `ghcr.io/thefoxbyte` and pinned there. If you run your own
copy, point the engine at it with `FOX_MINIO_IMAGE` and `FOX_MC_IMAGE`.

**Backups are taken for you.** `fox start` takes a first base backup on an
install that has none, so point-in-time restore works from the first minutes;
the control plane takes another whenever the newest is older than
`FOX_BACKUP_INTERVAL` (24h) and keeps the newest `FOX_BACKUP_RETAIN` (7), with
the WAL they need. `fox status` shows how old the newest one is, and warns.

**Keep them off this machine.** By default the WAL archive and base backups are
in the object store beside main — on the same disk, so a disk failure takes
both. `fox backup target set` sends them to any S3-compatible bucket instead
(the secret key is asked for, or read from `FOX_BACKUP_S3_SECRET_KEY`, and kept
in a 0600 file). Create the bucket with **Object Lock** and a default retention,
and nothing written there — backups, WAL, and the copies of the Blackbox's and
security log's anchors that go there too — can be changed or deleted before it
expires, not even by whoever controls this machine. Tested against MinIO with
Object Lock; AWS S3 and other providers are expected to work the same way.
Moving the target restarts main and takes a first backup there; backups left on
the old target stay there, and are restorable after moving back.

**Backups in a bucket are encrypted before they leave.** A remote target set
on an empty prefix is encrypted client-side by wal-g (libsodium) with a key
FoxByte makes once and keeps at `~/.fox/backup-encryption.key` (0600) — never
in the bucket, so whoever can read the bucket cannot read the database. Every
wal-g run gets the key the same way the bucket's keys arrive, in a 0600 env
file and never on a command line: WAL archiving, base backups, point-in-time
restores, `fox backup verify` and the HA standby.

- **Export the key now, and keep it off this machine and out of the bucket.**
  `fox backup key export` prints it; a password manager or a sealed record is
  the place for it. Lose it and the backups are lost — nobody can decrypt them,
  including FoxByte. On a replacement machine, `fox backup key import` (it reads
  the key from stdin) before setting the same target again.
- **One archive is all encrypted or all plain.** wal-g, given a key, decrypts
  everything it reads, and an object written without a key does not open. So
  encryption is decided when the target is set, never switched on in place: a
  target set before this release stays unencrypted and keeps restoring, and
  `fox check` warns about it until it is moved to a new prefix. Setting a
  target whose prefix already holds backups asks you to say how they were
  written: `--no-encrypt` for plain ones, `--encrypt` for ones encrypted with
  this install's key. Backups on an old target stay readable only with the
  setting they were written with.
- **HTTPS only, off this machine.** A plain `http://` endpoint is refused
  unless it is this machine (loopback, or the engine's own object store);
  `--allow-insecure-http` accepts one anyway, with a warning, and `fox check`
  and `fox start` keep warning while it is in force. The bucket's secret key
  would cross the network readable.
- The local object store beside main is not encrypted: the key would sit on the
  same disk as the backups, and the host's disk encryption is the control there.

**Branches are disposable.** Only `main` archives WAL; a branch is a
copy-on-write clone for experiments and agents. If a branch holds work that
matters, `fox backup export --branch <name>` keeps a copy.

A base backup belongs to one PostgreSQL major; an export (`pg_dump`, roles and
the Blackbox, verified against its own checksums) restores into the same or any
newer one.

**High availability**

A standby streams from `main`, authenticating as `db_replica` — a role that can
copy the database and read none of it — admitted by a single `pg_hba` rule
naming it and this install's own network. `fox check` carries a **replication**
line saying so.

```bash
fox ha enable                   # hot standby streaming from main
fox ha status
fox ha failover [--force]       # promote the standby; 'main' reroutes to it
fox ha disable
fox ha failback                 # after a failover: back to main's own container, keeping every write
fox ha sync on | off            # zero data loss: a commit waits for the standby
fox ha drill --yes              # kill the primary for real, and report what it cost
fox node expose --address A --peer B --yes   # let a standby on another machine copy this one
fox node join <token>           # on the other machine: become its standby
fox node unexpose | leave | status | token
fox ha witness --primary H:5432 --token T              # on a third host: the second opinion
fox ha watch --witness https://W:7070/ha/primary --token T --accept-unfenced   # on the standby: automatic failover
```

`fox node expose` is the only thing that puts Postgres on a network, and it is
off until you ask. It publishes on the one IP address you name, over TLS with a
certificate that standby verifies, admitting only `db_replica` — which can copy
the database and read none of it — and only from the one peer address. While
published, main's `pg_hba.conf` admits nothing else from outside its own docker
network: every other role and address is rejected, and `fox node unexpose` puts
the previous rules back. The join token it prints carries that CA and that
role's password, and deliberately not the install secret. `fox check` reports
the exposure on every run. After upgrading from a release before this rule
change, run `fox node expose` again on a published install.

`fox ha witness` and `fox ha watch` need the same token (`--token` or
`FOX_HA_WITNESS_TOKEN`, at least 16 characters): every witness answer is signed
with it and served over HTTPS, and an answer that does not verify never leads to
a promotion. A setup from an older release without a token stops with an error
saying how to set one; its `--witness` URL also changes from `http://` to
`https://`.

On the second machine, `fox node join <token>` copies that primary over TLS and
runs the copy as a standby, verifying the primary's certificate. Everything else
then works as it does on one machine: `fox ha status` shows how far behind it is,
`fox ha failover` promotes it, and `fox ha drill` measures what a failover costs.
That machine's own `main` sits idle while it follows another primary.

`fox ha failover` fences before it promotes. On one machine it stops the old
primary, waits until docker reports it stopped, and only then promotes the
standby and routes `main` to it. When docker cannot confirm the stop, it refuses
and names the container to stop by hand. `--force` promotes anyway, at the risk
it states: sessions still connected to the old primary can commit writes the new
primary never sees, and those are lost. `fox up` never starts the old main
beside a promoted standby, and stops it if something else did. A failover or
failback interrupted by a crash is settled at the next `fox up`, by asking which
server is out of recovery, before anything starts as primary.

`fox ha failover` on a machine that follows a remote primary refuses while that
primary still answers — promoting would make a second primary and the two copies
would diverge, and this command cannot stop a database on another machine. Stop
it first, or pass `--force` if something else already has. The check cannot tell
a dead primary from one it merely cannot reach, so a network partition still
needs a failover manager to arbitrate. A promotion past it is recorded as not
fenced, and `fox ha status` says so until a failback. `fox ha watch` will only
promote with `--accept-unfenced` (or watch with `--dry-run`), because a primary
on another machine can never be confirmed stopped from this one.

Replication is asynchronous by default: commits never wait, and losing the
machine costs up to a minute of writes (`archive_timeout=60`). `fox ha sync on`
trades the first for the second — the primary holds a commit until the standby
has it on disk, so nothing is lost, and every write is slower by the round trip
to the standby. There is one standby, so **if it stops, writes stop**;
`fox ha sync off` releases them and works while they are waiting. `fox check`
carries a **durability** line saying which of the two is in effect.

`fox ha drill` is how you find out what a failover actually costs here rather
than taking anyone's word for it: it kills the primary with writes in flight,
recovers through the same path `fox ha failover` uses, and writes a dated report
to `~/.fox/drills/` with the writes lost and the time to service — alongside the
configuration that produced them, and what the drill did not test.

**Sessions and maintenance**

```bash
fox sessions                       # who is connected to a branch, and what each is running
fox sessions --branch qa --json
fox sessions cancel <pid>          # cancel that session's query, leaving the session
fox sessions end <pid> --yes       # end the session itself
fox maintain                       # each table's rows, dead rows, last vacuum and analyse
fox maintain vacuum-analyze orders # or vacuum, or analyze — on one table
```

**Hardening**

```bash
fox hardening                          # how a branch's PostgreSQL and this install stand
fox hardening --level strict --failed  # only what fails, at the stricter level
fox hardening fix <check> --yes        # make one fix, after a preview (Enterprise)
fox hardening profile baseline         # every fix a profile covers (Enterprise)
```

Each check reports **pass**, **fail**, **manual** or **n/a**, with the evidence
it read and the fix. The report is in Standard; making the fixes is Enterprise,
and each one previews what it will change before it changes it.

**Impact: what a change would reach**

```bash
fox impact "ALTER TABLE orders DROP COLUMN total"   # dependents, other branches, policy, a score
fox impact --object orders --column total --json    # the same for an object, without a statement
```

Enterprise. Dependents means views, foreign keys and indexes. It answers before
a change runs; `fox branch request` (under **Blackbox**, above) is the same
question after one has run on a branch.

**The vault** (Enterprise)

```bash
fox vault setup                    # FoxByte's software token, or --hsm-dir/--hsm-lib/--token/--pin-file
fox vault status                   # the HSM, the kinds, the records, the access log's head
fox vault kinds                    # what it will hold: aadhaar first, then text
fox vault tokenise --kind aadhaar <value>…    # values in, reference keys out
fox vault find --kind aadhaar <value>         # the key for a value you already hold
fox vault detokenise --kind aadhaar --purpose "grievance 4821" <key>…
fox vault grant you@example.com --kind aadhaar --detokenise --per-hour 100 --expires 30d
fox vault revoke <id>              # and: fox vault grants [--all], fox vault log
fox vault migrate --branch rehearse --dry-run   # what would move: the exposure report's columns
fox vault migrate --branch rehearse             # numbers into the vault, keys where they stood
fox vault migrate --branch main --yes           # main, once a branch of main moved the same columns
fox vault orphans [delete --yes]   # keys made on branches since deleted; and: fox vault migrations
fox vault rotate --kind aadhaar [--key data|index] --yes   # a new key, records moved, the old one destroyed
fox vault delete --kind aadhaar --purpose "account closed" <key>… --yes
echo "<new value>" | fox vault update --kind aadhaar --purpose "corrected" <key>   # the key stays
fox vault evidence --kind aadhaar  # UIDAI's rules, one by one: checked, built in, or declared
fox vault evidence --kind aadhaar --json --entries > evidence.json   # for the auditor
fox vault declare --kind aadhaar   # what you declare (the HSM's certificate, hosting…); then:
fox vault declare --kind aadhaar hsm-certificate "Thales Luna 7, CMVP #4321"
fox vault backup [status]          # backed up off the machine? the newest base backup, WAL copied, what is wrong
fox vault backup now | list        # a base backup now; the base backups in the bucket
fox vault backup verify [--last]   # restore into a throwaway copy, read a probe back with the keys
fox vault backup target set s3://bucket/prefix --endpoint … --access-key …   # a target of its own (else main's)
fox vault token export --out vault-token.fvt   # the software token, sealed under a passphrase (stdin)
fox vault token import vault-token.fvt [--replace]   # and: fox vault token status
fox vault standby enable           # a standby on this machine, streaming (fox ha enable makes it too)
fox vault standby status | disable
fox vault standby token            # on the primary: for a standby on a second machine, fed from the bucket
fox vault standby join <token>     # on that machine; then fox vault token import (or its HSM)
fox vault failover --yes           # the standby promoted in the database's place (fox ha failover does it too)
```

Values are encrypted inside an HSM and never leave it in the clear; a reference
key stands in their place in your tables. Every call is in the access log with
its purpose, and the log never holds a value. Reading values back needs a grant,
which carries a limit an hour and may expire. `fox check` has a vault group.
Moving numbers already in your tables is done on a branch first: each number is
replaced where it stands (a whole value, or inside text or JSON), columns that
only hold numbers get legacy keys (12 digits starting with 1, never a valid
Aadhaar), and main is then moved with the same keys. Query history, the audit
log, the Blackbox and backups taken before are not changed.
Rotating a kind's data key or index key, and deleting or updating values, is for
admins and the operator, and the vault keeps answering during a rotation. A
deleted or replaced value stays in the vault database's backups until the next
data-key rotation destroys the key it was encrypted under. The evidence judges
UIDAI's rules from what it checks on the machine, what FoxByte builds in, and
what you declare; a declaration is shown as yours, never as checked, and it
runs no scan: each branch is read from its latest Aadhaar exposure report.
Finding one person's data for an access or erasure request is
[`fox subject find`](data-subject-requests.md).

The vault database is backed up as main is, to main's target under
`vault/<its system identifier>/` (a vault set up again gets a folder of its own),
without its network ever reaching the bucket: wal-g writes to a staging volume
inside, and an uploader outside (`fox-vault-uploader`, a container that stays
up and holds no keys) copies it every minute. Up to about two minutes
of vault writes can be lost with the machine. A backup is ciphertext: a restore
needs the keys, so `fox vault backup verify` (on `FOX_RESTORE_CHECK_INTERVAL`,
weekly by default, and on demand) restores the bucket's copy and reads a probe
back through a vault service holding them. With FoxByte's software token, keep
the exported token file and its passphrase off the machine and out of the
bucket: lose both and the backups cannot be read. A standby on a second machine
needs the bucket (a target elsewhere, not the local object store) and lags by
about three minutes. An install upgraded with a vault restarts its vault
database once, on its next start, to take the archive settings.

**The DPDP inventory** (setting it is Enterprise)

```bash
fox dpdp inventory                 # each table with confirmed personal data: basis, purpose, whose, how long
fox dpdp inventory --gaps          # only the tables with a confirmed column no entry covers
fox dpdp inventory --csv > register.csv   # one confirmed column a row, for the DPO's register
fox dpdp set public.customers --basis consent --purpose "Delivering orders" \
  --principals customer --keep 3y --from last-contact --reason purpose
fox dpdp set public.customers.aadhaar_no --basis 7d --purpose "KYC" --principals customer \
  --keep 8y --from account-closed --reason law --citation "Prevention of Money-laundering Act, 2002, s.12"
fox dpdp unset public.customers.aadhaar_no   # the table's entry covers it again
fox dpdp history public.customers            # every change: who, when, what
fox dpdp set public.signups … --on-erasure delete        # what an erasure does to its rows (clear is the default)
fox dpdp set public.signups --basis consent … --consent-column consent_id --notice v3:2026-04-01[:https://…]   # a table resting on consent (A3)
fox dpdp set public.customers.phone … --clear-to '0000000000'   # a NOT NULL column's placeholder
fox dpdp erase new [--note "…"] [--event account_closed=YYYY-MM-DD]   # one person on main; the values on stdin
fox dpdp erase apply <id> [--yes]      # the values again; applied only if the plan is unchanged
fox dpdp erase apply <id> --branch <b>  # a branch the apply skipped (its plan changed, or had a problem)
fox dpdp erase status <id> [--branch b]  # every branch, and the branches made before the erasure to remake or delete
fox dpdp erase plan|rewrite|withdraw|show <id>; fox dpdp erase list
fox dpdp retention on --notify https://…  # retention acted on (11.3): notices posted there, signed; prints the key once
fox dpdp retention column <schema.table> <date column>; fox dpdp retention arm <schema.table> --reason "…" [--yes]
fox dpdp retention [status] | run | notices [<schema.table>] [--open] | disarm <schema.table> | off
fox dpdp evidence [--json]               # Rule 6's safeguards, clause by clause (11.4)
fox dpdp declare [ITEM "what is true" | ITEM --withdraw]; fox dpdp declarations
FOX_BRANCH_MAX_AGE=90d fox check          # branches older than it are flagged (off by default), never acted on
fox privacy laws dpdp,gdpr --reason "…"   # the laws this install follows (point 16; the DPDP Act until chosen)
fox dpdp set public.patients --gdpr-basis 6b --special health --gdpr-condition 9h \
  --recipient "Our hosting provider" --transfer "India:scc" --purpose "Care" --principals customer --keep 8y --from contract-end --reason law --citation "…"
fox privacy controller --name "Acme EU GmbH" --dpo dpo@acme.example --measures "…" --reason "…"
fox privacy record [--json | --csv]       # the GDPR's record of processing activities (Article 30)
fox privacy access --value email:asha@example.in [--csv] > asha.json   # a person's rows: access and portability
fox privacy restrict --value email:asha@example.in --ground 18a [--note "…"]   # GDPR Art. 18, main and every branch
fox privacy restriction [list] | show <id> | lift <id> --reason "…"
fox privacy restriction export <id> --ground claims --reason "…" [--branch b] [--csv]   # an Art. 18(2) use, recorded
fox privacy rectify --value email:asha@example.in --set 'public.customers.phone=+91 98765 43210'   # Art. 16; DPDP s.12
fox dpdp erase new --ground 17b         # under the GDPR, an erasure names its Article 17(1) ground
fox privacy breach open --title "…" --aware 2026-12-01T09:30:00Z --place public.customers   # the breach register
fox privacy breach [list] | show <id> | update <id> --authority-told now | close <id> --reason "…"
fox privacy breach reads <id>             # who read its tables (the audit log)
fox privacy breach draft <id> [--for dpdp-board]   # the notices each law asks for, drafted from the entry; nothing is sent
fox privacy breach notify https://…       # warnings at 24 hours left and at the deadline, signed
fox privacy request file --kind grievance --identifier mobile:+91… [--law gdpr] [--ref "…"] [--verified code]   # the rights-request register (A2)
fox privacy request [list] [--open] | show <id> | kinds | verify <id> --method code | close <id> --outcome done --note "…"
fox privacy request extend <id> --months 2 --reason "…"   # the GDPR's month only (Art. 12(3)); the DPDP Act has no extension
fox privacy request period 60             # the DPDP Act's period for new requests, at most 90 (Rule 14(3))
fox privacy request notify https://…      # warnings seven days before a deadline and when it passes, signed
fox privacy request intake create <name> --account <admin>   # an rqk_ key: files requests at /api/intake/rights, nothing else
fox dpdp erase new --request <id>          # also privacy access, restrict, rectify: refused unless the request is verified and the same person's
fox privacy consent withdraw --value email:… [--consent <id>]… [--verified signed-in]   # a consent withdrawn (A3): its rows restricted, an erasure made
fox privacy consent withdraw --request <id> --value email:… [--consent <id>]   # one filed before, verified since
fox privacy consent show --value email:…  # the consent IDs and notice versions the person's rows rest on
fox dpdp sdf --notified YYYY-MM-DD [--reference "…"] [--dpo "…"] [--auditor "…"]   # a Significant Data Fiduciary (A4): cycles, warned 30 days before
fox dpdp sdf off --reason "…"
fox dpdp dpia [--cycle <n>] [--json]       # the DPIA's database part, prefilled for the DPO
fox dpdp audit-pack [--cycle <n>] > pack.json   # the cycle's evidence, signed with the anchor key
fox dpdp audit-pack verify pack.json | given <hash> --to "Firm" | list   # also fox-verify --pack pack.json --pubkey anchor.pub
fox dpdp transfers [country <place> <ISO>|none --reason "…" | restricted <ISO>…|none --reference "…"]   # where data goes
fox dpdp india-only <schema.table> --reason "…" [--off]   # Rule 13(4): realtime refuses it unless realtime is in IN
fox privacy security                      # the GDPR's Article 32 view of the safeguards evidence
```

The inventory is built from the places `fox pii` review confirmed. Each table
gets one entry: its basis under the DPDP Act, 2023 (`consent`, s.6, or a
legitimate use of s.7, `7a` to `7i`), its purpose as the notice to people states
it, whose data it is (`customer`, `employee`, `applicant`, `vendor`, `child`,
`disability`, `other`) and how long it is kept: a period (`3y`, `18m`, `90d`, or
`0`) after an event (`collection`, `last-contact`, `account-closed`,
`contract-end`, `purpose-served`), for a reason (`law` or `contract`, which
`--citation` names, or `purpose`). A column can have its own entry, which
replaces the table's for that column. A confirmed column with neither is a gap:
`fox check` and the console's dashboard warn about main's gaps, and nothing is
blocked. A child's date of birth in a table whose entry does not list children
is a notice (s.9(1)). An entry whose place no longer holds confirmed personal
data is listed as stale, not deleted. The entries live in the branch, so a branch
made from main carries main's; every change is kept, and set and remove are in
the security log with the place and the basis, never the purpose or the note.
Reading and exporting are free in every edition. The words are FoxByte's reading
of the Act and the Rules, not legal advice; [dpdp-inventory.md](dpdp-inventory.md)
gives the source of each.

**The GDPR (Enterprise, its `gdpr` feature).** An install follows the DPDP Act
until an admin chooses otherwise: `fox privacy laws gdpr` (the EU's),
`uk-gdpr`, or several, such as `dpdp,gdpr`. Each entry then asks the fields of
every law chosen: for the GDPR, its Article 6 basis (`6a`–`6f`), the special
categories held and their Article 9(2) condition, the recipients and the
transfers outside the EEA or the UK with their safeguard. `fox privacy record`
is the Article 30 record of processing, built from the inventory, with its gaps.
`fox privacy access` finds a person's rows as an erasure finds them and hands
them over as JSON or CSV, for their rights of access and portability (and the
DPDP Act's s.11); nothing is kept but each value's last four characters and the
counts in the security log. The console's **Privacy** page does all three.
FoxByte helps with the GDPR; it does not make anyone compliant.
[gdpr-record.md](gdpr-record.md) gives each word's article.

**Restriction and correction.** `fox privacy restrict` finds a person's rows as
an erasure does, on main and every branch, and hides them from every SQL
session, table owners included, by a forced row-level policy; only FoxByte reads
them, for a use Article 18(2) allows (`fox privacy restriction export`, with its
ground, recorded), until `lift`. `fox privacy rectify` sets a column of their rows
on main and every branch. Neither keeps a value.

**Breaches.** `fox privacy breach open` records a breach from when you became
aware of it, with the clocks of every law the install follows: the GDPR's 72 hours
to the supervisory authority (Art. 33) and telling the people (Art. 34); the DPDP
Rules' intimation to the Board without delay, its report within 72 hours and each
person told (Rule 7). The console shows an open breach on every page, `fox check`
fails a deadline passed, and a webhook is warned at 24 hours left and at the
deadline. `fox privacy breach draft` (or **Notice drafts** on the Breaches page)
drafts each notice those laws ask for, to the Board, the authority and the people,
from the entry, with what it does not hold marked `[to fill: …]`; FoxByte sends
none of them ([the breach register](gdpr-record.md#breaches-and-security-of-processing-165)). Under the GDPR an erasure request names its Article 17(1) ground, and
retention's year (Rule 8(3)) applies only where the DPDP Act is followed.

**Accounts & keys**

```bash
fox apikey create <email> [name]   # mint an API key (shown once)
fox apikey create <email> [name] --agent   # a key to give an AI agent
fox apikey list <email>
fox apikey revoke <email> <id>
fox user create <email>            # create an account (prompts for a password)
fox user passwd <email>            # forgotten password: set a new one
fox user list | delete <email>     # accounts: list, delete
fox user mfa status [<email>]      # second factors: an authenticator app, passkeys, recovery codes left
fox user mfa reset <email> --reason "…"   # lost a second factor: take them all off (on the machine)
fox mfa policy [none|admins|grants|everyone] --reason "…"   # who must have one (admins by default)
fox user create <email> --sso      # an account with no password, for sign-in through the company's provider
fox sso oidc set <name> --issuer <url> --client-id <id> --domains <a.com,b.com> [--label "…"] [--no-trust-mfa] [--keep-secret] --reason "…"
                                   # Enterprise: the client secret on standard input
fox sso oidc show [<name>] [--json]   # the providers, and the redirect address to register with each
fox sso oidc off <name> --reason "…"
fox sso groups [list] | add <provider|ldap> <group> admin|vault-use:<kind>|vault-detokenise:<kind> --reason "…" | remove <id> --reason "…"
fox sso enforce [list] | <domain> --provider <name> --reason "…" | off <domain> --reason "…"
fox sso ldap set --url <ldaps://…> --bind-dn <dn> --base <dn> --domains <a.com,…> [--start-tls] [--user-filter "(mail={email})"] [--disabled-filter "…"] [--group-base <dn>] [--keep-password] --reason "…"
fox sso ldap show [--json] | off --reason "…"   # the directory's password on standard input
fox sso check [--json]             # ask the directory about every account now
```

**A second factor.** In every edition, a console sign-in can ask for a second
factor after the password (or after GitHub or Google): a code from an
authenticator app (TOTP, any app), or a passkey or security key, with ten
recovery codes for when neither is at hand. Each account sets its own up on the
console's **Security** page: an authenticator app by scanning the QR code shown
there (drawn in the browser, so the secret goes to no other site) or by typing
its key. By default **admins must**: an admin with none is
asked to set one up at its next sign-in, and reaches nothing else until it
has. The policy can require it of nobody, admins, admins and accounts that may
read values back from the vault (`grants`), or everyone.

A fresh code (a **step-up**) is asked again, within a signed-in session, before
reading values back from the vault, giving or removing vault grants, rotating
the masking or vault keys, unmasking an account, making or removing an admin,
resetting someone's second factor and changing the policy; a code stands five
minutes. API and agent keys are credentials of their own: they are not asked
for a second factor, so guard them as you guard a password.

**Lost the second factor?** A recovery code signs in once in its place. Without
one, an admin resets it from the Security page, or, on the machine, `fox user
mfa reset you@example.com --reason "…"`, which takes every factor off and signs
the account out everywhere; the operator on the machine is never asked for a
second factor, so nobody is locked out. The authenticator secrets are kept
encrypted, with a key in the state directory (`mfa.key`); an HA peer needs the
same file to check their codes (passkeys and recovery codes work there without
it).

**Single sign-on (Enterprise).** Staff can sign in through the company's own
identity provider, by OpenID Connect: Okta, Microsoft Entra ID, Keycloak,
ADFS, Google Workspace, or any other, self-hosted ones included. An admin adds
it with its issuer, client id and secret, and the email domains it signs in
(`fox sso oidc set`, or the console's **Single sign-on** page), and registers
the redirect address it prints with the provider. The sign-in page then offers
"Sign in with …". The code flow uses PKCE and a nonce; the ID token's signature,
issuer, audience and expiry are checked. The secret is kept encrypted with the
authenticator secrets' key (`mfa.key`). Plain http is allowed only to an issuer
on this machine; `FOX_SSO_CA_FILE` adds a company certificate authority (PEM).

Only an account an admin made signs in through a provider: nobody gets an
account by signing in. Make one with `fox user create <email> --sso` (no
password) or as usual. Its email must be in the provider's domains, and the
first time the provider must say the email is verified (`email_verified`, or
Entra's `xms_edov`); the account is then joined to the provider, which the
security log records. Passwords keep working as the fallback. If the
provider's token says a second factor was used (its `amr`), FoxByte does not
ask for its own at sign-in, unless the provider is set with `--no-trust-mfa`;
a step-up is always FoxByte's own second factor. Removing a provider leaves
its accounts; they sign in another way.

**Groups (Enterprise).** A group can give admin, or a vault grant on a kind
(`fox sso groups add`, or the Single sign-on page): a group in the provider's
ID token (its `groups` claim; in Keycloak, a group membership mapper; in
Entra, Okta and ADFS, a groups claim on the app), or in the directory. Each
sign-in, and each sweep, gives what the person's groups map to and takes back
what a group gave and no longer does. A grant made by hand is never taken
back. Group names match without regard to case; a directory group by its name
or its DN.

**Enforcing a domain (Enterprise).** `fox sso enforce corp.example --provider
corp` makes every account in that domain sign in only through the provider,
admins included: passwords, GitHub, Google and sign-up are refused for it. If
the provider is down, the way back in is on the machine: `fox sso enforce off
corp.example --reason "…"` (it needs no licence).

**The company directory (Enterprise).** `fox sso ldap set` points FoxByte at
LDAP or Active Directory with a read-only service account (ldaps://, or
ldap:// with `--start-tls`; plain ldap:// only on this machine). It is never a
way to sign in: FoxByte takes no one's directory password. The control plane
asks it about every account in its domains every hour (`FOX_SSO_SWEEP`;
`fox sso check` now), and at every sign-in: someone it says is disabled
(`--disabled-filter`; for Active Directory,
`(userAccountControl:1.2.840.113556.1.4.803:=2)`) or no longer has loses
their sessions, API keys and group grants, and cannot sign in until the
directory has them again. An account the directory has never had (a local
one in the same domain) is left alone. If the directory cannot be read, a
sign-in it speaks for is refused; `fox sso ldap off` on the machine is the
way back in.

**Without a directory**, an account that signs in through a provider has its
API keys stop working once it has not signed in there for 30 days
(`FOX_SSO_KEY_DAYS`; 0 turns this off). Signing in through the provider again
makes them work again.

**Giving a key to an AI agent?** Mint an agent key (`--agent`, or "for an AI agent"
on the console's Keys page). It opens your branches through the Gateway, but as an
agent: its changes are recorded as an agent's and the agent guardrails apply to it.
It never holds your admin grant, and the console and the control-plane API refuse it.

**Forgotten a password?** It cannot be recovered — only a hash of it is stored, so
nobody can read it back, not even an admin. Set a new one from the machine FoxByte
runs on:

```bash
fox user passwd you@example.com
```

That signs the account out everywhere and is recorded in the security log
(`fox audit`). It needs no sign-in, only access to the machine — which is what
owning an install means. On macOS and Windows run it exactly the same way; the
launcher passes it into the VM for you.

---

## Connect your app

FoxByte **is** PostgreSQL, so every driver and ORM connects unchanged — set one
env var to the gateway address (database = branch, password = API key):

```bash
DATABASE_URL="postgresql://dbadmin:<API_KEY>@localhost:6432/main?sslmode=require"
```

Point Prisma, Drizzle, SQLAlchemy, Django, GORM, ActiveRecord, etc. at that URL.

For the REST API there is an **OpenAPI spec** (served at
`https://localhost:8080/api/openapi.yaml`) and thin, dependency-free SDKs under
[`clients/`](../clients/):

```python
from foxbyte import FoxByte
db = FoxByte(api_key="key_…", verify_tls=False)   # local self-signed cert
db.create_branch("qa")
print(db.query("qa", "select 1"))
print(db.verify_blackbox("qa"))
```

Generate a client for any other language from the spec (see [`clients/README.md`](../clients/README.md)).

---

## A database per AI agent

Give each agent its own instant, disposable database — over HTTP:

```bash
fox serve --addr :8088          # the Agent Branch API
curl -k -H "Authorization: Bearer $FOX_KEY" -X POST https://localhost:8088/agents/alice/branch
# -> { "dsn": "postgresql://agent-alice:key_…@localhost:6432/agent-alice?sslmode=require", … }
curl -k -H "Authorization: Bearer $FOX_KEY" -X DELETE https://localhost:8088/agents/alice/branch
```

The agent connects with that DSN — through the gateway, so it works from your
machine as well as inside the VM. Its password is an API key **scoped to that
one branch**: it opens no other branch, and the control plane and this API both
refuse it. Deleting the branch revokes the key.

…or over the **Model Context Protocol**, so an agent framework drives it through
one standard interface:

```bash
FOX_API_KEY=key_… fox mcp   # MCP server on stdio (needs an account or agent key; a realtime key is refused)
```

Client setup and the full tool reference: [docs/mcp.md](mcp.md).

MCP tools: `create_branch`, `run_sql`, `changes` (what did I change, from
Blackbox), `verify_blackbox`, `list_branches`, `delete_branch`. DDL an agent runs is
attributed to that agent automatically.

---

## Import & migration

Every import lands in a **fresh branch**, so migration is safe and reversible.

```bash
fox import --from postgres://user:pw@host/db  --as prod-copy
fox import --from mysql://user:pw@host/db     --as legacy
fox import --from mongodb://host/db           --as events     # collections -> JSONB
fox import --from ./dump.sql                  --as fromfile    # .sql/.csv/.json/.ndjson

fox import --from postgres://… --continuous --as live          # logical replication
fox import-cutover live                                         # finish the cutover
```

**The cutover** (`fox import-cutover`, or the console's Import page) refuses while
a table is still in its initial copy, then waits (up to `FOX_CUTOVER_WAIT`,
default 2m) for every change the source had written when it began, and refuses
if they have not arrived: stop the writes to the source first. It then stops the
replication and moves each sequence (serial and identity columns) past both the
source's value and the highest key copied, since logical replication copies rows
and not sequences. `--force` (API `?force=1`) cuts over without waiting, for a
source that is gone. Run on a branch cut over by an earlier version, it repairs
the sequences.

**ETL pipelines** (Enterprise) build on the same sources: a spec of models and
tests, landed on a branch. A table marked incremental is read from a watermark
and merged by key, each run snapshotted first; one marked cdc is read from a
replication slot on a Postgres source, deletes included. [ETL pipelines](pipelines.md).

```bash
fox pipeline run shop.json --as shop-etl [--rebuild] [--compare-keys]
fox pipeline runs shop-etl [--json]           # each run's inserted/updated/deleted/unchanged
fox pipeline rollback shop-etl --to 4 --yes   # the branch as it was before run 4
fox pipeline cdc setup shop.json --as shop-etl [--yes]   # publication + slot on the source, SQL shown first
fox pipeline cdc status|sweep [--json]        # each slot's WAL and last read; sweep drops those past their limits
fox pipeline cdc teardown shop-etl --yes [--forget]
```

---

## PostgreSQL versions

A fresh install runs **PostgreSQL 18** (stock, plus `wal-g`). An install created
on an older major keeps running that major: FoxByte reads the version from your
data directory and runs the matching image, so `fox update` never moves your data
between majors behind your back. That is a migration, and it stays your call.

| | |
|---|---|
| Fresh install | PostgreSQL 18 |
| Still supported for existing installs | PostgreSQL 16 |
| Moving an install to a newer major | `fox pg upgrade` — shows every change first, takes an export, keeps the old databases until you say so ([how](postgres-versions.md#moving-an-install-to-a-newer-major)) |

A base backup (`fox backup create`) belongs to one major and cannot be restored
into another; an export (`fox backup export`) can. [docs/postgres-versions.md](postgres-versions.md)
has the details, and the checklist for moving FoxByte itself to the next major.

## Security defaults

A fresh install exposes nothing it does not have to:

- **Loopback only.** The control plane (`:8080`), Gateway (`:6432`) and Agent API
  (`:8088`) listen on `127.0.0.1`; the backup store's ports and a point-in-time
  restore's `:5433` are published on `127.0.0.1` too. On macOS and Windows the
  VM forwards them to your machine's loopback. `FOX_LISTEN=0.0.0.0` exposes the
  three services.
- **TLS, and no silent fallback.** All three serve TLS (self-signed unless you
  give a certificate). A service that cannot load its certificate refuses to
  start rather than serve plain HTTP, unless it listens on loopback, and the
  Gateway refuses a client on another machine that has not switched to TLS
  (`sslmode=require`).
- **The first account needs the setup token**, and sign-up is closed after it:
  an admin adds people with `fox user create`, or `FOX_SIGNUP=open` lets them
  register. Signing in with GitHub or Google needs a verified email, and makes
  no account while sign-up is closed. An open sign-up's email is unproven, so
  the first GitHub or Google sign-in with that verified email takes the account
  over: its password, sessions and API keys are removed, and the security log
  records it (`account.claimed`).
- **Brakes on guessing and flooding.** Ten failed sign-ins for one address or
  one email in 15 minutes hold further attempts; request bodies are capped; the
  Gateway serves at most `FOX_GATEWAY_MAX_CONNS` connections (96 by default,
  one under Postgres's non-superuser limit) and gives a
  client 30 seconds to authenticate. Within that, at most
  `FOX_GATEWAY_MAX_PREAUTH_CONNS` may still be authenticating (half the cap,
  48 by default), one address may hold `FOX_GATEWAY_MAX_CONNS_PER_IP` (two
  thirds of the cap, 64; IPv6 counted per /64; connections from this machine
  are exempt) and one API key `FOX_GATEWAY_MAX_CONNS_PER_KEY` (64). Every
  refusal is `53300 too_many_connections`. Many clients behind one NAT or load
  balancer share an address, so raise the per-address cap for that. Sessions
  are never closed for being idle unless you set `FOX_GATEWAY_IDLE_TIMEOUT`
  (`30m`, or seconds): pooled connections sit silent for hours, and TCP
  keepalive already frees a slot whose client has vanished.
- **Every request has a deadline.** An ordinary API request has
  `FOX_HTTP_TIMEOUT` (5m) to send its body and receive its answer, a file
  import's upload `FOX_UPLOAD_TIMEOUT` (2h), an export `FOX_EXPORT_TIMEOUT`
  (1h); a progress or change stream may run on, but a reader that stops
  reading is dropped after a minute. At most `FOX_MAX_IMPORTS` imports and
  `FOX_MAX_EXPORTS` exports (4 each) run at once; past that the answer is 429.
- **Queries stop on the server.** A console query runs for at most
  `FOX_CONSOLE_STATEMENT_TIMEOUT` (60s), on connections pooled per branch and
  per login (`FOX_CONSOLE_POOL_SIZE`, 4; `0` turns pooling off) and reset
  before reuse. MCP `run_sql` returns at most 1,000 rows a statement and
  256 KiB in all, says when it left rows out, and stops a statement after
  `FOX_MCP_STATEMENT_TIMEOUT` (60s). Apps connecting through the Gateway get
  no statement timeout: long queries and migrations are legitimate work.
- **Branches belong to whoever made them.** Every account may read `main`; a
  branch made through the console, the API, the Agent API or MCP is its
  maker's to use, change and delete; an admin (the first account, or anyone
  given `fox admin grant`) may do anything. Other people's branches are not
  listed, and answer "not found" — through the Gateway too. A branch made with
  the CLI is an admin's.
- **`main` is read-only unless you are granted write.** On a new install only
  admins and accounts an admin grants write (`fox access write grant <email>`)
  may change `main`; everyone else reads it, and changes it through a branch
  and a change request. Postgres enforces it: such an account's role on `main`
  is not in `db_client` but in `db_main_reader`, which may read what
  `db_client` reads and nothing more, and its agent keys follow it. The
  console and MCP say why a change was refused. `fox access list` shows who
  may change `main`; `fox access main-write all` lets every account again.
  **Upgrading:** an install that already had accounts keeps every account able
  to change `main` (mode `all`) until an admin runs `fox access main-write
  granted`, which first lists the accounts that will lose write and ends their
  open sessions on `main`. `fox check` warns while an install is in mode `all`.
  On Postgres before 15, switching also takes `CREATE` on schema `public` from
  `PUBLIC` on `main`, and switching back does not return it.
- **A limit on branches per account.** Each branch is a whole Postgres, so an
  account may own at most `FOX_MAX_BRANCHES_PER_ACCOUNT` branches (20 by
  default; `0` for no limit), and may start at most
  `FOX_BRANCH_CREATES_PER_MINUTE` creates, imports and point-in-time branches a
  minute (10 by default; `0` for no limit; over it the API answers 429). Admins
  and the CLI are exempt.
- **Branches are unmasked by default, and say so.** A branch is a copy of its
  source, and an agent's branch a byte-for-byte copy of main, so whoever uses
  one reads the personal data it holds as real values unless masking applies.
  Masking is opt-in and stays so; what FoxByte adds is a warning wherever a
  branch is handed on: in the answer to creating one (`fox branch create`, the
  console, the Agent API's `warnings` field, MCP's `create_branch`), once per
  session in an MCP tool result when an agent first reaches such a branch, as
  an "unmasked personal data" badge in the console's branch list, and in
  `fox check`, which names the branches agents or non-admin accounts read real
  personal data on, and the ones with agents on them that were never scanned.
  The warnings read only what `fox pii` review confirmed and the masking rules
  (never table data), and a branch no scan has looked at is said to be "never
  scanned", not clean. To mask: scan and review (`fox pii scan --branch main`,
  then confirm findings), set a rule on each column
  (`fox mask rule customers.aadhaar --branch main`), and mask the accounts that
  should read masks (`fox mask account you@example.com`); a masked account's
  agents are then given masked branches. Scanning and masking are Enterprise;
  Standard shows the warnings, from scans made earlier, and says masking needs
  Enterprise. A warning never stops a branch being made.
- **A branch's keys go with it.** Deleting a branch, by any route, revokes the
  keys scoped to it, and making a branch under a name revokes any key still
  scoped to that name; each revocation is in the security log.
- **One change to a branch at a time.** A wake, suspend, create, delete, reset
  or restore holds a lock on the branch, so they cannot overlap across
  processes; one that waits longer than `FOX_BRANCH_LOCK_TIMEOUT` (2m by
  default) gives up with an error saying the branch is busy.
- **A password per database role.** Each account, each agent and the client
  role log in to Postgres with their own password, derived from the install
  secret; the secret itself is the superuser's alone and never appears on a
  command line.
- **Imports reach public databases.** Importing from this machine, a private
  network or a container is for admins; cloud metadata addresses are refused.
- **No superuser switches in release builds.** `FOX_AGENT_SUPERUSER` and
  `FOX_MCP_SUPERUSER`, like `FOX_GATEWAY_NOAUTH`, only work in a build made with
  `-tags insecure`.

- **Backups can leave the machine.** `fox backup target set` sends the WAL
  archive, base backups and anchor copies to an S3 bucket (see
  [Durability](#usage)); the keys never appear on a command line. A new
  remote archive is encrypted client-side with a key kept on this machine
  (`fox backup key export` for disaster recovery), and an `http://` endpoint
  on another machine is refused without `--allow-insecure-http`.
- **Secrets on disk are plain files, readable only by their owner.** The
  install's passwords and keys (`~/.fox/secrets.json`, the backup target, the
  backup encryption key, the env files handed to docker) are 0600 files, not
  encrypted at rest. Encrypt the host's disk: that is the control for them, and
  for the databases and the local backup store beside them.

## What FoxByte is not

- **One machine, for now.** Compute and storage are separated *logically*
  (stateless containers over persistent storage, scale-to-zero) but still run on
  one host; there is no multi-host deployment. Networked storage disaggregation
  is on the roadmap.
- **HA is a single-VM demonstration**, not a production multi-host deployment.
- **Not a vector database** — it is PostgreSQL (use `pgvector` on it if you like).
- **One instance, shared** — accounts own their branches and share `main`; there
  are no separate projects or per-project quotas yet.
- **Not the first to branch Postgres.** The copy-on-write-clone-as-a-database
  idea is [postgres.ai / Database Lab](https://postgres.ai)'s, and Neon,
  Supabase and PlanetScale all offer branching of some kind. What is ours is
  what happens *after* the branch exists: the Blackbox, the attribution, and the
  policy gate.

---

## Development

```bash
make build        # host binary -> ./bin/fox
make vm-build     # Linux engine binary into the Lima VM (macOS)
make vet test     # go vet + unit tests (also run in CI on Linux and Windows)
make integration  # full end-to-end test, in a throwaway test VM
make integration-sdks  # the published Python and TypeScript clients, against a live engine
make integration-ui    # the web console in a real browser (Playwright; first run downloads Chromium)
```

All of them run **nightly in CI** as well (Actions → nightly), one runner per
suite, and one can be run there on demand.

The integration suites (`make integration`, `integration-v2`, `integration-update`,
`integration-pg-upgrade`, `integration-sdks`, `integration-ui`)
are destructive — they wipe Blackbox history, restore `main` to an earlier point and
fail HA over — so they run in a VM of their own (`fox-test`, created on first use by
`make test-vm`), never in the VM that holds your install, and refuse to start
anywhere else. `make test-vm-stop` frees its memory; `make test-vm-delete` removes it.

The web app lives in `web/` (Vite + React + TypeScript) and is embedded into the
engine binary via the `embedui` build tag, then served same-origin by `fox start`.

Releases are automated: pushing a `v*` tag builds every binary + the install
assets and publishes the multi-arch Postgres image to GHCR.

---

## Editions

FoxByte ships as two binaries built from this one tree. `fox` is the Standard
edition and is what the installer gives you by default. `fox-enterprise` is the
same engine with the code under [`enterprise/`](../enterprise/) compiled in, and its
features need a licence — without one it behaves exactly like Standard.

| | Standard | Enterprise |
|---|---|---|
| Branching, gateway, backups, PITR, time travel | yes | yes |
| Blackbox: the hash-chained record of every schema change | yes | yes |
| The Blackbox's newest entry recorded outside the database, checked every minute (`fox blackbox head`) | yes | yes |
| Agent guardrails: TRUNCATE blocked; agents' DELETE/UPDATE limited by rows changed, and refused without a WHERE | yes | yes |
| Realtime row-level change feed | — | yes |
| Writing signed Blackbox anchors (checkpoints, on a schedule) | — | yes |
| Checking anchors: `fox blackbox integrity`, `fox-verify`, `anchor-key` | yes | yes |
| The security log's own anchors (`fox audit verify`) | yes | yes |
| Writing Blackbox policy rules; impact analysis; asking for and applying a change request | — | yes |
| Reading rules, checking a statement against them, the evaluations log, listing and rejecting requests | yes | yes |
| Blackbox export (the compliance bundle) | — | yes |
| ETL pipelines (`fox import` is free: migrating in is onboarding, not ETL) | — | yes |
| Scanning for personal data (`fox pii scan`) and the Aadhaar exposure report (`fox pii aadhaar run`); reading what earlier scans found | — / yes | yes |
| The access review report (`fox access review`) | — | yes |
| The DPDP inventory (`fox dpdp set`, `unset`); reading and exporting it (`fox dpdp inventory`, `history`) | — / yes | yes |
| Erasure requests (`fox dpdp erase new`, `plan`, `apply`, `rewrite`, `withdraw`); reading them (`list`, `show`) | — / yes | yes |
| Masking personal data (`fox mask`): rules, masked accounts, key domains, `unmask`, masked branches | — | yes |
| The vault for sensitive values (`fox vault`), Aadhaar first, kept in an HSM | — | yes |
| Making the hardening fixes (`fox hardening fix`, `profile`); reading the hardening report | — / yes | yes |

**Masks already made keep working in every edition.** A licence that lapses
stops new masking rules being written; it never reveals a value that was masked
while the licence was live.

**Which columns the change feed carries.** `fox realtime enable <table>` streams
every column unless you name them: `--columns id,status,total` sends only those,
plus the primary key, which always streams because updates and deletes are
located by it. On PostgreSQL 15 and later (every major FoxByte runs) the list goes
into the publication, so the other columns never leave Postgres; the decoder drops
them again in any case, and is the only filter on an older major or under
`REPLICA IDENTITY FULL`. A table with a primary key sends only the key as the old
row of an update or delete; `--old-values` asks for the whole previous row
(REPLICA IDENTITY FULL, which costs WAL on every update). A table with columns
that `fox pii` review confirmed, or that have a masking rule, is refused until
those columns are left out or you pass `--allow-pii`, which is recorded in the
security log: masking does not apply to a change feed. Tables enabled before this
keep streaming every column; `fox realtime status`, `tables` and `doctor` warn
about any that send confirmed personal data. The console API takes the same
choice as `columns`, `old_values` and `allow_pii` on `POST
/api/branches/{name}/realtime/enable`.

```sh
curl -fsSL https://get.thefoxbyte.com/install.sh \
  | FOX_EDITION=enterprise sh
```

The command is `fox` either way. On macOS and Windows the engine runs in a managed
Linux VM, and the installer puts the matching edition on both sides.

Already running Standard? An admin can choose **Upgrade → Install Enterprise** in
the console, or switch from a terminal, at the version you have:

```sh
fox upgrade --edition enterprise     # sudo on Linux; --edition standard switches back
```

It shows the Enterprise licence and asks you to accept it before downloading
anything, checks the signed release the way `fox update` does, and replaces `fox`
on both sides of the VM. Databases, accounts, keys and settings are not touched.
The command is part of the free edition, but all it knows about Enterprise is the
file to fetch: the paid code only ever arrives in that download.

## License

- **Core / server** (this repo, except `clients/` and `enterprise/`):
  **AGPL-3.0-or-later** — see [`LICENSE`](../LICENSE).
- **Clients & SDKs** (`clients/`): **Apache-2.0** — see [`clients/LICENSE`](../clients/LICENSE).
- **Enterprise edition** (`enterprise/`): a commercial licence — see
  [`enterprise/LICENSE`](../enterprise/LICENSE). Source-available, not open source.
  The Standard binary contains none of this code, which is checked against the
  built binary rather than the source (`scripts/test_editions.sh`).

> **Using FoxByte does not make your application AGPL.** Connecting over the
> Postgres wire protocol is not a derivative work, and the client libraries are
> Apache-2.0. The copyleft applies only if you modify FoxByte itself and offer
> it to others as a service.
