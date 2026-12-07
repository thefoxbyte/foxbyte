# The DPDP inventory: where each word comes from

`fox dpdp inventory` and the console's **DPDP inventory** page record, for each
table holding personal data a reviewer confirmed, why it is held, whose data it
is and how long it is kept. This page says where each word the inventory uses
comes from in the law, so that a privacy lawyer can check the mapping before
anyone relies on it.

**This is FoxByte's reading of the law, not legal advice.** It has not yet been
reviewed by a lawyer. Until it has, treat every label as a suggestion to check.

## Sources

| Source | Reference | Read from | Read on |
|---|---|---|---|
| The Digital Personal Data Protection Act, 2023 (No. 22 of 2023) | Gazette of India, Extraordinary, Part II, Section 1, No. 25, 11 August 2023 | The Gazette copy published on TRAI's website | 24 November 2026 |
| The Digital Personal Data Protection Rules, 2025 | G.S.R. 846(E), Gazette of India, Extraordinary, Part II, Section 3(i), 13 November 2025 | A reproduction of the Gazette pages (dpdpa.com); India Code and MeitY's copies could not be fetched | 24 November 2026; Rules 6 and 8 and the Third and Seventh Schedules again on 28 November 2026 (points 11.3, 11.4) |
| Corrigendum to the Rules | G.S.R. 892(E), 10 December 2025, as other sources report it | **Not read yet.** Check it before relying on this page | — |

**When the Rules apply** (Rule 1). Rules 1, 2 and 17 to 21 applied on
publication (13 November 2025); Rule 4 one year later (13 November 2026); Rules
3, 5 to 16, 22 and 23 eighteen months later (13 May 2027). The Rules the
inventory points to (3, 8, 10 and 11) are in the last group.

## What the law requires, and what you decide

The inventory keeps the two apart.

- **What the law requires**: the list of bases, the meaning of a child, and the
  periods the Third Schedule sets for some classes of business. These are fixed
  in FoxByte and change only with the law.
- **What you decide**: the basis for each table, the purpose, whose data it is,
  and the retention. FoxByte records these and does not check them against the
  notices you gave people or the consents they gave.

## The words

### Basis (`--basis`)

Section 4(1): personal data may be processed for a lawful purpose, either with
consent or for one of the "certain legitimate uses" of section 7.

| Value | Label | Source |
|---|---|---|
| `consent` | Consent | s.4(1)(a), s.6 (consent must be free, specific, informed, unconditional and unambiguous, and limited to the specified purpose); notice, s.5 and Rule 3 |
| `7a` | Given voluntarily for a specified purpose, not objected to | s.7(a) |
| `7b` | A State subsidy, benefit, service, certificate, licence or permit | s.7(b); Rule 5 and the Second Schedule |
| `7c` | A State function under law, or sovereignty, integrity and security | s.7(c) |
| `7d` | A legal duty to disclose information to the State | s.7(d) |
| `7e` | Complying with a judgment, decree or order | s.7(e) |
| `7f` | A medical emergency | s.7(f) |
| `7g` | Health services during an epidemic or other threat to public health | s.7(g) |
| `7h` | Safety or assistance during a disaster or a breakdown of public order | s.7(h) |
| `7i` | Employment, or safeguarding the employer from loss or liability | s.7(i) |

Section 17's exemptions are not a basis. They take processing out of parts of
the Act, and the inventory does not record them.

### Purpose (`--purpose`)

The "specified purpose" is the purpose named in the notice given to the person
(s.2(za)). Rule 3(b) asks the notice to itemise the personal data and give its
specified purposes. Write the purpose as your notice states it.

### Whose data (`--principals`)

The Data Principal is the person the data is about (s.2(j)). These categories
are FoxByte's grouping, not the Act's, with two exceptions:

- **`child`**: a person under eighteen (s.2(f)). Before processing a child's
  data, the parent's verifiable consent is needed (s.9(1); Rule 10). Tracking,
  behavioural monitoring and targeted advertising directed at children are
  barred (s.9(3)), subject to the exemptions in s.9(4)–(5), Rule 12 and the
  Fourth Schedule.
- **`disability`**: a person with a disability who has a lawful guardian. The
  guardian's verifiable consent is needed (s.9(1); Rule 11).

**The notice about children.** When the scanner has found a child's date of
birth in a column (category `child`), and the entry covering that column does
not list children, the inventory shows a notice. The scanner's finding is only
evidence, not proof: it reads a date of birth less than eighteen years ago.

### Retention (`--keep`, `--from`, `--reason`, `--citation`)

Section 8(7): personal data is erased when consent is withdrawn, or as soon as
it is reasonable to assume the specified purpose is no longer served, whichever
is earlier, unless a law requires it to be kept.

| Value | Meaning | Source |
|---|---|---|
| `--from purpose-served` | When the purpose is served; `--keep 0` is "until the purpose is served" | s.8(7)(a) |
| `--from last-contact` | The person's last contact for the purpose, or last exercise of a right | s.8(8) and s.8(11), Rule 8(1) |
| `--from collection`, `account-closed`, `contract-end` | Events you choose; not terms of the Act | — |
| `--reason law` | A law requires the data to be kept; `--citation` names it | s.8(7), opening words |
| `--reason contract` | A contract sets the period; `--citation` names it | Your decision. A contract does not override s.8(7) |
| `--reason purpose` | The purpose needs it for that long | s.8(7)(a) |

**What the Rules set, which 11.3 (retention) will act on.**

- **Rule 8(1) and the Third Schedule.** Three classes of business must erase a
  person's data three years after the person last approached them for the
  purpose or exercised a right, or three years after the Rules began, whichever
  is latest. The classes are:
  - e-commerce entities with at least two crore registered users in India;
  - online gaming intermediaries with at least fifty lakh;
  - social media intermediaries with at least two crore.

  Two things are excepted: access to the user account, and to virtual tokens
  that can be used for money, goods or services. A law that requires the data to
  be kept also overrides the period.
- **Rule 8(2).** At least forty-eight hours before that erasure, the person must
  be told it is coming, unless they log in or make contact.
- **Rule 8(3).** Personal data, the traffic data that goes with it and the logs
  of its processing are kept for at least one year from the processing, for the
  purposes in the Seventh Schedule, and then erased unless a law requires more.

The inventory records your retention, and [retention](#retention-acted-on)
acts on it. FoxByte does not check your periods against the Third Schedule:
whether you are of one of its classes is yours to say. An entry kept under a
year has a notice, as Rule 8(3) keeps the data a year at least.

### Consent (`--consent-column`, `--notice`)

A table whose entry rests on consent (`--basis consent`, or the GDPR's `6a` or
`9a`) can name two more things on the table's entry:

- **Its consent column** (`--consent-column consent_id`): where your application
  writes the ID of the consent each row was collected under, such as a consent
  manager's artefact ID. A withdrawal that names consent IDs then restricts and
  erases only the person's rows holding one of them. Their rows under another
  consent are left.
- **The notice versions** (`--notice v3:2026-04-01[:where it is]`, repeated):
  each version of the notice consent was given on, and the day it took effect.

A table resting on consent with no notice version is a gap. The inventory and
`fox check` warn about it: s.6(10) (and the GDPR's Art. 7(1)) has you prove the
notice and the consent. A table with no consent column is not warned about; a
withdrawal finds its rows by the person's values.

What FoxByte does when a consent is withdrawn is in
[Data-subject requests](data-subject-requests.md#a-consent-withdrawn).

## On erasure

Each table's entry also says what an erasure request does to a person's rows
there (point 11.2, F4):

- `--on-erasure clear`, the default: the row stays, and its confirmed personal
  columns are emptied: set to `NULL`, or to the column's default when it is
  `NOT NULL` and has one. For rows other records depend on, such as customers
  with orders.
- `--on-erasure delete`: the row is deleted. For rows that are only the person,
  such as a newsletter sign-up.

A column's own entry can only clear. When the column is `NOT NULL` with no
default, it cannot be emptied, and a request's plan stops there until you give
it a placeholder on that entry (`fox dpdp set public.customers.phone … --clear-to
'0000000000'`) or set the table to delete. A table or column whose retention's
reason is `law` is not erased at all: the law requiring it kept overrides
s.8(7), and the request records the citation and, when you give the event's
date, when the period ends. A `contract` is not such a reason, and its places
are erased. A table with no entry is cleared, and the plan says that is the
default, not a decision.

## Erasure requests

One request erases one person on `main` and every branch (Enterprise; admins only). The values
the person is known by are read one a line from the terminal or standard
input, never the command line, so the shell's history and the process list do
not keep them:

```bash
fox dpdp erase new --note "DPO ticket 1234" --event account_closed=2025-03-31
#   > email:asha@example.com
#   > mobile:98765 43210
fox dpdp erase show 7              # the plan again, without the values
fox dpdp erase apply 7             # asks for the values again, then for the number
fox dpdp erase rewrite 7           # the tables left for a quiet time
fox dpdp erase status 7            # every branch, the outcomes and "clears on", searched again
fox dpdp erase evidence 7          # the evidence for an auditor (--keys adds the row keys; --json)
fox dpdp erase apply 7 --branch qa # a branch the apply skipped, on its own
fox dpdp erase list
```

- **Found:** a row is the person's when a confirmed column (or JSON path) in
  the value's category holds it, compared whole after normalising case and
  separators, as `fox subject find` counts. From those rows the plan follows
  foreign keys to the rows that refer to them, up to ten deep. A referring
  table with confirmed personal columns takes its own entry's action; one with
  none is left as it is, unless its key deletes it (`ON DELETE CASCADE`) or
  clears its reference with a row the request deletes. A key that refuses the
  delete (`RESTRICT`, `NO ACTION`) stops the plan, as a column that cannot be
  cleared does. Rows of the same table that refer to the person's row are
  someone else's, and are left.
- **Shown first:** each table, why its rows are the person's, how many, what
  happens to them and to which columns, the entry as it stood, the exceptions,
  and anything that stops the plan. Nothing changes until it is applied.
- **Applied:** the values are given again and checked against the request, the
  rows are found again in one transaction, and the plan is applied only if it
  is the one shown; otherwise the new plan is kept, to review and apply again.
  A search afterwards in the same transaction must find none of the values
  outside a law's exception, or nothing is applied.
- **Vacuumed and rewritten:** `VACUUM (INDEX_CLEANUP ON)` removes the old
  versions from live queries; `VACUUM FULL` rewrites each table into new
  files, so a backup or branch made afterwards does not copy the old bytes left
  in free space. It locks the table while it runs, so tables over
  `FOX_ERASURE_REWRITE_MAX` (1 GB by default), or with too little free space
  for a second copy, are listed for `fox dpdp erase rewrite` at a quiet time.
  The statistics are rewritten and the WAL switched out after.
- **Kept:** no value. The request keeps each value's category and last four
  characters, the plan, and the row keys of what it changed.
- **Every branch:** the plan covers every branch too, each matched on its own
  rows (a branch can hold rows `main` no longer has); a suspended branch is
  woken to be searched, and suspends again when idle. Applying erases `main`,
  then each branch in its own transaction. A branch whose plan has changed
  since it was shown, or that has a problem, is skipped and says why; apply it
  on its own with `--branch` once you have looked. A masked branch is found by
  `main`'s row keys as well as by value, since its masks are not the person's
  values; one still being made, or that failed, is listed and not erased. No
  branch is copied from one while it is being erased.
- **Branches made before the erasure:** however a branch was erased, one made
  before its parent's erasure finished keeps the person's old blocks in the
  snapshot it was copied from. `fox dpdp erase status` lists each, with its
  owner and the commands, for you to remake from its parent (`fox branch
  reset <b> --from <parent>`, which discards its work) or delete; the console
  does either from the request and records it there. The erasure is not done
  in the files until none is left.
- **The maximum age:** set `FOX_BRANCH_MAX_AGE` (off by default; `90d` is a
  reasonable start) and `fox check`, the dashboard (for admins) and every
  request flag the branches older than it. They are never remade or deleted
  for you: an old branch holding the person is why an erasure would never
  finish.

- **The Blackbox:** on each branch, the entries whose recorded text still
  holds one of the values (data changes recorded before placeholders) are
  redacted in place with a seal, in the same transaction, and the original
  texts kept beside the chain that hold one are deleted. Schema changes
  holding a value are kept as they are and listed. The chain and its anchors
  still verify (`fox blackbox integrity`, `fox-verify`). A value is found as it
  was given and in its normalised form, case-blind; written another way in a
  statement, it is not.
- **Beside the branches**, after main and every branch: every query history
  entry, anyone's, whose statement or error holds a value is deleted (saved
  queries holding one are listed for their owners, and kept); the audit log's
  forensic texts holding one are removed from their files (the raw files not
  yet collected are listed with when they go); decided change requests have
  the values replaced by placeholders (open ones are listed, and left until
  decided); the Aadhaar exposure reports' places in what was removed are
  deleted; and the vault's record of an Aadhaar number given is deleted, its
  reference key first matched on every branch, unless a law keeps an Aadhaar
  column. The plan says what it found of each, in counts.

What a request does not reach: text the audit log forwarded to a SIEM, which is
outside FoxByte, and the hash of each statement's text the audit log's chain keeps
(someone who guesses a text can check it against that hash).

**Restores after an erasure.** A copy from before an applied erasure would
bring the person back, so `fox restore --to`, `fox ledger revert --to`,
`fox blackbox branch-before`, `fox backup restore` of an export and
`fox pg upgrade --rollback` refuse one, naming the requests. An admin may go
ahead with `--after-erasure reapply --reason "…"` (or the console's Integrity
page, for branch-before): the copy stays closed while each request is applied
to it again by the rows it changed, and opens only then; the request lists
the restore, who decided and why. Without FoxByte Enterprise, such a restore
is refused; a restore to a time after the erasure needs nothing.

**Outcomes and the one date.** Once applied, a request shows each outcome
(removed from live queries, rewritten in the files, logs and records cleared,
the vault's record, branches made before it, backup and WAL expiry, audit
records aged out, a law's exceptions) with its date and what it rests on, and
one **clears on** date: the latest of them, or *never* while something FoxByte
keeps will not go by itself (a branch made before the erasure, an install tar
from before it in the exports folder, backups switched off, an archive kept
from before an upgrade, a backup target moved away from), saying which.
Backups are not edited: they hold the person until the prune after the N-th
backup since the last rewrite, later if the bucket's Object Lock says so.
`fox dpdp erase status` reads them now and searches every branch again by the
request's row keys; a row written back shows as lost. It also lists what
FoxByte cannot reach: query results and Blackbox exports taken before the
erasure, tars written elsewhere, realtime subscribers, pipelines and imports
whose source will bring the person back, a SIEM, backups of the state
directory. `fox dpdp erase evidence` gives an auditor all of it, with counts;
`--keys` adds the row keys, and the security log records that. FoxByte's reading of erasure has not yet been reviewed by a
privacy lawyer or a storage engineer.

## Retention acted on

Point 11.3: a table's rows past its entry's period are erased, once each, on
a schedule of their own (decided 28 November 2026; point 10's general
scheduler waits).

```sh
fox dpdp retention on --notify https://hooks.example/fox   # prints the key notices are signed with, once
fox dpdp retention column public.customers created_at      # the date each row's period runs from
fox dpdp retention arm public.customers --reason "DPO policy 7"   # after its preview; --yes off a terminal
fox dpdp retention                                         # each table with a period: its column, armed, rows past it
fox dpdp retention run                                     # now, once; the control plane runs it daily
fox dpdp retention notices public.customers --open
fox dpdp retention disarm public.customers; fox dpdp retention off
```

- **Only an armed table is erased from.** An admin arms each one after seeing
  the rows that would go now; every other table with a period is listed as
  due and left alone.
- **The date.** A table's period runs from the date in the column named for
  it (a `date` or a timestamp). A row with no date there is counted and never
  acted on. An entry kept `0` (until the purpose is served) has no date to act
  on: its rows go by an erasure request.
- **A year at least.** A row is erased no sooner than a year from its date,
  whatever the entry says: Rule 8(3) keeps personal data and the logs of its
  processing a year from the processing. The status says when that holds a
  row longer than its entry.
- **The notice, Rule 8(2).** A row past its period is told of first: one
  notice a table a run, posted to your address, naming the rows by key (never
  a value), with the time they will be erased. It is signed: the
  `X-FoxByte-Signature` header is `sha256=` and the HMAC-SHA256 of the body,
  keyed with what `retention on` printed. Telling the person is yours: the
  notice carries `message`, a text for each person ready to send as it
  stands (what will be erased, for the entry's purpose, from when, and that
  signing in or contacting you keeps it, with your contact from `fox privacy
  controller`), and `purpose`. A row is erased only after a notice your
  address accepted (a 2xx), and 48 hours later.
- **If the person comes back.** When the notice's time is up, the row is
  erased only if its date still puts it past the period; if it moved (they
  logged in, say), the notice is closed as renewed. So name a column your
  application moves when the person comes back (last sign-in, last contact),
  not the date the row was made: a creation date never moves, and nothing
  would be renewed.
- **What is erased.** The table's own rows, by key, as its entry says (clear,
  the default, or delete), on `main` and every branch, as an erasure request
  made by the run. So a restore to before it is refused or re-applies it, and
  its outcomes and evidence read as any request's (`fox dpdp erase show`). A
  row of another table goes only where a foreign key takes it with a delete;
  its own retention applies to it otherwise. Logs (the Blackbox, query
  history, the audit log) follow their own retention.
- Enterprise, under the `dpdp` feature. Reading the status and the notices is
  free; so are `disarm` and `off`.

## The safeguards evidence

Point 11.4: Rule 6's reasonable security safeguards, clause by clause, for an
auditor. Rule 6 applies from 13 May 2027.

```sh
fox dpdp evidence [--json]                        # each clause: checks, declarations, verdict, threat model
fox dpdp declare                                  # what Rule 6 asks you to declare
fox dpdp declare processors "No Data Processor handles this data."
fox dpdp declare processors --withdraw
fox dpdp declarations
```

| Clause | What FoxByte checks or does | What you declare |
|---|---|---|
| 6(1)(a) encryption, masking, tokens | backups on another machine encrypted; connections TLS (built in); Aadhaar numbers held as the vault's tokens; with masked accounts, every column they read masked | the disks' encryption at rest |
| 6(1)(b) access control | every way in authenticates (built in); no account or key unused for 90 days; the access review read in the last 90 days | access to the machines themselves |
| 6(1)(c) logs, monitoring, review | the audit log on, every personal-data table audited, its chain verifying; main's Blackbox and the security log verifying | who reviews the logs, and how often |
| 6(1)(d) continued processing, backups | a recent base backup; a backup restored and checked recently | a recovery plan, last tested |
| 6(1)(e) logs kept a year | the audit log and the security log kept a year or more; the Blackbox never pruned (built in); retention keeping a year at least (built in) | — |
| 6(1)(f) processor contracts | — | each processor's contract, or none |
| 6(1)(g) technical and organisational measures | main passes the hardening report | the security policy; training |

A clause is **met** when every check passed and its declarations are made,
**not met** when a check failed, and **open** when only a declaration is
missing. Each says what it guards against and what it does not. A declaration
is your statement, recorded with who made it and when, and never checked.
Meeting every clause here is not a finding that your safeguards are
reasonable. Enterprise, under the `dpdp` feature.

## A Significant Data Fiduciary, and where data goes

Review follow-up A4, built from `docs/FOX_A4_SDF_Transfers_Design.md`. s.10
and s.16 of the DPDP Act, and Rules 13 and 15, apply from about 13 May 2027.
FoxByte's reading of them has not been reviewed by a privacy lawyer.

### The status and its cycles (s.10, Rule 13(1))

```sh
fox dpdp sdf                                          # the status, the current cycle, days left, warnings
fox dpdp sdf --notified 2026-06-01 --reference "G.S.R. …(E)" --dpo "Name, email" --auditor "Firm"
fox dpdp sdf off --reason "…"                         # what was recorded stays
```

A business notified as a Significant Data Fiduciary records the date of the
notification. Rule 13(1) asks for the DPIA and the audit once in every twelve
months from that date, so cycle *n* runs from the date plus *n*−1 years to
the date plus *n* years. A cycle is **closed** when an audit pack made for it
is marked given to the auditor; one that ended without that is listed, and
`fox check` fails it. Thirty days before a cycle ends, and when one ends
unclosed, the breach register's webhook (`fox privacy breach notify`) is sent
a warning, once each: `{"kind": "sdf-30d" | "sdf-due", "cycle", "start",
"end", "daysLeft", "reference", "text"}`, signed as the breach warnings are.
Recording a different date starts the cycles, and their warnings, again.

### The DPIA, prefilled (s.10(2)(c), Rule 13(3))

```sh
fox dpdp dpia [--cycle current|<n> | --since <date> --until <date>] [--json]   # Markdown by default
```

The database's part of the DPIA, for the DPO to finish:

1. **The processing:** each table holding confirmed personal data, with its
   basis, purpose, whose data, children, retention, consent column and notice
   versions, and whether it is India-only; the gaps counted.
2. **The people's rights:** each right the install's laws give and how
   FoxByte serves it; the rights register's counts for the period.
3. **The safeguards:** Rule 6's clauses and their verdicts (and Article 32's
   with the GDPR).
4. **The risks FoxByte sees:** each counted, with where it was read: personal
   data with no inventory entry, personal data no masking rule covers,
   Aadhaar numbers outside the vault, hardening checks failing, rights
   requests late or nearly, breaches open or past a deadline, India-only
   tables with a flow abroad, places with no country, access reviews not
   signed off, and SDF cycles ended unclosed.
5. **Where data goes:** the transfers map.
6. **For the DPO:** six sections FoxByte cannot fill, each marked: each
   risk's likelihood and severity, how each is managed, the measures planned,
   the algorithmic software (Rule 13(3)), processing outside this database,
   and the conclusion and sign-off.

With no SDF status the period is the last twelve months. Nothing in it is an
assessment.

### The audit pack (s.10(2)(b), Rule 13(2))

```sh
fox dpdp audit-pack [--cycle <n> | --since <date> --until <date>] > pack.json
fox dpdp audit-pack verify pack.json [--pubkey anchor.pub]     # free; also fox-verify --pack
fox dpdp audit-pack given <hash> --to "Firm"                   # closes the pack's cycle; once
fox dpdp audit-pack list
```

One JSON document, `fox-audit-pack/1`, of the evidence the install already
keeps for the period:

- the inventory at the period's end and its changes in it;
- the DPIA;
- the safeguards evidence, Article 32's view and the audit log's evidence;
- each branch's Blackbox integrity;
- the erasures, rights requests (without their notes), breaches and access
  review campaigns;
- the vault's evidence and main's hardening report;
- the privacy events of the security log, without IP addresses;
- the transfers map;
- what is missing, and why.

It is signed with the install's anchor key (`fox blackbox anchor-key`), as the
anchors are; the signed document's format is in `docs/ledger-anchor-format.md`.
Anyone can check it offline with the public key:

```sh
fox blackbox anchor-key > anchor.pub
fox-verify --pack pack.json --pubkey anchor.pub      # INTACT (0) or TAMPERED (1)
```

A pack pretty-printed or re-saved by another tool still checks; a changed
value does not. The pack is evidence for the auditor, not the audit: the
report of significant observations to the Board (Rule 13(2)) is the auditor's.

### Where data goes (s.16, Rule 13(4))

```sh
fox dpdp transfers [--json]                                    # every place FoxByte sends data (free)
fox dpdp transfers country <place> <ISO code>|none --reason "…"
fox dpdp transfers restricted <ISO code>…|none --reference "…" # the countries notified under s.16(1)
fox dpdp india-only [<schema.table> --reason "…" [--off]]
```

The map lists each place data leaves the install for, with its endpoint and
what goes there:

| Place | What goes |
|---|---|
| `install` | everything FoxByte holds |
| `backup` | the whole install: WAL, base backups, anchors |
| `anchors` | the Blackbox's and the security log's anchors: hashes, no table data |
| `audit-forward` | the audit records (with forensic mode, statement text) |
| `webhook:retention`, `webhook:breach`, `webhook:rights` | notices: places, counts, row keys and times, never a value |
| `realtime` | the change feed of the tables streamed |
| `pipeline:<id>` | data coming in, held at its source |

A country is recorded by an admin, as an ISO 3166-1 code with a reason.
FoxByte suggests one from an AWS, Google Cloud or Azure region, and never
records it by itself; a place on this machine has the install's country.
FoxByte ships no list of restricted countries: an admin enters the ones a
notification names, with its reference, and every place recorded in one is
warned about.

A table marked **India-only** (Rule 13(4)) is held to it where FoxByte can
stop the flow:

- realtime refuses to stream it unless realtime is recorded in `IN`;
- recording realtime anywhere else, or marking a table already streamed,
  takes it out of the feed at once;
- a backup target outside India, or with no country, is warned about and
  never stopped, as stopping backups would put the data itself at risk.

`fox check` warns of each. Setting anything is Enterprise, under the `dpdp`
feature; reading the status and the map, and checking a pack, are free.

## What the inventory cannot claim

- It lists only places a reviewer confirmed as personal data (`fox pii mark`).
  Personal data that no scan found, and findings that are still undecided, are
  not in it.
- The entries are yours. FoxByte does not check them against your notices or
  the consents you hold.
- It covers the databases FoxByte manages. Copies elsewhere, such as exports,
  application logs, backups taken outside FoxByte and processors' systems, are
  not in it.
