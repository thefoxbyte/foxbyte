# Data-subject requests

How to answer a person who asks what FoxByte holds about them, asks for a copy,
or asks for it to be erased, under the DPDP Act (India) or the GDPR. This page
says what FoxByte does for you, and what it leaves to you on purpose.

FoxByte holds personal data in two places, and they are handled differently:

1. **Its own accounts** — the people who sign in to the console or use API keys.
   Their accounts, keys, sessions and the security log are in FoxByte's account
   store.
2. **Your databases** — `main` and its branches, which hold whatever your
   applications put in them. FoxByte does not know who the people in your
   tables are; you do.

## The register of requests

Enterprise (its `dpdp` or `gdpr` feature) keeps a register of the requests
people make, from when you received each one. Receiving a request, checking who
the person is and answering them stay with you. The register keeps four things:

- the deadline, and whose deadline it is;
- who verified the person, and how;
- what FoxByte did for the request;
- how it closed.

Requests filed earlier can still be read without the licence.

```
fox privacy request file --kind grievance --identifier 'mobile:+91 98765 43210' --ref TKT-1042
fox privacy request verify 7 --method code --by "support desk"
fox privacy rectify --value email:asha@example.in --set 'public.customers.city=Pune' --request 7
fox privacy request close 7 --outcome done --note "corrected; told by email"
```

The console has the same on **Compliance → Rights requests**.

**The deadline.** Each request shows its deadline and the reason for it:

| Law | Kind | Deadline | Whose |
| --- | --- | --- | --- |
| DPDP Act | grievance | ninety days, at most (Rule 14(3)) | the law's |
| DPDP Act | access, correction, erasure, nomination | ninety days | FoxByte's default: no rule sets one |
| GDPR | access, correction, erasure, restriction, portability, objection | one month from receipt (Art. 12(3)) | the law's |

- **Shorter DPDP periods.** An admin may shorten the DPDP period for new
  requests (`fox privacy request period 30`). It cannot go past ninety days.
- **GDPR extensions.** A GDPR request can be extended once, by one or two
  months, with the reasons: `fox privacy request extend 7 --months 2 --reason "…"`.
  It must be extended before the month is up. You tell the person, with the
  reasons, within that first month.
- **No DPDP extensions.** The DPDP Act has no extension.
- **Installs that follow both laws.** Each request names its law (`--law`).

**The person.** The register keeps only the identifier's kind and its last four
characters (`mobile …3210`), never the whole value. For an email it always
keeps the four characters before the `@` (`asha.rao@example.com` is kept as
`.rao@`, `asha@example.com` as `asha@`), because an address's own last four are
nearly always its domain's. The kinds are those
Rule 14(5) lists, plus a username: email, mobile, customer-id, application,
enrolment, licence, username, other.

**Verified before FoxByte acts.** An erasure, an access export, a correction or
a restriction can run for a request: pass `--request <id>` on its own command,
or `"request": <id>` in its API body. FoxByte refuses it unless:

- the request is open;
- the request is of a kind the action serves;
- the person's verification is recorded;
- the values given match the request's identifier.

The action is then listed on the request. Closing a request as `done` also
needs the verification. Every close needs a note saying what the person was
told.

Only email and mobile are checked against the values. A customer ID or another
identifier FoxByte does not search by is not checked, and the command says so.

**Warnings.** Two kinds:

- **`fox check`.** It fails when a request is past its deadline, and warns when
  one is due within seven days.
- **A webhook.** It is told seven days before a deadline and when the deadline
  passes, once each. The message is signed like the breach warnings
  (`fox privacy request notify https://…`).

**Your own application can file requests.** An admin makes an intake key, which
goes with the admin's account:

```
fox privacy request intake create support-portal --account dpo@example.com
```

The key (`rqk_…`) opens `POST /api/intake/rights`, which files a request with
the same body as the console, and `GET /api/intake/rights[/{id}]`, which reads
back the state and deadline of the requests that key filed. Nothing else is
open to it:

- it cannot read the requests other people filed;
- it does not see what was done for a request;
- it cannot use the console's API;
- it cannot run SQL through the Gateway;
- it cannot use the MCP server.

An application that verified the person by their own sign-in can say so when it
files: `"verified": {"method": "signed-in", "by": "the portal"}`.

FoxByte's reading of these deadlines has not been reviewed by a privacy lawyer.
It is not legal advice.

## A consent withdrawn

Under the DPDP Act a person may withdraw their consent as easily as they gave
it (s.6(4)). The business then stops processing, within a reasonable time
(s.6(6)). The GDPR says the same (Art. 7(3)), and the data is then erased
(Art. 17(1)(b)). Enterprise (`dpdp` or `gdpr`) records a withdrawal and acts on
it:

```
fox privacy consent withdraw --value email:asha@example.in --consent c-5521 --ref CM-77812 --verified signed-in
```

1. **The register.** It is filed in the register as a `withdrawal`. Its clock is
   the register's DPDP period, marked FoxByte's default: s.6(6) gives none.
2. **The plan.** On `main`, each table whose [inventory](dpdp-inventory.md#consent---consent-column---notice)
   entry rests on consent. Each is listed with how the person's rows were found:
   - by consent ID, where the entry names a consent column and IDs were given;
   - otherwise by the person's values, as an erasure finds them.
   Tables on another basis, or kept under a law, are left, and the plan says
   why. Consent IDs narrow the person's rows; they never widen them: an ID
   alone finds nobody else's rows.
3. **The restriction, at once.** Once the person is verified, their rows are
   restricted on `main` and every branch: no SQL session reads or changes them,
   table owners included. This is the
   [restriction of 16.3](gdpr-record.md#restriction-and-correction-163), with
   the ground "consent withdrawn".
4. **The erasure, by an admin.** An erasure request is made for those tables
   alone, and in a table matched by consent ID, those rows alone. It keeps the
   IDs only as SHA-256 hashes. Under the GDPR its ground is 17b. An admin
   applies it as any erasure is applied, with its plan shown first
   (`fox dpdp erase show <id>`, `fox dpdp erase apply <id>`).
5. **Who reads them.** The pipelines, realtime keys and masked readers reading
   those tables are listed, for you to stop.

Both actions are linked to the request.

**Verified first.** A withdrawal filed unverified, or without the person's
values, is filed and waits. The register keeps no values, so once the
verification is recorded, act on it with them:

```
fox privacy request verify 12 --method code --by "support desk"
fox privacy consent withdraw --request 12 --value email:asha@example.in --consent c-5521
```

**From your application.** An intake key also opens `POST /api/intake/consent`,
with the body above as JSON (`values`, `consentIds`, and the register's
fields). Filed with `"verified": {"method": "signed-in"}`, it is acted on at once.
The application reads back the request and whether its rows are restricted,
not where.

**The proof.** `fox privacy consent show --value …` lists, for each table resting
on consent:

- the person's rows, and the consent ID each holds;
- the notice versions;
- their withdrawals and restrictions.

The consent record itself stays yours or your consent manager's: when consent
was given, on which notice, through which manager. FoxByte keeps the references
the inventory names.

The console has these on **Compliance → Privacy**, under "A consent withdrawn".

## Accounts

### Access and portability

A signed-in account holder can download their own data, without an admin:

```
GET /api/account/export
```

It returns JSON: the profile, linked GitHub or Google sign-ins, API keys
(described — name, prefix, scope, when made and last used — never the secret),
the branches the account owns, its open sessions (when each began and ends, never
a token), and the security-log events where the account acted or was acted on.
An IP address is shown on an event only when it was the account's own; the
address an admin acted from is the admin's. Query history and saved queries are
in `GET /api/history` and `GET /api/saved-queries`.

The console does not have a button for this yet; call the endpoint with a
session or an API key.

### Erasure

An account holder can delete their own account:

```
DELETE /api/account        {"password": "…"}
```

It needs the current password, or a console sign-in made in the last ten
minutes (for accounts that only sign in with a provider). An API key alone is
not enough. The only admin of an install cannot delete themselves; make someone
else an admin first. On an HA standby it is refused, because the accounts there
are a copy of the primary's.

An admin can delete any other account from the console (`DELETE /api/users/{id}`)
or the machine (`fox user delete <email>`). Every route does the same thing:

- the account, its sessions, API keys, provider sign-ins, pipelines, query
  history and saved queries are deleted, and its admin grant on `main` revoked;
- the branches it owned stay, reachable by admins only — nothing in a database
  is deleted (see below for what to do about them);
- in the security log, its email, and the IP addresses it signed in from, are
  replaced by a keyed pseudonym (`person:…`, `address:…`).

### The security log after a deletion

The security log is a hash chain anchored outside the store, so its events
cannot simply be edited. Pseudonymising leaves each event's hash, and so the
chain and every anchor, as they were. Each changed event gets a seal instead: a
hash over its original hash and what it now says, written by a
`security-log.pseudonymised` event that is itself chained and anchored and that
records a digest of every seal it wrote. `fox audit verify` checks events by
their hash until they are pseudonymised and by their seal afterwards, so it
keeps passing on existing installs, and an event changed after it was sealed
still fails it.

The pseudonym is an HMAC of the email with a key kept beside the store
(`security-log-pseudonym.key`), so the same person always gets the same token
and an investigation can still follow them through the log. Someone who already
knows an email can find that person's events with `fox audit pseudonym <email>`
(which is itself recorded). Keep that key out of the copies of the store you
hand to anyone; without it the token says nothing about the email. Each HA node
has its own log and its own key.

Copies of the account store taken before the deletion — backups of the state
directory, an HA standby's own log — still hold the old values until they are
replaced or age out.

### Retention

The security log keeps everything until you set a retention:

```
FOX_SECURITY_LOG_RETENTION=400d
```

**There is no default.** How long you keep sign-in records is part of your own
policy, and it is yours to set. With it set, each checkpoint (every ten minutes
by default) removes events older than that which are already anchored, records a
`security-log.pruned` event saying where the log now starts and the hash the
first kept event chains from, and anchors that record straight away.
`fox audit verify` then checks the log from there. `fox audit prune` runs it by
hand. Values are days (`400d`) or Go durations (`9600h`); less than a day is
refused, because it is almost always a missing unit.

## People in your databases

### Finding them

```
fox subject find asha@example.com
fox subject find "+91 98765 43210"
fox subject find 2345 6789 0124 --category aadhaar
```

(Enterprise, from the machine FoxByte runs on.) It says which tables and columns
on `main` and on each running branch hold that value, and in how many rows. It
never prints a row or a value, it changes nothing, and running it is recorded in
the security log without the value searched for.

It looks only in columns a reviewer has **confirmed** as personal data
(`fox pii scan`, then `fox pii mark <id> confirm`; see the personal-data pages of
the guide). Scan and review first, or it has nowhere to look. It compares whole
values after normalising case and separators. In notes, comments and other free
text a reviewer has confirmed, it finds a value standing in the middle of a
sentence, however its digits are grouped. Text that names the person some other
way, or a column no scan found, is not found. Its output lists what it could not
cover.

### Who else can see them

Branches are unmasked by default: a branch, and every agent's branch, is a copy
of `main` with its personal data as it is. Wherever a branch is handed to a
person or an agent (creating one, an MCP session's first call on one, the
console's branch list, `fox check`) FoxByte warns when it holds confirmed
personal data that reader sees as real values, or has never been scanned. Those
warnings are a quick answer to "which copies hold this person's data"; masking
(Enterprise; see [the reference](reference.md#security-defaults)) is how to stop handing it on.

### Erasing them

An erasure touches your application's data, its foreign keys and its
business rules, and only you can decide what "deleted" means for each table —
a row removed, a column blanked, a record kept because the law requires it.
You record that decision once, per table, in the [DPDP inventory](dpdp-inventory.md#on-erasure)
(`--on-erasure clear|delete`).

- **On `main`:** with an erasure request (Enterprise; [below](dpdp-inventory.md#erasure-requests)),
  `fox dpdp erase new` finds the person's rows from the values they are known
  by and the rows that refer to them, shows what it will do table by table, and
  `fox dpdp erase apply` does it in one transaction, then vacuums and rewrites
  the tables. Without it, delete or update the rows with ordinary SQL, through
  the console, the Gateway or your application. The Blackbox ledger records the
  statements, as it records every change.
- **On branches:** a branch is a copy of `main` at some moment, so it still has
  the rows. An erasure request erases every branch with `main`, and lists the
  branches made before the erasure: their files keep the person until each is
  remade from its parent or deleted (`fox dpdp erase status`). Delete branches you no longer need (`fox branch delete <name>`), or reset
  them from `main` after the erasure (`fox branch reset <name>`). `fox subject find` again afterwards to
  confirm nothing is left.
- **The ledger:** see [The Blackbox keeps statement text](#the-blackbox-keeps-statement-text)
  below. An erasure request redacts the entries still holding the person's
  values, with a seal; schema changes holding one are kept and listed. Without
  one, the text stays in the ledger: note it in your response to the request
  if it applies.
- **Query history, saved queries and change requests:** an erasure request
  deletes every query history entry, anyone's, holding one of the values, and
  replaces them with placeholders in decided change requests. Saved queries
  and open change requests holding one are listed, for their owners and
  approvers to delete or decide.
- **The databases' audit log (pgAudit):** an erasure request removes the
  forensic text holding one of the values, and lists the raw files not yet
  collected with when they go. Without one, `fox audit-log purge --user <login>` removes
  the statement text a database login left; the records stay. Text forwarded
  to a SIEM is outside FoxByte.
- **Notes and comments that mention them:** the notes in the person's own rows
  are cleared with the rest. Other rows whose confirmed free text holds one of
  the values are listed by key and left as they are: the row, and the rest of
  its text, belong to somebody else. Edit or keep each yourself, then record
  what was done (`fox dpdp erase mentions <request> --decided "…"`); the request
  does not clear until you have. A note whose text has an embedding says so:
  build it again once you have edited the text.
- **Embeddings, summaries and chunks of their text:** text can be partly
  recovered from its embedding. A scan traces each vector to the text it seems
  to be built from, and a reviewer confirms it (`fox pii mark <id> confirm`); a
  reviewer says it of anything else, such as a summary (`fox pii source
  public.summaries.text --from public.notes.body`). Confirmed, it is cleared
  with the person's text. Where a vector cannot be empty and its row holds only
  text, the row is deleted. The plan names every vector nobody has reviewed:
  those are left.
- **The vault:** an erasure request given an Aadhaar number deletes the
  vault's record of it, unless a law keeps the number, and finds the rows
  holding its reference key on every branch.
- **Backups and snapshots:** they are not edited. They age out under their
  retention. Restoring one to before an erasure request brings the data back,
  so FoxByte refuses it; an admin may go ahead with `--after-erasure reapply`,
  and the request is applied to the copy again before it opens. Without an
  erasure request, re-apply the erasure yourself after a restore. The
  request's **clears on** date says when the last backup holding the person
  goes (`fox dpdp erase status`), or why it never will as things stand: an
  install tar from before it, backups switched off, an archive or backup
  target left behind.
- **Copies outside FoxByte:** the request lists them and never claims them:
  query results and Blackbox exports taken before the erasure, tars written
  elsewhere, realtime subscribers, pipelines and imports (their source brings
  the person back), a SIEM, backups of the state directory. Deal with each in
  your own process. `fox dpdp erase evidence` is the record to hand an
  auditor.

Record what you did, and when, in your own register of requests: FoxByte's logs
say who ran which statement, not why.

## The Blackbox keeps statement text

Each Blackbox entry holds the text of the statement it records, inside the hash
chain that makes the ledger tamper-evident. That is deliberate: the record is
only worth something if nobody, including whoever runs FoxByte, can change or
remove an entry afterwards. (Audit finding PRIV-2.) Since F4 the values are
handled apart from it:

- **Data changes are recorded with placeholders.** An agent's `UPDATE` or
  `DELETE`, a `TRUNCATE`, and every blocked or flagged attempt are recorded
  with their literals replaced, as PostgreSQL's own lexer reads them:
  `UPDATE customers SET email = $1 WHERE id = $2`. The text that ran is kept
  beside the chain, outside it, for a change request carrying data changes to
  replay; no client can read it, and a blocked attempt's is not kept at all.
- **An erasure request removes the person from it** (Enterprise; see
  [the DPDP inventory](dpdp-inventory.md#erasure-requests)). It deletes the
  originals holding the person's values, and rewrites in place each chained
  entry that still holds one (one recorded before placeholders) with its
  placeholders and a **seal**: the entry keeps the hash it was chained with,
  the seal ties that hash to what the entry now says, and an `ERASURE REDACT`
  entry, chained like any other, records a digest of every seal it wrote. The
  chain, the anchors already signed and `fox-verify` still check: a redacted
  entry by its seal, and anything changed afterwards is caught.
- **Schema changes keep their exact text**, because branch comparison and
  change requests replay it. One holding a person's value (a `DEFAULT`, a
  `COMMENT`) is kept as it is and listed by the erasure, for you to judge.

What limits it:

- **Who can read it.** A database login reads the text of its own entries only
  (`bb.ledger_statement`). Admins, and a branch's owner on their own branch, see
  all of it in the console. Nobody reads it through `db_client`.
- **What gets into it.** The text is what the client sent. An application that
  passes values as bind parameters (`$1`, `?` in most drivers and ORMs) sends
  them apart from the statement, so the ledger records the placeholder, not the
  value. Literal values typed into the console, `psql` or an agent's SQL are
  recorded as typed. Prefer parameters for writes that carry personal data.
- **How long it lasts.** A branch's ledger goes when the branch is deleted, so an
  agent's or developer's branch does not keep it beyond the branch's life.
  `main`'s ledger lasts as long as `main`.
- **Masking.** A masked account sees no statement text at all.

Whether a tamper-evident record of changes may be kept despite an erasure
request is a question for your data protection officer or legal counsel; laws
that grant erasure also recognise records kept to meet a legal obligation or to
establish, exercise or defend legal claims. FoxByte does not decide that for you.
State in your record of processing that the Blackbox keeps statement text, and
for how long.
