# The GDPR in FoxByte: the words and where they come from (points 16.1, 16.2)

FoxByte **helps with** the GDPR. It does not make anyone compliant, and the
words below are FoxByte's reading of the law, not legal advice. A privacy
lawyer should review this mapping before anyone relies on it, as for the DPDP
Act ([dpdp-inventory.md](dpdp-inventory.md)).

The sources are Regulation (EU) 2016/679 (the GDPR) and, for the UK, the UK
GDPR: the GDPR as retained by the European Union (Withdrawal) Act 2018 and
amended, with the Data Protection Act 2018. Article numbers are the same in
both. On an install, FoxByte runs on the customer's machines and never sees the
data: the customer is the controller, and the obligations are theirs. FoxByte
supplies what the database can do, and exports for the rest.

## Which law (decided 30 Nov 2026)

An install follows the DPDP Act, the GDPR, the UK GDPR, or several:
`fox privacy laws dpdp,gdpr` (an admin, with a reason; each law needs its
licence feature, `dpdp` or `gdpr`). Until it chooses, it follows the DPDP Act,
as before point 16. Each inventory entry then carries the fields of every law
chosen: an install following both gives both bases.

## An entry's GDPR fields (16.1)

| Field | Values | Source |
|---|---|---|
| `--gdpr-basis` | `6a` consent; `6b` a contract with the person, or steps before one; `6c` a legal obligation; `6d` vital interests; `6e` a task in the public interest or official authority; `6f` legitimate interests | Art. 6(1)(a)–(f) |
| `--special` | `racial`, `political`, `religious`, `union`, `genetic`, `biometric` (to identify a person), `health`, `sexual` (sex life or sexual orientation); `criminal` (convictions and offences) | Art. 9(1); Art. 10 for `criminal` |
| `--gdpr-condition` | `9a` explicit consent … `9j` archiving, research or statistics; asked whenever a special category other than `criminal` is held | Art. 9(2)(a)–(j) |
| `--recipient` (repeated) | free text: the recipients or categories of recipients | Art. 30(1)(d), Art. 13(1)(e) |
| `--transfer COUNTRY:safeguard` (repeated) | `adequacy` (Art. 45; UK adequacy regulations), `scc` (Art. 46(2)(c); the UK IDTA or Addendum), `bcr` (Art. 47), `other-46`, `derogation` (Art. 49) | Art. 30(1)(e), Chapter V |

The purpose, the data subjects (`--principals`) and the retention
(`--keep … --from …`) are the entry's own, shared with the DPDP Act's fields:
they are Art. 30(1)(b), (c) and (f).

## The record of processing activities (16.1)

`fox privacy record [--json | --csv]`, `GET /api/branches/{name}/privacy/record`,
and the inventory page's *Record of processing*: Article 30(1), one activity per
table's entry and per column's own entry, with the purpose (b), the data
subjects and the personal data a reviewer confirmed (c), the recipients (d),
the transfers and their safeguard (e), the retention (f), and the controller
(a) and the general security measures (g) from `fox privacy controller`. A table
holding confirmed personal data with no entry, an entry with no GDPR basis, and
an unnamed controller are gaps. Article 30(2), the processor's own record, is
not produced: on an install, FoxByte's customer is the controller.

## A person's access and portability (16.2)

`fox privacy access --value email:… --value phone:…`,
`POST /api/branches/{name}/privacy/access`, and the Privacy page: the person's
rows on a branch, found as an erasure finds them (point 11.2: the values in the
places reviewers confirmed, and the rows that refer to them along foreign keys),
read whole in one snapshot, with what the inventory says of each table: its
purpose and bases (Art. 15(1)(a)), the personal data (b), the recipients (c)
and the retention (d). As JSON, which is structured, commonly used and
machine-readable (Art. 20(1)), or CSV. Every other running branch is searched
too, and those holding the person are listed with their counts. It serves the
DPDP Act's right of access (s.11) as well.

Nothing is kept. The values and the rows go to whoever asked, and the security
log records only each value's last four characters and the counts
(`privacy.access`).

What it does not cover: rows in places no reviewer confirmed, copies outside the
database, Art. 15(1)(e)–(h) (the right to complain, the source of data not
collected from the person, automated decisions), and the month the controller
has to answer (Art. 12(3)).

## Restriction and correction (16.3)

Decided 1 Dec 2026: both apply on main and every branch, as an erasure does;
branches made later carry them, and a branch that cannot be reached is listed.
Every branch includes agents' branches (they were left out until 28 Dec 2026,
review follow-up F34), the HA standby apart, which follows main. On a masked
branch the person's values are masked, so a restriction there takes the rows
restricted on main, by their keys, and no others; a table that is not there,
or has no primary key there, is listed as not done. A consent withdrawal's
restriction (A3) reaches the same branches the same way.

**Restriction (Art. 18).** `fox privacy restrict --value … --ground 18a|18b|18c|18d`
(Art. 18(1)(a)–(d)): the person's rows, found as an erasure finds them, are kept
by key in each branch (`bb.restricted_rows`), and each table holding them gets a
RESTRICTIVE row-level policy, with row security FORCEd so the table's owner is
held too. No SQL session then reads, updates or deletes them, whatever its role;
only FoxByte's own superuser connection does. A table with no row security before
also gets a permissive policy letting every other row through; a table with
policies of its own keeps them, and the restriction only narrows them. The
policy's check is a SECURITY DEFINER function, alone in the schema `bb_rls` so
that every role can reach it without reaching anything else of FoxByte's. A table
whose rows cannot be named (no primary key or replica identity) is listed as not
restricted.

The use Article 18(2) allows (the person's consent, legal claims, protecting
another person's rights, important public interest) is through FoxByte alone:
`fox privacy restriction export <id> --ground consent|claims|rights|public-interest
--reason "…"` (the API asks a step-up), recorded with who, when, the ground and
the reason (`privacy.restricted_read`). `fox privacy restriction lift <id>
--reason "…"` lifts it on every branch (Art. 18(3): the person is told first); a
table's row security is put back as it was once none of its rows is restricted.

**Correction (Art. 16; the DPDP Act's s.12).** `fox privacy rectify --value …
--set schema.table.column=value`: the column of the person's rows, on main and
every branch. A key column is not corrected here (it names the row).

Neither keeps a value: a request has the values' last four characters, the
ground, the places and the counts; not the value the person was found by, nor a
correction's old or new value.

Limits: a superuser connection (FoxByte's own) is not held, by design; a
partition queried directly rather than through its parent is not held; a masked
reader (point 7) reads masks, which hold no real value; the Blackbox keeps a
corrected row's history, as it keeps every change.

## Erasure and retention on the GDPR's terms (16.4)

Decided 1 Dec 2026. Erasure and retention are point 11's (11.2, 11.3), on main and
every branch; under the GDPR:

- An erasure request names its **Article 17(1) ground**: `--ground 17a` (no longer
  necessary), `17b` (consent withdrawn), `17c` (objection), `17d` (unlawful), `17e`
  (a legal obligation to erase), `17f` (a child's information society service).
  It is asked of an install that follows the GDPR, refused of one that does not,
  kept with the request and in its evidence. A place a law keeps reads as **Article
  17(3)(b)** (a legal obligation). Retention's own requests are 17(1)(a).
- **The year of Rule 8(3)** (a row kept at least a year) is the DPDP Act's: an install
  that follows the GDPR alone erases when the entry's period ends (storage
  limitation, Art. 5(1)(e)).
- Erasure and retention ask the licence of the laws the install follows: `dpdp`
  for the DPDP Act, `gdpr` for the GDPR.

## Breaches and security of processing (16.5)

**One register for every law the install follows**, each law's clocks from when the
controller became aware (`fox privacy breach open --title … --aware <time>|now
--place schema.table`):

| Law | Clock | Source |
|---|---|---|
| GDPR | notify the supervisory authority within 72 hours, unless unlikely to result in a risk | Art. 33(1) |
| GDPR | tell the people without undue delay if a high risk, or record why not | Art. 34, 34(3) |
| DPDP Act | intimate the Data Protection Board without delay | Rule 7(2)(a) |
| DPDP Act | the detailed report to the Board within 72 hours | Rule 7(2)(b) |
| DPDP Act | intimate each affected Data Principal without delay | Rule 7(1) |

`fox privacy breach update <id> --authority-told <time>|now --board-intimated …
--board-report … --people-told yes|no --people-why …` records each one done;
`close <id> --reason`. Either licence feature (`gdpr` or `dpdp`) unlocks it.

**Warnings**: a banner on every console page while a breach is open, `fox check`
(a deadline passed is a failure), and, with `fox privacy breach notify https://…`,
a webhook at 24 hours left and when a deadline passes, signed as retention's
notices are (`X-FoxByte-Signature`), each once.

**Notice drafts**: `fox privacy breach draft <id> [--for <id>] [--json]`, or **Notice
drafts** on the console's Breaches page, drafts every notice the laws followed ask
for, from the entry and the controller's name and contacts (`fox privacy controller`,
set under either feature; on a DPDP-only install, **Who answers for you** on the
console's Privacy page).
What the register does not hold is marked `[to fill: …]` and listed, so a half-written
notice is plain to see. Nothing is sent.

| Draft (`--for`) | To | What it holds | Source |
|---|---|---|---|
| `dpdp-people` | each affected Data Principal | what happened (nature, extent, when); the consequences likely for them; what was done; the steps they can take; who answers questions | Rule 7(1)(a)–(e) |
| `dpdp-board` | the Data Protection Board | nature, extent, timing and location of occurrence; the likely impact | Rule 7(2)(a) |
| `dpdp-report` | the Data Protection Board | (i) detailed information; (ii) events, circumstances and reasons; (iii) measures to mitigate; (iv) findings on who caused it; (v) remedial measures; (vi) the intimations to people | Rule 7(2)(b) |
| `gdpr-authority` | the supervisory authority | nature, categories and approximate numbers; the DPO or contact point; likely consequences; measures; past 72 hours, the reasons for the delay | Art. 33(3), 33(1) |
| `gdpr-people` | each person affected | the nature, the contact point, likely consequences and measures, in plain language | Art. 34(2) |

Some items are never in the register (when it happened, the steps people can take,
the reasons, findings and remedial measures), so a draft always has gaps to fill.

**Who read its tables**: `fox privacy breach reads <id>` reads the audit log (point
3.1) for statements on the places the breach names: by login, reads and writes,
first and last. Only marked tables on a branch with audit on are there.

**Security of processing (Art. 32)**: `fox privacy security` reads Article 32(1)(a)–(d)
(and Article 28(3)(c), a processor's contract) from the checks and declarations of
the DPDP Rules' Rule 6 clause that asks the same of the database (11.4).

FoxByte keeps the record and the clocks; telling the authority, the Board and the
people is the controller's.
