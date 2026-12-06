# Consent: the link to it, and what a withdrawal does (review follow-up A3)

Status: proposed (6 December 2026). The build follows once this is agreed, on
one branch, after A2 (the rights-request register) is merged. The law was read
on 6 December 2026 from dpdpa.com's statutory text, not its commentary, and
from gdpr-info.eu. FoxByte's reading has not been reviewed by a privacy lawyer.

## 1. What the law asks

The DPDP Act, 2023:

- **s.5** and **Rule 3**: a consent request comes with a notice, or after one.
  The notice itemises the data and the purpose. Rule 3(c) has it give the link
  by which the person withdraws consent, "with the ease of doing so being
  comparable" to giving it.
- **s.6(4)**: the person may withdraw consent at any time.
- **s.6(5)**: the consequences of withdrawing are the person's. Withdrawing
  does not make the earlier processing unlawful.
- **s.6(6)**: on withdrawal, the business must, "within a reasonable time",
  stop processing the person's data and cause its processors to stop, unless
  a law requires or allows the processing. No number of days is given.
- **s.6(7)–(9)** and **Rule 4** with the First Schedule: a person may give,
  review and withdraw consent through a registered consent manager.
  - The consent manager keeps the record of consents given, denied and
    withdrawn, and of the notices, for at least seven years (Part B, items
    3–4).
  - It may not read the data it carries (item 2).
- **s.6(10)**: where consent is disputed, the business proves that it gave the
  notice and that the person consented.
- **No channel is set.** Nothing in the Act or the Rules says how a consent
  manager tells the business of a withdrawal, or how fast.
- **In force:**
  - Rule 4 and s.6(9) (consent managers' registration): about 13 November
    2026.
  - s.5, s.6(1)–(8) and (10), and Rule 3: about 13 May 2027.

The GDPR:

- **Art. 7(1)**: the controller can demonstrate that the person consented.
- **Art. 7(3)**: the person may withdraw at any time, and withdrawing is as
  easy as consenting. Earlier processing stays lawful.
- **Art. 17(1)(b)**: data held on consent alone is erased when the consent is
  withdrawn.
- There is no consent manager.

## 2. Decisions (6 December 2026)

1. **The link.**
   - A consent-based inventory entry names the column the customer's
     application writes each row's consent ID into.
   - It also names the version or versions of the notice that the table's
     consent rests on.
   - FoxByte keeps the reference only. The consent record stays with the
     customer or its consent manager.
2. **A withdrawal restricts now and erases after.**
   - The person's rows in the tables that rest on that consent are restricted
     at once: no SQL session reads or changes them.
   - An erasure is planned, following each table's erase action, for an admin
     to apply.
   - Tables on another basis, or kept by a law, are left, and the plan says
     why.
3. **How a withdrawal arrives.**
   - The customer's application relays it with A2's intake key, at a new
     route, whether it came from its own screens or from its consent manager.
   - An admin may also record one in the console or with the CLI.
   - A direct connector to a consent manager waits until a registered one
     publishes an API.
4. **This design first,** as its own pull request. The build follows on one
   branch.

Defaults taken within those (a change here is cheap until the build starts):

5. **The consent column is optional.**
   - With it, a withdrawal can name consent IDs, and only the rows holding
     them are restricted. That separates one purpose from another in the same
     table.
   - Without it, a withdrawal names the person's values, and the rows are
     found as an erasure finds them.
   - The plan says which way each table was matched.
6. **A withdrawal is a request in the register (A2), of a new kind,
   `withdrawal`** (DPDP s.6(4) and (6); GDPR Art. 7(3)).
   - Its person is kept by kind and last four, like every other request.
   - The restriction and the erasure are linked to it as actions.
   - Its clock is the register's DPDP period (ninety days unless shortened),
     labelled FoxByte's default, since s.6(6) gives none. The GDPR's month
     applies to the erasure under Art. 17.
7. **Verified first, as A2 decided.**
   - A withdrawal the application files as verified (`signed-in`) restricts
     at once.
   - One recorded by hand, or filed unverified, restricts when its
     verification is recorded.
8. **A new kind of restriction, beside the GDPR's (16.3).**
   - Today's restriction needs the `gdpr` feature and holds a person's rows in
     every table.
   - A withdrawal's restriction runs under either feature and holds only the
     rows in the tables the plan names.
   - Its places are listed, and it lifts like the other, with a reason (for
     example, the person consented again).
9. **Columns on another basis are left.** A column whose own entry names a
   basis other than consent keeps its value when the row is erased by
   clearing, and the plan says so.

## 3. What FoxByte does, and what it does not

FoxByte does what only the database can do:

- **Rows:** find the person's rows in the tables that rest on consent, on
  `main` and every branch.
- **Stopping:** stop every SQL session processing them, at once.
- **Erasing:** plan their erasure, table by table.
- **Proof:** show, for s.6(10) or Art. 7(1), which consent ID each of the
  person's rows carries and which notice versions the table's consent rests
  on.

It does not:

- **Consent:** collect consent, show notices or keep the consent record. Those
  belong to the customer's application or its consent manager.
- **Contact:** tell the person anything.
- **Processors:** reach the customer's processors. s.6(6) has the business
  cause them to stop. FoxByte lists what reads those tables from inside it
  (pipelines, realtime keys, masked readers) so the customer knows whom to
  tell.
- **Consent managers:** speak to one directly, until a registered consent
  manager publishes an API.

## 4. How it works

**The inventory.** A table's entry with basis `consent` (DPDP) or `6a`/`9a`
(GDPR) gains three fields:

- `consentColumn`: the column the application writes the consent ID into.
  FoxByte reads it and never writes it.
- `notices`: the notice versions, each a version label, the date it applied
  from, and a reference (a URL or a document ID), not the notice's text.
- `onWithdrawal`, which defaults to the entry's `onErasure`.

**Gaps.**

- A consent-based entry with no notice version is a gap. `fox check` and the
  inventory warn about it, as they do for a confirmed place with no entry.
- An entry with no consent column is noted, not warned.

**A withdrawal.** Filed with the person's values and, where the application
knows them, the consent IDs:

```
POST /api/intake/consent                 (an intake key)
{"law": "dpdp", "ref": "CM-77812", "identifierKind": "email", "identifier": "asha@example.in",
 "values": [{"category": "email", "value": "asha@example.in"}],
 "consentIds": ["c-5521"], "receivedAt": "…", "verified": {"method": "signed-in", "by": "the app"}}

fox privacy consent withdraw --value email:asha@example.in [--consent c-5521] [--ref CM-77812] [--verified code]
```

What follows:

1. **The register.** A `withdrawal` request is filed in the register. Its
   person is kept by kind and last four; the values are not kept, as in
   erasure.
2. **The plan.** The plan is made on `main`:
   - each consent-based table where the person's rows are found, either by
     consent ID (where the entry has a consent column and IDs were given) or
     by the values;
   - the action each row will get;
   - the tables left, with why: another basis, kept by a law (the entry's
     `keep.reason` is `law`), or no rows found.
3. **The restriction.** If the request is verified, the planned rows are
   restricted at once, on `main` and every branch. Otherwise this waits until
   the verification is recorded.
4. **The erasure.** An erasure request is made from the plan, for the planned
   tables only:
   - under the GDPR its ground is `17b`;
   - an admin applies it, as every erasure is applied today, with its plan
     shown first.
5. **Who reads these tables.** The pipelines, realtime keys and masked readers
   that read the restricted tables are listed on the request.
6. **The links.** The restriction and the erasure are linked to the request
   as its actions.
7. **Closing.** The request closes, with what the person was told, when:
   - the erasure is applied; or
   - an admin records that the rows are kept and why, for example that the
     person consented again (which lifts the restriction).

**The proof.** `fox privacy consent show --value email:…` (and the console)
lists:

- each consent-based table where the person's rows are found;
- the consent ID each row carries;
- the notice versions the table's consent rests on, with the one in force
  when each row was written, where the table names a date column;
- the withdrawals recorded.

No value is shown beyond the categories and last four.

**Edition.** Enterprise, under its `dpdp` or `gdpr` feature, like the register
and erasure. Reading what was recorded stays free.

## 5. Build steps (one branch, one PR)

1. **Inventory fields.**
   - The inventory entry's three fields, with checks: the consent column
     exists and is text; a notice has a version and a date.
   - The gaps, in `fox check` and the dashboard.
2. **The scoped restriction.**
   - Restrict and lift for named tables, under either feature.
   - Enforced as 16.3's is: a forced, restrictive row-level policy for every
     SQL role, table owners included.
3. **The withdrawal.**
   - The plan, the register's `withdrawal` kind, the restriction (at once, or
     on verification) and the erasure request from the plan.
   - `fox privacy consent withdraw` and `show`, with the API routes for
     admins.
4. **The intake route** `POST /api/intake/consent`, for A2's intake key, with
   reading back the withdrawals that key filed.
5. **The console.**
   - The inventory's consent fields.
   - A Consent section on the Privacy page: record a withdrawal, a person's
     consent references.
   - Withdrawals in the Rights requests register.
6. **Tests.**
   - Unit tests in both editions.
   - A VM section covering:
     - a withdrawal by consent ID restricting one purpose's rows and not
       another's;
     - by values;
     - a law-kept table left;
     - the GDPR's 17b ground;
     - the intake key;
     - verification first.
   - A Playwright spec.

## 6. Limits, said plainly

- **Bypassing the restriction:** a superuser, a role with BYPASSRLS, and a
  partition queried directly are not held by a restriction, as 16.3 says
  already.
- **Rows FoxByte cannot match:** a row found by neither the consent ID nor the
  values (a value written another way, or held only in free text) is not
  restricted. The free-text search (4.3) lists such mentions for a person to
  decide, as an erasure does.
- **Earlier copies:** exports and backups made before the withdrawal are
  outside the restriction. Erasure's handling of earlier copies (F4 step 5)
  applies once the erasure is applied.
- **Reasonable time:** FoxByte cannot judge what is reasonable. It stops its
  own sessions at once on a verified withdrawal and records when.

## 7. Open questions (for the build, not blocking it)

- **Consenting again.** Should the application be able to file "consented
  again" with the intake key, lifting the restriction itself? This design has
  an admin lift it.
- **Purposes.** Should a withdrawal name purposes as well as consent IDs, for
  tables without a consent column whose entry lists one purpose among
  several? Inventory entries hold one purpose today.
