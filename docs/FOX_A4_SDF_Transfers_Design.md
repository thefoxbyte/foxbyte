# Significant Data Fiduciaries and where data goes (review follow-up A4)

Status: proposed (6 December 2026). The build follows once this is agreed, on
one branch, after A2 (the rights-request register) is merged. The law was read
on 6 December 2026 from the statutory text on dpdpa.com. That site's
commentary gives a different s.10 and deadlines Rule 13 does not set, so only
the statutory text was used. FoxByte's reading has not been reviewed by a
privacy lawyer.

## 1. What the law asks

**Significant Data Fiduciaries (s.10, Rule 13).**

- **s.10(1):** the Central Government notifies a business, or a class of
  businesses, as a Significant Data Fiduciary (SDF). It weighs the volume and
  sensitivity of the data, the risk to people's rights, sovereignty, electoral
  democracy, the security of the State and public order.
- **s.10(2)(a):** an SDF appoints a Data Protection Officer.
  - The DPO is based in India and answers to the board of directors or a
    similar body.
  - The DPO is the point of contact for grievances.
- **s.10(2)(b):** an SDF appoints an independent data auditor to evaluate its
  compliance.
- **s.10(2)(c):** an SDF carries out a periodic Data Protection Impact
  Assessment (DPIA) and a periodic audit.
  - The DPIA describes the people's rights and the purpose of processing.
  - It assesses and manages the risk to those rights.
- **Rule 13(1):** the DPIA and the audit happen once in every twelve months,
  counted from the date of the notification.
- **Rule 13(2):** whoever carries them out gives the Data Protection Board a
  report of their "significant observations". No template or contents are set.
- **Rule 13(3):** an SDF checks that its technical measures, algorithmic
  software included, are not likely to put people's rights at risk.
- **Rule 13(4):** personal data that the Government specifies, on a
  committee's recommendation, is processed so that neither it nor its traffic
  data is transferred outside India. No such data has been specified in what
  was read.

**Transfers outside India (s.16, Rule 15).**

- **s.16(1):** the Government may, by notification, restrict transfers to the
  countries it names. Transfers are allowed unless a country is named. The
  pages read cite no notified country.
- **s.16(2):** an Indian law that protects more, or restricts transfers more
  (a sector's rules), still applies.
- **Rule 15:** a transfer abroad meets whatever the Government sets by general
  or special order about making the data available to a foreign State or its
  agencies. The pages read cite no order.

**When this applies.**

- s.10 and s.16 come into force eighteen months after the Rules were
  published, about 13 May 2027.
- Rules 13 and 15 are read as falling in the same group, though this was not
  checked against the Gazette.

## 2. Decisions (6 December 2026)

1. **A prefilled DPIA and an audit pack.**
   - FoxByte writes the database's part of the DPIA for the DPO to finish.
   - It also bundles a period's existing evidence into one signed audit pack
     for the auditor.
   - It is not a DPIA register: risks, owners and sign-off stay in the DPO's
     own process (founders, 5 November).
2. **A map of where FoxByte sends data, with countries and India-only
   tables.**
   - Every place FoxByte itself sends data is listed with its endpoint.
   - An admin records each place's country. FoxByte suggests one from a cloud
     region where it can.
   - A table can be marked India-only. A per-table flow to another country is
     refused. A flow of the whole install (backups) warns.
3. **The SDF date, and a warning before each cycle is due.**
   - An admin records the date the business was notified as an SDF.
   - The pack's period defaults to each twelve-month cycle.
   - A warning goes out 30 days before each cycle ends.
4. **This design first,** as its own pull request. The build follows on one
   branch.

## 3. What FoxByte does, and what it does not

FoxByte gives what only the database knows:

- **The data:** what is held, for what, on what basis, for how long, and
  under which safeguards.
- **The risks it can see:** inventory gaps, personal data not masked, exposed
  Aadhaar numbers, failing hardening checks, late rights requests and open
  breaches.
- **The evidence:** what was done in the period, signed so that it can be
  checked.
- **Data leaving FoxByte:** where FoxByte itself sends data, and whether a
  table meant to stay in India would leave by it.

It does not:

- **Assess:** judge the risk to people's rights. That is the DPO's, and the
  DPIA's sections FoxByte cannot fill are left marked for them.
- **Audit:** the independent auditor does that.
- **Report to the Board:** FoxByte drafts nothing to the Data Protection
  Board under Rule 13(2). The report's observations are the auditor's.
- **Follow data after it leaves:** FoxByte does not see where an
  application, a client of the Gateway or a person's export takes data. The
  map says so.
- **Decide what Rule 13(4) covers:** that is the Government's. An admin marks
  the tables it covers once it is specified.

## 4. How it works

### The SDF status

```
fox dpdp sdf --notified 2027-06-01 --reference "G.S.R. …" --dpo "Name, dpo@acme.in" --auditor "Firm"   (admins)
fox dpdp sdf                     # the status, the current cycle, days left
fox dpdp sdf off --reason "…"
```

- **Cycles:** the notification date starts twelve-month cycles.
  - The status shows the current cycle and when it ends.
  - A cycle ends with a pack marked as given to the auditor; the status
    shows whether it has one.
- **Warnings:**
  - One goes to the breach register's signed webhook, if it is set, 30 days
    before a cycle ends and again at its end.
  - The console's DPDP pages and `fox check` warn the same way.
  - No new webhook setting is made.
- **Privacy:** the DPO and the auditor are names and contacts the business
  chooses to record. They are not personal data of the people the database
  holds.
- **The record:** a change to the status is in the security log.

### The DPIA, prefilled

```
fox dpdp dpia [--cycle current|<n>] [--json | --md] > dpia.md
```

The DPIA is a document in sections, following s.10(2)(c)(i). Each section
says where its content came from, and those FoxByte cannot fill are marked
**For the DPO**.

1. **The processing.**
   - From the inventory (11.1): each table with confirmed personal data, its
     basis, purpose, whose data, children's data and retention.
   - From A3, once built: the consent column and the notice versions.
2. **The people's rights.**
   - The rights the Act gives (ss.11–14), each with how it is served here:
     access, correction and erasure (11.2, 16.2–16.3), grievances and the
     register's clock (A2), nomination, and withdrawal of consent (A3).
   - The register's counts for the cycle: filed, closed, late.
3. **The safeguards.** Rule 6's evidence, clause by clause (11.4), and, under
   the GDPR as well, its Article 32 view.
4. **The risks FoxByte sees,** each with its count and where it was found:
   - inventory gaps (a confirmed column with no entry);
   - confirmed personal data no masking rule covers, where masking is on;
   - Aadhaar numbers held outside the vault (4.5's exposure report);
   - failing hardening checks at the basic level (3.2);
   - rights requests late or near their date (A2);
   - breaches open or past a deadline;
   - tables marked India-only with a flow abroad;
   - access reviews not signed off (4.9).
5. **Where data goes:** the map below.
6. **For the DPO:** each risk's likelihood and severity to the people, how it
   is managed, the measures planned, and the algorithmic software used on the
   data (Rule 13(3)). These are left blank with headings.

### The audit pack

```
fox dpdp audit-pack [--cycle current|<n> | --since <date> --until <date>] > pack.json
fox dpdp audit-pack verify pack.json
```

- **The document.** One JSON document, `fox-audit-pack/1`, for the period.
  - **Inventory:** the inventory as it stood at the period's end, and its
    history in the period.
  - **The DPIA:** as above.
  - **Evidence:** the safeguards evidence (Rule 6), and the audit log's
    evidence (F6), with the chain and anchors checked.
  - **Integrity:** the Blackbox's integrity on every branch.
  - **What was done in the period:** erasures and their evidence, retention
    runs and notices, the rights register, the breach register with its
    clocks and drafts, access-review campaigns and their decisions, the
    vault's evidence (where the vault is set up), and the hardening report.
  - **Transfers:** the map.
- **Signing.**
  - The pack is signed with the install's anchor key, the Ed25519 key that
    already signs the audit log's anchors.
  - The public key and key ID are included. `verify` and the existing
    `fox-verify` check it with no access to the install.
- **No values.**
  - The pack holds no personal data beyond what each piece already shows:
    categories, places, counts, the last four.
  - Statement text never appears, as in the audit log's evidence.
- **Given to the auditor.**
  - `fox dpdp audit-pack given <hash> --to "Firm"` records that the pack went
    to the auditor, which closes the cycle.
  - It is in the security log.
- **Console.** The DPDP pages gain an SDF section: the status and cycle,
  Download DPIA, Download audit pack, and Mark as given.

### The transfers map

```
fox dpdp transfers                          # every place FoxByte sends data, its country, the tables that go there
fox dpdp transfers country <place> IN|<ISO code> --reason "…"
fox dpdp india-only <schema.table> --reason "…" [--off]
```

**The places** are the ones FoxByte configures itself. Each one shows its
endpoint and whether it carries the whole install or named tables.

| Place | What goes | Where FoxByte learns it |
|---|---|---|
| The backup target | the whole install: WAL, base backups, anchors | `fox backup target` (endpoint and region) |
| The audit log's forwarding | the audit records (statement text is never forwarded) | `fox audit-log forward` |
| Webhooks (retention, breach, rights) | notices: places, counts, row keys, never values | each feature's `notify` setting |
| Realtime | the change feed of the tables enabled for it | `fox realtime enable` (the subscriber's location is not known) |
| Lakeflow, once built (2.5) | the tables it is given | its setting |
| Pipelines' sources (inbound) | data coming in, held abroad at its source | the pipeline's source |

**Countries.**

- An admin records each place's country.
- For AWS, GCP and Azure endpoints, FoxByte suggests the country from the
  region (for example `ap-south-1` is IN and `eu-west-1` is IE). A MinIO,
  self-hosted or custom endpoint gets no suggestion.
- A place with no country recorded is a gap, warned about like the
  inventory's gaps.
- The install itself has a country too, recorded the same way.

**India-only tables** (Rule 13(4), and any stricter sector rule under
s.16(2)):

- **Per-table flows:**
  - realtime refuses to enable an India-only table for a place whose country
    is not IN, or has none;
  - Lakeflow will do the same once it is built;
  - a flow already running when the table is marked is stopped and listed.
- **Whole-install flows:** a backup target outside India, or with no country,
  warns in `fox check`, the dashboard and the DPIA. Backups are not stopped:
  stopping them would put the data itself at risk.
- **The record:** marking and unmarking are in the security log, with the
  reason.

**Countries named under s.16(1).**

- Once the Government notifies countries, an admin can list them:
  `fox dpdp transfers restricted <ISO code>… --reference "…"`. FoxByte ships no
  list of its own.
- A place in a restricted country warns, for every table, as a whole-install
  flow does.

**Edition.** Enterprise, under its `dpdp` feature, like the inventory and the
safeguards evidence. Reading the transfers map and verifying a pack stay free.

## 5. Build steps (one branch, one PR)

1. **The SDF status:** its record, cycles and warnings (`fox check`, the
   breach webhook, the console).
2. **The transfers map:**
   - the places FoxByte configures, countries suggested from regions,
     recorded with reasons;
   - India-only tables, refused for realtime and warned for backups;
   - the s.16(1) list an admin enters.
3. **The DPIA:** prefilled from the inventory, the registers and the
   reports, with the DPO's sections left marked; Markdown and JSON.
4. **The audit pack:**
   - assembled from the existing evidence for a period, signed with the
     anchor key;
   - `verify`, and `fox-verify` taught the pack;
   - marked as given.
5. **The console:** the SDF section and the transfers map on the DPDP pages.
6. **Tests:**
   - unit tests in both editions;
   - a VM section covering the status and cycle, a warning before due, the
     map with a bucket's region suggested, an India-only table refused for
     realtime and warned for an IE backup target, a DPIA prefilled, and a
     pack signed, verified offline, tampered with and caught, then given;
   - a Playwright spec.

## 6. Limits, said plainly

- **The DPIA is not complete.** Only the database's part is filled; the
  assessment is the DPO's.
- **The pack is evidence, not an audit.** It shows what FoxByte recorded. It
  says nothing of the business's systems outside the database.
- **The map has gaps.** It covers only the places FoxByte sends data itself.
  Applications, Gateway clients, MCP clients and people's exports take data
  where FoxByte cannot see.
- **Countries are declared.** A country is what an admin records. A
  suggestion from a region is not proof of where the provider keeps the data.
- **Traffic data.** Rule 13(4) covers traffic data as well. FoxByte's own
  logs stay on the install, but its forwarding and webhooks carry metadata
  (places, times), so the map lists them.
- **Signing.** The anchor key is on the install. Someone holding root there
  could sign a false pack, as the audit log's design already states.

## 7. Open questions (for the build, not blocking it)

- **Cycles.** Should a cycle without a pack marked as given be flagged in the
  next cycle's DPIA as a finding?
- **Gateway clients.** Should the DPIA list Gateway and MCP clients'
  addresses for the period (from the audit log), as a hint of where data was
  read from? They are addresses, not countries, and may be personal data
  themselves.
