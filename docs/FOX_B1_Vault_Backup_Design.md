# The vault made production-ready: backups, a restore rehearsed, a standby (review follow-up B1)

Status: built (7 December 2026), on `feat/vault-backup`, as designed here
except where marked "as built". Proposed and agreed the same day. Everything
here is Enterprise, behind the `vault` feature, like the vault itself. Found
while building: the archive goes to a folder per vault database, named by its
system identifier, because a vault set up again with the same target mixed
its archive with the earlier one's and a rehearsal restored the old database;
`mc mirror` exits 0 with the bucket down, so every copy is checked (the
bucket looked at first, `mc diff` after); and a container made every minute
for the copy made a browser on the same machine (Chromium, on Linux) drop
its requests in flight, so the uploader stays up and each copy is a
`docker exec` in it.

## 1. What is asked

- **UIDAI Circular No. 14 of 2025, para 7(f):** high availability and
  disaster recovery for the Aadhaar Data Vault, at the same level of security
  as the vault itself.
- **The vault design (`docs/FOX_P13_Vault_Design.md`, section 13):**
  - back up the vault database with wal-g, like main;
  - a restore is useless without the keys it was made under, and the
    evidence says so;
  - a standby of the vault database comes later.
- **Today:**
  - `fox-vault-db` has no archiving and no wal-g settings, even though its
    image carries wal-g.
  - Nothing backs up the software token's files: nothing backs up the state
    directory at all.
  - The vault evidence's para 7(f) check, "the vault database is backed up",
    is never set, so 7(f) is always **not met**
    (`internal/branch/vaultevidence.go`).

## 2. Decisions (7 December 2026)

1. **Backups go to main's target, under a `vault/` prefix.**
   - There is nothing new to set up.
   - An admin may still give the vault a target of its own.
2. **A restore is rehearsed on main's schedule and on demand**
   (`fox vault backup verify`).
   - It restores into a throwaway container.
   - It reads a probe value back through a vault service holding the keys, so
     the backup and the keys are proven together.
   - The evidence records the last success.
3. **The vault's standby goes wherever main's goes**, on this machine
   (`fox ha`) or on a second one (`fox node`).
   - `fox ha failover` moves both.
   - The vault can also fail over on its own.
   - The HSM keys at the second node stay the customer's.
4. **This design is a PR of its own, first.**

## 3. What FoxByte does, and what it does not

**Does:**
- archives the vault database's WAL and takes base backups;
- copies them to the bucket, prunes them, and reports when they are late;
- proves a restore, keys included;
- keeps a standby and fails it over;
- seals the software token's files so an admin can keep them off the machine;
- reads all of this into the vault evidence, `fox check` and the console.

**Does not:**
- copy keys out of a real HSM. HSM vendors replicate keys between their own
  devices; FoxByte cannot, and does not try;
- put the software token's files in the bucket beside the ciphertext they
  open;
- run the DR site, or the dual links to the ASAs. Those stay the customer's
  declaration (`dr`).

## 4. How it works

### The vault's network stays sealed

`fox-vault` is a Docker network made `--internal`: nothing on it reaches
anything else, and it is the vault's main protection (UIDAI para 7(g)). wal-g
inside `fox-vault-db` therefore cannot reach the bucket, and nothing that can
reach the bucket ever joins that network.

- **Inside the network:** wal-g writes to a **staging volume**,
  `fox-vault-staging`, mounted into `fox-vault-db`. It uses file storage
  (`WALG_FILE_PREFIX`), encrypted with libsodium under main's backup key when
  main's target is encrypted.
- **Outside the network:** a short-lived **uploader** container on `dbnet`
  (as built: one long-lived uploader, `fox-vault-uploader`, idle between
  copies, each copy a `docker exec` in it. A container made and removed
  every minute changes the host's network interfaces each time, and
  Chromium on the same Linux machine drops every request in flight when
  they change: the console's own tests met it. The keys go in with each
  copy, so the container itself holds none.)
  - mounts the staging volume read-only (writable only on a second-machine
    standby, whose uploader fills it from the bucket);
  - holds the bucket's keys, which never enter `fox-vault-db`;
  - mirrors the staging volume to `<target root>/vault/<system identifier>/`
    (as built: one folder per vault database, so a vault set up again with
    the same target never mixes its archive with the earlier one's).
- **Who holds what:**
  - The vault database holds no bucket credentials.
  - The uploader cannot reach the vault database.
  - What crosses between them is wal-g's files: the database's pages, which
    hold the records as ciphertext. They are libsodium-encrypted again when
    the target is.

### Backups

- **WAL:**
  - `archive_mode=on`.
  - `archive_command=wal-g wal-push %p`, to the staging volume.
  - `archive_timeout=60`, as main has.
- **Base backups:**
  - `docker exec fox-vault-db wal-g backup-push`.
  - The control plane's backup scheduler takes one as it does main's:
    `FOX_BACKUP_INTERVAL`, default 24 hours.
  - A vault set up with no base backup gets its first at once.
- **The mirror:**
  - A loop in the control plane runs the uploader every minute while the
    vault is set up.
  - **The loss window is about two minutes:** a segment is closed within 60 s
    and uploaded within the next minute.
- **Pruning:**
  - The staging volume keeps the newest two full backups and the WAL after
    them, so it stays small. The vault holds tokens and ciphertext, not tables
    of data.
  - The bucket keeps `FOX_BACKUP_RETAIN` (default 7), pruned by `wal-g delete`
    run in the uploader against the bucket.
- **Its own target:**
  - `fox vault backup target set …` takes the same flags as
    `fox backup target set`.
  - `fox vault backup target clear` goes back to main's.
- **CLI:**
  - `fox vault backup now`
  - `fox vault backup list [--json]`
  - `fox vault backup status`
- **API:** `GET /api/vault/backups` and `POST /api/vault/backups`, admins only,
  in the security log as `vault.backup`.

### The software token's files

A restored backup opens only with the keys it was made under. For a real HSM
those are the customer's. For the software token they are files in
`<state>/vault/tokens`, and nothing copies them today.

- `fox vault token export --out FILE` writes them, with the token's PIN
  files, sealed under a passphrase the admin types. The seal is scrypt with
  AES-256-GCM, done in the engine.
- The admin keeps that file **somewhere other than the bucket**.
- `fox vault token import FILE` puts it back: on a rebuilt machine, or on a
  standby's node.
- `fox check` warns while the software token has never been exported, or has
  had a key added or rotated since the last export.
- A real HSM: nothing to export. The evidence says the customer's HSM must
  hold the same keys at the DR site (declaration `dr`).

### The restore, rehearsed

`fox vault backup verify`, and on main's schedule (`FOX_RESTORE_CHECK_INTERVAL`,
default 7 days), runs the whole path, the way main's check does:

1. **A probe:** the vault service stores a `text` value, `fox restore probe
   <random>`, as actor `fox:restore-check` with the purpose "restore check".
   It is in the access log like every call.
2. **Archived:** a WAL switch in the vault database; then wait until the
   uploader has mirrored that segment to the bucket.
3. **Pulled from the bucket, not the staging volume:** an uploader-style
   container copies `<root>/vault/` into a scratch volume. This proves the
   copy that matters, the one off the machine.
4. **Restored** into `fox-vault-check-db`:
   - on a throwaway `--internal` network, `fox-vault-check`;
   - from the scratch volume;
   - replayed to the end.
5. **Opened with the keys:**
   - A throwaway vault service on that network gets a copy of the token's
     files, or the HSM's settings, and a DSN for the restored copy.
   - It reads the probe's reference key back.
   - The check passes only when the value matches.
6. **Taken down:**
   - the throwaway containers, network and volume;
   - the probe deleted from the live vault, logged as such.

- **Result:** kept in `<state>/vault/restore-check.json`, shaped like main's
  `restore-check.json`. It is in the security log as `vault.restore_check`.
- **A failure says which step failed**, for example "restored, but the keys
  do not open it": a token replaced without an export, or an HSM missing the
  key.

### The standby

**On this machine (`fox ha enable`):**
- `fox-vault-standby` runs on the vault's own network, at the subnet's next
  free address, streaming from `fox-vault-db`.
- A replication role is let in only from that address. Nothing is added
  outside the network.
- The default `/29` subnet has room for it: database, service, standby.
- `fox vault setup` refuses a subnet too small for a standby once HA is on.

**On a second machine (`fox node join`):**
- The vault's network cannot publish a port, so the standby is fed from the
  bucket instead of over a connection: a **log-shipping standby**.
  - Its `restore_command` reads WAL from a staging volume on that node.
  - A downloader on that node mirrors `<root>/vault/` into that volume every
    minute.
- Its lag is the loss window plus a minute, about three minutes. `fox vault
  status` shows it.
- The node needs:
  - the bucket's keys. `fox node join` does not carry them today (its token
    holds the address, the replication password and the CA; shared state
    carries the account store only). So `fox vault standby token` on the
    primary prints a token of its own: the target's address and keys, and the
    backup key when the target is encrypted. `fox vault standby join TOKEN` on
    the second node takes it. It is a secret of the same class as `fox node`'s
    join token, and is shown once;
  - the token, by `fox vault token import`, or its own HSM holding the same
    keys.
- The vault service on that node is not started until a failover.

**Failover:**
- **`fox ha failover`:** promotes main's standby, then the vault's.
  - On this machine, the service's DSN is pointed at the standby and the
    service restarted.
  - On a second node, its vault service starts against the promoted copy.
  - Either part failing is said, and the other is not undone.
- **`fox vault failover`:** the vault's part alone.
- **`fox vault standby status`:** says where the standby is, its lag and its
  last WAL.
- **Who may:** whoever may run `fox ha failover` today, the machine's
  operator at the command line. Failover has no API route, and this adds
  none.

### What the evidence, `fox check` and the console read

**Vault evidence, para 7(f):** the one never-set check becomes three, each
*checked*:
1. **The vault database is backed up:**
   - the newest base backup within the backup interval;
   - WAL mirrored within the last 10 minutes.
2. **A restore was proven:** the last rehearsal passed, keys included, within
   twice the check interval.
3. **A standby is streaming or shipping:** its lag under 10 minutes.

The `dr` declaration stays. 7(f) is met when the three checks pass and `dr`
is declared.

**`fox check`:**
- `vault backup` fails when backups are late;
- `vault restore` warns when the rehearsal is stale, and fails when it
  failed;
- `vault standby` warns while there is none, or it lags;
- `vault token` warns about an unexported software token.

**Console, Vault page:** a section **Backups and standby**:
- the newest backup and the WAL mirrored;
- the last rehearsal, with a **Verify now** button;
- the standby and its lag;
- the token's export state.

## 5. Build steps (one branch, one PR)

1. **Backups:**
   - the staging volume and archive settings on `fox-vault-db`;
   - the uploader and its loop;
   - base backups in the scheduler, and pruning;
   - the vault's own target;
   - the CLI and API.
2. **The token:** `fox vault token export/import`, sealed; `fox check`'s
   warning.
3. **The restore rehearsal:** the six steps, the schedule, and the result
   file.
4. **The standby:**
   - on this machine, streaming;
   - on a second node, log shipping;
   - failover from `fox ha failover` and `fox vault failover`.
5. **The evidence's three checks, `fox check`, the console section, the
   OpenAPI spec and the docs:**
   - `docs/reference.md`
   - the vault design's section 13
   - the feature list and checklist
6. **Tests:**
   - **Go units:** the uploader's arguments carry no vault network; the
     database's carry no bucket keys; seal and unseal; the evidence checks.
   - **A VM section in the integration suite:**
     - backed up and mirrored;
     - verified with the software token;
     - verify fails after the token is replaced without an import;
     - a same-machine standby promoted and the service still reads;
     - the evidence's 7(f) checks.
   - **The HA suite:** a second node's log-shipping standby.
   - **A console test:** Verify now, and the section's states.
7. **Additive:**
   - Main's backups, restore check and HA change in no way.
   - A vault not set up adds nothing.
   - An install upgraded with a vault starts archiving on its next start. The
     vault database restarts once to take the archive settings, which the
     upgrade notes say.

## 6. Limits, said plainly

- **Up to about two minutes of vault writes** can be lost with the machine.
  Three, with a second node's standby.
- **A restore needs the keys.** With the software token, that means the
  exported file and its passphrase; lose both and the backups are ciphertext
  forever. The evidence and `fox check` say this.
- **The second node's standby needs the bucket.** If the bucket is down, the
  standby stops advancing, and `fox vault standby status` says so.
- **A real HSM's keys at the DR site** are the customer's, by the vendor's
  own replication.
- **The software token remains for trials and testing only**, as the
  evidence already says. Backing it up does not make it UIDAI-compliant.

## 7. Open questions (for the build, not blocking it)

- **Whether main's own standby on a second node should take the target from
  the same token.** Today, after a promotion, main archives to whatever
  target that node has (`walgEnv` reads the node's own), which is its local
  object store unless an admin set the same bucket there. The vault's token could
  close that gap for main too, but that changes main's HA path, so it is left
  for its own change.
- **Whether the probe's accesses should be hidden from the access-log report
  for people's values.** They are FoxByte's own calls, never a person's
  value. The proposal is to show them, labelled `fox:restore-check`.
