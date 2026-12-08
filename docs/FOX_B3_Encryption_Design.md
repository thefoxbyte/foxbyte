# Encryption at rest, with the customer's own key (review follow-up B3)

Status: built (8 December 2026; proposed 7 December). Enterprise, behind a
new `encryption` feature. What building it changed is in the build notes
below each section; the feature is C9 in `docs/FOX_Feature_Implemented.html`.
Section 5 began with a prototype on the test VM (Gate 0), because four of the
ZFS behaviours this relies on had not been tried in FoxByte's own layout.

## 1. What is asked

- **The outside DPDP review (5 December):** FoxByte has no encryption at rest.
  The data, its WAL archive and the local backups sit in plain text on the
  machine's disk.
- **DPDP Rules, Rule 6(1)(a):** reasonable security safeguards, "such as
  securing of personal data through encryption".
  - The safeguards evidence (`fox dpdp safeguards`) has a
    `disk-encryption` clause.
  - Today it can only be *declared* ("name how: LUKS, the cloud's volume
    encryption, …"), never checked.
- **UIDAI Circular 14/2025** asks the same for any copy of Aadhaar numbers
  outside the vault.
- **The review's own note:** `pg_tde` is not the quick route it looks like.
  It needs Percona's patched server. ZFS, which FoxByte already runs on,
  encrypts natively.

## 2. Decisions (7 December 2026)

1. **The key is the customer's.**
   - A random data key unlocks the pool.
   - It is stored on the machine only wrapped by a key the customer holds: a
     cloud KMS, HashiCorp Vault's Transit engine, or the PKCS#11 HSM the
     vault already uses.
   - Revoking that key in the KMS makes the data unreadable after the next
     restart: this is bring-your-own-key.
2. **Unlocked automatically at `fox start`.** A reboot needs nobody. This
   protects a stolen disk, a copied disk image or a discarded volume. It does
   not protect against root on the running machine, and FoxByte says so
   wherever it reports encryption.
3. **Existing installs are migrated, guided.**
   - `fox encryption migrate` copies main and every branch into encrypted
     datasets, checks the copies, then swaps them in.
   - It needs twice the space and a short stop, and refuses when the space is
     not there.
4. **Scope of the first version:**
   - the ZFS pool (main, its branches, the HA standby, an upgrade's held
     copies);
   - **the local object store** (the WAL archive and base backups when they
     stay on this machine);
   - **the state directory** (accounts, key hashes, the security log,
     anchors, settings).
   - Not yet: other Docker volumes (the vault database's values are
     already encrypted by its HSM), and Windows, whose btrfs has no
     encryption of its own (LUKS would be a later step).
5. **A design PR first, like B1.** Then one branch and one PR, with the full
   suites run once before it.

## 3. What FoxByte does, and what it does not

| | Protected |
|---|---|
| A disk, image, snapshot or backup volume taken away from the machine | yes: unreadable without the customer's key |
| A machine rebooted after the customer revoked or disabled their key | yes: it stays locked; nothing starts |
| The local object store's copy of every WAL segment and base backup | yes |
| Accounts, API key hashes, the security log, anchors, settings | yes |
| Root, or anyone who can read memory, on the running machine | **no**: the data is unlocked while it runs |
| Someone with a branch's credentials | **no**: encryption at rest is not access control |
| Backups sent to another machine's bucket | already: FoxByte's client-side backup key (`fox backup key`), recommended with this |
| The vault's values | already: the HSM encrypts them; its database volume is not in this version |

Every place that reports encryption (`fox encryption status`, `fox check`,
the evidence, the console) says the second-to-last "no" in one sentence. It
is the same honesty as the Blackbox record's "unsigned" line (B2).

## 4. How it works

### The keys

- **The data key.** 32 random bytes, made once at `fox encryption setup`.
  ZFS uses it as each encryption root's wrapping key (`keyformat=raw`). ZFS
  keeps its own master key per encryption root, wrapped by this one.
  - So replacing the data key is a `zfs change-key`: seconds, no data
    rewritten.
  - The data key is never written to disk in plain text. It is held in the
    engine's memory only while it unlocks, then dropped.
- **The wrapped data key, and how to unwrap it**, live in a boot file
  outside everything encrypted:
  - the file is `/etc/dbengine/encryption.json` (root, 0600, in a 0755
    directory so an unprivileged `fox` can see the install is encrypted),
    because the
    state directory is itself encrypted;
  - it holds the provider, its settings (no secrets), the wrapped key, the
    key's id and when it was made.
  - Secrets a provider needs (a token, a PIN) are named by a file path or
    an environment variable, never stored in it.
- **Providers**, each two operations, wrap and unwrap:
  - `vault-transit`: HashiCorp Vault's Transit engine over HTTPS (`encrypt`
    and `decrypt` on a named key); a token from a file or `VAULT_TOKEN`.
  - `aws-kms`: AWS KMS `Encrypt` and `Decrypt` on a key ARN, with the
    machine's role or keys from the environment.
  - `pkcs11`: the customer's HSM, the same library, token and PIN file the
    vault takes (the PIN file kept outside the state directory). PKCS#11 needs cgo, and `fox` is built without it, so the
    unwrap runs in a one-off container from the vault's own image, which
    has the library. It runs at start only, never on a schedule (Chromium
    drops requests when containers come and go; B1 learned that).
  - `command`: any program that reads the key on stdin and writes the
    result on stdout. This covers GCP KMS, Azure Key Vault, a TPM, Clevis
    and Tang, without FoxByte carrying each.
  - Open question 1 asks which of these ship in the first PR.
- **Revocation is the customer's.** FoxByte never caches the unwrapped key
  between starts. Revoke or disable it at the KMS, and the next `fox start`
  fails at the unwrap, saying which provider refused and why.

### What is encrypted, and how

ZFS encrypts per dataset. Everything below is an **encryption root** with the
same data key, `aes-256-gcm`, `keyformat=raw`, `keylocation=prompt` (the
engine feeds the key on stdin):

| Dataset | Mounted at | Holds |
|---|---|---|
| `dbpool/branches` | `/dbpool/branches` | main and every branch: clones inherit the encryption |
| `dbpool/standby` | (as now) | the HA standby on this machine |
| `dbpool/audit` | `/dbpool/audit` | pgAudit's logs, one directory a database (added in the build: the logs can name tables, roles and statements) |
| `dbpool/objstore` | `/dbpool/objstore` | the object store's data, bind-mounted into its container instead of the `objstore-data` volume |
| `dbpool/state` | the state directory | `auth.db`, anchors, settings: everything under `~/.fox` (`brand.StateDir()`) |
| `dbpool/branches/.lot-<from>` | — | a PostgreSQL upgrade's held copies, inside the root (Gate 0, finding 2) |

- Dataset names do not change. `dbpool/branches` stays the base every
  branch path is built from, so no code that names a branch changes.
- Clones, snapshots, `zfs send` between them, and the pipeline snapshots all
  stay within one encryption root and need nothing new.
- **A held copy is the exception.** A PostgreSQL upgrade moves a branch out
  to `dbpool/<lot>`, and ZFS does not rename a dataset out of its encryption
  root. Gate 0 showed there is no way round it (finding 2), so on an
  encrypted install the lot is `dbpool/branches/.lot-<from>`, inside the
  root. A branch name cannot start with a dot, and branch listings skip
  names that do. Plain installs keep `dbpool/<lot>` as now.

### Nothing starts before the unlock

This is the part that can lose data if it is wrong.

**What goes wrong today, if the pool is simply locked:**
- Docker restarts FoxByte's containers at boot (`--restart unless-stopped`),
  before anything of FoxByte's runs.
- The branches are bind-mounted with `-v`, which makes a missing source
  directory.
- So `pg-main` would start on an empty directory where its locked dataset
  should be mounted. Postgres would initialise a new, empty database there,
  and the later mount would fail or hide it.

**On an encrypted install:**
1. Every container Docker restarts at boot is started with
   `--mount type=bind,source=…`, which refuses a missing source: Postgres
   (main, branches, the standby), the object store, and the vault's
   service and database, whose files are in the state directory. Each
   source exists only inside its mounted dataset:
   - Postgres binds `<mountpoint>/pgdata` to its `PGDATA`, not the
     mountpoint, so the layout inside a dataset is unchanged;
   - the object store binds `/dbpool/objstore/data`, made at setup.

   A container restarted at boot fails to start and waits; it does not make
   a database. Plain installs keep their `-v` binds, byte for byte.
2. `fox start` unlocks first, before Provision does anything else:
   - read the boot file;
   - unwrap the key;
   - `zfs load-key` each root;
   - `zfs mount -a`;
   - check a marker file in each dataset;
   - then start the containers as now.
3. **The state directory** is mounted over `~/.fox`.
   - While it is locked, every `fox` command except `start`, `encryption
     status` and `encryption unlock` refuses: "this install is encrypted and
     locked: run `fox start`".
   - The check is a marker file only the mounted dataset has. So nothing is
     written into the empty directory underneath, where a later mount would
     hide it.
   - `brand.StateDir()` renames a retired state directory when `~/.fox` is
     missing. On an encrypted install it never does that while locked.
4. **The control plane, the gateway and the reaper** are started by
   `fox start` after the unlock, as now. They never run against a locked
   install.

Gate 0 proved step 1 on the VM (finding 1). Docker does not retry a
container whose mount it refused at boot, so `fox start` starts each one
after the unlock, as Provision already does for a stopped container.

### Setting it up on a new install

```
fox encryption setup --provider vault-transit --vault-addr https://… --key fox-data --token-file /root/vt
fox encryption setup --provider aws-kms --key arn:aws:kms:ap-south-1:…:key/…
fox encryption setup --provider pkcs11 --hsm-lib … --token … --pin-file …
fox encryption setup --provider command --wrap "/usr/local/bin/mykms wrap" --unwrap "/usr/local/bin/mykms unwrap"
```

- **Before anything is made encrypted**, `setup` checks the provider:
  - it wraps a test value and unwraps it again;
  - it prints the key's id;
  - it asks for `--yes`.
- **Then it makes the encrypted datasets.**
  - On an install that has no data yet (the pool is new), that is all.
  - With data, it says to run `migrate`.
- **It is recorded in the security log** (`encryption.setup`), with the
  provider and the key id, never the key.

### Migrating an install that has data

`fox encryption migrate` (plan first, `--yes` to run):

1. **Plan:**
   - it lists what will be copied and the space each copy needs;
   - it refuses when the pool has less free space than all of them together
     plus a margin, since the plain copies stay until `--finalize`.
2. **Copy while running:**
   - a snapshot of each dataset;
   - `zfs send -R | zfs receive -o encryption=on -o keyformat=raw
     -o keylocation=file:///dev/fd/3 …` into a new encryption root beside it
     (`dbpool/branches.enc`, `dbpool/objstore`, …). The key goes on a pipe
     (fd 3), because stdin carries the stream; it never touches the disk.
     `keylocation` is set back to `prompt` after;
   - **never** a receive under an encrypted parent without
     `-o encryption=on`: Gate 0 showed such a copy stays plain (finding 3).
     Every copy's `encryptionroot` is checked before the swap, and the swap
     is refused if any dataset is not encrypted;
   - the object store's volume and the state directory are copied file by
     file into theirs.
3. **Stop:**
   - the containers and servers stop;
   - an incremental send of what changed since the snapshot;
   - a check: every snapshot's GUID against its source's, the object
     store's and the state directory's files (step 3 in section 5 says why).
4. **Swap:**
   - the plain datasets are renamed aside (`dbpool/branches.plain`);
   - the encrypted ones take their names;
   - the containers are made again with `--mount`;
   - `fox start`.
5. **Keep, then drop:**
   - the plain copies stay until `fox encryption migrate --finalize`, like
     `fox pg upgrade --finalize`, so a failed check can go back with
     `--rollback`;
   - `migrate` says plainly that the plain copies are still on the disk
     until then.

What is not carried, and why:
- Branch clones stay clones: Gate 0 showed `zfs send -R | receive
  -o encryption=on` keeps each clone's origin (finding 3), so the copy needs
  about main's size plus what the branches changed, not one full copy per
  branch.
- A held upgrade lot is refused. Finalize or roll back the upgrade first.

### Rotation

- `fox encryption rotate`:
  - makes a new data key;
  - runs `zfs change-key` on each root;
  - wraps the new key and replaces the boot file.
  
  It takes seconds, and no data is rewritten. It is logged to the security
  log.
- `fox encryption rotate --wrap-only` re-wraps the same data key, for when
  the customer has rotated or replaced the key at their KMS.
- **The limit:** ZFS's own master key under each root never changes without
  a send and receive. That is a ZFS limit, and it is said in
  `fox encryption status`.

### Everything else that touches the pool

- **Branches:** created, deleted, reset, cloned, restored and remade as now;
  everything is inside the encryption root.
- **The HA standby on this machine:** `dbpool/standby` is its own root,
  loaded with the same key.
  - On a failover, the promoted standby is already encrypted.
  - `fox ha enable` on an encrypted install makes it encrypted.
- **A second machine's standby** (B1's bucket-fed standby, and main's own
  through `fox node`) has its own pool. That pool is encrypted only if that
  machine was set up with `fox encryption setup` too; the token's
  instructions say so. Open question 3 asks whether joining should require
  it.
- **Backups to another machine's bucket:** unchanged. They are encrypted
  client-side when a backup key is set. `fox encryption setup` warns when
  it is not, because otherwise the encrypted pool's data leaves the machine
  in plain text.
- **Exports** (`fox export`) write a tar outside the pool, as now: plain,
  and the command says so on an encrypted install.

### The licence

- **Unlocking is never refused on the licence.** An install whose licence
  lapsed still starts and serves its data, the same rule as "reading is
  free".
- `setup`, `migrate` and `rotate` need the `encryption` feature.
- `status`, `unlock` and `migrate --rollback` never do.

### What reports it

- **`fox encryption status [--json]`:**
  - each dataset: encrypted, the encryption root, key loaded;
  - the provider and key id, when the key was last rotated;
  - the boot file, and that the last unlock worked;
  - the one-sentence limit.
- **`GET /api/encryption`** (admins; read-only).
- **`fox check`**, a line *encryption at rest*:
  - ok when every dataset in scope is encrypted and its key is loaded;
  - FAIL when one is plain on an install that has set up encryption (a
    migration left unfinished);
  - ok with a note on an install that has not set it up.
- **The safeguards evidence (Rule 6(1)(a)):**
  - a checked line, "The databases, the local backups and FoxByte's own
    state are encrypted at rest with the customer's key (<provider>, key
    <id>)";
  - the `disk-encryption` declaration stays for what FoxByte does not cover
    (the root disk, the vault's volume, other machines).
- **The console:** the Hardening page gains an *Encryption at rest* panel
  showing the status above, read-only. Setting it up is a CLI step: it
  involves the machine's own files and the provider's credentials.

## 5. Build steps

**Gate 0, a prototype on fox-test.** Scripts only, no product code; run on
8 December 2026 (results below). It proves or disproves the four things the
design leans on:
1. A locked install rebooted: Docker's containers on `--mount` sources
   fail rather than initialise a database. The same check runs on `-v`, to
   show today's danger.
2. Clones, `zfs promote`, `zfs rename` within one root, and the upgrade's
   move out to a lot.
3. Whether `zfs send -R | receive -o encryption=on` keeps clones as clones.
4. The cost: pgbench on main, plain and encrypted, on the VM's file vdev.
   Expected to be a few percent with AES-NI or ARMv8 crypto. It is
   measured and written into this document (below: about 37% on writes on
   ARM, where OpenZFS has no accelerated AES-GCM).

### Gate 0 results (8 December 2026)

Run on fox-test: Ubuntu, kernel 7.0.0-38, OpenZFS 2.4.1, aarch64 (Apple
silicon under Lima, 4 CPUs), a throwaway pool on a 6 GB file vdev, the
`postgres-walg:18` image under the `fox-default` AppArmor profile. The
pool, containers and key were removed after.

1. **A locked install rebooted.** Two Postgres containers, each with a
   marker row, both `--restart unless-stopped`, both in one encryption
   root, then the VM restarted with the key not loaded:
   - **`-v` on the mountpoint (today):** Docker made the missing directory
     on the plain dataset underneath and Postgres initialised a new, empty
     database there (11 MB, no marker table). The unlock's `zfs mount -a`
     then succeeded over it (`overlay=on`, the Linux default) and hid it. A
     restarted container saw the real data again, but anything written in
     between went into the hidden database. **The danger is real.**
   - **`--mount` on `<mountpoint>/data` (this design):** the container
     refused to start ("failed to fulfil mount request: … no such file or
     directory") and nothing was written. Docker did not retry it
     (`RestartCount` 0). After the unlock, `docker start` brought it up
     with its marker row.
2. **Clones and moves.**
   - Inside one root, all of these work: snapshot, clone (the clone's
     `encryptionroot` is the parent's), `zfs promote` both ways, and
     `zfs rename`.
   - **Out of the root, every move is refused** ("cannot move encrypted
     child outside of its encryption root"):
     - to a plain lot (today's stash);
     - to a lot that is its own root with the same key.
   - `zfs change-key` can make main its own root, which then moves. But
     **"Keys cannot be changed on clones"**, and main's clones stay tied to
     it, so a branch can never leave.
   - A lot *inside* the root (`branches/.lot-pg17`) takes main and its
     clones and gives them back, data intact. The design uses that.
3. **Migration by send and receive.**
   - `zfs send -R | zfs receive -o encryption=on -o keyformat=raw` makes a
     new root and **keeps clones as clones**: the branch kept its origin and
     used 168 KB, not another copy of main.
   - The key can go on fd 3 (`keylocation=file:///dev/fd/3`), so it never
     touches the disk.
   - An incremental `send -R -I … | receive -F` into the encrypted copy
     works (the stop step).
   - After `unload-key`, `load-key` from stdin and `mount -a`, the copy is
     whole.
   - **A trap:** the same stream received *under* an encrypted parent,
     without `-o encryption=on`, came out **unencrypted** (`encryptionroot`
     empty). A rename into place does not change that. Section 4 now
     requires the option and checks every copy before the swap.
4. **The cost** (pgbench scale 30, 8 clients, 4 threads, 45 s a run,
   alternating plain and encrypted datasets on the same pool, `lz4` on both):

   | Workload | Plain, tps | Encrypted, tps | Change |
   |---|---|---|---|
   | Read and write (TPC-B), mean of 6 runs | 4,490 | 2,816 | **−37%** |
   | Read only (`-S`), 2 runs | 61,417 / 72,675 | 51,881 / 70,219 | −16% / −3% |
   | Initialise scale 30 | 2 s | 7 s | |
   | Count 3 M rows after a restart (from the ARC) | 183 ms | 154 ms | none |

   **Much more than the few percent expected, and the reason is the
   platform:** on aarch64, OpenZFS 2.4.1's crypto has only its `generic`
   implementations (`icp_aes_impl` and `icp_gcm_impl` both offer `cycle
   fastest generic`), with no ARMv8 crypto. On x86-64 it uses AES-NI and
   PCLMULQDQ/AVX for GCM, where the published cost is a few percent. Gate 0
   had no x86 machine; the build's suite run on an x86 runner measures it.
   Reads served from the ARC are decrypted once, so warm reads cost little.
   Writes pay on every block.

**What the build changed (step 2, 8 December 2026),** each seen on fox-test:
- `dbpool/audit` is encrypted too;
- Postgres binds `pgdata` inside its dataset rather than a new `data`
  directory, which keeps every dataset's layout as it is;
- the vault's service and database bind with `--mount` too: a locked
  reboot showed Docker making their directories, as root, in the empty
  directory under the locked state;
- the unlock warns when anything is found in that directory before it
  mounts over it;
- a PostgreSQL upgrade is refused on an encrypted install until its held
  copies move inside the root (done: see "PostgreSQL upgrades" below).

**What the build changed (step 3, 8 December 2026),** each seen on fox-test:
- the check compares every snapshot's GUID with its source's, which a send
  and receive keeps only for the same blocks, instead of the Blackbox head
  and row counts: it covers every database and branch at once, and needs
  none of them running. The object store's files are compared with
  `diff -rq`, the state directory's as at setup;
- every dataset under each copy must have that copy as its encryption root:
  a branch made during the copy reaches the copy in the incremental stream
  as a new dataset, which ZFS receives plain, and the migration is then
  refused and its copies removed, to be run again;
- the plan refuses when the pool's free space is less than all the copies
  together plus 10% and 512 MB, and refuses HA (on, or failed over), a held
  upgrade lot, and any dataset on the pool it does not know (an earlier
  migration stopped half-way);
- it does not estimate the stop: on fox-test it was 2–3 s with writes going
  on all the while, and every acknowledged write was in the encrypted copy;
- the reservations are not copied; main's is set again when it starts;
- a failure before the swap removes the copies and leaves the install as it
  was; a failure in the swap undoes the renames first;
- `--rollback` needs no licence and no key, so it works on a locked install
  too. The migration's own audit event was in the encrypted state directory
  and goes with it; the rollback's event names when the migration was.

**What the build changed (step 4, 8 December 2026),** each seen on fox-test:
- a rotation writes its new boot file beside the old one
  (`encryption.json.rotating`) before any `change-key`, and renames it over
  the old one last. If it stops half-way, the unlock tries both keys on
  each root and warns, `status` and `fox check` fail on it, and running
  `rotate` again finishes it with the same new key. On fox-test a half
  rotation made by hand (two roots on a new key) unlocked after a reboot,
  and `rotate` finished it;
- a full rotation of four roots took 0.13 s;
- `--wrap-only` with provider flags moves the data key to another key or
  provider (checked with a test wrap first); without them it wraps again
  with the boot file's. Provider flags without `--wrap-only` are refused:
  the two are separate steps;
- `status` reads only the boot file and ZFS, and the security log for the
  last unlock only when unlocked: a locked install's log is in the locked
  state directory, and opening it there would write into the directory the
  mount hides;
- `fox check` warns, rather than fails, while a migration's plain copies
  are kept, and points at `--finalize`;
- the evidence line appears only where encryption at rest is set up: an
  install without it reads exactly as before. The local backups' line then
  says they are in the encrypted object store;
- `fox backup export` notes when an encrypted install's tar lies outside
  the encrypted datasets (`--out` elsewhere, or copied to the host). The
  default place, `exports/` in the state directory, is inside;
- the console panel sits at the foot of the Hardening page, after the
  branch report, so the report's layout is unchanged.

**What the build changed (the pkcs11 provider, 8 December 2026),** each
seen on fox-test with SoftHSM2:
- `fox-vault keywrap wrap|unwrap` in the vault's image (revision 5):
  AES-256-GCM under an AES key on the token, made at setup when the token
  has none by that label (sensitive, not extractable); an unwrap never
  makes one. `fox` runs it with `docker run --rm` for one call, as root in
  the container to read a root-only PIN file, with every source
  `--mount`ed and the PIN file read-only;
- the settings are the vault's (`--hsm-dir`, `--hsm-lib` inside it,
  `--token`, `--pin-file`) and `--key`, plus `--hsm-env-file` for what the
  HSM client needs. The PIN file, the directory and the env file are
  refused inside the state directory: it is locked when the unlock needs
  them. So the vault's own software token, which lives there, cannot be
  this key; an HSM, or a token kept elsewhere, can;
- the unlock finds or builds the vault image at each start;
  `FOX_VAULT_IMAGE_CONTEXT`, which names the checkout to build it from, was
  read without its prefix and never worked (the suites run from the
  repository, where the fallback finds it). Fixed;
- the boot file's format is `encryption-boot/1` and the key check's label
  names no product: both are stored, in effect.

**What the build changed (PostgreSQL upgrades, 8 December 2026),** each seen
on fox-test (`make integration-pg-upgrade`: 73 passed; `make
integration-pg-upgrade-encrypted`: 84 passed):
- `fox pg upgrade` runs on an encrypted install. Its held copies are
  `dbpool/branches/.lot-<from>`, inside the branches' encryption root; a
  plain install keeps `dbpool/pre-upgrade-pg<from>`. `fox branch list` and
  the per-branch usage skip the dot-name, and `--rollback`/`--finalize`
  find a lot by either name;
- an upgrade is refused while `fox encryption migrate` still keeps its
  plain copies (a rollback of the migration would undo it), and
  `fox encryption migrate --rollback` is refused while an upgrade's lot is
  held;
- `fox uninstall` removes the boot file with the data. Left behind, it made
  the next install read as encrypted and locked; with `--keep-data` it stays;
- the pg-upgrade suite has an encrypted mode, `PG_UPGRADE_ENCRYPTED=1`
  (`make integration-pg-upgrade-encrypted`, an Enterprise build): it
  migrates the filled PostgreSQL 16 install, then upgrades, rolls back,
  upgrades and finalizes, checking the lot's encryption root, `encryption
  status`, `fox check`, and that every dataset is still encrypted.

**What the build changed (open questions 2 and 3, decided 8 December
2026),** each seen on fox-test:
- **a recovery copy, offered and never required:** `fox encryption recovery
  export --out FILE` seals the data key under a passphrase (scrypt, then
  AES-256-GCM, format `encryption-recovery/1`), refused inside the
  encrypted data it has to open; `fox encryption recovery import FILE
  --provider …` opens it, checks the key against the boot file's key check
  and asks ZFS without loading it (`zfs load-key -n`), then wraps it with
  the new provider. With no boot file (a machine rebuilt around its data
  disk) the roots are found on the pool. The import never asks for a
  licence. The boot file records the last export; after a full rotation,
  `status`, `fox check` (warn) and the console say that copy opens nothing
  now. On fox-test: exported; the provider's key deleted and a reboot left
  the data locked; the copy imported with a new key and `fox start`
  unlocked with the data intact; after a rotation the old copy was refused;
  with the boot file removed too, the old copy was refused by ZFS and the
  current one found all four roots;
- **entries made while locked:** the security log is in the locked state
  directory, so an import made then was not recorded. Such entries now wait
  in `<boot file>.log-pending` and the next unlock writes them (seen on
  fox-test); `fox uninstall` removes that file with the boot file;
- **a second machine is warned, not refused:** the join token says whether
  the primary is encrypted. A plain machine joining an encrypted primary
  is told its copy will be plain. Afterwards `fox encryption status`, `fox
  check` (warn) and the console say so. An encrypted primary that publishes
  Postgres for a standby notes that the standby's copy is encrypted only
  if it was set up first.

**What changed in this document because of Gate 0:**
- the upgrade lot moves inside the root on encrypted installs (section 4,
  "What is encrypted");
- the migration requires `-o encryption=on`, feeds the key on fd 3, and
  checks every copy's `encryptionroot` before the swap; clones stay clones;
- `fox start` starts the containers Docker refused at boot;
- the state directory is `~/.fox`, not `~/.foxbyte`;
- the cost on ARM is said plainly in section 6, and `fox encryption setup`
  and `migrate` print it on an aarch64 machine.

**Then one branch, `feat/encryption-at-rest`:**
1. Providers and the boot file, unit-tested with a fake provider and a
   Vault Transit test server.
2. `setup` on an empty install, and the unlock in `fox start`; the
   `--mount` change for encrypted installs only; the locked-state refusal.
3. `migrate` (plan, copy, stop, check, swap, `--finalize`, `--rollback`).
4. `rotate`, `status`, `/api/encryption`, `fox check`, the evidence line,
   and the console panel.
5. **Suites:**
   - a new VM section that runs every command, including an unwrap refused
     (revoked) and a reboot left locked;
   - the integration, ledger v2, realtime and UI suites once on an
     encrypted install, and once on a plain one, which must behave exactly
     as today;
   - a Playwright spec for the panel.

## 6. Limits, said plainly

- Root on the running machine can read everything: the data is unlocked
  while FoxByte runs.
- **On ARM machines (aarch64), writes cost about a third of their
  throughput** (Gate 0: −37% TPC-B tps), because OpenZFS has no
  accelerated AES-GCM there. On x86-64 with AES-NI the cost is a few
  percent. `setup` and `migrate` say so on an aarch64 machine.
- If the customer's KMS is unreachable at boot, FoxByte does not start. That
  is the point of the customer holding the key. With a recovery copy
  (open question 2), the install can be unlocked by hand.
- ZFS's per-root master key is never rotated without a send and receive.
- Windows (btrfs) is not covered, and neither are other Docker volumes or
  exports.
- A migration needs free space for a full copy (more if clones cannot stay
  clones), and a stop.
- The plain copies stay on the disk until `--finalize`. ZFS frees their
  blocks, but does not overwrite them. On a disk that matters, it is the
  customer's disk-level encryption or secure erase that removes them.

## 7. Open questions (for the build, not blocking it)

1. **Which providers in the first PR?** Proposed: `vault-transit`,
   `aws-kms` and `command`, which covers the rest, then `pkcs11`.
2. **A recovery copy of the data key?** *Decided 8 December 2026: offered,
   optional; built (section 5).* If the KMS is lost, the data is
   lost. Proposed:
   - `fox encryption recovery export` seals the data key under a
     passphrase (scrypt, AES-256-GCM, as `fox vault token export` does);
   - it is offered, not required;
   - the security log records each export.
   
   A customer who wants revocation to be final simply never exports one.
3. **Should joining a second machine require it to be encrypted too?** *Decided 8
   December 2026: warned, not refused; built (section 5).*
4. **The Gate 0 results** changed sections 4, 5 and 6; section 5 says what
   changed and why.
