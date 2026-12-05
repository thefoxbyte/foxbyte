# A second factor (point 15)

Status: built (`feat/mfa`, 29 November 2026). User guide: `docs/reference.md`,
"A second factor".

## 1. Decisions (29 November 2026)

1. **Every edition.** The authenticator app, passkeys, recovery codes, the
   policy and the step-up are free: safety stays free.
2. **Admins must, by default.** An admin with no second factor is asked to set
   one up at its next console sign-in, and its session reaches only that
   (`/api/mfa`, its account, the status) until it has: on existing installs
   too. Everyone else may. The operator on the machine (the `fox` CLI) is never
   asked, so an install whose admins lost theirs is never locked out.
3. **Step-up** (a fresh code within a session) before: vault detokenise and
   grants; masking and vault key rotation; unmask, making or removing an admin,
   resetting someone's second factor; and changing the policy. Not before an
   erasure or arming retention.
4. **Passkeys with github.com/go-webauthn/webauthn** (v0.18.2); FoxByte's own
   code does the storage, the policy and the step-up.

Taken as defaults, within those: API and agent keys are not asked (they are
credentials of their own); GitHub and Google sign-ins are a first factor, the
account's second factor asked after them; a code given at sign-in, or when a
factor is set up, stands as a step-up for five minutes (`FOX_MFA_STEPUP`
shortens it for the suites); an account's last factor cannot be removed while
the policy requires one.

## 2. How it works

- **Authenticator app (TOTP, RFC 6238):** HMAC-SHA1, 30 seconds, 6 digits, one
  step either side, each step used once. The secret (20 random bytes) is kept
  sealed with AES-256-GCM under `<state>/mfa.key` (0600, made on first use),
  never in the clear. Set up in two steps: a secret shown with its `otpauth://`
  address and as a QR code of that address (drawn by the console in the
  browser, never by a QR service), then a code from it, which puts it in force and gives ten recovery
  codes.
- **Recovery codes:** ten, one use each, `xxxxx-xxxxx`, kept as bcrypt hashes;
  replaced together.
- **Passkeys (WebAuthn):** the relying party is the console's own origin
  (`FOX_WEB_ORIGIN`); each credential's public key and counter are kept, and a
  counter gone back is refused as a copied key.
- **Signing in:** a right password (or provider sign-in) for an account with a
  factor gives no session, only a pending sign-in in its own cookie
  (`dbengine_mfa`, five minutes, five wrong codes), which a code, a recovery
  code or a passkey turns into one. Failures count towards the sign-in
  throttle.
- **The policy:** `none`, `admins` (the default when none is set), `grants`
  (admins, and accounts with a vault detokenise grant), `everyone`; kept in the
  install's settings, set by an admin (with a step-up) or the operator.
- **Records:** the security log has each factor set up or removed, each code
  given or refused, each reset and policy change, never a code or a secret.
  The access review shows each account's factors, and counts admins with none;
  the safeguards evidence's 6(1)(b) checks that every admin has one.
- **HA:** the factors are carried to a peer with the accounts (sealed secrets,
  hashed recovery codes, public keys); the peer needs the same `mfa.key` to
  check authenticator codes.

## 3. What it cannot claim

- A key (API or agent) is not asked for a second factor.
- A stolen session cookie is a signed-in session: the step-up guards the
  sensitive actions, not everything.
- Single sign-on (point 14) comes next; a provider's own MFA is not yet
  trusted in place of FoxByte's.
