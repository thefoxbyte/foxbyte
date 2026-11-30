# Point 14: single sign-on (14.1 OpenID Connect; 14.3 groups and enforcement; 14.4 the directory)

Status: 14.1 merged (#285); 14.3 and 14.4 built on `feat/sso-groups`, 30 November 2026. Enterprise (licence feature `sso`).

## Decisions

Point 14 was re-planned for on-prem installs on 27 November 2026: OIDC first, SAML
(14.2) only on request, LDAP / Active Directory and a check at every sign-in (14.4)
instead of SCIM, no consumer social sign-in. On 30 November the user decided:

| Question | Decision |
|---|---|
| Edition | Enterprise: all of point 14. Password sign-in and second factors stay in every edition. |
| Someone with no account signs in | Refused. Only an account an admin made signs in; there is no account made at sign-in. |
| An SSO email matches an existing account | Joined automatically when the email is in the provider's domains and the provider marks it verified; recorded in the security log. |
| The second factor | Trusted from the provider when its ID token's `amr` says one was used (RFC 8176: `mfa`, or methods of two kinds). Otherwise FoxByte asks for its own, as after a password. A step-up is always FoxByte's own. |

## How it works

- **A provider** is a name (`[a-z0-9-]`, part of its redirect address), a label for
  the sign-in button, an issuer, a client id and secret, the company's email domains,
  and whether its second factor is trusted (by default it is). It is kept in
  `sso_providers` in the account store; the secret is sealed with AES-256-GCM under
  the install's sealing key (`mfa.key`, point 15). The issuer's discovery document is
  read when the provider is set, so a mistyped issuer fails then, not at someone's
  sign-in. The issuer must be https, or http to this machine only.
- **The sign-in**: `GET /auth/sso/{name}` sends the browser to the provider with a
  state (bound to the browser by a one-use cookie, `Path=/auth/sso/`), a nonce and a
  PKCE S256 challenge, all kept in memory for 10 minutes. The callback exchanges the
  code with the verifier and checks the ID token's signature (the provider's
  published keys), issuer, audience, expiry and nonce (`coreos/go-oidc/v3`).
- **Who it is for**: a subject already joined to the provider is its account, if that
  account's email is still in the provider's domains (narrowing the domains shuts out
  old joins). Otherwise the email must be in the domains and verified
  (`email_verified`, or Microsoft Entra ID's `xms_edov`), and an account with it must
  exist. It is then joined (`oauth_identities`, provider `sso:<name>`). A refusal
  comes back to `/login?sso=<code>`: `no-account`, `domain`, `unverified`, `state`,
  `failed`, `off`, `unknown`.
- **The second factor**: an account with a factor of FoxByte's, signed in without the
  provider's, gets a pending sign-in (`/login?mfa=1`), as a password does. A session
  signed in with the provider's is recorded in `session_sso` and passes the enrol hold
  (an admin with no factor of FoxByte's is not held); `StepUp` is unchanged, so a
  sensitive action still asks for FoxByte's own factor, or for one to be set up.
- **Split by edition**: `internal/auth` (AGPL) keeps the providers, the rules and
  the routes, behind `edition.Has(edition.SSO)`. The protocol is
  `enterprise/sso`, installed with `auth.SetOIDC`.

## 14.3 and 14.4: groups, enforcement, the directory

Decided 30 November 2026: groups give admin and vault grants, looked at again at
every sign-in and taken back when the group goes (branch ownership stays per
account); enforcing a domain covers everyone in it, admins too, the operator on
the machine the break-glass; leavers found by an hourly sweep of an LDAP / AD
directory, and, where there is none, an SSO account's keys stop after 30 days
without a sign-in through its provider; the directory is read for groups and
leavers only, never as a sign-in.

- **Group mappings** (`sso_group_maps`): a source (a provider's name, or `ldap`),
  a group, a grant (`admin`, `vault-use:<kind>`, `vault-detokenise:<kind>`).
  `SyncGroups` gives what an account's groups from one source map to and takes
  back what that source's groups gave and no longer do. `sso_group_grants`
  records each one, and whether the account already held it by hand
  (`already`, never taken back). A grant two sources give is shared and goes
  with the last. The admin grant is on main (`branch.SetAdminOnMain`, read
  from main, not the control plane's cache); vault grants are `vault_grants`
  rows the group made, revoked by id.
- **Enforcement** (`sso_enforced`): a domain and the provider that must sign it in
  (one whose domains include it). Password sign-in, sign-up and GitHub / Google
  are refused for it, before a password is checked. `Unenforce` needs no licence.
- **The directory** (`sso_ldap`, one per install, its password sealed): looked
  up by `(mail={email})` (configurable) under the base, a disabled filter read
  on the person's own entry, groups from `memberOf`, or else the groups under the
  group base that name the person as `member` or `uniqueMember`, each by its
  name and its DN. At every sign-in (password, provider, GitHub / Google) and
  every sweep: not found, or disabled, makes a leaver (`sso_leavers`), with its
  sessions, keys and group grants gone, refused at sign-in until the directory
  has it again. Only an account the directory speaks for: joined to a provider,
  or found in the directory before (`sso_directory_seen`).
- **Keys without a directory**: `sso_seen` is each account's last sign-in through
  a provider; `VerifyKeyKind` refuses a key of an account seen there more than
  `FOX_SSO_KEY_DAYS` (30) ago when no directory covers its domain, logged once a
  day per account.

## Limits

- Without a directory, a person removed from the provider keeps a FoxByte session
  until it ends (30 days) and their keys for up to `FOX_SSO_KEY_DAYS`; a password
  of theirs works unless their domain is enforced.
- The sweep is hourly: a leaver keeps access for up to an hour, unless they sign in.
- Group names in a provider's token are matched as they come: Entra sends group ids
  unless the app is set to send names.
- Front-channel and back-channel logout are not handled: signing out of FoxByte does
  not sign out of the provider.
- One issuer per provider. A provider that offers PKCE only as `plain` is refused.

## Tests

- `internal/auth/sso_test.go`: a provider's checks, the second factor's methods, and refusal without the licence, in every build.
- `internal/auth/sso_on_test.go` (enterprise): the rules end to end with a stand-in engine.
- `enterprise/sso/oidc_test.go`: a provider of the test's own that signs real RS256 tokens. Covers PKCE, nonce, audience, expiry, issuer, another key, and the forms `email_verified` takes.
- VM §11bh and `web/tests/sso.spec.ts`: against a real Keycloak 26.8.1 (`scripts/lib/keycloak.sh`, `scripts/testdata/sso-realm.json`; synthetic people only).
