//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package accessreview

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func init() { access.SetReviewer(review) }

// inputs is everything the report is built from, gathered first so the
// building is a pure function the tests can drive.
type inputs struct {
	accounts []auth.Account
	keys     []auth.KeyRecord
	owners   map[string]int64     // branch → owner's account id
	signIns  map[string]time.Time // email → last console sign-in
	queries  map[string]time.Time // email → last query history kept
	branches []branch.BranchInfo
	admins   map[string][]string // running branch → db_admin members
	apps     []auth.App
	// asserted is, by running branch, what each application key asserted.
	asserted map[string]map[[2]string]branch.Asserted
	limits   []string // what gathering could not read
	// Masking (point 7): whether it is set up, who is masked, and where each
	// masked account holds unmask.
	maskOn  bool
	masked  map[string]bool
	unmasks map[string][]string // email → branches
	auditOn bool
	// The vault's grants that hold (point 13.2), and whether it is set up.
	vaultOn     bool
	vaultGrants []auth.VaultGrant
	// mfa is each account's second factors, said (point 15).
	mfa map[string]string
	sso map[string]ssoFacts
}

// vaultText says what an account may do in the vault (point 13.2): its
// grants that hold, one phrase each; "" for none.
func vaultText(in inputs, email string) string {
	var parts []string
	for _, g := range in.vaultGrants {
		if !strings.EqualFold(g.Email, email) {
			continue
		}
		p := fmt.Sprintf("%s %s (%d an hour", g.Permission, g.Kind, g.PerHour)
		if g.Expires != nil {
			p += ", until " + g.Expires.Format("2 Jan 2006")
		}
		parts = append(parts, p+")")
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// unmaskedText says what an account sees without masking (4.8's column).
func unmaskedText(in inputs, email string, admin bool, owns []string) string {
	switch {
	case !in.maskOn:
		return "everything the branches it reaches hold: no masking is in place (point 7)"
	case admin:
		return "everything: an admin always sees real values"
	case !in.masked[strings.ToLower(email)]:
		return "everything the branches it reaches hold: not masked"
	}
	// Its own branches included: owning one no longer unmasks (step 4).
	s := "masks of marked tables"
	if len(owns) > 0 {
		s += ", on the branches it owns too (" + strings.Join(owns, ", ") + ")"
	}
	if u := in.unmasks[strings.ToLower(email)]; len(u) > 0 {
		sort.Strings(u)
		s += "; unmask on " + strings.Join(u, ", ") + ", its reads of marked tables audited"
		if !in.auditOn {
			s += " once the audit log is on"
		}
	}
	return s
}

func review(store *auth.Store, o access.ReviewOptions) (access.Review, error) {
	in, err := gather(store)
	if err != nil {
		return access.Review{}, err
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return build(in, o.DormantDays, now), nil
}

func gather(store *auth.Store) (inputs, error) {
	var in inputs
	var err error
	if in.accounts, err = store.ListAccounts(); err != nil {
		return in, fmt.Errorf("listing accounts: %w", err)
	}
	if in.keys, err = store.AllKeys(); err != nil {
		return in, fmt.Errorf("listing keys: %w", err)
	}
	if in.owners, err = store.BranchOwners(); err != nil {
		return in, fmt.Errorf("listing branch owners: %w", err)
	}
	in.mfa = map[string]string{}
	for _, a := range in.accounts {
		if u, ok := store.UserByEmail(a.Email); ok {
			st := store.MFAStatusOf(u)
			var has []string
			if st.TOTP {
				has = append(has, "authenticator app")
			}
			if len(st.Passkeys) > 0 {
				has = append(has, fmt.Sprintf("%d passkey(s)", len(st.Passkeys)))
			}
			in.mfa[a.Email] = strings.Join(has, ", ")
		}
	}
	in.sso = map[string]ssoFacts{}
	for _, a := range in.accounts {
		_, at := store.SSOSeen(a.ID)
		f := ssoFacts{providers: store.SSOProvidersOf(a.ID), last: at, byGroups: store.GroupGrantsOf(a.ID), leaver: store.IsLeaver(a.ID)}
		if f.providers == nil {
			f.providers = []string{}
		}
		if f.byGroups == nil {
			f.byGroups = []string{}
		}
		in.sso[a.Email] = f
	}
	if in.signIns, err = store.LastSignIns(); err != nil {
		return in, fmt.Errorf("reading sign-ins: %w", err)
	}
	if in.queries, err = store.LastQueries(); err != nil {
		// History may be off, or its table not made yet: a weaker report,
		// said so, rather than none.
		in.queries = map[string]time.Time{}
		in.limits = append(in.limits, "Query history could not be read, so a query is not counted as activity.")
	}
	if in.branches, err = branch.Branches(); err != nil {
		return in, fmt.Errorf("listing branches: %w", err)
	}
	running, err := branch.RunningBranches()
	if err != nil {
		return in, fmt.Errorf("listing running branches: %w", err)
	}
	in.admins = map[string][]string{}
	for _, b := range running {
		if a, err := branch.ListAdmins(b); err == nil {
			in.admins[b] = a
		}
	}
	in.maskOn, in.auditOn = branch.MaskOn(), branch.AuditOn()
	in.masked, in.unmasks = map[string]bool{}, map[string][]string{}
	for _, a := range branch.MaskedAccounts() {
		in.masked[a.Email] = true
	}
	for _, g := range branch.UnmaskGrants() {
		in.unmasks[g.Email] = append(in.unmasks[g.Email], g.Branch)
	}
	in.vaultOn = branch.VaultSetUp()
	if gs, err := store.VaultGrants(false); err == nil {
		in.vaultGrants = gs
	} else {
		in.limits = append(in.limits, "The vault's grants could not be read, so none is listed.")
	}
	if in.apps, err = store.Apps(); err != nil {
		return in, fmt.Errorf("listing applications: %w", err)
	}
	in.asserted = map[string]map[[2]string]branch.Asserted{}
	var notCounted []string
	if len(in.apps) > 0 {
		for _, b := range running {
			c, ok, err := branch.AssertedCounts(b)
			if err != nil || !ok {
				notCounted = append(notCounted, b)
				continue
			}
			in.asserted[b] = c
		}
	}
	if len(notCounted) > 0 {
		sort.Strings(notCounted)
		in.limits = append(in.limits, fmt.Sprintf("What applications asserted could not be counted on %v: a branch whose Blackbox predates application identity records none (fox ledger upgrade).", notCounted))
	}
	return in, nil
}

// build turns the inputs into the report.
func build(in inputs, dormantDays int, now time.Time) access.Review {
	r := access.Review{Generated: now, DormantDays: dormantDays, Accounts: []access.ReviewAccount{},
		Keys: []access.ReviewKey{}, Branches: []access.ReviewBranch{}}
	cutoff := now.Add(-time.Duration(dormantDays) * 24 * time.Hour)
	ptr := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	emails := map[int64]string{}
	for _, a := range in.accounts {
		emails[a.ID] = a.Email
	}
	installAdmins := map[string]bool{}
	for _, m := range in.admins["main"] {
		installAdmins[m] = true
	}

	// Keys first: an account's last key use is the newest of its keys'.
	lastKeyUse := map[int64]time.Time{}
	keyCount := map[int64]int{}
	for _, k := range in.keys {
		keyCount[k.UserID]++
		if k.LastUsed.After(lastKeyUse[k.UserID]) {
			lastKeyUse[k.UserID] = k.LastUsed
		}
		rk := access.ReviewKey{ID: k.ID, Name: k.Name, Prefix: k.Prefix, Owner: k.Email, Created: k.Created,
			LastUsed: ptr(k.LastUsed), AgeDays: int(now.Sub(k.Created).Hours() / 24)}
		switch k.Kind {
		case auth.KindAgent:
			rk.Kind, rk.Identity = "agent", "an agent, identified by the key it logs in with"
		case auth.KindRealtime:
			rk.Kind, rk.Identity = "realtime", "an application reading the change feed; no SQL"
		case auth.KindIntake:
			rk.Kind, rk.Identity = "intake", "an application filing rights requests; no SQL, no data"
		default:
			rk.Kind, rk.Identity = "account", "the account's owner, or an application acting as them"
		}
		rk.Reach = "what " + k.Email + " reaches"
		if k.Kind == auth.KindIntake {
			rk.Reach = "the rights-request register: filing, and the status of what it filed"
		}
		if k.Scope != "" {
			rk.Reach = "the branch " + k.Scope + " only"
		}
		switch {
		case k.LastUsed.IsZero() && k.Created.Before(cutoff):
			rk.Stale, rk.Why = true, fmt.Sprintf("never used, made %d days ago", rk.AgeDays)
		case !k.LastUsed.IsZero() && k.LastUsed.Before(cutoff):
			rk.Stale, rk.Why = true, fmt.Sprintf("last used %d days ago", int(now.Sub(k.LastUsed).Hours()/24))
		}
		if rk.Kind == "agent" {
			r.Summary.AgentKeys++
		}
		if rk.Stale {
			r.Summary.StaleKeys++
		}
		r.Keys = append(r.Keys, rk)
	}

	owns := map[int64][]string{}
	for b, id := range in.owners {
		owns[id] = append(owns[id], b)
	}
	for _, a := range in.accounts {
		ra := access.ReviewAccount{ID: a.ID, Email: a.Email, Created: time.Unix(a.Created, 0).UTC(),
			Admin: installAdmins[a.Email], Owns: owns[a.ID], OverrideOn: []string{}, Keys: keyCount[a.ID]}
		sort.Strings(ra.Owns)
		if ra.Owns == nil {
			ra.Owns = []string{}
		}
		for b, members := range in.admins {
			if b == "main" && ra.Admin {
				continue // that is what being an install admin is
			}
			for _, m := range members {
				if m == a.Email {
					ra.OverrideOn = append(ra.OverrideOn, b)
				}
			}
		}
		sort.Strings(ra.OverrideOn)
		switch {
		case ra.Admin:
			ra.Reaches = "every branch (an install admin)"
		case len(ra.Owns) > 0:
			ra.Reaches = fmt.Sprintf("main, and the %d branch(es) it owns", len(ra.Owns))
		default:
			ra.Reaches = "main"
		}
		ra.Unmasked = unmaskedText(in, a.Email, ra.Admin, ra.Owns)
		ra.Vault = vaultText(in, a.Email)
		ra.MFA = in.mfa[a.Email]
		if f, ok := in.sso[a.Email]; ok {
			ra.SSO, ra.LastSSO, ra.ByGroups, ra.Leaver = f.providers, f.last, f.byGroups, f.leaver
		}
		ra.LastSignIn = ptr(in.signIns[a.Email])
		ra.LastKeyUse = ptr(lastKeyUse[a.ID])
		ra.LastQuery = ptr(in.queries[a.Email])
		var last time.Time
		for _, t := range []time.Time{in.signIns[a.Email], lastKeyUse[a.ID], in.queries[a.Email]} {
			if t.After(last) {
				last = t
			}
		}
		ra.LastActive = ptr(last)
		// A new account is not dormant; one older than the window with no
		// activity inside it is.
		ra.Dormant = ra.Created.Before(cutoff) && (last.IsZero() || last.Before(cutoff))
		if ra.Admin {
			r.Summary.Admins++
			if ra.MFA == "" {
				r.Summary.AdminsNoMFA++
			}
		}
		if ra.Dormant {
			r.Summary.Dormant++
		}
		r.Accounts = append(r.Accounts, ra)
	}

	notAsked := 0
	for _, b := range in.branches {
		if b.Name == "restore" || b.Name == "standby" {
			continue
		}
		rb := access.ReviewBranch{Name: b.Name, State: b.State, Admins: []string{}}
		if id, ok := in.owners[b.Name]; ok {
			rb.Owner = emails[id]
		}
		if m, ok := in.admins[b.Name]; ok {
			rb.Admins, rb.Asked = m, true
		} else {
			notAsked++
		}
		if rb.Owner == "" && b.Name != "main" {
			r.Summary.Unowned++
		}
		r.Branches = append(r.Branches, rb)
	}
	sort.Slice(r.Branches, func(i, j int) bool {
		if (r.Branches[i].Name == "main") != (r.Branches[j].Name == "main") {
			return r.Branches[i].Name == "main"
		}
		return r.Branches[i].Name < r.Branches[j].Name
	})

	r.Applications = buildApps(in, installAdmins, dormantDays, now)
	for _, a := range r.Applications {
		if len(a.Findings) > 0 {
			r.Summary.AppsWithFinding++
		}
	}

	r.VaultGrants = []access.ReviewVaultGrant{}
	for _, g := range in.vaultGrants {
		last := g.GrantedAt
		if g.LastUsed != nil {
			last = *g.LastUsed
		}
		r.VaultGrants = append(r.VaultGrants, access.ReviewVaultGrant{
			ID: g.ID, Email: g.Email, Kind: g.Kind, Permission: g.Permission, PerHour: g.PerHour, Expires: g.Expires,
			GrantedBy: g.GrantedBy, GrantedAt: g.GrantedAt, LastUsed: g.LastUsed, Unused: now.Sub(last) >= branch.VaultGrantUnused,
		})
	}
	r.Summary.VaultGrants = len(r.VaultGrants)
	r.Summary.Accounts, r.Summary.Keys, r.Summary.Branches = len(r.Accounts), len(r.Keys), len(r.Branches)
	r.Summary.Applications = len(r.Applications)
	masking := "No masking is in place yet (point 7), so there are no unmask rights to review: every account sees, unmasked, what the branches it reaches hold."
	if in.maskOn {
		masking = "Sees unmasked is from masking (point 7): who an admin masked, and where each masked account owns a branch or holds unmask. " +
			"An unmask holder's reads of marked tables are audited while the audit log is on. A role someone made directly in Postgres is not seen."
	}
	vault := "There is no vault on this install (point 13), so there are no vault grants to review."
	if in.vaultOn {
		vault = "Vault is from the vault's grants (point 13): who may put values of a kind in and find their keys (use), and who may read them back (detokenise), each within a limit an hour. Admins put values in and find keys without a grant, and read values back only with one."
	}
	r.Limits = append([]string{
		masking,
		vault,
		fmt.Sprintf("Last active is the newest of a console sign-in, a key's use (recorded to the minute) and a query kept in history. Dormant means no activity FoxByte saw in %d days: a role someone made directly in Postgres is not seen.", dormantDays),
		"Identity is what each credential is: an agent key marks an agent by how it logs in. Whom a change was made for is what a registered application asserted with its key (Applications), which means the application vouched for the user, not that the user was there.",
		"What an application's key asserted is counted in the Blackbox and the agent sessions of running branches. A branch made from main holds main's records from before it was made, so two branches' counts can overlap; rows whose last_modified_for names an application are not counted.",
	}, in.limits...)
	if notAsked > 0 {
		r.Limits = append(r.Limits, fmt.Sprintf("%d branch(es) were not running, so who may override their guardrails was not read: a suspended branch is not woken for a report.", notAsked))
	}
	return r
}

// buildApps is the Applications table: each registration, its keys with their
// age and state and what each asserted, and what a reviewer should question.
func buildApps(in inputs, installAdmins map[string]bool, dormantDays int, now time.Time) []access.ReviewApp {
	out := []access.ReviewApp{}
	unix := func(v *int64) *time.Time {
		if v == nil {
			return nil
		}
		t := time.Unix(*v, 0).UTC()
		return &t
	}
	for _, a := range in.apps {
		ra := access.ReviewApp{Name: a.Name, Account: a.Account, Created: time.Unix(a.Created, 0).UTC(),
			MaxLifeSeconds: a.MaxLife, OnInvalid: a.OnInvalid, Keys: []access.ReviewAppKey{}, Findings: []string{}}
		active := 0
		for _, k := range a.Keys {
			rk := access.ReviewAppKey{Kid: k.Kid, Created: time.Unix(k.Created, 0).UTC(), Active: k.Active(),
				Revoked: unix(k.Revoked), CompromisedSince: unix(k.CompromisedSince),
				Records: map[string]int{}, Sessions: map[string]int{}}
			rk.AgeDays = int(now.Sub(rk.Created).Hours() / 24)
			var last time.Time
			for b, counts := range in.asserted {
				c, ok := counts[[2]string{a.Name, k.Kid}]
				if !ok {
					continue
				}
				if c.Records > 0 {
					rk.Records[b] = c.Records
				}
				if c.Sessions > 0 {
					rk.Sessions[b] = c.Sessions
				}
				if c.Last.After(last) {
					last = c.Last
				}
			}
			if !last.IsZero() {
				rk.LastAsserted = &last
			}
			if rk.Active {
				active++
				switch {
				case rk.AgeDays > dormantDays && rk.LastAsserted == nil:
					ra.Findings = append(ra.Findings, fmt.Sprintf("Key %s has asserted nothing on a running branch in its %d days: is it still needed?", k.Kid, rk.AgeDays))
				case rk.AgeDays > dormantDays:
					ra.Findings = append(ra.Findings, fmt.Sprintf("Key %s is %d days old: rotate it (fox app key add, then revoke the old one).", k.Kid, rk.AgeDays))
				}
			}
			if rk.CompromisedSince != nil {
				ra.Findings = append(ra.Findings, fmt.Sprintf("Key %s was reported compromised: what it asserted from %s is shown as such.", k.Kid, rk.CompromisedSince.Format("2 Jan 2006 15:04 UTC")))
			}
			ra.Keys = append(ra.Keys, rk)
		}
		switch {
		case a.Account == "":
			ra.Findings = append(ra.Findings, "Its account no longer exists, so nothing can assert for it: remove it (fox app remove).")
		case !in.signIns[a.Account].IsZero():
			ra.Findings = append(ra.Findings, "Its account signs in to the console: an application should have an account of its own, never a person's, or that person can assert any user.")
		}
		if installAdmins[a.Account] {
			ra.Findings = append(ra.Findings, "Its account is an install admin: an application needs no more than the branches it writes to.")
		}
		if active == 0 && a.Account != "" {
			ra.Findings = append(ra.Findings, "It has no active key, so nothing it sends is taken.")
		}
		out = append(out, ra)
	}
	return out
}

// ssoFacts is an account's single sign-on, for the review (point 14).
type ssoFacts struct {
	providers []string
	last      *time.Time
	byGroups  []string
	leaver    bool
}
