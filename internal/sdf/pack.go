// SPDX-License-Identifier: AGPL-3.0-or-later

package sdf

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
	"github.com/thefoxbyte/foxbyte/internal/version"
)

// PackFormat names the audit pack.
const PackFormat = "fox-audit-pack/1"

// PackBody is what the pack holds: the period's existing evidence, as each
// piece already shows it (categories, places, counts, the last four), never
// a value or a statement's text.
type PackBody struct {
	Format       string                     `json:"format"`
	Generated    string                     `json:"generated"`
	By           string                     `json:"by"`
	Product      string                     `json:"product"`
	Version      string                     `json:"version"`
	Edition      string                     `json:"edition"`
	Period       Period                     `json:"period"`
	SDF          branch.SDFStatus           `json:"sdf"`
	Inventory    PackInventory              `json:"inventory"`
	DPIA         *DPIA                      `json:"dpia"`
	Safeguards   *branch.SafeguardsEvidence `json:"safeguards,omitempty"`
	GDPRSecurity *branch.GDPRSecurity       `json:"gdprSecurity,omitempty"`
	AuditLog     *branch.AuditEvidence      `json:"auditLog,omitempty"`
	Integrity    []PackIntegrity            `json:"integrity"`
	Erasures     []PackErasure              `json:"erasures"`
	Rights       []PackRights               `json:"rights"`
	Breaches     []branch.BreachView        `json:"breaches"`
	Campaigns    []PackCampaign             `json:"campaigns"`
	Vault        *branch.VaultEvidence      `json:"vault,omitempty"`
	Hardening    *branch.HardeningReport    `json:"hardening,omitempty"`
	Events       []PackEvent                `json:"events"`
	Transfers    branch.TransferMap         `json:"transfers"`
	Missing      []string                   `json:"missing"` // pieces not in the pack, and why
	Limits       []string                   `json:"limits"`
}

// PackInventory is the inventory at the period's end and its history in it.
type PackInventory struct {
	AtEnd   *branch.DPDPInventory `json:"atEnd,omitempty"`
	History []branch.DPDPChange   `json:"history"`
	Note    string                `json:"note,omitempty"`
}

// PackIntegrity is one branch's Blackbox integrity.
type PackIntegrity struct {
	Branch string         `json:"branch"`
	Report *ledger.Report `json:"report,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// PackErasure is an erasure request in the period: what and when, never the
// values it was made from.
type PackErasure struct {
	ID        int64      `json:"id"`
	State     string     `json:"state"`
	Created   time.Time  `json:"created"`
	Applied   *time.Time `json:"appliedAt,omitempty"`
	Withdrawn *time.Time `json:"withdrawnAt,omitempty"`
	Tables    []string   `json:"tables"`
	Rows      int        `json:"rows"`
	Branches  int        `json:"branches"`
	Ground    string     `json:"ground,omitempty"`
}

// PackRights is a rights request in the period: the identifier's kind and
// last four, as the register keeps it; not its notes.
type PackRights struct {
	ID         int64      `json:"id"`
	Law        string     `json:"law"`
	Kind       string     `json:"kind"`
	Ref        string     `json:"ref"`
	IdentKind  string     `json:"identifierKind"`
	IdentLast4 string     `json:"identifierLast4"`
	ReceivedAt time.Time  `json:"receivedAt"`
	DueAt      time.Time  `json:"dueAt"`
	Verified   string     `json:"verified,omitempty"`
	State      string     `json:"state"`
	Clock      string     `json:"clock"`
	Outcome    string     `json:"outcome,omitempty"`
	ClosedAt   *time.Time `json:"closedAt,omitempty"`
	Actions    []string   `json:"actions"`
}

// PackCampaign is an access review campaign: its decisions counted, and the
// digest it was signed off with.
type PackCampaign struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"createdAt"`
	Deadline  time.Time  `json:"deadline"`
	SignedBy  string     `json:"signedBy,omitempty"`
	SignedAt  *time.Time `json:"signedAt,omitempty"`
	Digest    string     `json:"digest,omitempty"`
	Lines     int        `json:"lines"`
	Revoked   int        `json:"revoked"`
	Undecided int        `json:"undecided"`
}

// PackEvent is a security log event of the period about personal data: who,
// what and when, without the address it came from.
type PackEvent struct {
	ID      int64  `json:"id"`
	At      string `json:"at"`
	Kind    string `json:"kind"`
	Actor   string `json:"actor,omitempty"`
	Subject string `json:"subject,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Hash    string `json:"rowHash"`
}

// packEventKinds are the security log's kinds the pack carries.
var packEventKinds = []string{"dpdp.", "erasure.", "retention.", "rights.", "consent.", "breach.", "privacy.", "campaign.",
	"safeguards.", "vault.declare", "vault.evidence", "vault.migrate", "sdf.", "transfers.", "account.disabled", "account.enabled"}

// PackLimits are what the pack is not.
var PackLimits = []string{
	"The pack is evidence of what FoxByte recorded, not an audit: it says nothing of the business's systems outside the database.",
	"It is signed with the install's anchor key. Someone holding root on the install could sign a false pack, as the audit log's design already states: check the key id against one kept elsewhere.",
	"The inventory is as it stands when the pack was produced; its history in the period shows what changed.",
	"Branches that were not running were not woken to be read.",
}

// Pack is a signed pack, its hash, and the period it covers.
type Pack struct {
	Document ledger.SignedDocument
	Hash     string
	Cycle    int
	Since    time.Time
	Until    time.Time
}

func inPeriod(t time.Time, since, until time.Time) bool { return !t.Before(since) && t.Before(until) }

// BuildPack assembles the period's evidence and signs it with the anchor key.
func BuildPack(st *auth.Store, o Options) (*Pack, error) {
	if err := requireDPDP(); err != nil {
		return nil, err
	}
	if st == nil {
		return nil, errors.New("the install's store is not open, and the pack reads it")
	}
	cycle, since, until, err := branch.SDFPeriod(o.Cycle, o.Since, o.Until)
	if err != nil {
		return nil, err
	}
	o.Cycle, o.Since, o.Until = "", since, until
	if cycle > 0 {
		o.Cycle, o.Since, o.Until = fmt.Sprint(cycle), time.Time{}, time.Time{}
	}
	d, err := BuildDPIA(st, o)
	if err != nil {
		return nil, err
	}
	b := PackBody{Format: PackFormat, Generated: time.Now().UTC().Format(time.RFC3339), By: o.By, Product: brand.Product,
		Version: version.Version, Edition: edition.Name(), Period: d.Period, SDF: branch.LoadSDF(), DPIA: d, Transfers: d.Transfers,
		Integrity: []PackIntegrity{}, Erasures: []PackErasure{}, Rights: []PackRights{}, Breaches: []branch.BreachView{},
		Campaigns: []PackCampaign{}, Events: []PackEvent{}, Missing: []string{}, Limits: PackLimits}
	miss := func(what string, err error) { b.Missing = append(b.Missing, what+": "+err.Error()) }

	// The inventory and its history.
	b.Inventory.History = []branch.DPDPChange{}
	if inv, err := branch.DPDPInventoryOf("main"); err != nil {
		b.Inventory.Note = err.Error()
		miss("the inventory", err)
	} else {
		b.Inventory.AtEnd = &inv
		seen := map[string]bool{}
		for _, t := range inv.Tables {
			if seen[t.Schema+"."+t.Table] {
				continue
			}
			seen[t.Schema+"."+t.Table] = true
			hs, err := branch.DPDPHistory("main", t.Schema, t.Table, "")
			if err != nil {
				continue
			}
			for _, h := range hs {
				if inPeriod(h.At, since, until) {
					b.Inventory.History = append(b.Inventory.History, h)
				}
			}
		}
	}

	// The evidence documents.
	acc := access.SafeguardAccessOf(st)
	if ev, err := branch.SafeguardsEvidenceFor(st, branch.SafeguardsOptions{By: o.By, Access: acc}); err != nil {
		miss("the safeguards evidence (Rule 6)", err)
	} else {
		b.Safeguards = ev
	}
	if branch.LoadPrivacy().GDPR() {
		if g, err := branch.GDPRSecurityFor(st, branch.SafeguardsOptions{By: o.By, Access: acc}); err != nil {
			miss("the GDPR's Article 32 view", err)
		} else {
			b.GDPRSecurity = g
		}
	}
	all, err := st.SecurityEvents(0, 0)
	if err != nil {
		return nil, err
	}
	if ev, err := branch.ProduceAuditEvidence(branch.EvidenceOptions{Since: since, Until: until, By: o.By, Events: all}); err != nil {
		miss("the audit log's evidence (F6)", err)
	} else {
		b.AuditLog = &ev
	}

	// The Blackbox on every branch.
	if bs, err := branch.Branches(); err != nil {
		miss("the Blackbox's integrity", err)
	} else {
		for _, bi := range bs {
			pi := PackIntegrity{Branch: bi.Name}
			if bi.State != "running" {
				pi.Error = "not running: not woken to be read"
			} else if rep, err := branch.Integrity(bi.Name); err != nil {
				pi.Error = err.Error()
			} else {
				pi.Report = &rep
			}
			b.Integrity = append(b.Integrity, pi)
		}
	}

	// What was done in the period.
	if es, err := branch.ListErasures(st); err != nil {
		miss("the erasure requests", err)
	} else {
		for _, e := range es {
			touched := inPeriod(e.Created, since, until) || (e.Applied != nil && inPeriod(*e.Applied, since, until)) ||
				(e.Withdrawn != nil && inPeriod(*e.Withdrawn, since, until))
			if !touched {
				continue
			}
			pe := PackErasure{ID: e.ID, State: e.State, Created: e.Created, Applied: e.Applied, Withdrawn: e.Withdrawn,
				Tables: []string{}, Rows: e.Plan.Rows, Branches: len(e.Branches), Ground: e.Ground}
			for _, t := range e.Plan.Tables {
				pe.Tables = append(pe.Tables, t.Schema+"."+t.Table)
			}
			b.Erasures = append(b.Erasures, pe)
		}
	}
	if rs, err := branch.RightsRequests(st, ""); err != nil {
		miss("the rights register", err)
	} else {
		for _, r := range rs {
			if !(inPeriod(r.FiledAt, since, until) || (r.ClosedAt != nil && inPeriod(*r.ClosedAt, since, until)) ||
				(r.State == "open" && r.FiledAt.Before(until))) {
				continue
			}
			pr := PackRights{ID: r.ID, Law: r.Law, Kind: r.Kind, Ref: r.Ref, IdentKind: r.IdentKind, IdentLast4: r.IdentLast4,
				ReceivedAt: r.ReceivedAt, DueAt: r.DueAt, Verified: r.VerifyMethod, State: r.State, Clock: r.Clock.State,
				Outcome: r.Outcome, ClosedAt: r.ClosedAt, Actions: []string{}}
			for _, l := range r.Links {
				pr.Actions = append(pr.Actions, strings.TrimSpace(l.Action+" "+l.Ref))
			}
			b.Rights = append(b.Rights, pr)
		}
	}
	if bs, err := branch.Breaches(st); err != nil {
		miss("the breach register", err)
	} else {
		for _, br := range bs {
			if inPeriod(br.AwareAt, since, until) || (br.ClosedAt != nil && inPeriod(*br.ClosedAt, since, until)) ||
				(br.State == "open" && br.AwareAt.Before(until)) {
				b.Breaches = append(b.Breaches, br)
			}
		}
	}
	if edition.Has(edition.AccessReview) {
		if cs, err := access.Campaigns(st); err != nil {
			miss("the access review campaigns", err)
		} else {
			for _, c := range cs {
				if !(inPeriod(c.CreatedAt, since, until) || (c.SignedAt != nil && inPeriod(*c.SignedAt, since, until))) {
					continue
				}
				b.Campaigns = append(b.Campaigns, PackCampaign{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, Deadline: c.Deadline,
					SignedBy: c.SignedBy, SignedAt: c.SignedAt, Digest: c.Digest, Lines: c.LineCount, Revoked: c.Revoked, Undecided: c.Undecided})
			}
		}
	}
	if edition.Has(edition.Vault) {
		if ev, err := branch.VaultEvidenceFor(st, branch.VaultEvidenceOptions{Since: since, By: o.By}); err != nil {
			miss("the vault's evidence", err)
		} else {
			b.Vault = ev
		}
	}
	if rep, err := branch.ProduceHardening("main"); err != nil {
		miss("the hardening report", err)
	} else {
		b.Hardening = &rep
	}
	for _, e := range all {
		at, err := time.Parse(time.RFC3339Nano, e.At)
		if err != nil || !inPeriod(at, since, until) {
			continue
		}
		for _, k := range packEventKinds {
			if strings.HasPrefix(e.Kind, k) {
				b.Events = append(b.Events, PackEvent{ID: e.ID, At: e.At, Kind: e.Kind, Actor: e.Actor, Subject: e.Subject, Detail: e.Detail, Hash: e.RowHash})
				break
			}
		}
	}

	body, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	key, err := ledger.LoadOrCreateSigningKey(branch.AnchorKeyPath())
	if err != nil {
		return nil, fmt.Errorf("the anchor key, which signs the pack: %w", err)
	}
	doc, err := ledger.SignDocument(PackFormat, body, key)
	if err != nil {
		return nil, err
	}
	if err := st.RecordSDFPack(auth.SDFPack{Hash: doc.Signature.Hash, Cycle: cycle, Since: since, Until: until, MadeBy: o.By}); err != nil {
		return nil, err
	}
	what := "a period of its own"
	if cycle > 0 {
		what = fmt.Sprintf("cycle %d", cycle)
	}
	st.Audit(auth.EvSDFPack, o.By, "", "", fmt.Sprintf("audit pack %s made: %s, %s to %s; %d erasure(s), %d rights request(s), %d breach(es), %d event(s); %d piece(s) missing",
		doc.Signature.Hash[:16], what, since.Format("2006-01-02"), until.Format("2006-01-02"), len(b.Erasures), len(b.Rights), len(b.Breaches), len(b.Events), len(b.Missing)))
	return &Pack{Document: doc, Hash: doc.Signature.Hash, Cycle: cycle, Since: since, Until: until}, nil
}
