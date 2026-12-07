// SPDX-License-Identifier: AGPL-3.0-or-later

// Package edition answers two different questions about this build.
//
// Enterprise is a build-time constant: was this binary built with
// `-tags enterprise`, so that the code under enterprise/ is compiled in at all?
// A Standard binary contains none of it, which is what keeps the free build
// purely AGPL and freely redistributable.
//
// Has is a run-time question: is this feature available *right now*? An
// Enterprise binary with no licence must behave exactly like a Standard one, so
// Has stays false until the licence layer supplies an entitlement function. The
// two are deliberately separate — conflating them would make "enterprise build"
// mean "licensed", and nothing would stop a build from unlocking itself.
package edition

import (
	"sort"
	"sync/atomic"
)

// Feature names one thing the Enterprise edition unlocks. The string values are
// what a licence file lists, what /api/status reports and what the console
// matches on, so they are part of the interface and do not change.
type Feature string

const (
	Realtime  Feature = "realtime"  // row-level change feed
	Anchors   Feature = "anchors"   // writing signed Blackbox anchors (checking them is free)
	Policy    Feature = "policy"    // the Blackbox policy rule engine (the default guardrails are free)
	Impact    Feature = "impact"    // impact analysis
	Promotion Feature = "promotion" // change requests: propose, review, apply
	Export    Feature = "export"    // ledger export and compliance bundles
	Pipelines Feature = "pipelines" // ETL pipelines (fox import stays free)
	// PersonalData is discovering personal data: scanning, and (later) marking
	// and keeping the marks current. Point 4 of the review plan.
	PersonalData Feature = "personal-data"
	// AccessReview is the access review report: who can reach what, with
	// which credentials, and who has gone quiet. Point 4.8.
	AccessReview Feature = "access-review"
	// Hardening is fixing what the hardening report finds, one check at a
	// time or by a profile (points 3.3 and 3.4). The report itself is free.
	Hardening Feature = "hardening"
	// Masking is masking personal data for the people who should not see it
	// (point 7): rules, masked readers, unmask and masked branches. Masks
	// already made keep working in every edition.
	Masking Feature = "masking"
	// Vault is the vault for sensitive values, Aadhaar first (point 13):
	// values kept encrypted in an HSM, reference keys in their place.
	Vault Feature = "vault"
	// DPDP is the DPDP compliance manager (point 11): first the inventory of
	// personal data, why it is held, whose it is and for how long (11.1).
	// Entries already recorded can be read in every edition.
	DPDP Feature = "dpdp"
	// SSO is single sign-on through the company's own identity provider
	// (point 14): OpenID Connect first. Password sign-in and second factors
	// stay in every edition.
	SSO Feature = "sso"
	// GDPR is the GDPR toolkit (point 16): the GDPR's fields in the
	// inventory, the Article 30 record, and the rights' requests. What is
	// recorded stays readable in every edition.
	GDPR Feature = "gdpr"
	// Encryption is encryption at rest with the customer's own key (review
	// follow-up B3): setting it up, migrating an install to it, rotating the
	// key. Unlocking an install that has it is never refused on the licence.
	Encryption Feature = "encryption"
)

// descriptions are used in refusals, so each one says what the user is missing
// rather than repeating the feature's identifier back at them.
var descriptions = map[Feature]string{
	Realtime:     "the realtime change feed",
	Anchors:      "writing signed Blackbox anchors",
	Policy:       "the Blackbox policy rule engine",
	Impact:       "impact analysis",
	Promotion:    "change requests",
	Export:       "Blackbox export and compliance bundles",
	Pipelines:    "ETL pipelines",
	PersonalData: "personal-data discovery",
	AccessReview: "the access review report",
	Hardening:    "hardening fixes and profiles",
	Masking:      "masking personal data",
	Vault:        "the vault for sensitive values",
	DPDP:         "the DPDP compliance manager",
	SSO:          "single sign-on",
	GDPR:         "the GDPR toolkit",
	Encryption:   "encryption at rest with your own key",
}

// Describe names a feature in a sentence. An unknown feature describes itself,
// so a licence naming something this build has never heard of still reads.
func Describe(f Feature) string {
	if d := descriptions[f]; d != "" {
		return d
	}
	return string(f)
}

// Features is every feature this edition knows about, sorted, whether or not
// they are currently available.
func Features() []Feature {
	out := make([]Feature, 0, len(descriptions))
	for f := range descriptions {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// entitled is supplied by the licence layer. Nil means no licence has been
// presented, and an Enterprise build with no licence is a Standard build in
// every observable way.
//
// Atomic because it changes while the process runs. It used to be read once at
// start-up, and then the console learned to activate a licence and the licence
// layer learned to notice one arriving: both replace this from one goroutine
// while every request reads it from others. A plain variable there is a data
// race — one the race detector reports and a reader can lose to, seeing a
// half-published entitlement.
var entitled atomic.Pointer[func(Feature) bool]

// SetEntitlement installs the licence layer's answer. Passing nil clears it,
// which is how a removed or lapsed licence takes the features away without a
// restart.
func SetEntitlement(fn func(Feature) bool) {
	if fn == nil {
		entitled.Store(nil)
		return
	}
	entitled.Store(&fn)
}

// Has reports whether a feature may be used. It is false in a Standard build no
// matter what a licence says, and false in an Enterprise build until a licence
// says otherwise.
func Has(f Feature) bool {
	if !Enterprise {
		return false
	}
	fn := entitled.Load()
	if fn == nil {
		return false
	}
	return (*fn)(f)
}

// Available is the features Has currently allows — what /api/status reports and
// what the console uses to decide which pages are live.
func Available() []Feature {
	var out []Feature
	for _, f := range Features() {
		if Has(f) {
			out = append(out, f)
		}
	}
	return out
}

// Name is this build's edition, for `fox check`, `fox version` and /api/status.
func Name() string {
	if Enterprise {
		return "enterprise"
	}
	return "standard"
}
