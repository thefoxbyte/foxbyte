// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"fmt"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"net/http"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// featureNames is the paid features this engine can currently serve, as plain
// strings for /api/status. Always a list, never null: the console iterates it,
// and an empty list is the honest answer for a Standard build.
func featureNames() []string {
	out := []string{}
	for _, f := range edition.Available() {
		out = append(out, string(f))
	}
	return out
}

// requireFeature answers the request and returns false when this engine may not
// serve f.
//
// 403 rather than 404: unlike a branch the caller may not reach, there is
// nothing to hide here — the route exists, the edition and the licensed
// features are already on /api/status, and pretending the endpoint is absent
// would leave a console unable to tell "not available to you" from "your engine
// is too old". And not 500: nothing failed.
func requireFeature(w http.ResponseWriter, f edition.Feature) bool {
	if edition.Has(f) {
		return true
	}
	writeErr(w, 403, fmt.Errorf("%s Enterprise is needed for %s, and this is the %s edition — see GET /api/license",
		brand.Product, edition.Describe(f), edition.Name()))
	return false
}

// requirePrivacy is the licence the install's privacy laws need to record an
// inventory entry (point 16): dpdp for the DPDP Act, gdpr for the GDPR.
func requirePrivacy(w http.ResponseWriter) bool {
	p := branch.LoadPrivacy()
	if p.Follows(branch.LawDPDP) && !requireFeature(w, edition.DPDP) {
		return false
	}
	return !p.GDPR() || requireFeature(w, edition.GDPR)
}
