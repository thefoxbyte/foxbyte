// SPDX-License-Identifier: AGPL-3.0-or-later

package license

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Refusal says, in one sentence, why this engine refuses paid feature f — the
// one sentence the API, the CLI and the MCP server all give.
//
// There are four reasons, and they need different fixes: a Standard build
// needs the Enterprise binary (a download); an Enterprise build with no
// licence needs one activated; a licence that has stopped needs renewing; and
// a working licence that does not name f needs one that does (a newer
// licence, typically, when f was added after it was issued). The sentence used
// to be the same for all four — "Enterprise is needed for f, and this is the
// <build> edition" — which, on an Enterprise install whose licence simply
// predated f, told a paying customer they were on Enterprise and needed
// Enterprise.
func Refusal(f edition.Feature) string {
	return refusalFor(edition.Enterprise, Installed(), f)
}

func refusalFor(enterprise bool, st Status, f edition.Feature) string {
	what := edition.Describe(f)
	switch {
	case !enterprise:
		s := fmt.Sprintf("%s Enterprise is needed for %s, and this engine is the standard edition", brand.Product, what)
		if st.Present() && st.Unlocks() {
			// The case an update that fetched the wrong edition leaves behind:
			// a good licence the build cannot use.
			s += fmt.Sprintf(" — a licence is activated, but this build cannot use it: `%s upgrade --edition enterprise` installs the Enterprise build", brand.CLI)
		}
		return s
	case !st.Present():
		return fmt.Sprintf("%s needs a licence, and none is activated on this %s Enterprise engine", what, brand.Product)
	case !st.Unlocks():
		return fmt.Sprintf("%s is locked: the licence here has stopped unlocking (%s)", what, strings.TrimSuffix(st.Reason, "."))
	default:
		return fmt.Sprintf("the licence activated here does not include %s (it names %s): a licence that includes %q is needed",
			what, listOrNone(st.License.Features), string(f))
	}
}

func listOrNone(fs []string) string {
	if len(fs) == 0 {
		return "no features"
	}
	return strings.Join(fs, ", ")
}
