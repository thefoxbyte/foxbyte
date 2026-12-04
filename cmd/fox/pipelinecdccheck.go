// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// checkPipelineCDC is change data capture's slots on their sources (point
// 2.3): a slot left holding WAL fills someone else's disk, so one dropped,
// one past half its limit, or a source that cannot be asked is said here. In
// every edition, as the sweep is.
func checkPipelineCDC() checkLine {
	st, err := auth.OpenFromEnv()
	if err != nil {
		return ok("pipeline cdc", "no install store to read")
	}
	defer st.Close()
	res, err := branch.SweepCDC(st, false)
	if err != nil {
		return warn("pipeline cdc", "could not be read: "+err.Error(), "")
	}
	if len(res) == 0 {
		return ok("pipeline cdc", "no change data capture set up")
	}
	var dropped, near, unreachable []string
	for _, r := range res {
		switch {
		case r.Error != "":
			unreachable = append(unreachable, r.Branch)
		case !r.Slot.Exists && r.DroppedWhy != "":
			dropped = append(dropped, fmt.Sprintf("%s (%s)", r.Branch, r.DroppedWhy))
		case r.Warning != "":
			near = append(near, fmt.Sprintf("%s (%s)", r.Branch, r.Warning))
		}
	}
	status := fmt.Sprintf("%s pipeline cdc status", brand.CLI)
	switch {
	case len(dropped) > 0:
		return warn("pipeline cdc", fmt.Sprintf("%d slot(s) dropped to protect their source; the next run reads those tables in full: %s",
			len(dropped), strings.Join(dropped, "; ")), status)
	case len(near) > 0:
		return warn("pipeline cdc", fmt.Sprintf("%d slot(s) over half their WAL limit; run the pipeline, or it is dropped: %s",
			len(near), strings.Join(near, "; ")), status)
	case len(unreachable) > 0:
		return warn("pipeline cdc", fmt.Sprintf("the source of %s could not be asked, so its slot is not being watched", strings.Join(unreachable, ", ")), status)
	}
	return ok("pipeline cdc", fmt.Sprintf("%d slot(s), each within its limits", len(res)))
}
