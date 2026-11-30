// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"context"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

var setAdminOnMain = branch.SetAdminOnMain

// startSSOSweep asks the directory about every account in its domains once an
// hour (point 14.4; FOX_SSO_SWEEP to change it). Looked at every five minutes,
// so a directory set up, or a licence arriving, is swept within the hour.
func startSSOSweep(store *auth.Store) {
	go func() {
		time.Sleep(time.Minute) // let the stack settle after a start
		for {
			safego.Run("sso sweep", func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				store.SweepDue(ctx)
			})
			time.Sleep(5 * time.Minute)
		}
	}()
}
