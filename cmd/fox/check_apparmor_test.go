// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
)

func TestAppArmorCheckLine(t *testing.T) {
	if l := appArmorLine(true, "", nil); l.state != stateOK || !strings.Contains(l.detail, "fox-default") {
		t.Errorf("in use: %+v", l)
	}
	l := appArmorLine(true, "", []string{"pg-main", "objstore"})
	if l.state != stateWarn || !strings.Contains(l.detail, "2 containers were") || !strings.Contains(l.detail, "pg-main, objstore") || l.fix != "fox start" {
		t.Errorf("stale: %+v", l)
	}
	if l := appArmorLine(true, "", []string{"pg-main"}); !strings.Contains(l.detail, "1 container was") {
		t.Errorf("one stale: %+v", l)
	}
	// No AppArmor is not a fault.
	for _, r := range []string{"not Linux", "AppArmor is not enabled on this host", "turned off by FOX_APPARMOR"} {
		if l := appArmorLine(false, r, nil); l.state != stateOK || !strings.Contains(l.detail, r) {
			t.Errorf("%q: %+v", r, l)
		}
	}
	// A profile that would not load is.
	for _, r := range []string{"apparmor_parser could not load /etc/apparmor.d/fox-default: exit status 1", "the profile did not load", "writing /etc/apparmor.d/fox-default: denied"} {
		if l := appArmorLine(false, r, nil); l.state != stateWarn || !strings.Contains(l.fix, "Containers and AppArmor") {
			t.Errorf("%q: %+v", r, l)
		}
	}
}
