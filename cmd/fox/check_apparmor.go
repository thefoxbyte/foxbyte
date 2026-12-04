// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// checkAppArmor says which AppArmor profile the containers run under. On an
// Ubuntu kernel from 7.0.0-42 on, a container under Docker's own profile hangs
// before it starts (internal/branch/apparmor.go), and this is the line that
// says so rather than a database that never answers.
func checkAppArmor() checkLine {
	inUse, reason := branch.AppArmorStatus()
	return appArmorLine(inUse, reason, branch.AppArmorStaleContainers())
}

// appArmorLine is checkAppArmor's decision, given what the host said.
func appArmorLine(inUse bool, reason string, stale []string) checkLine {
	const name = "container profile"
	if !inUse {
		// Off where there is no AppArmor, which is not a fault; a profile that
		// would not load is worth knowing about.
		if strings.HasPrefix(reason, "writing ") || strings.HasPrefix(reason, "apparmor_parser could not") || reason == "the profile did not load" {
			return warn(name, "Docker's own: "+reason,
				"on an Ubuntu kernel from 7.0.0-42 on, Postgres will not start under it: see \"Containers and AppArmor\" in docs/reference.md")
		}
		return ok(name, "Docker's own ("+reason+")")
	}
	if len(stale) > 0 {
		return warn(name, fmt.Sprintf("%s, but %s made under Docker's profile by an earlier %s: %s",
			branch.AppArmorProfile, wasWere(len(stale)), brand.CLI, strings.Join(stale, ", ")),
			brand.CLI+" start")
	}
	return ok(name, branch.AppArmorProfile+" (Docker's, with its rules for stacked labels)")
}

func wasWere(n int) string {
	if n == 1 {
		return "1 container was"
	}
	return fmt.Sprintf("%d containers were", n)
}
