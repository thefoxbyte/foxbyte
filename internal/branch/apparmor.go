// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The AppArmor profile FoxByte's containers run under.
//
// Docker confines every container with its own profile, docker-default, which
// lets a container's processes signal each other only when the receiver is
// labelled docker-default. With kernel.apparmor_restrict_unprivileged_unconfined
// set, as Ubuntu sets it, runc's switch into the profile is turned into a stack,
// and every process in the container is labelled "docker-default//&unconfined"
// instead. From Ubuntu's 7.0.0-42 kernel on, that label no longer matches the
// rule, so no process in a container may signal another: gosu, which the
// postgres image's entrypoint drops to the postgres user with, waits for ever
// for signals to its own threads (99% CPU, nothing in the log, `fox setup`
// failing on "connection refused"), and Postgres itself cannot wake or stop
// its own workers. Go programs (MinIO, the vault service) lose their
// preemption signals.
//
// fox-default is docker-default as Docker now generates it upstream
// (github.com/moby/profiles, apparmor/template.go, from 17 Nov 2026, which
// fixed this there: "apparmor: Handle stacked container processes"), under
// FoxByte's own name: the same file, network, mount, /proc and /sys rules, and
// one more pair of peer rules naming the stacked label. A container is no less
// confined than under docker-default; its processes may signal and trace each
// other again, as they always could. Once the Docker on a host generates the
// same rules itself, this changes nothing there.
//
// Used only where AppArmor is on and the profile loaded; anywhere else (macOS,
// WSL, a host without AppArmor, or FOX_APPARMOR=off) containers are made
// exactly as before, under whatever Docker gives them.
const AppArmorProfile = "fox-default"

// appArmorDir is where the profile is kept, so that AppArmor loads it at boot,
// before Docker restarts the containers whose restart policy brings them back:
// a container naming a profile that is not loaded does not start.
const appArmorDir = "/etc/apparmor.d"

// appArmorProfileText is the profile, rendered as Docker renders docker-default
// (moby/profiles apparmor.go generate): the ABI, tunables and base abstraction
// included when the host has them, as exists reports for a path under
// /etc/apparmor.d.
func appArmorProfileText(exists func(string) bool) string {
	var b strings.Builder
	b.WriteString("# FoxByte's container profile: Docker's docker-default (github.com/moby/profiles,\n")
	b.WriteString("# Apache-2.0) with its rules for stacked labels, under FoxByte's name. Written by\n")
	b.WriteString("# " + brand.CLI + "; changes here are replaced. See internal/branch/apparmor.go.\n")
	if exists("abi/3.0") {
		b.WriteString("abi <abi/3.0>,\n")
	}
	if exists("tunables/global") {
		b.WriteString("#include <tunables/global>\n")
	} else {
		b.WriteString("@{PROC}=/proc/\n")
	}
	name := `"` + AppArmorProfile + `"`
	stacked := `"` + AppArmorProfile + `//&unconfined"` // sorted, as the kernel writes it
	fmt.Fprintf(&b, "\nprofile %s flags=(attach_disconnected,mediate_deleted) {\n", name)
	if exists("abstractions/base") {
		b.WriteString("  #include <abstractions/base>\n\n")
	}
	b.WriteString(`  network,
  # Disallow obsolete socket families removed from the Linux kernel.
  deny network ax25,
  deny network ipx,
  deny network appletalk,
  deny network netrom,
  deny network rose,
  deny network econet,
  deny network atmsvc,
  deny network irda,
  deny network wanpipe,
  deny network isdn,
  deny network caif,
  # Disallow AF_ALG (Linux kernel crypto API).
  deny network alg,
  # Disallow AF_VSOCK to prevent host/guest communication.
  deny network vsock,
  capability,
  file,
  umount,

  deny @{PROC}/* w,   # deny write for all files directly in /proc (not in a subdir)
  # deny write to files not in /proc/<number>/** or /proc/sys/**
  deny @{PROC}/{[^1-9/],[^1-9/][^0-9/],[^1-9s/][^0-9y/][^0-9s/],[^1-9/][^0-9/][^0-9/][^0-9/]*}/** w,
  deny @{PROC}/sys/[^k]** w,  # deny /proc/sys except /proc/sys/k* (effectively /proc/sys/kernel)
  deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,  # deny everything except shm* in /proc/sys/kernel/
  deny @{PROC}/sysrq-trigger rwklx,
  deny @{PROC}/kcore rwklx,

  deny mount,

  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/devices/virtual/powercap/** rwklx,
  deny /sys/kernel/security/** rwklx,

  # Host (privileged) processes may send signals to container processes.
  signal (receive) peer=unconfined,
  # runc may send signals to container processes (for "docker stop").
  signal (receive) peer=runc,
  # crun may send signals to container processes (for "docker stop").
  signal (receive) peer=crun,
  # dockerd may send signals to container processes (for "docker kill").
  signal (receive) peer=unconfined,
`)
	fmt.Fprintf(&b, `  # Container processes may send signals amongst themselves.
  signal (send,receive) peer=%[1]s,
  # With kernel.apparmor_restrict_unprivileged_unconfined=1, an unprivileged
  # profile change is converted to stacking, producing the label
  # "%[3]s//&unconfined". Allow signals to peers with it as well.
  signal (send,receive) peer=%[2]s,
  # allow processes within the container to trace each other, provided all other LSM and yama settings allow it.
  ptrace (trace,tracedby,read,readby) peer=%[1]s,
  # Same stacked-label peer as the signal rule above.
  ptrace (trace,tracedby,read,readby) peer=%[2]s,
}
`, name, stacked, AppArmorProfile)
	return b.String()
}

// EnvAppArmor, set to "off", makes containers without FoxByte's profile, as
// before it had one: Docker's own default then applies.
const EnvAppArmor = "APPARMOR"

var (
	appArmorOnce   sync.Once
	appArmorOn     bool
	appArmorReason string
)

// appArmorInUse loads the profile, once a process, and reports whether
// FoxByte's containers are made under it. Never in a unit test: a test that
// builds a `docker run` must not install a profile on the machine running it.
func appArmorInUse() bool {
	if testing.Testing() {
		return false
	}
	appArmorOnce.Do(func() {
		appArmorReason = ensureAppArmorProfile()
		appArmorOn = appArmorReason == ""
	})
	return appArmorOn
}

// AppArmorStatus is for `fox check`: whether containers run under FoxByte's
// profile, and if not, why not.
func AppArmorStatus() (inUse bool, reason string) {
	if appArmorInUse() {
		return true, ""
	}
	return false, appArmorReason
}

// ensureAppArmorProfile writes the profile where AppArmor loads it at boot and
// loads it now, when either is needed. It answers "" when the profile is
// loaded and current, and otherwise why it is not used.
func ensureAppArmorProfile() string {
	if strings.EqualFold(strings.TrimSpace(brand.Getenv(EnvAppArmor)), "off") {
		return "turned off by " + brand.EnvName(EnvAppArmor)
	}
	if runtime.GOOS != "linux" {
		return "not Linux"
	}
	if on, _ := os.ReadFile("/sys/module/apparmor/parameters/enabled"); strings.TrimSpace(string(on)) != "Y" {
		return "AppArmor is not enabled on this host"
	}
	parser := ""
	for _, p := range []string{"/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"} {
		if _, err := os.Stat(p); err == nil {
			parser = p
			break
		}
	}
	if parser == "" {
		return "apparmor_parser is not installed"
	}
	if st, err := os.Stat(appArmorDir); err != nil || !st.IsDir() {
		return appArmorDir + " does not exist"
	}
	want := appArmorProfileText(func(rel string) bool {
		_, err := os.Stat(filepath.Join(appArmorDir, rel))
		return err == nil
	})
	path := filepath.Join(appArmorDir, AppArmorProfile)
	have, _ := os.ReadFile(path)
	current := string(have) == want
	if !current {
		if err := writeRoot(appArmorDir, AppArmorProfile, want); err != nil {
			return fmt.Sprintf("writing %s: %v", path, err)
		}
	}
	if current && appArmorLoaded() {
		return ""
	}
	if out, err := captureCombined(parser, "-r", "-W", path); err != nil {
		return fmt.Sprintf("apparmor_parser could not load %s: %v %s", path, err, strings.TrimSpace(out))
	}
	if !appArmorLoaded() {
		return "the profile did not load"
	}
	return ""
}

// appArmorLoaded reports whether the kernel has the profile, from its list of
// loaded profiles ("name (mode)" a line), which only root may read.
func appArmorLoaded() bool {
	out, err := capture("cat", "/sys/kernel/security/apparmor/profiles")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, AppArmorProfile+" (") {
			return true
		}
	}
	return false
}

// withAppArmor puts the profile on a container FoxByte makes: `docker run` and
// `docker create`, wherever they are built. Every other command, and every
// container where the profile is not in use, is left as it was.
func withAppArmor(name string, args []string) []string {
	if name != "docker" || len(args) == 0 || (args[0] != "run" && args[0] != "create") {
		return args
	}
	if !appArmorInUse() {
		return args
	}
	return withSecurityOpt(args)
}

// withSecurityOpt is withAppArmor's change, apart from deciding to make it:
// the option straight after the subcommand, before anything a caller put
// there, the image included.
func withSecurityOpt(args []string) []string {
	out := make([]string, 0, len(args)+2)
	out = append(out, args[0], "--security-opt", "apparmor="+AppArmorProfile)
	return append(out, args[1:]...)
}

// sudoArgs is withAppArmor for a command line built whole ("docker", "run",
// …) and handed to sudo directly rather than through run or capture.
func sudoArgs(full []string) []string {
	if len(full) == 0 {
		return full
	}
	return append([]string{full[0]}, withAppArmor(full[0], full[1:])...)
}

// appArmorStale reports whether a container was made under Docker's own
// profile while FoxByte's is in use: one made by an earlier fox, which on the
// kernels this is for hangs where it stands. Its maker makes it again. Only
// docker-default counts, so a container Docker leaves unconfined is never
// remade for ever.
func appArmorStale(cont string) bool {
	if !appArmorInUse() {
		return false
	}
	out, err := capture("docker", "inspect", "-f", "{{.AppArmorProfile}}", cont)
	return err == nil && out == "docker-default"
}

// remakeStaleBranches makes again, from their own data, the running branches
// made under Docker's profile: after a reboot Docker restarts them as they
// were, before fox has run. Best-effort, a branch at a time under its lock;
// main and the standby have their own paths (Init, remakeStaleStandby).
func remakeStaleBranches() {
	names, err := RunningBranches()
	if err != nil {
		return
	}
	for _, n := range names {
		if n == "main" || !appArmorStale(container(n)) {
			continue
		}
		unlock, err := lockBranch(n, "remade")
		if err != nil {
			continue
		}
		fmt.Printf("Remaking branch %q's container under the %s AppArmor profile…\n", n, AppArmorProfile)
		if err := recreateBranch(n); err != nil {
			fmt.Fprintf(os.Stderr, "warning: branch %q: %v\n", n, err)
		}
		unlock()
	}
}

// remakeStaleStandby makes the HA standby's container again when it was made
// under Docker's profile. Its data is its own directory, so nothing is lost;
// it reconnects to the primary as it does after any restart.
func remakeStaleStandby() error {
	if !appArmorStale(container("standby")) {
		return nil
	}
	fmt.Printf("Remaking the standby's container under the %s AppArmor profile…\n", AppArmorProfile)
	removeContainer(container("standby"))
	return startStandbyContainer(activeStorage())
}

// AppArmorStaleContainers names FoxByte's containers made under Docker's
// profile while FoxByte's is in use: what `fox start` will make again.
func AppArmorStaleContainers() []string {
	if !appArmorInUse() {
		return nil
	}
	out, err := capture("docker", "ps", "-a", "--filter", "label="+managedLabel, "--format", "{{.Names}}")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}
	insp, err := capture("docker", append([]string{"inspect", "-f", "{{.Name}} {{.AppArmorProfile}}"}, strings.Fields(out)...)...)
	if err != nil {
		return nil
	}
	return staleFromInspect(insp)
}

// staleFromInspect reads `docker inspect -f '{{.Name}} {{.AppArmorProfile}}'`,
// one container a line, its name with Docker's leading slash.
func staleFromInspect(out string) []string {
	var stale []string
	for _, line := range strings.Split(out, "\n") {
		name, profile, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && profile == "docker-default" {
			stale = append(stale, strings.TrimPrefix(name, "/"))
		}
	}
	return stale
}
