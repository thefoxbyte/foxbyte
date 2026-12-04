// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The profile is Docker's docker-default with the rules for a stacked label:
// nothing docker-default denies is allowed, and a container's processes may
// signal and trace each other under "fox-default//&unconfined", which is what
// Ubuntu's 7.0.0-42 and later kernels label them.
func TestAppArmorProfileIsDockerDefaultWithStackedPeers(t *testing.T) {
	all := func(string) bool { return true }
	p := appArmorProfileText(all)
	for _, want := range []string{
		`profile "fox-default" flags=(attach_disconnected,mediate_deleted) {`,
		"abi <abi/3.0>,", "#include <tunables/global>", "#include <abstractions/base>",
		`signal (send,receive) peer="fox-default",`,
		`signal (send,receive) peer="fox-default//&unconfined",`,
		`ptrace (trace,tracedby,read,readby) peer="fox-default",`,
		`ptrace (trace,tracedby,read,readby) peer="fox-default//&unconfined",`,
		"signal (receive) peer=unconfined,", "signal (receive) peer=runc,", "signal (receive) peer=crun,",
		// docker-default's confinement, every line of it.
		"deny mount,", "deny network vsock,", "deny network alg,",
		"deny @{PROC}/* w,", "deny @{PROC}/sys/[^k]** w,", "deny @{PROC}/sysrq-trigger rwklx,", "deny @{PROC}/kcore rwklx,",
		"deny /sys/[^f]*/** wklx,", "deny /sys/fs/cg[^r]*/** wklx,", "deny /sys/firmware/** rwklx,",
		"deny /sys/devices/virtual/powercap/** rwklx,", "deny /sys/kernel/security/** rwklx,",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	// Nothing broader than a container's own peers: no signal or ptrace rule
	// without a peer, and no peer but these.
	for _, line := range strings.Split(p, "\n") {
		l := strings.TrimSpace(line)
		if (strings.HasPrefix(l, "signal") || strings.HasPrefix(l, "ptrace")) && !strings.Contains(l, "peer=") {
			t.Errorf("an unscoped rule: %s", l)
		}
	}
	peers := regexp.MustCompile(`peer=("[^"]*"|\S+?),`).FindAllStringSubmatch(p, -1)
	for _, m := range peers {
		switch m[1] {
		case `"fox-default"`, `"fox-default//&unconfined"`, "unconfined", "runc", "crun":
		default:
			t.Errorf("unexpected peer %s", m[1])
		}
	}
	if strings.Count(p, "{") != strings.Count(p, "}") {
		t.Error("unbalanced braces")
	}

	// A host without the tunables or the base abstraction gets what Docker
	// writes there.
	bare := appArmorProfileText(func(string) bool { return false })
	if !strings.Contains(bare, "@{PROC}=/proc/") || strings.Contains(bare, "#include") || strings.Contains(bare, "abi <") {
		t.Errorf("bare host profile:\n%s", bare)
	}
}

func TestAppArmorOptionGoesOnContainersOnly(t *testing.T) {
	got := strings.Join(withSecurityOpt([]string{"run", "-d", "--name", "pg-main", "img", "postgres"}), " ")
	if got != "run --security-opt apparmor=fox-default -d --name pg-main img postgres" {
		t.Errorf("run: %s", got)
	}
	got = strings.Join(withSecurityOpt([]string{"create", "--name", "fox-vault", "img"}), " ")
	if got != "create --security-opt apparmor=fox-default --name fox-vault img" {
		t.Errorf("create: %s", got)
	}
	// Never in a unit test (it would install a profile on the machine), and
	// never on anything but a container being made.
	for _, c := range [][]string{
		{"docker", "run", "--rm", "img"},
		{"docker", "exec", "pg-main", "psql"},
		{"docker", "start", "pg-main"},
		{"zfs", "run"},
	} {
		if got := withAppArmor(c[0], c[1:]); strings.Join(got, " ") != strings.Join(c[1:], " ") {
			t.Errorf("%v became %v", c, got)
		}
	}
	if got := sudoArgs([]string{"docker", "run", "img"}); strings.Join(got, " ") != "docker run img" {
		t.Errorf("sudoArgs in a test: %v", got)
	}
	if sudoArgs(nil) != nil {
		t.Error("sudoArgs(nil)")
	}
}

// Only a container made under docker-default is made again: one Docker left
// unconfined, or one already under fox-default, never is.
func TestAppArmorStaleIsDockerDefaultOnly(t *testing.T) {
	got := staleFromInspect("/pg-main docker-default\n/objstore fox-default\n/pg-x unconfined\n/fox-vault docker-default\n/odd\n")
	if strings.Join(got, ",") != "pg-main,fox-vault" {
		t.Errorf("stale: %v", got)
	}
	if appArmorStale("pg-main") {
		t.Error("stale in a unit test")
	}
}

// Every command line handed to sudo whole, rather than through run, capture
// and the rest (which go through sudoCmd and add the profile themselves), goes
// through sudoArgs, unless it is written out and is not a container being
// made. One that did not, if it made a container, would make it under
// Docker's profile, and hang on the kernels this is for: myArgs and mongoArgs
// build theirs out of sight of the call.
func TestEveryDirectDockerRunGetsTheProfile(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	call := regexp.MustCompile(`exec\.Command(Context\(ctx, |\()"sudo", (.*)`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			m := call.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			rest := m[2]
			switch {
			case strings.HasPrefix(rest, "sudoArgs("):
			case strings.HasPrefix(rest, "full...)") && f == "branch.go": // sudoCmd's own, made by withAppArmor
			case strings.Contains(rest, "withAppArmor("): // execSudo
			case strings.HasPrefix(rest, `"`):
				// Written out: fine unless it is docker making a container.
				if regexp.MustCompile(`^"docker", "(run|create)"`).MatchString(rest) {
					t.Errorf("%s:%d makes a container without the profile: %s", f, i+1, strings.TrimSpace(l))
				}
			default:
				t.Errorf("%s:%d hands sudo a built command line without sudoArgs: %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
}
