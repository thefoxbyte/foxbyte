// SPDX-License-Identifier: AGPL-3.0-or-later

package bootsvc

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// fake stands in for systemd and sudo: a unit directory of its own, systemd
// present or not, and a record of every privileged command.
type fake struct {
	calls []string
	on    bool
}

func setup(t *testing.T, withSystemd bool) *fake {
	t.Helper()
	f := &fake{}
	oldDir, oldRoot, oldSudo, oldEnabled, oldEnv := unitDir, systemdRoot, sudo, enabled, envPath
	unitDir = t.TempDir()
	env := filepath.Join(t.TempDir(), "boot.env") // never the real state directory
	envPath = func() string { return env }
	systemdRoot = filepath.Join(t.TempDir(), "systemd")
	if withSystemd {
		if err := os.Mkdir(systemdRoot, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sudo = func(stdin string, args ...string) error {
		f.calls = append(f.calls, strings.Join(args, " "))
		switch {
		case args[0] == "tee":
			return os.WriteFile(args[1], []byte(stdin), 0o644)
		case len(args) > 2 && args[1] == "enable":
			f.on = true
		case len(args) > 2 && args[1] == "disable":
			f.on = false
		}
		return nil
	}
	enabled = func() bool { return f.on }
	t.Setenv(brand.EnvName(EnvSwitch), "")
	t.Cleanup(func() { unitDir, systemdRoot, sudo, enabled, envPath = oldDir, oldRoot, oldSudo, oldEnabled, oldEnv })
	return f
}

const exe = "/usr/local/bin/fox"

func TestEnableInstallsTheUnitOnceAndTurnsItOn(t *testing.T) {
	f := setup(t, true)
	note := Enable(exe)
	if !strings.Contains(note, Unit+" on") || !f.on {
		t.Fatalf("note %q, on=%v", note, f.on)
	}
	b, err := os.ReadFile(UnitPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ExecStart=" + exe + " start", "Type=oneshot", "RemainAfterExit=yes", "User=", "EnvironmentFile=-" + envPath(), "After=network-online.target docker.service", "WantedBy=multi-user.target"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the unit lacks %q:\n%s", want, b)
		}
	}
	if got := strings.Join(f.calls, "|"); got != "tee "+UnitPath()+"|systemctl daemon-reload|systemctl enable "+Unit {
		t.Errorf("calls = %q", got)
	}
	// A second start with nothing changed touches nothing and says nothing.
	f.calls = nil
	if note := Enable(exe); note != "" || len(f.calls) != 0 {
		t.Errorf("second start: note %q, calls %q", note, f.calls)
	}
	// A new binary path rewrites it.
	if note := Enable("/opt/fox/fox"); !strings.Contains(note, "on") || !strings.Contains(strings.Join(f.calls, "|"), "tee") {
		t.Errorf("a moved binary: note %q, calls %q", note, f.calls)
	}
}

func TestStopTurnsItOffAndStartTurnsItOnAgain(t *testing.T) {
	f := setup(t, true)
	Enable(exe)
	if note := Disable(); !strings.Contains(note, "boot service off") || f.on {
		t.Fatalf("Disable: %q, on=%v", note, f.on)
	}
	if st := State(); st != "off" {
		t.Errorf("State = %q, want off", st)
	}
	if note := Disable(); note != "" {
		t.Errorf("a second stop says %q; it changed nothing", note)
	}
	f.calls = nil
	Enable(exe)
	if got := strings.Join(f.calls, "|"); got != "systemctl enable "+Unit || State() != "on" {
		t.Errorf("start after stop: calls %q, state %q", got, State())
	}
}

func TestNoSystemdNoUnitAndSaysSo(t *testing.T) {
	f := setup(t, false)
	if note := Enable(exe); !strings.Contains(note, "does not run systemd") || len(f.calls) != 0 {
		t.Fatalf("note %q, calls %q", note, f.calls)
	}
	if st := State(); st != "no systemd" {
		t.Errorf("State = %q", st)
	}
	if note := Disable(); note != "" {
		t.Errorf("Disable = %q", note)
	}
}

func TestATestBuildInTmpGetsNoUnitUnlessAskedFor(t *testing.T) {
	f := setup(t, true)
	if note := Enable("/tmp/fox"); !strings.Contains(note, "temporary directory") || len(f.calls) != 0 {
		t.Fatalf("note %q, calls %q", note, f.calls)
	}
	t.Setenv(brand.EnvName(EnvSwitch), "on")
	if note := Enable("/tmp/fox"); !strings.Contains(note, "on") || !f.on {
		t.Fatalf("with the switch on: %q", note)
	}
	t.Setenv(brand.EnvName(EnvSwitch), "off")
	f.calls = nil
	if note := Enable(exe); note != "" || len(f.calls) != 0 {
		t.Fatalf("switched off: note %q, calls %q", note, f.calls)
	}
}

func TestTheEnvironmentKeepsFoxSettingsAndPathOnly(t *testing.T) {
	setup(t, true)
	err := writeEnv([]string{
		"PATH=/usr/local/sbin:/usr/bin",
		brand.EnvPrefix + "STORAGE=btrfs",
		brand.EnvPrefix + "IN_GUEST=1",
		brand.EnvPrefix + "ODD=a \"quoted\" $HOME \\ value",
		brand.EnvPrefix + "MULTI=one\ntwo",
		brand.EnvName(EnvSwitch) + "=on",
		"HOME=/home/x",
		"AWS_SECRET_ACCESS_KEY=nope",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(envPath())
	got := string(b)
	for _, want := range []string{`PATH="/usr/local/sbin:/usr/bin"`, brand.EnvPrefix + `STORAGE="btrfs"`, brand.EnvPrefix + `IN_GUEST="1"`, brand.EnvPrefix + `ODD="a \"quoted\" \$HOME \\ value"`} {
		if !strings.Contains(got, want) {
			t.Errorf("boot.env lacks %s:\n%s", want, got)
		}
	}
	for _, not := range []string{"MULTI", "HOME=", "AWS_", brand.EnvName(EnvSwitch)} {
		if strings.Contains(got, not) {
			t.Errorf("boot.env has %s:\n%s", not, got)
		}
	}
	// Windows has no Unix modes (Go reports 0666 for any writable file); there
	// the unit and this file are only ever written inside the WSL distro.
	if fi, _ := os.Stat(envPath()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("boot.env mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestRemoveScriptNamesTheUnit(t *testing.T) {
	s := RemoveScript()
	for _, want := range []string{"systemctl disable " + Unit, "rm -f " + UnitPath(), "daemon-reload"} {
		if !strings.Contains(s, want) {
			t.Errorf("RemoveScript lacks %q: %s", want, s)
		}
	}
}
