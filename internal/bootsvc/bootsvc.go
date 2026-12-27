// SPDX-License-Identifier: AGPL-3.0-or-later

// Package bootsvc brings the stack back after a reboot (review follow-up F32).
//
// Docker restarts the databases on boot (--restart unless-stopped), but the
// gateway, control plane and agent API are processes `fox start` launches
// detached (internal/daemon), and nothing launched them again: after a reboot
// apps could not connect, the console did not answer, and scheduled backups and
// retention stopped, until someone ran `fox start` by hand.
//
// On Linux with systemd -- a server, the Mac's VM, the Windows WSL distro --
// `fox start` installs and enables one unit that runs `fox start` at boot, as
// the account that ran it, with the environment it ran with. `fox stop` turns
// it off, so a stack someone stopped stays stopped across a reboot, and
// `fox uninstall` removes it.
package bootsvc

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Unit is the unit's name, after the storage unit the Windows distro already
// has (dbpool-storage.service): a stored name, so it does not follow the brand.
const Unit = "dbpool-stack.service"

// EnvSwitch turns the unit off for this start ("off"), or on for a binary in a
// temporary directory ("on"), which is otherwise left without one: a test
// build in /tmp is gone after the reboot the unit would run it at.
const EnvSwitch = "BOOT_SERVICE"

var (
	unitDir     = "/etc/systemd/system"
	systemdRoot = "/run/systemd/system" // present when systemd is PID 1
	// sudo runs a privileged command, a variable so a test can stand in.
	sudo = func(stdin string, args ...string) error {
		cmd := exec.Command("sudo", args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				return fmt.Errorf("%w: %s", err, firstLine(s))
			}
		}
		return err
	}
	// enabled reports systemctl's view, a variable for tests.
	enabled = func() bool {
		return exec.Command("systemctl", "is-enabled", "--quiet", Unit).Run() == nil
	}
)

// UnitPath is where the unit lives.
func UnitPath() string { return filepath.Join(unitDir, Unit) }

// envPath keeps the environment the unit starts with: in the state directory,
// 0600, because a FOX_ setting can be a credential and a unit file is world
// readable.
var envPath = func() string { return filepath.Join(brand.StateDir(), "boot.env") }

func hasSystemd() bool {
	_, err := os.Stat(systemdRoot)
	return err == nil
}

// Enable installs and enables the unit for the binary at exe. It never fails a
// start: what it could not do is returned as a note for the person to read.
func Enable(exe string) (note string) {
	switch strings.ToLower(strings.TrimSpace(brand.Getenv(EnvSwitch))) {
	case "off", "0", "false", "no":
		return ""
	case "on", "1", "true", "yes":
	default:
		if inTempDir(exe) {
			return fmt.Sprintf("no boot service for a binary in a temporary directory (%s): after a reboot, run `%s start` (or set %s=on)", exe, brand.CLI, brand.EnvName(EnvSwitch))
		}
	}
	if !hasSystemd() {
		return fmt.Sprintf("this machine does not run systemd, so nothing brings %s back after a reboot: run `%s start` then", brand.Product, brand.CLI)
	}
	u, err := user.Current()
	if err != nil {
		return "could not tell which account to run the boot service as: " + err.Error()
	}
	if err := writeEnv(os.Environ()); err != nil {
		return "could not save the boot service's environment: " + err.Error()
	}
	want := unitText(exe, u.Username, envPath())
	if cur, err := os.ReadFile(UnitPath()); err != nil || string(cur) != want {
		if err := sudo(want, "tee", UnitPath()); err != nil {
			return fmt.Sprintf("could not install the boot service (%s): %v. After a reboot, run `%s start`", UnitPath(), err, brand.CLI)
		}
		if err := sudo("", "systemctl", "daemon-reload"); err != nil {
			return "could not reload systemd for the boot service: " + err.Error()
		}
	} else if enabled() {
		return "" // as it should be, from an earlier start
	}
	if err := sudo("", "systemctl", "enable", Unit); err != nil {
		return fmt.Sprintf("could not enable the boot service %s: %v", Unit, err)
	}
	return fmt.Sprintf("boot service %s on: %s comes back after a reboot (`%s stop` turns it off)", Unit, brand.Product, brand.CLI)
}

// Disable turns the unit off, leaving it installed for the next start. It says
// so only when it changed something.
func Disable() (note string) {
	if !hasSystemd() {
		return ""
	}
	if _, err := os.Stat(UnitPath()); err != nil || !enabled() {
		return ""
	}
	if err := sudo("", "systemctl", "disable", Unit); err != nil {
		return fmt.Sprintf("could not turn the boot service off (%v): it will start %s at the next boot", err, brand.Product)
	}
	return "boot service off: it stays stopped after a reboot until `" + brand.CLI + " start`"
}

// State is a line for `fox check`: "on", "off", "not installed" or "no systemd".
func State() string {
	if !hasSystemd() {
		return "no systemd"
	}
	if _, err := os.Stat(UnitPath()); err != nil {
		return "not installed"
	}
	if enabled() {
		return "on"
	}
	return "off"
}

// RemoveScript is the shell `fox uninstall` runs to take the unit away.
func RemoveScript() string {
	return "sudo systemctl disable " + Unit + " 2>/dev/null || true; sudo rm -f " + UnitPath() + "; sudo systemctl daemon-reload 2>/dev/null || true; rm -f '" + envPath() + "'"
}

// unitText is the unit. Oneshot and RemainAfterExit because `fox start`
// returns once it has launched the servers detached; they stay in the unit's
// cgroup and stop with it at shutdown, while Docker keeps the containers.
func unitText(exe, account, env string) string {
	return fmt.Sprintf(`# Written by %[1]s start (review follow-up F32): brings %[2]s back after a
# reboot. %[1]s stop turns it off; %[1]s uninstall removes it.
[Unit]
Description=%[2]s: start the stack at boot (%[1]s start)
Wants=network-online.target docker.service
After=network-online.target docker.service zfs.target zfs-mount.service dbpool-storage.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=%[3]s
EnvironmentFile=-%[4]s
ExecStart=%[5]s start
TimeoutStartSec=15min

[Install]
WantedBy=multi-user.target
`, brand.CLI, brand.Product, account, env, exe)
}

// writeEnv keeps the settings this start ran with -- every FOX_ variable (and
// a retired prefix's) and PATH, which is how the storage tools and docker are
// found -- in systemd's EnvironmentFile syntax.
func writeEnv(environ []string) error {
	prefixes := []string{brand.EnvPrefix}
	for _, p := range brand.Previous {
		prefixes = append(prefixes, p.EnvPrefix)
	}
	var lines []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.ContainsAny(v, "\n\r") || k == brand.EnvName(EnvSwitch) {
			continue
		}
		keep := k == "PATH"
		for _, p := range prefixes {
			keep = keep || strings.HasPrefix(k, p)
		}
		if keep {
			lines = append(lines, k+"="+quote(v))
		}
	}
	sort.Strings(lines)
	if err := os.MkdirAll(filepath.Dir(envPath()), 0o700); err != nil {
		return err
	}
	return os.WriteFile(envPath(), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// quote is a value in double quotes, with what systemd unescapes escaped.
func quote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`)
	return `"` + r.Replace(v) + `"`
}

func inTempDir(exe string) bool {
	for _, d := range []string{os.TempDir(), "/tmp", "/var/tmp"} {
		if d = strings.TrimSuffix(d, "/"); d != "" && (exe == d || strings.HasPrefix(exe, d+"/")) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
