// SPDX-License-Identifier: AGPL-3.0-or-later

package host

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/update"
	"github.com/thefoxbyte/foxbyte/internal/version"
)

// UpdateOptions are the flags of `fox update`.
type UpdateOptions struct {
	Check   bool   // only report whether a newer release exists
	Yes     bool   // don't ask for confirmation
	Version string // install this release instead of the newest

	// Edition and AcceptLicense are `fox upgrade`'s: install the other edition
	// of the version already installed. Empty for `fox update`, which always
	// stays in its own edition.
	Edition       string
	AcceptLicense bool
}

// EnterpriseLicenseURL is where the Enterprise licence can be read before
// accepting it. The licence text is not built into this program: the Standard
// edition carries nothing from enterprise/, only where to find it.
func EnterpriseLicenseURL() string { return brand.RepoURL() + "/blob/main/enterprise/LICENSE" }

// engineHost is where the engine runs: the Lima VM (macOS), the WSL distro
// (Windows) or this machine (Linux). host_update_<os>.go provide it.
type engineHost interface {
	where() string                                     // "the VM", for messages
	prepare() error                                    // make sure it's running
	stage(local string) (string, error)                // copy a downloaded engine in; returns its path there
	installed() (string, error)                        // path of the installed engine there
	run(bin string, args ...string) error              // run a binary there, output shown
	output(bin string, args ...string) (string, error) // run a binary there, stdout captured
}

// updateHooks are the per-platform steps around the engine update.
type updateHooks struct {
	target       func() update.Target
	preflight    func() error                                         // before anything changes (e.g. sudo)
	afterEngine  func(files map[string]string) error                  // after the engine is installed (Windows image context)
	replaceHost  func(files map[string]string, t update.Target) error // nil on Linux, where the engine is the host binary
	checkServers func() error
}

type updater struct {
	opts        UpdateOptions
	current     string
	client      *update.Client
	eh          engineHost
	hooks       updateHooks
	in          io.Reader
	out         io.Writer
	home        string // ~/.fox on this computer
	interactive bool
	// keep is the engine's edition when it is not this fox's: on macOS and
	// Windows the console's Install button switches only the engine, and an
	// update must not put the other edition back over it (see engineKeeps).
	keep string
}

// Update runs `fox update`: it installs the newest release — the engine where it
// runs, restarted servers, Blackbox upgrades on running branches, and `fox` on
// this computer. Databases, branches, backups and settings are never touched.
func Update(opts UpdateOptions) error {
	eh := newEngineHost()
	u := &updater{
		opts:        opts,
		current:     version.Version,
		client:      update.NewClient(os.Getenv, updateCheckCache()),
		eh:          eh,
		hooks:       platformUpdateHooks(eh),
		in:          os.Stdin,
		out:         os.Stdout,
		home:        cacheDir(),
		interactive: update.IsTerminal(os.Stdin),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	return u.run(ctx)
}

func updateCheckCache() string { return filepath.Join(cacheDir(), "update-check.json") }

// StartUpdateNotice starts looking for a newer release in the background and
// returns a function that prints the one-line notice if one was found. `fox
// start` calls the function after its own output. It never delays start by more
// than the check timeout, and prints nothing when offline or on a development
// build; FOX_NO_UPDATE_CHECK=1 turns it off.
func StartUpdateNotice() func() {
	if !update.ShouldCheck(os.Getenv, version.Version) {
		return func() {}
	}
	t := update.Target{GOOS: runtime.GOOS, HostArch: runtime.GOARCH, GuestArch: runtime.GOARCH}
	if runtime.GOOS == "windows" {
		t.GuestArch = "amd64"
	}
	wait := update.BackgroundCheck(update.NewClient(os.Getenv, updateCheckCache()), version.Version, t, update.CheckTimeout(os.Getenv))
	return func() {
		if s := wait(); s != "" {
			fmt.Println()
			fmt.Println(s)
		}
	}
}

func (u *updater) printf(format string, args ...any) { fmt.Fprintf(u.out, format, args...) }

// switching reports whether this run installs the other edition (`fox upgrade`).
func (u *updater) switching() bool {
	return u.opts.Edition != "" && u.opts.Edition != update.ThisEdition()
}

// target is the platform to install for, in the edition this run wants.
func (u *updater) target() update.Target {
	t := u.hooks.target()
	t.Edition = u.opts.Edition
	if t.Edition == "" {
		t.Edition = u.keep
	}
	return t
}

// wantEdition is the edition this run installs.
func (u *updater) wantEdition() string {
	if ed := u.target().Edition; ed != "" {
		return ed
	}
	return update.ThisEdition()
}

// engineKeeps decides which edition an update keeps when there are two
// programs (macOS and Windows): the engine's.
//
// The console's Install button switches only the engine, and fox on this
// computer catches up the next time it runs an ordinary command
// (SyncLauncherEdition) — but `update` is not one of those, because it
// replaces fox itself. So an update run from a fox that had not caught up
// used to fetch its own edition for both: an Enterprise engine was replaced by
// the Standard one, every paid page said "this is the standard edition", and
// the licence, still valid, kept the badge saying Enterprise. The engine is
// where the paid features run and what the console last chose, so its edition
// is the one kept, and fox on this computer is brought to it.
//
// engineLine is what the installed engine's `fox version` printed; "" when it
// could not be asked, which keeps what is already decided.
func (u *updater) engineKeeps(engineLine string) (changed bool) {
	if u.opts.Edition != "" || u.hooks.replaceHost == nil {
		return false // `fox upgrade` names its edition; on Linux fox is the engine
	}
	if _, err := reportedVersion(engineLine); err != nil {
		return false
	}
	keep := editionOfLine(engineLine)
	if keep == update.ThisEdition() {
		keep = ""
	}
	if keep == u.keep {
		return false
	}
	u.keep = keep
	return true
}

// editionOfLine reads the edition out of what `fox version` printed: the
// Enterprise build names its edition, the Standard one says nothing.
func editionOfLine(out string) string {
	if strings.Contains(out, "enterprise edition") {
		return update.EditionEnterprise
	}
	return update.EditionStandard
}

// editionName is how an edition is named to a person.
func editionName(ed string) string {
	if ed == update.EditionEnterprise {
		return "Enterprise"
	}
	return "Standard"
}

// confirmSwitch asks before changing edition. Moving to Enterprise also means
// running software under a different licence, so that is shown first and
// accepted explicitly: --accept-license, or a yes to the question that names it.
// --yes alone skips the question about restarting, never the licence.
func (u *updater) confirmSwitch(tag string) (bool, error) {
	toEnt := u.opts.Edition == update.EditionEnterprise
	if toEnt {
		u.printf("\nFoxByte Enterprise is not open source. It is licensed under the FoxByte\n")
		u.printf("Enterprise License, not the AGPL that covers the edition you have now:\n")
		u.printf("  %s\n", EnterpriseLicenseURL())
		u.printf("Its paid features need a licence key; until one is activated it works like Standard.\n")
	} else {
		u.printf("\nThe paid features stop working in the Standard edition. Your licence file is kept,\n")
		u.printf("so switching back to Enterprise restores them.\n")
	}
	if (u.opts.Yes || !u.interactive) && (!toEnt || u.opts.AcceptLicense) {
		return true, nil
	}
	if !u.interactive {
		return false, fmt.Errorf("not a terminal — run `%s upgrade --edition enterprise --accept-license --yes` to accept the licence and switch without the questions", brand.CLI)
	}
	q := fmt.Sprintf("Switch to the %s edition of %s now? The servers restart for a few seconds; your data is not touched. [y/N] ", editionName(u.opts.Edition), tag)
	if toEnt && !u.opts.AcceptLicense {
		q = fmt.Sprintf("Accept the FoxByte Enterprise License and switch to the Enterprise edition of %s now? The servers restart for a few seconds; your data is not touched. [y/N] ", tag)
	}
	u.printf("\n%s", q)
	line, rerr := bufio.NewReader(u.in).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	if rerr != nil && a == "" {
		return false, fmt.Errorf("no answer — run `%s upgrade --edition %s --accept-license --yes` to switch without the questions", brand.CLI, u.opts.Edition)
	}
	return a == "y" || a == "yes", nil
}

// reportedVersion reads the version out of what `fox version` printed.
//
// It takes the first field that parses as one, rather than a fixed position.
// The line is "fox <version>" and may say more after it — it gained "(standard
// edition)" when the editions split landed — and this used to take the last
// field, so it parsed "edition)" and failed. The effect was not cosmetic: the
// update checks the staged engine by running it and comparing what it reports,
// so every update refused to install with "the new engine doesn't run here",
// having just downloaded a binary that ran perfectly well.
//
// ParseVersion is strict — every dot-separated part must be digits — so "fox"
// and "(standard" cannot be mistaken for one.
func reportedVersion(out string) (update.Version, error) {
	for _, f := range strings.Fields(out) {
		if v, err := update.ParseVersion(f); err == nil {
			return v, nil
		}
	}
	return update.Version{}, fmt.Errorf("no version printed")
}

func (u *updater) run(ctx context.Context) error {
	cur, err := update.ParseVersion(u.current)
	if err != nil || cur.IsDev() {
		return fmt.Errorf("this is a development build (%s) — `fox update` updates installed releases; install one with the installer first", u.current)
	}
	t := u.target()
	if u.switching() {
		// The same version, in the other edition: a switch is not an update.
		if u.opts.Version == "" {
			u.opts.Version = cur.String()
		}
		u.printf("Finding the %s edition of FoxByte %s…\n", editionName(u.opts.Edition), u.opts.Version)
	} else {
		u.printf("Checking for a newer FoxByte release…\n")
	}
	o, err := u.client.Resolve(ctx, cur, t, u.opts.Version)
	if err != nil {
		if u.switching() {
			return fmt.Errorf("finding the %s edition: %w", editionName(u.opts.Edition), err)
		}
		return fmt.Errorf("checking for updates: %w", err)
	}
	if o == nil {
		u.printf("FoxByte %s is up to date.\n", u.current)
		return nil
	}
	if u.switching() {
		u.printf("The %s edition of FoxByte %s is published and signed.\n", editionName(u.opts.Edition), o.Release.Tag)
		ok, err := u.confirmSwitch(o.Release.Tag)
		if err != nil {
			return err
		}
		if !ok {
			u.printf("Not switched.\n")
			return nil
		}
	} else {
		u.printf("FoxByte %s is available (you have %s).\n", o.Release.Tag, u.current)
		if o.Release.HTMLURL != "" {
			u.printf("  What's new: %s\n", o.Release.HTMLURL)
		}
	}
	if u.opts.Check {
		u.printf("Run `fox update` to install it.\n")
		return nil
	}
	if !u.opts.Yes && !u.switching() {
		if !u.interactive {
			return fmt.Errorf("not a terminal — run `fox update --yes` to update without the confirmation prompt")
		}
		u.printf("\nUpdate to %s now? The servers restart for a few seconds; your data is not touched. [y/N] ", o.Release.Tag)
		line, rerr := bufio.NewReader(u.in).ReadString('\n')
		a := strings.ToLower(strings.TrimSpace(line))
		if rerr != nil && a == "" {
			// No answer at all: stdin is closed (e.g. </dev/null, which looks like a terminal).
			return fmt.Errorf("no answer — run `fox update --yes` to update without the confirmation prompt")
		}
		if a != "y" && a != "yes" {
			u.printf("Not updated.\n")
			return nil
		}
	}

	if err := u.eh.prepare(); err != nil {
		return err
	}
	// On macOS the VM's CPU is only known for sure once it runs.
	if t2 := u.target(); t2 != t {
		t = t2
		if o, err = u.client.Resolve(ctx, cur, t, o.Release.Tag); err != nil {
			return fmt.Errorf("checking for updates: %w", err)
		} else if o == nil {
			return fmt.Errorf("the release has no build for this computer's VM (%s)", update.EngineAsset(t))
		}
	}
	installed, err := u.eh.installed()
	if err != nil {
		return err
	}
	// Now the VM is certainly up, ask the installed engine its edition. Not
	// before: the control plane may not be running, and a release offered in
	// the wrong edition's files would read as "up to date".
	if line, err := u.eh.output(installed, "version"); err == nil && u.engineKeeps(line) {
		t = u.target()
		if o, err = u.client.Resolve(ctx, cur, t, o.Release.Tag); err != nil {
			return fmt.Errorf("checking for updates: %w", err)
		} else if o == nil {
			return fmt.Errorf("release has no %s build for this computer", editionName(u.wantEdition()))
		}
	}
	if u.keep != "" {
		u.printf("The engine in %s is the %s edition and fox on this computer is %s: both are updated as %s.\n",
			u.eh.where(), editionName(u.keep), editionName(update.ThisEdition()), editionName(u.keep))
	}

	total := 5
	if u.hooks.replaceHost != nil {
		total = 6
	}
	n := 0
	step := func(msg string) {
		n++
		u.printf("\n[%d/%d] %s\n", n, total, msg)
	}

	// 1. Download everything first: nothing changes unless all of it verifies.
	step(fmt.Sprintf("Downloading %s (checked against SHA256SUMS)", o.Release.Tag))
	dir := filepath.Join(u.home, "updates", o.Release.Tag)
	files := map[string]string{}
	for _, name := range o.Required {
		a, _ := o.Release.Asset(name)
		path, err := u.client.Download(ctx, a, o.Sums[name], dir)
		if err != nil {
			return fmt.Errorf("%w\nNothing was changed", err)
		}
		files[name] = path
		u.printf("  %s ✓\n", name)
	}

	// 2. The new engine must run where it will be installed (right CPU, not corrupt).
	step("Checking the new engine in " + u.eh.where())
	staged, err := u.eh.stage(files[update.EngineAsset(t)])
	if err != nil {
		return fmt.Errorf("copying the new engine into %s: %w\nNothing was changed", u.eh.where(), err)
	}
	out, err := u.eh.output(staged, "version")
	got, verr := reportedVersion(out)
	if err != nil || verr != nil || got.Compare(o.Version) != 0 {
		return fmt.Errorf("the new engine doesn't run in %s (it printed %q, err %v)\nNothing was changed", u.eh.where(), strings.TrimSpace(out), err)
	}
	// The download must be the edition this run means to install — a switch's,
	// or the one the engine already is. The version line names the Enterprise
	// edition and says nothing for Standard (cmd/fox versionLine), so a file
	// published under the wrong name is caught here, before anything is
	// replaced; and so is any path that would put Standard over Enterprise.
	if want := u.wantEdition(); editionOfLine(out) != want {
		return fmt.Errorf("the downloaded engine is not the %s edition (it printed %q)\nNothing was changed", editionName(want), strings.TrimSpace(out))
	}
	u.printf("  engine %s runs ✓\n", got)
	if u.hooks.preflight != nil {
		if err := u.hooks.preflight(); err != nil {
			return fmt.Errorf("%w\nNothing was changed", err)
		}
	}

	// 3. The servers must stop: `start` leaves running ones alone. Postgres,
	// MinIO and branches keep running.
	step("Stopping the servers (databases keep running)")
	if err := u.eh.run(staged, "_update-guest", "stop-services"); err != nil {
		_ = u.eh.run(installed, "start")
		return fmt.Errorf("stopping the servers: %w\nNothing was changed", err)
	}

	// 4. Install the engine; on failure bring the servers back on the old one.
	step("Installing the new engine")
	if err := u.eh.run(staged, "_update-guest", "install-engine", "--src", staged, "--dest", installed); err != nil {
		u.printf("  installing failed — restarting the servers on %s\n", u.current)
		_ = u.eh.run(installed, "start")
		return fmt.Errorf("installing the new engine: %w\nFoxByte is still on %s", err, u.current)
	}
	if u.hooks.afterEngine != nil {
		if err := u.hooks.afterEngine(files); err != nil {
			u.printf("  note: %v\n", err)
		}
	}

	// 5. Restart on the new engine. `up` leaves running containers alone and
	// re-applies main's Blackbox; running branches get the new Blackbox too.
	step("Restarting on the new engine and upgrading Blackbox on running branches")
	if err := u.eh.run(installed, "up"); err != nil {
		return fmt.Errorf("the new engine is installed but `fox up` failed: %w\nFix the problem above, then run `fox start`", err)
	}
	ledgerOK := u.eh.run(installed, "ledger", "upgrade", "--all") == nil
	if !ledgerOK {
		u.printf("  note: some branches weren't upgraded — run `fox blackbox upgrade --all` later\n")
	}
	if err := u.eh.run(installed, "start"); err != nil {
		return fmt.Errorf("the new engine is installed but `fox start` failed: %w\nFix the problem above, then run `fox start`", err)
	}

	// 6. `fox` on this computer.
	if u.hooks.replaceHost != nil {
		step("Updating fox on this computer")
		if err := u.hooks.replaceHost(files, t); err != nil {
			return fmt.Errorf("the engine is on %s, but fox on this computer wasn't replaced: %w\nReinstall with the installer to finish (FOX_VERSION=%s)", o.Release.Tag, err, o.Release.Tag)
		}
	}

	if out, err := u.eh.output(installed, "version"); err != nil {
		u.printf("\nnote: couldn't read the engine version: %v\n", err)
	} else if v, err := reportedVersion(out); err != nil || v.Compare(o.Version) != 0 {
		u.printf("\nnote: the engine reports %q, expected %s\n", strings.TrimSpace(out), o.Version)
	}
	if u.hooks.checkServers != nil {
		if err := u.hooks.checkServers(); err != nil {
			u.printf("\nnote: the control plane isn't answering yet (%v) — check `fox status`\n", err)
		}
	}
	if u.switching() {
		u.printf("\nDone — FoxByte %s is now the %s edition. Your data was not touched.\n", o.Release.Tag, editionName(u.opts.Edition))
		if u.opts.Edition == update.EditionEnterprise {
			u.printf("  Next, activate your licence: in the console choose Upgrade, or run `%s license activate <file>`.\n", brand.CLI)
		}
		u.printf("  To switch back: `%s upgrade --edition %s`. The previous binaries are kept in ~/.fox/updates/prev\n",
			brand.CLI, update.ThisEdition())
		return nil
	}
	u.printf("\nDone — FoxByte is now %s. Your data was not touched.\n", o.Release.Tag)
	if u.keep != "" {
		u.printf("  Kept the engine's %s edition; fox on this computer is now %s too.\n", editionName(u.keep), editionName(u.keep))
	}
	if o.Release.HTMLURL != "" {
		u.printf("  What's new: %s\n", o.Release.HTMLURL)
	}
	u.printf("  To go back, reinstall %s with the installer (FOX_VERSION=v%s); the previous binaries are kept in ~/.fox/updates/prev\n", u.current, u.current)
	return nil
}

// hostExecutable is the running fox, with symlinks resolved.
func hostExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return exe, nil
}

// refreshEngineCache replaces the engine `fox setup` would install from the
// cache with the new one, so a later setup doesn't bring the old engine back.
func refreshEngineCache(files map[string]string, t update.Target) {
	name := update.EngineAsset(t)
	dest := filepath.Join(cacheDir(), name)
	if err := os.MkdirAll(cacheDir(), 0o755); err == nil {
		_ = update.CopyFile(files[name], dest, 0o755)
	}
}

// EngineRunning reports whether the control plane is answering right now.
//
// One ask with a short deadline, no retries: this decides whether to print a
// sentence, and a command must never sit waiting to find out. A false answer
// costs the user a notice they did not need, which is the right way round.
//
// It works from the host on macOS and Windows because the VM forwards the port,
// which is the same reason checkControlPlane below can use it after an update.
func EngineRunning() bool {
	c := &http.Client{
		Timeout:   700 * time.Millisecond,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
	}
	resp, err := c.Get("https://localhost:8080/api/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// checkControlPlane waits up to ~10s for the control plane to answer.
func checkControlPlane() error {
	c := &http.Client{
		Timeout: 2 * time.Second,
		// The local control plane uses a self-signed certificate; this only
		// checks that it answers.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
	}
	var last error
	for i := 0; i < 20; i++ {
		resp, err := c.Get("https://localhost:8080/api/status")
		if err == nil {
			resp.Body.Close()
			return nil
		}
		last = err
		time.Sleep(500 * time.Millisecond)
	}
	return last
}
