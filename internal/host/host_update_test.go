// SPDX-License-Identifier: AGPL-3.0-or-later

package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/update"
)

// fakeEngine stands in for the VM: it records what the updater runs there.
type fakeEngine struct {
	calls         []string
	oldV, newV    string
	engineSwapped bool
	failInstall   bool
	newLine       string // what the new engine's `version` prints, if not this edition's line for newV
	engineEd      string // the installed engine's edition; "" is this build's
}

func (f *fakeEngine) where() string  { return "the fake VM" }
func (f *fakeEngine) prepare() error { f.calls = append(f.calls, "prepare"); return nil }
func (f *fakeEngine) stage(local string) (string, error) {
	f.calls = append(f.calls, "stage "+filepath.Base(local))
	return "/staged", nil
}
func (f *fakeEngine) installed() (string, error) { return "/usr/local/bin/fox", nil }
func (f *fakeEngine) run(bin string, args ...string) error {
	f.calls = append(f.calls, bin+" "+strings.Join(args, " "))
	if len(args) > 1 && args[1] == "install-engine" {
		if f.failInstall {
			return errors.New("disk full")
		}
		f.engineSwapped = true
	}
	return nil
}
func (f *fakeEngine) output(bin string, args ...string) (string, error) {
	if bin == "/staged" || f.engineSwapped {
		if f.newLine != "" {
			return f.newLine + "\n", nil
		}
		return versionLineOf(update.ThisEdition(), f.newV) + "\n", nil
	}
	ed := f.engineEd
	if ed == "" {
		ed = update.ThisEdition()
	}
	return versionLineOf(ed, f.oldV) + "\n", nil
}

// fakeReleases serves a GitHub releases list with one release, v0.99.0.
func fakeReleases(t *testing.T, tamper bool) *httptest.Server {
	return fakeReleaseOf(t, map[string]string{EngineAsset("amd64"): "engine 0.99.0"}, tamper)
}

// fakeReleaseOf serves v0.99.0 with exactly these files, signed.
func fakeReleaseOf(t *testing.T, files map[string]string, tamper bool) *httptest.Server {
	var mux http.ServeMux
	srv := httptest.NewServer(&mux)
	t.Cleanup(srv.Close)
	rel := update.Release{Tag: "v0.99.0", HTMLURL: srv.URL + "/releases/tag/v0.99.0"}
	var sums bytes.Buffer
	for name, content := range files {
		s := sha256.Sum256([]byte(content))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), name)
		body := content
		if tamper {
			body = "evil 0.99.0!!"
		}
		mux.HandleFunc("/dl/"+name, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) })
		rel.Assets = append(rel.Assets, update.Asset{Name: name, URL: srv.URL + "/dl/" + name})
	}
	mux.HandleFunc("/dl/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) { w.Write(sums.Bytes()) })
	rel.Assets = append(rel.Assets, update.Asset{Name: "SHA256SUMS", URL: srv.URL + "/dl/SHA256SUMS"})
	// Signed by a key of the test's own, which fox is told to trust meanwhile.
	pub, key, _ := ed25519.GenerateKey(nil)
	t.Cleanup(update.TrustReleaseKeyForTest(pub))
	sig := ed25519.Sign(key, sums.Bytes())
	mux.HandleFunc("/dl/SHA256SUMS.sig", func(w http.ResponseWriter, r *http.Request) { w.Write(sig) })
	rel.Assets = append(rel.Assets, update.Asset{Name: "SHA256SUMS.sig", URL: srv.URL + "/dl/SHA256SUMS.sig"})
	mux.HandleFunc("/repos/thefoxbyte/foxbyte/releases", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]update.Release{rel})
	})
	return srv
}

type updateRun struct {
	eng          *fakeEngine
	out          bytes.Buffer
	hostReplaced bool
	hostTarget   update.Target
	err          error
}

func runFakeUpdate(t *testing.T, current string, opts UpdateOptions, tamper bool, mutate func(*updater, *fakeEngine)) *updateRun {
	t.Helper()
	return runFakeUpdateFrom(t, fakeReleases(t, tamper), current, opts, mutate)
}

func runFakeUpdateFrom(t *testing.T, srv *httptest.Server, current string, opts UpdateOptions, mutate func(*updater, *fakeEngine)) *updateRun {
	t.Helper()
	r := &updateRun{eng: &fakeEngine{oldV: current, newV: "0.99.0"}}
	u := &updater{
		opts:    opts,
		current: current,
		client: update.NewClient(func(k string) string {
			if k == "FOX_UPDATE_BASE_URL" {
				return srv.URL
			}
			return ""
		}, ""),
		eh: r.eng,
		hooks: updateHooks{
			target: func() update.Target { return update.Target{GOOS: "linux", HostArch: "amd64"} },
			replaceHost: func(files map[string]string, t update.Target) error {
				r.hostReplaced = true
				r.hostTarget = t
				return nil
			},
		},
		in:   strings.NewReader(""),
		out:  &r.out,
		home: t.TempDir(),
	}
	if mutate != nil {
		mutate(u, r.eng)
	}
	r.err = u.run(context.Background())
	return r
}

func TestUpdateFlow(t *testing.T) {
	r := runFakeUpdate(t, "0.98.0", UpdateOptions{Yes: true}, false, nil)
	if r.err != nil {
		t.Fatalf("update: %v\n%s", r.err, r.out.String())
	}
	want := []string{
		"prepare",
		"stage " + EngineAsset("amd64"),
		"/staged _update-guest stop-services",
		"/staged _update-guest install-engine --src /staged --dest /usr/local/bin/fox",
		"/usr/local/bin/fox up",
		"/usr/local/bin/fox ledger upgrade --all",
		"/usr/local/bin/fox start",
	}
	if got := strings.Join(r.eng.calls, "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("steps:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	if !r.hostReplaced {
		t.Fatal("fox on the host wasn't replaced")
	}
	for _, s := range []string{"[6/6] Updating fox on this computer", "Done — FoxByte is now v0.99.0. Your data was not touched.", "What's new: "} {
		if !strings.Contains(r.out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, r.out.String())
		}
	}
}

func TestUpdateChangesNothingUnlessReady(t *testing.T) {
	cases := []struct {
		name    string
		current string
		opts    UpdateOptions
		tamper  bool
		mutate  func(*updater, *fakeEngine)
		wantErr string
		wantOut string
	}{
		{name: "check only", current: "0.98.0", opts: UpdateOptions{Check: true}, wantOut: "v0.99.0 is available"},
		{name: "up to date", current: "0.99.0", opts: UpdateOptions{Yes: true}, wantOut: "0.99.0 is up to date"},
		{name: "dev build", current: "0.1.0-dev", opts: UpdateOptions{Yes: true}, wantErr: "development build"},
		{name: "tampered download", current: "0.98.0", opts: UpdateOptions{Yes: true}, tamper: true, wantErr: "checksum mismatch"},
		{name: "no terminal, no --yes", current: "0.98.0", wantErr: "--yes"},
		{name: "stdin closed", current: "0.98.0", wantErr: "--yes", mutate: func(u *updater, _ *fakeEngine) {
			u.interactive, u.in = true, strings.NewReader("")
		}},
		{name: "answered no", current: "0.98.0", wantOut: "Not updated.", mutate: func(u *updater, _ *fakeEngine) {
			u.interactive, u.in = true, strings.NewReader("n\n")
		}},
		{name: "engine doesn't run there", current: "0.98.0", opts: UpdateOptions{Yes: true}, wantErr: "doesn't run in the fake VM", mutate: func(_ *updater, e *fakeEngine) {
			e.newV = "garbage"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runFakeUpdate(t, c.current, c.opts, c.tamper, c.mutate)
			if c.wantErr == "" && r.err != nil {
				t.Fatalf("error: %v", r.err)
			}
			if c.wantErr != "" && (r.err == nil || !strings.Contains(r.err.Error(), c.wantErr)) {
				t.Fatalf("error = %v, want %q", r.err, c.wantErr)
			}
			if !strings.Contains(r.out.String(), c.wantOut) {
				t.Fatalf("output lacks %q:\n%s", c.wantOut, r.out.String())
			}
			for _, call := range r.eng.calls {
				if call != "prepare" && !strings.HasPrefix(call, "stage ") {
					t.Fatalf("ran %q in the VM", call)
				}
			}
			if r.hostReplaced {
				t.Fatal("host binary replaced")
			}
		})
	}
}

func TestUpdateInstallFailureRestartsOldEngine(t *testing.T) {
	r := runFakeUpdate(t, "0.98.0", UpdateOptions{Yes: true}, false, func(_ *updater, e *fakeEngine) { e.failInstall = true })
	if r.err == nil || !strings.Contains(r.err.Error(), "still on 0.98.0") {
		t.Fatalf("error = %v", r.err)
	}
	last := r.eng.calls[len(r.eng.calls)-1]
	if last != "/usr/local/bin/fox start" {
		t.Fatalf("servers weren't restarted on the old engine; last step %q", last)
	}
	if r.hostReplaced {
		t.Fatal("host binary replaced after a failed engine install")
	}
}

// `fox version` prints "fox <version>" and may say more after it. Reading the
// version by position broke the moment it did: taking the last field parsed
// "edition)" out of "fox 0.99.0 (standard edition)", and because the update
// verifies the staged engine by running it and comparing what it reports, every
// update refused to install a binary that was fine. The nightly caught it; this
// keeps it caught.
func TestReportedVersionIgnoresWhateverElseTheLineSays(t *testing.T) {
	for _, c := range []struct {
		out  string
		want string // "" means no version should be found
	}{
		{"fox 0.98.0\n", "0.98.0"},
		{"fox 0.98.0 (standard edition)\n", "0.98.0"},
		{"fox 0.99.0 (enterprise edition, no licence active)\n", "0.99.0"},
		{"fox 1.2.3 (enterprise edition, 4 features licensed)\n", "1.2.3"},
		{"fox v2.0.0\n", "2.0.0"},
		{"fox 0.5.0-rc1\n", "0.5.0-rc1"},
		{"", ""},
		{"command not found\n", ""},
	} {
		got, err := reportedVersion(c.out)
		if c.want == "" {
			if err == nil {
				t.Errorf("reportedVersion(%q) = %v, want an error", c.out, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("reportedVersion(%q): %v", c.out, err)
			continue
		}
		if got.String() != c.want {
			t.Errorf("reportedVersion(%q) = %s, want %s", c.out, got, c.want)
		}
	}
}

// otherEdition is the edition this test binary was not built as.
func otherEdition() string {
	if update.ThisEdition() == update.EditionEnterprise {
		return update.EditionStandard
	}
	return update.EditionEnterprise
}

// versionLineOf is what `fox version` prints in an edition (cmd/fox versionLine).
func versionLineOf(ed, v string) string {
	if ed == update.EditionEnterprise {
		return "fox " + v + " (enterprise edition, no licence active)"
	}
	return "fox " + v
}

// `fox upgrade`: the other edition's files of the version already installed,
// through every step an update takes.
func TestUpgradeSwitchesEditionAtTheSameVersion(t *testing.T) {
	ed := otherEdition()
	engine := update.EngineAsset(update.Target{GOOS: "linux", HostArch: "amd64", Edition: ed})
	srv := fakeReleaseOf(t, map[string]string{engine: "engine 0.99.0 " + ed}, false)
	r := runFakeUpdateFrom(t, srv, "0.99.0", UpdateOptions{Edition: ed, AcceptLicense: true, Yes: true},
		func(_ *updater, e *fakeEngine) { e.newLine = versionLineOf(ed, "0.99.0") })
	if r.err != nil {
		t.Fatalf("upgrade: %v\n%s", r.err, r.out.String())
	}
	if !strings.Contains(strings.Join(r.eng.calls, "\n"), "stage "+engine) {
		t.Errorf("the %s engine was not the one staged: %v", ed, r.eng.calls)
	}
	if !r.eng.engineSwapped || !r.hostReplaced {
		t.Error("the engine or fox on this computer was not replaced")
	}
	want := "is now the " + editionName(ed) + " edition"
	if !strings.Contains(r.out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, r.out.String())
	}
	if ed == update.EditionEnterprise && !strings.Contains(r.out.String(), EnterpriseLicenseURL()) {
		t.Errorf("the Enterprise licence was not shown:\n%s", r.out.String())
	}
}

// Moving to Enterprise means another licence: --yes alone never accepts it.
func TestUpgradeNeedsTheLicenceAccepted(t *testing.T) {
	if otherEdition() != update.EditionEnterprise {
		t.Skip("only the Standard build switches to Enterprise")
	}
	engine := update.EngineAsset(update.Target{GOOS: "linux", HostArch: "amd64", Edition: update.EditionEnterprise})
	srv := fakeReleaseOf(t, map[string]string{engine: "engine 0.99.0 enterprise"}, false)
	r := runFakeUpdateFrom(t, srv, "0.99.0", UpdateOptions{Edition: update.EditionEnterprise, Yes: true}, nil)
	if r.err == nil || !strings.Contains(r.err.Error(), "--accept-license") {
		t.Fatalf("switched without the licence accepted: %v", r.err)
	}
	if len(r.eng.calls) != 0 {
		t.Errorf("something ran before the licence was accepted: %v", r.eng.calls)
	}
}

// A file published under the wrong edition's name is caught before anything
// is replaced.
func TestUpgradeRefusesTheWrongEdition(t *testing.T) {
	ed := otherEdition()
	engine := update.EngineAsset(update.Target{GOOS: "linux", HostArch: "amd64", Edition: ed})
	srv := fakeReleaseOf(t, map[string]string{engine: "engine 0.99.0 mislabelled"}, false)
	r := runFakeUpdateFrom(t, srv, "0.99.0", UpdateOptions{Edition: ed, AcceptLicense: true, Yes: true},
		func(_ *updater, e *fakeEngine) { e.newLine = versionLineOf(update.ThisEdition(), "0.99.0") })
	if r.err == nil || !strings.Contains(r.err.Error(), "not the "+editionName(ed)+" edition") {
		t.Fatalf("a mislabelled engine was accepted: %v", r.err)
	}
	for _, c := range r.eng.calls {
		if strings.Contains(c, "stop-services") || strings.Contains(c, "install-engine") {
			t.Fatalf("something was changed: %v", r.eng.calls)
		}
	}
}

// The console's Install button switches only the engine. An update run from a
// fox on this computer that has not caught up yet must keep the engine's
// edition — it used to fetch its own for both, and an Enterprise engine came
// back Standard with every paid page locked under a valid licence.
func TestUpdateKeepsTheEnginesEdition(t *testing.T) {
	ed := otherEdition()
	tgt := update.Target{GOOS: "linux", HostArch: "amd64", Edition: ed}
	engine := update.EngineAsset(tgt)
	srv := fakeReleaseOf(t, map[string]string{
		EngineAsset("amd64"): "engine 0.99.0 " + update.ThisEdition(),
		engine:               "engine 0.99.0 " + ed,
	}, false)
	r := runFakeUpdateFrom(t, srv, "0.98.0", UpdateOptions{Yes: true}, func(_ *updater, e *fakeEngine) {
		e.engineEd = ed
		e.newLine = versionLineOf(ed, "0.99.0")
	})
	if r.err != nil {
		t.Fatalf("update: %v\n%s", r.err, r.out.String())
	}
	if !strings.Contains(strings.Join(r.eng.calls, "\n"), "stage "+engine) {
		t.Errorf("the engine's own edition (%s) was not the one staged: %v", ed, r.eng.calls)
	}
	if !r.hostReplaced || r.hostTarget.Edition != ed {
		t.Errorf("fox on this computer was not brought to the engine's edition: replaced %v, target %+v", r.hostReplaced, r.hostTarget)
	}
	for _, want := range []string{"is the " + editionName(ed) + " edition and fox on this computer is", "Kept the engine's " + editionName(ed) + " edition"} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, r.out.String())
		}
	}
}

// Whatever path picked the file, an engine of the wrong edition is never
// installed — an update is checked as a switch always was.
func TestUpdateRefusesTheWrongEditionToo(t *testing.T) {
	r := runFakeUpdate(t, "0.98.0", UpdateOptions{Yes: true}, false, func(_ *updater, e *fakeEngine) {
		e.newLine = versionLineOf(otherEdition(), "0.99.0")
	})
	if r.err == nil || !strings.Contains(r.err.Error(), "not the "+editionName(update.ThisEdition())+" edition") {
		t.Fatalf("an engine of the other edition was accepted: %v", r.err)
	}
	for _, c := range r.eng.calls {
		if strings.Contains(c, "stop-services") || strings.Contains(c, "install-engine") {
			t.Fatalf("something was changed: %v", r.eng.calls)
		}
	}
}

// On Linux fox is the engine: there is no second program to disagree with.
func TestUpdateOnLinuxKeepsItsOwnEdition(t *testing.T) {
	r := runFakeUpdate(t, "0.98.0", UpdateOptions{Yes: true}, false, func(u *updater, e *fakeEngine) {
		u.hooks.replaceHost = nil
		e.engineEd = otherEdition()
	})
	if r.err != nil {
		t.Fatalf("update: %v\n%s", r.err, r.out.String())
	}
	if strings.Contains(r.out.String(), "Kept the engine's") {
		t.Errorf("a Linux update changed edition:\n%s", r.out.String())
	}
}
