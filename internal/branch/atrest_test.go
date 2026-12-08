// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// withAtRest points the boot file and the state directory at a temporary
// place; on says whether the install has encryption at rest.
func withAtRest(t *testing.T, on bool) (state string) {
	t.Helper()
	dir := t.TempDir()
	boot := filepath.Join(dir, "etc", "encryption.json")
	if on {
		os.MkdirAll(filepath.Dir(boot), 0o755)
		os.WriteFile(boot, []byte("{}"), 0o600)
	}
	state = filepath.Join(dir, "state")
	os.MkdirAll(state, 0o700)
	oldBoot, oldState := atRestBootPath, atRestStateDir
	atRestBootPath = func() string { return boot }
	atRestStateDir = func() string { return state }
	t.Cleanup(func() { atRestBootPath, atRestStateDir = oldBoot, oldState })
	return state
}

func TestBindsArePlainWithoutEncryption(t *testing.T) {
	withAtRest(t, false)
	if AtRestOn() || AtRestLocked() {
		t.Fatal("no boot file, yet encryption is on")
	}
	// exactly what every install had before B3
	cases := map[string][]string{
		"bind":    bindMount("/a", "/b", false),
		"ro":      bindMount("/a", "/b", true),
		"pgdata":  pgDataMount("/dbpool/branches/main"),
		"objects": objStoreDataMount(),
	}
	want := map[string][]string{
		"bind":    {"-v", "/a:/b"},
		"ro":      {"-v", "/a:/b:ro"},
		"pgdata":  {"-v", "/dbpool/branches/main:/var/lib/postgresql/data"},
		"objects": {"-v", "objstore-data:/data"},
	}
	if !reflect.DeepEqual(cases, want) {
		t.Fatalf("got %v\nwant %v", cases, want)
	}
	if err := ensurePGData("/nowhere"); err != nil {
		t.Fatalf("ensurePGData ran on a plain install: %v", err)
	}
}

func TestBindsRefuseAMissingSourceWhenEncrypted(t *testing.T) {
	withAtRest(t, true)
	if !AtRestOn() {
		t.Fatal("boot file there, yet encryption is off")
	}
	cases := map[string][]string{
		"bind":    bindMount("/a", "/b", false),
		"ro":      bindMount("/a", "/b", true),
		"pgdata":  pgDataMount("/dbpool/branches/main"),
		"objects": objStoreDataMount(),
	}
	want := map[string][]string{
		"bind":    {"--mount", "type=bind,source=/a,target=/b"},
		"ro":      {"--mount", "type=bind,source=/a,target=/b,readonly"},
		"pgdata":  {"--mount", "type=bind,source=/dbpool/branches/main/pgdata,target=/var/lib/postgresql/data/pgdata"},
		"objects": {"--mount", "type=bind,source=/dbpool/objstore/data,target=/data"},
	}
	if !reflect.DeepEqual(cases, want) {
		t.Fatalf("got %v\nwant %v", cases, want)
	}
	// every source lies inside its dataset, never a mountpoint on the pool's root
	for name, args := range cases {
		if name == "bind" || name == "ro" {
			continue
		}
		src := strings.SplitN(strings.TrimPrefix(args[1], "type=bind,source="), ",", 2)[0]
		if src == mountBase || src == objStoreMount || src == standbyMount {
			t.Errorf("%s binds a mountpoint, which is there while locked: %s", name, src)
		}
	}
}

func TestStandbyArgsUsePGDataWhenEncrypted(t *testing.T) {
	withAtRest(t, true)
	args := strings.Join(standbyRunArgs("/dbpool/standby"), " ")
	if !strings.Contains(args, "--mount type=bind,source=/dbpool/standby/pgdata,target=/var/lib/postgresql/data/pgdata") {
		t.Fatalf("standby: %s", args)
	}
	if strings.Contains(args, "-v /dbpool/standby") {
		t.Fatalf("standby still binds the mountpoint with -v: %s", args)
	}
}

func TestLockedUntilTheStateDatasetIsMounted(t *testing.T) {
	state := withAtRest(t, true)
	if !AtRestLocked() {
		t.Fatal("an encrypted install without the marker is not locked")
	}
	os.WriteFile(filepath.Join(state, atRestMarker), nil, 0o644)
	if AtRestLocked() {
		t.Fatal("the marker is there, yet locked")
	}
	if !strings.Contains(ErrAtRestLocked.Error(), "fox start") {
		t.Fatal(ErrAtRestLocked)
	}
}

func TestRefusedAtBoot(t *testing.T) {
	insp := strings.Join([]string{
		"/pg-main\texited\tfailed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: failed to fulfil mount request: open /dbpool/branches/main/pgdata: no such file or directory",
		"/pg-feat\texited\t",                  // stopped on purpose
		"/objstore\trunning\t",                // running
		"/pg-old\texited\tsome other failure", // not a mount
		"/fox-vault\tcreated\terror while creating mount source path '/x': mkdir /x: no such file or directory",
		"",
	}, "\n")
	got := refusedAtBoot(insp)
	if !reflect.DeepEqual(got, []string{"pg-main", "fox-vault"}) {
		t.Fatalf("refused: %v", got)
	}
}

func TestStateCopyMatches(t *testing.T) {
	ok := []string{
		"",
		"Only in /h/.fox.at-rest-new: .at-rest",
		"Only in /h/.fox.at-rest-new: .at-rest\nFile /h/.fox/run/x.sock is a socket while file /h/.fox.at-rest-new/run/x.sock is a socket",
	}
	for _, d := range ok {
		if !stateCopyMatches(d) {
			t.Errorf("refused %q", d)
		}
	}
	bad := []string{
		"Files /h/.fox/auth.db and /h/.fox.at-rest-new/auth.db differ",
		"Only in /h/.fox: secrets.json",
		"Only in /h/.fox.at-rest-new: other",
	}
	for _, d := range bad {
		if stateCopyMatches(d) {
			t.Errorf("accepted %q", d)
		}
	}
}

// An encrypted install upgrades too; only a migration still keeping its plain
// copies refuses, since rolling it back would undo the upgrade.
func TestUpgradeOnAnEncryptedInstall(t *testing.T) {
	p := UpgradePlan{From: "17", To: "18", MainRunning: true, Encrypted: true}
	if r := p.Refusals(); len(r) != 0 {
		t.Fatalf("an encrypted install refused: %v", r)
	}
	p.AtRestPlain = true
	if r := strings.Join(p.Refusals(), "; "); !strings.Contains(r, "encryption migrate --finalize") {
		t.Fatalf("refusals: %s", r)
	}
}

// The lot sits inside the branches' encryption root on an encrypted install,
// under a name no branch can have, and beside them on a plain one.
func TestUpgradeLotNaming(t *testing.T) {
	withAtRest(t, false)
	if got := stashDataset(upgradeLot("17")); got != "dbpool/pre-upgrade-pg17" {
		t.Fatalf("plain lot %s", got)
	}
	withAtRest(t, true)
	got := stashDataset(upgradeLot("17"))
	if got != "dbpool/branches/.lot-17" {
		t.Fatalf("encrypted lot %s", got)
	}
	if ValidName(strings.TrimPrefix(got, datasetBase+"/")) {
		t.Fatal("a branch could be named like the lot")
	}
	for ds, want := range map[string]bool{
		"dbpool/branches/.lot-17":             true,
		"dbpool/branches/.lot-17/main":        true,
		"dbpool/branches/.lot-17/main@for-qa": true,
		"dbpool/branches/main":                false,
		"dbpool/branches/main@for-.x":         false,
		"dbpool/branches":                     false,
		"dbpool/pre-upgrade-pg17/main":        false,
		"dbpool/branches/v1.2":                false,
	} {
		if lotHidden(ds) != want {
			t.Errorf("lotHidden(%s) = %v", ds, !want)
		}
	}
	out := "NAME USED\ndbpool/branches 1M\ndbpool/branches/.lot-17 2M\ndbpool/branches/.lot-17/main 2M\ndbpool/branches/main 3M"
	if got := withoutLots(out); got != "NAME USED\ndbpool/branches 1M\ndbpool/branches/main 3M" {
		t.Fatalf("listing:\n%s", got)
	}
}

// The vault's database is restarted by Docker at boot too: its files in the
// state directory are --mount on an encrypted install, so a locked state
// directory refuses it instead of getting directories made in it.
func TestVaultDBBindsWhenEncrypted(t *testing.T) {
	c := standbyTestConfig()
	withAtRest(t, false)
	plain := strings.Join(vaultDBRunArgs(c, vaultDBContainer, c.DBAddr, c.dbVolume()), " ")
	if !strings.Contains(plain, "-v "+vaultPath("db", "pg_hba.conf")+":/etc/fox-vault-db/pg_hba.conf:ro") {
		t.Fatalf("plain: %s", plain)
	}
	withAtRest(t, true)
	enc := strings.Join(vaultDBRunArgs(c, vaultDBContainer, c.DBAddr, c.dbVolume()), " ")
	for _, want := range []string{
		"--mount type=bind,source=" + vaultPath("db", "pg_hba.conf") + ",target=/etc/fox-vault-db/pg_hba.conf,readonly",
		"--mount type=bind,source=" + vaultPath("db", "init.sh") + ",target=/docker-entrypoint-initdb.d/10-fox-vault.sh,readonly",
		"-v " + c.dbVolume() + ":/var/lib/postgresql",
	} {
		if !strings.Contains(enc, want) {
			t.Fatalf("encrypted: no %q in\n%s", want, enc)
		}
	}
}

func TestWarnWrittenWhileLocked(t *testing.T) {
	dir := t.TempDir()
	warnWrittenWhileLocked(dir) // empty: nothing to say, and no panic
	os.MkdirAll(filepath.Join(dir, "vault", "run"), 0o700)
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	warnWrittenWhileLocked(dir)
	w.Close()
	os.Stderr = old
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	if got := string(buf[:n]); !strings.Contains(got, "wrote vault into") || !strings.Contains(got, "zfs unmount dbpool/state") {
		t.Fatalf("warning: %q", got)
	}
}

// The pkcs11 provider's container: --mount for every source, the PIN
// read-only, never on the command line.
func TestHSMKeywrapArgs(t *testing.T) {
	c := atrest.HSMCall{HSMDir: "/opt/luna", PINFile: "/etc/dbengine/hsm-pin", EnvFile: "/etc/dbengine/hsm.env",
		Args: []string{"unwrap", "--pin-file", atrest.HSMPINPath}}
	got := strings.Join(hsmKeywrapArgs(c, "img:5"), " ")
	want := "run --rm -i --user 0:0 --mount type=bind,source=/opt/luna,target=/opt/hsm " +
		"--mount type=bind,source=/etc/dbengine/hsm-pin,target=/run/keywrap/pin,readonly --env-file /etc/dbengine/hsm.env " +
		"img:5 keywrap unwrap --pin-file /run/keywrap/pin"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	c.EnvFile = ""
	if strings.Contains(strings.Join(hsmKeywrapArgs(c, "img:5"), " "), "--env-file") {
		t.Fatal("an env file that was not given")
	}
}

// FOX_VAULT_IMAGE_CONTEXT names the checkout the vault image is built from,
// whatever the working directory.
func TestVaultImageSourceFromTheEnvironment(t *testing.T) {
	repo := t.TempDir()
	os.MkdirAll(filepath.Join(repo, "enterprise", "vault", "image"), 0o755)
	os.WriteFile(filepath.Join(repo, "enterprise", "vault", "image", "Dockerfile"), []byte("FROM x\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module x\n"), 0o644)
	t.Chdir(t.TempDir())
	t.Setenv(brand.EnvName("VAULT_IMAGE_CONTEXT"), repo)
	if got := vaultImageSource(); got != repo {
		t.Fatalf("source %q, want %q", got, repo)
	}
}
