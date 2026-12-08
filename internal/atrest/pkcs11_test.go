// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// linuxHostOnly skips a test of the HSM's paths on Windows: they are paths on
// the Linux host Docker runs on, and encryption at rest is refused on any
// install whose storage is not ZFS, so Windows never reaches them.
func linuxHostOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("encryption at rest is ZFS on a Linux host; the HSM's paths are that host's")
	}
}

func pkcs11Settings() map[string]string {
	return map[string]string{"hsm_dir": "/opt/luna", "hsm_lib": "lib/libCryptoki2_64.so", "token": "bank-hsm", "pin_file": "/etc/dbengine/hsm-pin", "key": "data-kek"}
}

func TestPKCS11Settings(t *testing.T) {
	linuxHostOnly(t)
	p, err := New("pkcs11", pkcs11Settings())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Describe(), `token "bank-hsm", key "data-kek"`) || strings.Contains(p.Describe(), "hsm-pin") {
		t.Fatalf("describe: %s", p.Describe())
	}
	state := brand.StateDir()
	for name, change := range map[string]func(map[string]string){
		"no key":             func(s map[string]string) { delete(s, "key") },
		"a relative dir":     func(s map[string]string) { s["hsm_dir"] = "opt/luna" },
		"a lib out of dir":   func(s map[string]string) { s["hsm_lib"] = "../../usr/lib/x.so" },
		"an absolute lib":    func(s map[string]string) { s["hsm_lib"] = "/usr/lib/x.so" },
		"PIN in the state":   func(s map[string]string) { s["pin_file"] = filepath.Join(state, "vault", "secret", "pin") },
		"dir is the state":   func(s map[string]string) { s["hsm_dir"] = state },
		"env in the state":   func(s map[string]string) { s["hsm_env_file"] = filepath.Join(state, "hsm.env") },
		"an unknown setting": func(s map[string]string) { s["so_pin"] = "/x" },
	} {
		s := pkcs11Settings()
		change(s)
		if _, err := New("pkcs11", s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The provider hands keywrap the key on stdin and the PIN as a file, makes
// the HSM key only on wrap, and round-trips through Seal and Open.
func TestPKCS11WrapAndUnwrapThroughKeywrap(t *testing.T) {
	linuxHostOnly(t)
	var calls []HSMCall
	old := RunHSM
	t.Cleanup(func() { RunHSM = old })
	RunHSM = func(_ context.Context, c HSMCall) ([]byte, error) {
		calls = append(calls, c)
		switch c.Args[0] {
		case "wrap": // version, a nonce, the "ciphertext": the key reversed, and a tag
			out := append([]byte{1}, bytes.Repeat([]byte{7}, 12)...)
			k := slices.Clone(c.Stdin)
			slices.Reverse(k)
			return append(append(out, k...), bytes.Repeat([]byte{9}, 16)...), nil
		default:
			k := slices.Clone(c.Stdin[13 : 13+KeySize])
			slices.Reverse(k)
			return k, nil
		}
	}
	p, err := New("pkcs11", pkcs11Settings())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewDataKey()
	b, err := Seal(context.Background(), p, key)
	if err != nil || b.KeyID != "pkcs11 bank-hsm/data-kek" || b.Settings["pin_file"] != "/etc/dbengine/hsm-pin" {
		t.Fatalf("%+v %v", b, err)
	}
	got, err := Open(context.Background(), b)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("round trip: %v", err)
	}
	w, u := calls[0], calls[1]
	if w.HSMDir != "/opt/luna" || w.PINFile != "/etc/dbengine/hsm-pin" || !bytes.Equal(w.Stdin, key) {
		t.Fatalf("wrap call: %+v", w)
	}
	want := []string{"wrap", "--pkcs11-lib", "/opt/hsm/lib/libCryptoki2_64.so", "--token", "bank-hsm", "--pin-file", HSMPINPath, "--key", "data-kek", "--make"}
	if !slices.Equal(w.Args, want) {
		t.Fatalf("wrap args: %v", w.Args)
	}
	if u.Args[0] != "unwrap" || slices.Contains(u.Args, "--make") {
		t.Fatalf("unwrap args (never --make): %v", u.Args)
	}
	for _, c := range calls {
		if slices.ContainsFunc(c.Args, func(a string) bool { return strings.Contains(a, "1234") }) {
			t.Fatal("a PIN on the command line")
		}
	}
}

func TestPKCS11Refusals(t *testing.T) {
	linuxHostOnly(t)
	old := RunHSM
	t.Cleanup(func() { RunHSM = old })
	p, _ := New("pkcs11", pkcs11Settings())
	RunHSM = nil
	if _, _, err := p.Wrap(context.Background(), make([]byte, KeySize)); err == nil || !strings.Contains(err.Error(), "cannot run the vault's image") {
		t.Fatalf("no runner: %v", err)
	}
	RunHSM = func(context.Context, HSMCall) ([]byte, error) {
		return nil, errors.New(`the token "bank-hsm" has no key labelled "data-kek"`)
	}
	_, err := p.Unwrap(context.Background(), "AQ==")
	var pe *Error
	if !errors.As(err, &pe) || pe.Op != "unwrap" || !strings.Contains(err.Error(), "no key labelled") {
		t.Fatalf("a refused unwrap: %v", err)
	}
	RunHSM = func(context.Context, HSMCall) ([]byte, error) { return []byte("short"), nil }
	if _, err := p.Unwrap(context.Background(), "AQ=="); err == nil || !strings.Contains(err.Error(), "not a 32-byte key") {
		t.Fatalf("a short key: %v", err)
	}
	if _, err := p.Unwrap(context.Background(), "%%%"); err == nil {
		t.Fatal("a wrapped key that is not base64")
	}
}
