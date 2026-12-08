// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// pkcs11 is the customer's HSM: the same library, token and PIN file the
// vault takes. PKCS#11 needs cgo, and `fox` is built without it, so the wrap
// and unwrap run in a container of the vault's image, which has the library
// (`fox-vault keywrap`). It runs only when the key is needed: at start,
// setup and rotation, never on a schedule.
//
// Settings:
//   - hsm_dir: the HSM client's directory on this machine, mounted into the
//     container as /opt/hsm (as the vault mounts it);
//   - hsm_lib: the PKCS#11 library, relative to hsm_dir;
//   - token: the token's label; key: the AES key's label on it, made at
//     setup when the token has none by that name;
//   - pin_file: a file holding the token's user PIN, mounted read-only;
//   - hsm_env_file: NAME=VALUE lines the HSM client needs (optional);
//   - key_id: what to call the key in status and the security log.
//
// The PIN file, the directory and the env file must lie outside the state
// directory: that is encrypted, and locked when the unlock needs them.
type pkcs11Provider struct {
	s map[string]string
}

// HSMCall is one run of the vault image's keywrap.
type HSMCall struct {
	HSMDir, EnvFile, PINFile string
	Args                     []string // after `keywrap`
	Stdin                    []byte
}

// HSMPINPath is where the PIN file is mounted in the container.
const HSMPINPath = "/run/keywrap/pin"

// RunHSM runs keywrap in a container of the vault's image and returns its
// stdout. The engine sets it (internal/branch); nil in a build without one.
var RunHSM func(ctx context.Context, c HSMCall) ([]byte, error)

func newPKCS11(s map[string]string) (Provider, error) {
	if err := checkSettings("pkcs11", s, []string{"hsm_dir", "hsm_lib", "token", "pin_file", "key"}, []string{"hsm_env_file", "key_id"}); err != nil {
		return nil, err
	}
	state := filepath.Clean(brand.StateDir())
	for _, k := range []string{"hsm_dir", "pin_file", "hsm_env_file"} {
		v := s[k]
		if v == "" {
			continue
		}
		if !filepath.IsAbs(v) {
			return nil, fmt.Errorf("pkcs11: %s must be an absolute path, not %q", k, v)
		}
		c := filepath.Clean(v)
		if c == state || strings.HasPrefix(c, state+string(filepath.Separator)) {
			return nil, fmt.Errorf("pkcs11: %s %s is in the state directory, which is encrypted and locked when the unlock needs it: keep it elsewhere (/etc/…)", k, v)
		}
	}
	lib := filepath.ToSlash(filepath.Clean(s["hsm_lib"]))
	if filepath.IsAbs(s["hsm_lib"]) || lib == ".." || strings.HasPrefix(lib, "../") {
		return nil, fmt.Errorf("pkcs11: hsm_lib is the library's path inside hsm_dir, not %q", s["hsm_lib"])
	}
	return &pkcs11Provider{s: copySettings(s)}, nil
}

func (p *pkcs11Provider) Name() string { return "pkcs11" }

func (p *pkcs11Provider) keyID() string {
	if id := p.s["key_id"]; id != "" {
		return id
	}
	return "pkcs11 " + p.s["token"] + "/" + p.s["key"]
}

func (p *pkcs11Provider) Describe() string {
	return fmt.Sprintf("the HSM token %q, key %q (library %s in %s)", p.s["token"], p.s["key"], p.s["hsm_lib"], p.s["hsm_dir"])
}

func (p *pkcs11Provider) Settings() map[string]string { return copySettings(p.s) }

func (p *pkcs11Provider) call(ctx context.Context, op string, in []byte, extra ...string) ([]byte, error) {
	if RunHSM == nil {
		return nil, errors.New("this build cannot run the vault's image")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*requestTimeout) // a first run may fetch the image
	defer cancel()
	args := append([]string{op, "--pkcs11-lib", "/opt/hsm/" + filepath.ToSlash(filepath.Clean(p.s["hsm_lib"])),
		"--token", p.s["token"], "--pin-file", HSMPINPath, "--key", p.s["key"]}, extra...)
	return RunHSM(ctx, HSMCall{HSMDir: p.s["hsm_dir"], EnvFile: p.s["hsm_env_file"], PINFile: p.s["pin_file"], Args: args, Stdin: in})
}

func (p *pkcs11Provider) Wrap(ctx context.Context, key []byte) (string, string, error) {
	out, err := p.call(ctx, "wrap", key, "--make")
	if err == nil && len(out) < 1+12+16 {
		err = fmt.Errorf("keywrap wrote %d bytes", len(out))
	}
	if err != nil {
		return "", "", &Error{Provider: p.Name(), Op: "wrap", Err: err}
	}
	return base64.StdEncoding.EncodeToString(out), p.keyID(), nil
}

func (p *pkcs11Provider) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	in, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, &Error{Provider: p.Name(), Op: "unwrap", Err: errors.New("the boot file's wrapped key is not base64")}
	}
	out, err := p.call(ctx, "unwrap", in)
	if err == nil && len(out) != KeySize {
		Wipe(out)
		err = fmt.Errorf("keywrap wrote %d bytes, not a %d-byte key", len(out), KeySize)
	}
	if err != nil {
		return nil, &Error{Provider: p.Name(), Op: "unwrap", Err: err}
	}
	return out, nil
}
