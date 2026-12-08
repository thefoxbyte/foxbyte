// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// command is any program of the customer's: GCP KMS, Azure Key Vault, a TPM,
// Clevis and Tang, without FoxByte carrying each.
//
// Settings:
//   - wrap: a command line, run by /bin/sh, that reads the 32-byte key on
//     stdin and writes the wrapped key on stdout (any bytes);
//   - unwrap: one that reads the wrapped key on stdin and writes the key on
//     stdout: 32 raw bytes, or 64 hex digits, or base64;
//   - key_id: what to call the key in status and the security log.
//
// Each runs with FOX_ENCRYPTION_OP set to "wrap" or "unwrap". What a command
// writes to stderr is shown when it fails.
type command struct {
	s map[string]string
}

func newCommand(s map[string]string) (Provider, error) {
	if err := checkSettings("command", s, []string{"wrap", "unwrap"}, []string{"key_id"}); err != nil {
		return nil, err
	}
	return &command{s: copySettings(s)}, nil
}

func (c *command) Name() string { return "command" }

func (c *command) keyID() string {
	if id := c.s["key_id"]; id != "" {
		return id
	}
	h := sha256.Sum256([]byte(c.s["wrap"] + "\x00" + c.s["unwrap"]))
	return "command " + hex.EncodeToString(h[:])[:12]
}

func (c *command) Describe() string {
	return fmt.Sprintf("the command %q (unwrap %q)", c.s["wrap"], c.s["unwrap"])
}

func (c *command) Settings() map[string]string { return copySettings(c.s) }

func (c *command) run(ctx context.Context, op string, in []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", c.s[op])
	cmd.Env = append(os.Environ(), brand.EnvName("ENCRYPTION_OP")+"="+op)
	cmd.Stdin = bytes.NewReader(in)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%q did not finish within %s", c.s[op], requestTimeout)
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 500 {
			msg = msg[:500] + "…"
		}
		if msg == "" {
			return nil, fmt.Errorf("%q: %v", c.s[op], err)
		}
		return nil, fmt.Errorf("%q: %v: %s", c.s[op], err, msg)
	}
	return out.Bytes(), nil
}

func (c *command) Wrap(ctx context.Context, key []byte) (string, string, error) {
	out, err := c.run(ctx, "wrap", key)
	if err == nil && len(out) == 0 {
		err = errors.New("the wrap command wrote nothing")
	}
	if err == nil && bytes.Contains(out, key) {
		err = errors.New("the wrap command gave the key back as it was: it does not wrap")
	}
	if err != nil {
		return "", "", &Error{Provider: c.Name(), Op: "wrap", Err: err}
	}
	return base64.StdEncoding.EncodeToString(out), c.keyID(), nil
}

func (c *command) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	in, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, &Error{Provider: c.Name(), Op: "unwrap", Err: errors.New("the boot file's wrapped key is not base64")}
	}
	out, err := c.run(ctx, "unwrap", in)
	if err != nil {
		return nil, &Error{Provider: c.Name(), Op: "unwrap", Err: err}
	}
	key, ok := decodeKey(out)
	Wipe(out)
	if !ok {
		return nil, &Error{Provider: c.Name(), Op: "unwrap",
			Err: fmt.Errorf("the unwrap command must write %d bytes, or them as hex or base64", KeySize)}
	}
	return key, nil
}

// decodeKey reads a key written as raw bytes, hex or base64.
func decodeKey(out []byte) ([]byte, bool) {
	if len(out) == KeySize {
		return append([]byte(nil), out...), true
	}
	s := strings.TrimSpace(string(out))
	if len(s) == 2*KeySize {
		if k, err := hex.DecodeString(s); err == nil {
			return k, true
		}
	}
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == KeySize {
		return k, true
	}
	return nil, false
}
