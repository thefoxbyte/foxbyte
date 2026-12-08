// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
)

// The pkcs11 key provider's runs (B3): `fox-vault keywrap` in a throwaway
// container of the vault's image, the only image with a PKCS#11 library and
// cgo. Started for one wrap or unwrap and removed, never on a schedule.

func init() { atrest.RunHSM = runHSMKeywrap }

// hsmKeywrapArgs are the `docker` arguments of one run. Every source is
// --mount, so a missing PIN file or directory is an error rather than a
// directory Docker makes. The PIN file is read-only; the HSM client's
// directory is writable, as the vault has it (a software token keeps its
// files there). Root in the container, to read a root-only PIN file.
func hsmKeywrapArgs(c atrest.HSMCall, img string) []string {
	args := []string{"run", "--rm", "-i", "--user", "0:0",
		"--mount", "type=bind,source=" + c.HSMDir + ",target=/opt/hsm",
		"--mount", "type=bind,source=" + c.PINFile + ",target=" + atrest.HSMPINPath + ",readonly",
	}
	if c.EnvFile != "" {
		args = append(args, "--env-file", c.EnvFile)
	}
	return append(append(args, img, "keywrap"), c.Args...)
}

func runHSMKeywrap(ctx context.Context, c atrest.HSMCall) ([]byte, error) {
	img, err := ensureVaultImage()
	if err != nil {
		return nil, fmt.Errorf("the vault's image, which runs the HSM's library: %w", err)
	}
	args := hsmKeywrapArgs(c, img)
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"docker"}, withAppArmor("docker", args)...)...)
	cmd.Stdin = bytes.NewReader(c.Stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	msg := strings.TrimSpace(errb.String())
	if err != nil {
		atrest.Wipe(out.Bytes())
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the HSM did not answer in time (%v)", ctx.Err())
		}
		if msg == "" {
			return nil, err
		}
		return nil, fmt.Errorf("%v: %s", err, msg)
	}
	if msg != "" { // what keywrap says: a key made, a software token
		fmt.Fprintln(os.Stderr, msg)
	}
	return out.Bytes(), nil
}
