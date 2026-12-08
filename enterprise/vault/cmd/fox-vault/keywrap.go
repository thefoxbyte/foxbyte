//go:build enterprise && cgo && linux

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/thefoxbyte/foxbyte/enterprise/vault/hsm"
)

// keywrap wraps and unwraps the data key of encryption at rest (review
// follow-up B3) with an AES key in the customer's HSM. `fox` is built without
// cgo, so it cannot talk PKCS#11; it runs this, in a container of the vault's
// image, only when it needs the key: at start, setup and rotation.
//
//	fox-vault keywrap wrap   --pkcs11-lib L --token T --pin-file P --key LABEL [--make]
//	fox-vault keywrap unwrap --pkcs11-lib L --token T --pin-file P --key LABEL
//
// The key comes on stdin and the result goes to stdout: version, the 12-byte
// nonce, then the AES-256-GCM ciphertext and tag. The HSM key never leaves
// the token (sensitive, not extractable); --make makes it when the token has
// none by that label, and only wrap may.

// keywrapAAD binds a wrapped key to its use. Stored, in effect: a different
// value unwraps nothing, so it never changes and names no product.
var keywrapAAD = []byte("encryption-at-rest/data-key/1")

const keywrapVersion = 1

func keywrap(args []string) error {
	if len(args) == 0 || (args[0] != "wrap" && args[0] != "unwrap") {
		return errors.New("usage: fox-vault keywrap wrap|unwrap --pkcs11-lib L --token T --pin-file P --key LABEL [--make]")
	}
	op := args[0]
	fs := flag.NewFlagSet("keywrap", flag.ExitOnError)
	lib := fs.String("pkcs11-lib", "", "the PKCS#11 library")
	label := fs.String("token", "", "the token's label")
	pinFile := fs.String("pin-file", "", "the user's PIN")
	keyLabel := fs.String("key", "", "the AES key's label on the token")
	mk := fs.Bool("make", false, "make the key when the token has none by that label (wrap only)")
	_ = fs.Parse(args[1:])
	if *lib == "" || *label == "" || *pinFile == "" || *keyLabel == "" {
		return errors.New("--pkcs11-lib, --token, --pin-file and --key are required")
	}
	if *mk && op != "wrap" {
		return errors.New("--make goes with wrap only: an unwrap never makes a key")
	}
	pin, err := readSecret(*pinFile)
	if err != nil {
		return err
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return err
	}
	t, err := hsm.Open(*lib, *label, pin, 1, 0)
	if err != nil {
		return err
	}
	defer t.Close()
	found, err := t.Find(*keyLabel)
	if err != nil {
		return err
	}
	if !found {
		if !*mk {
			return fmt.Errorf("the token %q has no key labelled %q", *label, *keyLabel)
		}
		if err := t.MakeAES(*keyLabel); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "made the AES key %q on the token %q (sensitive, not extractable)\n", *keyLabel, *label)
	}
	if t.Info().Software() {
		fmt.Fprintf(os.Stderr, "note: the token %q is a software token, not an HSM\n", *label)
	}
	switch op {
	case "wrap":
		if len(in) != 32 {
			return fmt.Errorf("the key to wrap is %d bytes, not 32", len(in))
		}
		nonce, ct, err := t.Encrypt(*keyLabel, keywrapAAD, in)
		if err != nil {
			return err
		}
		var out bytes.Buffer
		out.WriteByte(keywrapVersion)
		out.Write(nonce)
		out.Write(ct)
		_, err = os.Stdout.Write(out.Bytes())
		return err
	default:
		if len(in) < 1+12+16 || in[0] != keywrapVersion {
			return errors.New("this is not a key wrapped by keywrap")
		}
		key, err := t.Decrypt(*keyLabel, in[1:13], keywrapAAD, in[13:])
		if err != nil {
			return fmt.Errorf("unwrapping with %q: %w", *keyLabel, err)
		}
		_, err = os.Stdout.Write(key)
		for i := range key {
			key[i] = 0
		}
		return err
	}
}
