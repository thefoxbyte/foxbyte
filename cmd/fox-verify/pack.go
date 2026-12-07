// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"

	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// verifyPack checks a signed audit pack and answers the exit status: 0
// intact, 1 tampered, 2 it could not be read.
func verifyPack(path, pubKey string, asJSON bool) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fox-verify:", err)
		return 2
	}
	var pin ed25519.PublicKey
	if pubKey != "" {
		if pin, err = ledger.ReadPublicKey(pubKey); err != nil {
			fmt.Fprintln(os.Stderr, "fox-verify:", err)
			return 2
		}
	}
	c, err := ledger.VerifyDocument(data, pin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fox-verify:", err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(c)
	} else {
		if c.OK {
			fmt.Printf("INTACT: %s, body SHA-256 %s, key %s\n", c.Format, c.Hash, c.KeyID)
		} else {
			fmt.Printf("TAMPERED: %s\n", c.Format)
		}
		for _, p := range c.Problems {
			fmt.Println("  problem: " + p)
		}
		for _, n := range c.Notes {
			fmt.Println("  note: " + n)
		}
	}
	if !c.OK {
		return 1
	}
	return 0
}
