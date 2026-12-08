// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestProviderSettings(t *testing.T) {
	name, s, err := providerSettings([]string{"--provider", "vault-transit", "--vault-addr", "https://v:8200", "--key", "fox-data", "--token-file", "/root/vt", "--yes"})
	if err != nil || name != "vault-transit" || !reflect.DeepEqual(s, map[string]string{"addr": "https://v:8200", "key": "fox-data", "token_file": "/root/vt"}) {
		t.Fatalf("%s %v %v", name, s, err)
	}
	name, s, err = providerSettings([]string{"--key", "arn:aws:kms:ap-south-1:1:key/k", "--provider", "aws-kms", "--context", "purpose=x"})
	if err != nil || name != "aws-kms" || s["key"] != "arn:aws:kms:ap-south-1:1:key/k" || s["context"] != "purpose=x" {
		t.Fatalf("%s %v %v", name, s, err)
	}
	name, s, err = providerSettings([]string{"--provider", "command", "--wrap", "tang-wrap --url x", "--unwrap", "tang-unwrap"})
	if err != nil || s["wrap"] != "tang-wrap --url x" || s["unwrap"] != "tang-unwrap" {
		t.Fatalf("%s %v %v", name, s, err)
	}
	name, s, err = providerSettings([]string{"--provider", "pkcs11", "--hsm-dir", "/opt/luna", "--hsm-lib", "lib/x.so", "--token", "t", "--pin-file", "/etc/dbengine/pin", "--key", "k"})
	if err != nil || name != "pkcs11" || !reflect.DeepEqual(s, map[string]string{"hsm_dir": "/opt/luna", "hsm_lib": "lib/x.so", "token": "t", "pin_file": "/etc/dbengine/pin", "key": "k"}) {
		t.Fatalf("%s %v %v", name, s, err)
	}
	for _, args := range [][]string{
		{"--key", "k"}, // no provider
		{"--provider", "gcp"},
		{"--provider", "aws-kms", "--wrap", "x"},         // another provider's flag
		{"--provider", "aws-kms", "--key"},               // no value
		{"--provider", "aws-kms", "--key", "k", "loose"}, // a stray word
	} {
		if _, _, err := providerSettings(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestLockedAllowsOnlyWhatTouchesNoState(t *testing.T) {
	for _, c := range []string{"start", "up", "stop", "encryption", "version", "help"} {
		if !lockedAllowed(c) {
			t.Errorf("%s refused while locked", c)
		}
	}
	for _, c := range []string{"sql", "branch", "license", "apikey", "status", "update", "vault", "blackbox"} {
		if lockedAllowed(c) {
			t.Errorf("%s allowed while locked", c)
		}
	}
	if !strings.Contains(usage, "encryption migrate --finalize|--rollback") {
		t.Fatal("encryption migrate is not in the help")
	}
	if !strings.Contains(usage, "encryption setup --provider") {
		t.Fatal("encryption is not in the help")
	}
}
