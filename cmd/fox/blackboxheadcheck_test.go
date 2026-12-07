// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fox check line for the records of each branch's newest Blackbox entry
// (B2): none yet, all holding, and one that found entries removed.
func TestBlackboxRecordLine(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FOX_ANCHOR_DIR", dir)
	old := headBranchExists
	headBranchExists = func(n string) bool { return n != "gone" }
	t.Cleanup(func() { headBranchExists = old })
	if l := checkBlackboxRecords(); l.state != stateOK || !strings.Contains(l.detail, "none yet") {
		t.Errorf("none: %+v", l)
	}
	heads := filepath.Join(dir, "_blackbox-head")
	if err := os.MkdirAll(heads, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(heads, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("main.head", `{"format":"fox-blackbox-head/1","branch":"main","id":12,"hash":"ab"}`)
	write("dev.head", `{"format":"fox-blackbox-head/1","branch":"dev","id":4,"hash":"cd"}`)
	// A branch removed outside FoxByte: its record is not counted.
	write("gone.head", `{"format":"fox-blackbox-head/1","branch":"gone","id":4,"hash":"cd","problem":"entries removed: …"}`)
	if l := checkBlackboxRecords(); l.state != stateOK || !strings.Contains(l.detail, "2 branch(es)") {
		t.Errorf("holding: %+v", l)
	}
	write("dev.head", `{"format":"fox-blackbox-head/1","branch":"dev","id":4,"hash":"cd","problem":"entries removed: …"}`)
	l := checkBlackboxRecords()
	if l.state != stateFail || !strings.Contains(l.detail, "dev: entries removed") || !strings.Contains(l.fix, "blackbox head accept") {
		t.Errorf("found: %+v", l)
	}
}
