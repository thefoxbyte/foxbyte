// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
)

const testPass = "correct horse battery"

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := atrest.NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The sealed file opens with its passphrase only, gives back the key, and
// says in the clear only what it is: never the key, nor anything that
// unwraps it.
func TestRecoveryRoundTrip(t *testing.T) {
	key := testKey(t)
	b := atrest.Boot{Provider: "aws-kms", KeyID: "arn:aws:kms:x:1:key/k"}
	out, err := sealAtRestRecovery(key, testPass, b, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, key) || strings.Contains(string(out), base64.StdEncoding.EncodeToString(key)) {
		t.Fatal("the key is in the file in the clear")
	}
	var head map[string]any
	if err := json.Unmarshal(out, &head); err != nil || head["format"] != AtRestRecoveryFormat || head["key_check"] != atrest.KeyCheck(key) {
		t.Fatalf("header: %v %v", head, err)
	}
	if strings.Contains(strings.ToLower(AtRestRecoveryFormat), "fox") {
		t.Fatal("a stored format names the product")
	}
	got, v, err := openAtRestRecovery(out, testPass)
	if err != nil || !bytes.Equal(got, key) || v.Provider != "aws-kms" {
		t.Fatalf("open: %v %v", err, v)
	}
	if _, _, err := openAtRestRecovery(out, testPass+"x"); err == nil || !strings.Contains(err.Error(), "passphrase is wrong") {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	// The header is bound to the seal: a key check or provider changed breaks it.
	for _, field := range []string{"key_check", "provider"} {
		var m map[string]any
		json.Unmarshal(out, &m)
		m[field] = "changed"
		bad, _ := json.Marshal(m)
		if _, _, err := openAtRestRecovery(bad, testPass); err == nil {
			t.Errorf("a changed %s still opened", field)
		}
	}
	if _, err := sealAtRestRecovery(key, "short", b, time.Now()); err == nil {
		t.Fatal("a short passphrase accepted")
	}
	if _, _, err := openAtRestRecovery([]byte(`{"format":"fox-vault-token/1"}`), testPass); err == nil || !strings.Contains(err.Error(), "not a recovery file") {
		t.Fatalf("another sealed file: %v", err)
	}
}

// An import refuses a copy of a key other than the boot file's, before it
// asks the provider for anything or writes anything.
func TestRecoveryImportRefusesAnotherKey(t *testing.T) {
	withAtRest(t, true)
	key, other := testKey(t), testKey(t)
	boot := atrest.Boot{Format: atrest.BootFormat, Provider: "command", Wrapped: "x", KeyCheck: atrest.KeyCheck(other), Created: time.Now()}
	data, _ := json.Marshal(boot)
	os.WriteFile(atRestBootPath(), data, 0o600)
	out, err := sealAtRestRecovery(key, testPass, boot, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	asked := false
	oldRoot, oldOpens := zfsEncryptionRoot, zfsKeyOpens
	zfsEncryptionRoot = func(string) (string, string, error) { asked = true; return "", "", errors.New("no") }
	zfsKeyOpens = func(string, []byte) error { asked = true; return nil }
	t.Cleanup(func() { zfsEncryptionRoot, zfsKeyOpens = oldRoot, oldOpens })
	_, err = ImportAtRestRecovery(out, testPass, nil, "test")
	if err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("import: %v", err)
	}
	if asked {
		t.Fatal("ZFS was asked about a key already known not to be this install's")
	}
}

// With no boot file, a key ZFS does not accept is refused, and so is one
// nothing can check.
func TestRecoveryImportWithoutABootFile(t *testing.T) {
	withAtRest(t, false)
	key := testKey(t)
	out, _ := sealAtRestRecovery(key, testPass, atrest.Boot{Provider: "command"}, time.Now())
	oldRoot, oldOpens := zfsEncryptionRoot, zfsKeyOpens
	t.Cleanup(func() { zfsEncryptionRoot, zfsKeyOpens = oldRoot, oldOpens })

	zfsEncryptionRoot = func(ds string) (string, string, error) { return "-", "-", nil }
	if _, err := ImportAtRestRecovery(out, testPass, nil, "test"); err == nil || !strings.Contains(err.Error(), "nothing here this key opens") {
		t.Fatalf("a plain pool: %v", err)
	}
	zfsEncryptionRoot = func(ds string) (string, string, error) { return ds, "unavailable", nil }
	zfsKeyOpens = func(string, []byte) error { return errors.New("Incorrect key provided") }
	if _, err := ImportAtRestRecovery(out, testPass, nil, "test"); err == nil || !strings.Contains(err.Error(), "ZFS does not accept this key") {
		t.Fatalf("a key ZFS refuses: %v", err)
	}
	zfsEncryptionRoot = func(ds string) (string, string, error) { return ds, "available", nil }
	if _, err := ImportAtRestRecovery(out, testPass, nil, "test"); err == nil || !strings.Contains(err.Error(), "nothing tells whether") {
		t.Fatalf("every root unlocked, no boot file: %v", err)
	}
}

// fox check: a recovery copy of an earlier key warns, and so does a plain
// machine following an encrypted primary; no copy at all is fine.
func TestAtRestCheckLineRecoveryAndStandby(t *testing.T) {
	at := time.Now()
	base := AtRestStatus{On: true, Provider: "command", KeyID: "k", Roots: []string{"dbpool/branches"}}
	if st, _, _ := AtRestCheckLine(base); st != 0 {
		t.Fatalf("no recovery copy: %d", st)
	}
	cur := base
	cur.RecoveryAt, cur.RecoveryCurrent = &at, true
	if st, _, _ := AtRestCheckLine(cur); st != 0 {
		t.Fatalf("a current copy: %d", st)
	}
	stale := base
	stale.RecoveryAt = &at
	if st, detail, fix := AtRestCheckLine(stale); st != 1 || !strings.Contains(detail, "earlier key") || !strings.Contains(fix, "recovery export") {
		t.Fatalf("a stale copy: %d %q %q", st, detail, fix)
	}
	off := AtRestStatus{PlainStandby: true}
	if st, detail, _ := AtRestCheckLine(off); st != 1 || !strings.Contains(detail, "plain") {
		t.Fatalf("a plain standby: %d %q", st, detail)
	}
	var w bytes.Buffer
	stale.Render(&w)
	if !strings.Contains(w.String(), "of an earlier key: opens nothing now") {
		t.Fatalf("render:\n%s", w.String())
	}
	w.Reset()
	base.Render(&w)
	if !strings.Contains(w.String(), "none (optional:") {
		t.Fatalf("render:\n%s", w.String())
	}
}

// The join token says whether the primary is encrypted; a token from before
// B3 reads as not.
func TestJoinTokenSaysEncryptedAtRest(t *testing.T) {
	p := joinPayload{Version: 1, Address: "10.0.0.1", Port: 5433, Role: ReplicationRole, Password: "pw", CACert: "c", Database: pgDatabase, EncryptedAtRest: true}
	b, _ := json.Marshal(p)
	back, err := ParseJoinToken(base64.RawURLEncoding.EncodeToString(b))
	if err != nil || !back.EncryptedAtRest {
		t.Fatalf("%v %+v", err, back)
	}
	p.EncryptedAtRest = false
	b, _ = json.Marshal(p)
	if strings.Contains(string(b), "encrypted") {
		t.Fatal("a plain primary's token names encryption, so older releases would see a new field for nothing")
	}
}

// What was queued while locked is read back whole, and a line that cannot be
// read is kept as text rather than dropped.
func TestParsePendingAtRestAudit(t *testing.T) {
	at := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	line, _ := json.Marshal(pendingAtRestAudit{Kind: "encryption.recovery", Actor: "cli:x", At: at, Detail: "imported"})
	got := parsePendingAtRestAudit(string(line) + "\n\nnot json\n")
	if len(got) != 2 || got[0].Kind != "encryption.recovery" || !got[0].At.Equal(at) || got[0].Detail != "imported" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(got[1].Detail, "not json") {
		t.Fatalf("the unreadable line was dropped: %+v", got[1])
	}
	withAtRest(t, true)
	if !strings.HasSuffix(atRestPendingAuditPath(), "encryption.json.log-pending") {
		t.Fatal(atRestPendingAuditPath())
	}
}
