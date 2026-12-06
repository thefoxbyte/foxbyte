// SPDX-License-Identifier: AGPL-3.0-or-later

package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func TestSignedDocument(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"format":"fox-audit-pack/1","period":{"since":"2026-01-01"},"counts":[1,2,3]}`)
	d, err := SignDocument("fox-audit-pack/1", body, key)
	if err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(d)
	pretty, _ := json.MarshalIndent(d, "", "  ")
	for name, data := range map[string][]byte{"compact": compact, "pretty-printed": pretty} {
		c, err := VerifyDocument(data, nil)
		if err != nil || !c.OK {
			t.Fatalf("%s: %v %+v", name, err, c)
		}
		if c, _ := VerifyDocument(data, pub); !c.OK || !c.Pinned {
			t.Fatalf("%s pinned: %+v", name, c)
		}
	}
	// Re-saved by another tool: keys in another order, other escapes.
	resaved := []byte(`{"format":"fox-audit-pack/1","body":{"counts":[1,2,3],"period":{"since":"2026-01-01"},"format":"fox-audit-pack/1"},"signature":` +
		string(mustJSON(t, d.Signature)) + `}`)
	if c, _ := VerifyDocument(resaved, pub); !c.OK {
		t.Fatalf("re-saved: %+v", c)
	}
	esc, _ := SignDocument("x/1", []byte(`{"t":"a < b & c"}`), key)
	eb, _ := json.Marshal(esc)
	eb = bytes.Replace(eb, []byte(`\u003c`), []byte(`<`), 1)
	eb = bytes.Replace(eb, []byte(`\u0026`), []byte(`&`), 1)
	if c, _ := VerifyDocument(eb, pub); !c.OK {
		t.Fatalf("escapes: %s %+v", eb, c)
	}
	// A value changed in the body is caught, pretty or not.
	tampered := bytes.Replace(pretty, []byte(`2026-01-01`), []byte(`2025-01-01`), 1)
	if c, _ := VerifyDocument(tampered, nil); c.OK || !strings.Contains(strings.Join(c.Problems, ";"), "changed after it was signed") {
		t.Fatalf("tampered: %+v", c)
	}
	// Re-hashed and re-signed by another key: the pinned key catches it.
	other, okey, _ := ed25519.GenerateKey(rand.Reader)
	_ = other
	forged, _ := SignDocument("fox-audit-pack/1", []byte(`{"format":"fox-audit-pack/1","period":{"since":"2025-01-01"}}`), okey)
	fb, _ := json.Marshal(forged)
	if c, _ := VerifyDocument(fb, nil); !c.OK {
		t.Fatalf("a forgery self-consistent with its own key checks without a pinned key: %+v", c)
	}
	if c, _ := VerifyDocument(fb, pub); c.OK {
		t.Fatalf("a forgery passed against the install's key: %+v", c)
	}
	// The hash swapped for the new body's, with the old signature: caught.
	var d2 SignedDocument
	_ = json.Unmarshal(tampered, &d2)
	d2.Signature.Hash, _ = BodyHash(d2.Body)
	sw, _ := json.Marshal(d2)
	if c, _ := VerifyDocument(sw, nil); c.OK {
		t.Fatalf("a hash swapped under the old signature passed: %+v", c)
	}
	if _, err := VerifyDocument([]byte(`{"x":1}`), nil); err == nil {
		t.Fatal("not a document, not refused")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
