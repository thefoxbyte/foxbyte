package auth

import (
	"strings"
	"testing"
)

// F14: a key's ID never starts with '-', which a command line would read as
// an option. One draw in 64 would; 20 000 draws meet that some 300 times.
func TestKeyIDNeverStartsWithDash(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20000; i++ {
		id := keyID()
		if strings.HasPrefix(id, "-") {
			t.Fatalf("an ID starts with '-': %q", id)
		}
		if len(id) != 11 {
			t.Fatalf("an ID of %d characters, not 11: %q", len(id), id)
		}
		if seen[id] {
			t.Fatalf("the same ID twice: %q", id)
		}
		seen[id] = true
	}
}

// Every kind of key and a pipeline take their ID from keyID: an intake key
// made here is listed, and revoked, under an ID with no leading '-'.
func TestIntakeKeyIDsHaveNoLeadingDash(t *testing.T) {
	s := testStore(t)
	u, err := s.CreateUser("admin@example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		_, k, err := s.CreateIntakeKey(u.ID, "portal")
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(k.ID, "-") {
			t.Fatalf("intake key %q", k.ID)
		}
		if _, err := s.RevokeIntakeKey(k.ID); err != nil {
			t.Fatal(err)
		}
	}
}
