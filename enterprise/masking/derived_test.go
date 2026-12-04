//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package masking

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func built(table, col, fromTable, from string) branch.PIIFinding {
	return branch.PIIFinding{Schema: "public", Table: table, Column: col, Category: branch.PIIDerived, State: branch.PIIConfirmed,
		Source: &branch.PIISource{Schema: "public", Table: fromTable, Columns: []string{from}}}
}

func places(rs []branch.MaskRule) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Table+"."+r.Column)
	}
	return strings.Join(out, " ")
}

// A text masked hides its chunk and the chunk's embedding; unmasked, both come
// back, and a rule somebody set by hand stays.
func TestHidesFollowsTheLineage(t *testing.T) {
	fs := []branch.PIIFinding{built("chunks", "embedding", "chunks", "part"), built("chunks", "part", "notes", "body"), built("docs", "vec", "docs", "text")}
	on := func(table, col, rule, cat string) branch.MaskRule {
		return branch.MaskRule{Schema: "public", Table: table, Column: col, Rule: rule, Category: cat}
	}
	body := on("notes", "body", branch.MaskEmpty, "free_text")
	add, drop := hides([]branch.MaskRule{body}, fs)
	if places(add) != "chunks.embedding chunks.part" || len(drop) != 0 {
		t.Fatalf("masking notes.body hides %q, drops %q", places(add), places(drop))
	}
	// Kept as they are, nothing more to do.
	if a, d := hides(append([]branch.MaskRule{body}, add...), fs); len(a)+len(d) != 0 {
		t.Errorf("again: adds %q, drops %q", places(a), places(d))
	}
	// Its rule off, the engine's own go; a chain never keeps itself alive.
	byHand := on("docs", "text", branch.MaskPartial, "free_text")
	a, d := hides(append([]branch.MaskRule{byHand}, add...), fs)
	if places(a) != "docs.vec" || places(d) != "chunks.embedding chunks.part" {
		t.Errorf("after: adds %q, drops %q", places(a), places(d))
	}
	// A derived text with a rule of its own keeps it, and still hides what was
	// built from it.
	own := on("chunks", "part", branch.MaskPartial, "free_text")
	if a, _ := hides([]branch.MaskRule{own}, fs); places(a) != "chunks.embedding" {
		t.Errorf("with its own rule: adds %q", places(a))
	}
}

// A vector that cannot be NULL is masked to as many zeros, not refused.
func TestHiddenVectorThatCannotBeNull(t *testing.T) {
	cols := []branch.MaskColumn{{Name: "id", Type: "bigint", Key: true, NotNull: true}, {Name: "a", Type: "vector(3)", NotNull: true}, {Name: "b", Type: "vector(3)"}}
	r := func(c string) branch.MaskRule {
		return branch.MaskRule{Schema: "public", Table: "t", Column: c, Rule: branch.MaskEmpty, Category: branch.PIIDerived}
	}
	m, err := maskTable("public", "t", cols, []branch.MaskRule{r("a"), r("b")}, "default")
	if err != nil {
		t.Fatal(err)
	}
	v := m.View[0]
	if !strings.Contains(v, `'0', 'g')::vector(3) AS "a"`) || !strings.Contains(v, `NULL::vector(3) AS "b"`) {
		t.Errorf("view: %s", v)
	}
}
