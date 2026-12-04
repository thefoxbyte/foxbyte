//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pii

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func vtable(name string, cols ...column) table {
	return table{schema: "public", name: name, kind: "r", cols: cols}
}

func text(n string) column   { return column{name: n, typcat: "S", typname: "text"} }
func vector(n string) column { return column{name: n, typcat: "U", typname: "vector"} }

func TestTraceVectors(t *testing.T) {
	notes := vtable("notes", column{name: "id", typcat: "N", typname: "int8"}, text("title"), text("body"))
	fk := func(child, parent string) foreignKey {
		return foreignKey{child: [2]string{"public", child}, parent: [2]string{"public", parent}, on: []branch.PIIJoin{{Column: parent + "_id", Source: "id"}}}
	}
	for name, c := range map[string]struct {
		t    table
		fks  []foreignKey
		want string // "" is untraced
		conf Confidence
	}{
		"named after its text":       {t: vtable("a", text("body"), text("title"), vector("title_embedding")), want: "public.a.title", conf: Low},
		"beside the table's text":    {t: vtable("a", text("label"), text("content"), vector("embedding")), want: "public.a.content", conf: Low},
		"in another table":           {t: vtable("a", vector("embedding")), fks: []foreignKey{fk("a", "notes")}, want: "public.notes.body (notes_id = id)", conf: High},
		"two tables it could be":     {t: vtable("a", vector("embedding")), fks: []foreignKey{fk("a", "notes"), fk("a", "posts")}, conf: Medium},
		"nothing near it":            {t: vtable("a", vector("embedding")), conf: Medium},
		"an array called one":        {t: vtable("a", text("text"), column{name: "embedding", typcat: "A", typname: "_float4"}), want: "public.a.text", conf: Low},
		"another table's reference":  {t: vtable("a", vector("embedding")), fks: []foreignKey{fk("b", "notes")}, conf: Medium},
		"text with people mentioned": {t: vtable("a", text("label"), text("remarks"), vector("embedding")), want: "public.a.remarks", conf: High},
	} {
		found := traceVectors([]table{notes, vtable("posts", text("body")), c.t}, c.fks, func(_, tbl, col string) Category {
			if tbl+"."+col == "notes.body" || col == "remarks" {
				return FreeText
			}
			return ""
		})
		if len(found) != 1 {
			t.Errorf("%s: %d vectors found", name, len(found))
			continue
		}
		got := ""
		if found[0].src != nil {
			got = found[0].src.String()
		}
		if got != c.want || found[0].sig.Confidence != c.conf {
			t.Errorf("%s: built from %q at %s, want %q at %s", name, got, found[0].sig.Confidence, c.want, c.conf)
		}
	}
	// An array of numbers that is not a vector is not one.
	if got := traceVectors([]table{vtable("a", text("body"), column{name: "prices", typcat: "A", typname: "_float8"})}, nil,
		func(_, _, _ string) Category { return "" }); len(got) != 0 {
		t.Errorf("prices read as a vector: %v", got)
	}
}

// A reviewer is never shown the numbers: the text can be recovered from them.
func TestMaskDerivedShowsNoNumbers(t *testing.T) {
	if got := Mask(Derived, "[0.12,0.34,0.56]"); got != "a vector of 3 numbers" {
		t.Errorf("a vector shown as %q", got)
	}
	if got := Mask(Derived, "Called Smt. Lakshmi about her loan"); strings.Contains(got, "Lakshmi") || strings.Contains(got, "loan") {
		t.Errorf("a summary shown as %q", got)
	}
}
