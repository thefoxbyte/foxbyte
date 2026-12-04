//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func builtOn(table, col, fromTable, from string, on ...branch.PIIJoin) branch.PIIFinding {
	return branch.PIIFinding{Schema: "public", Table: table, Column: col, Category: branch.PIIDerived, State: branch.PIIConfirmed,
		Source: &branch.PIISource{Schema: "public", Table: fromTable, Columns: []string{from}, On: on}}
}

func rel(table string, cols ...string) *relInfo {
	r := &relInfo{key: tkey{"public", table}, cols: map[string]colInfo{}}
	for _, c := range cols {
		r.cols[c] = colInfo{typ: "bigint"}
	}
	return r
}

// A derived table is reached by its lineage, once: not again where a foreign
// key already does it, and not by a link whose column has gone.
func TestInboundAddsLineage(t *testing.T) {
	link := branch.PIIJoin{Column: "note_id", Source: "id"}
	notes := rel("notes", "id")
	notes.inbound = []fkInfo{{name: "fk", child: tkey{"public", "chunks"}, cols: []string{"note_id"}, refs: []string{"id"}, delType: 'c'}}
	rels := map[tkey]*relInfo{}
	for _, r := range []*relInfo{notes, rel("chunks", "note_id"), rel("cache", "note_id"), rel("old")} {
		rels[r.key] = r
	}
	s := &state{cat: &catalog{rels: rels}, findings: []branch.PIIFinding{
		builtOn("chunks", "embedding", "notes", "body", link),
		builtOn("cache", "answer", "notes", "body", link),
		builtOn("old", "vec", "notes", "body", link),
		builtOn("notes", "embedding", "notes", "body"),
	}}
	in := s.inbound(notes)
	if len(in) != 2 || in[0].name != "fk" || in[1].child.table != "cache" || in[1].delType != builtFrom {
		t.Errorf("inbound = %+v", in)
	}
	s.inbound(notes)
	if len(s.limits) != 1 {
		t.Errorf("limits = %v, want the gone column said once", s.limits)
	}
}

func TestDerivedFrom(t *testing.T) {
	s := &state{findings: []branch.PIIFinding{
		builtOn("chunks", "embedding", "chunks", "part"), builtOn("chunks", "part", "notes", "body"), builtOn("chunks", "other", "posts", "body"),
		// A cycle somebody declared ends.
		builtOn("a", "x", "a", "y"), builtOn("a", "y", "a", "x"),
	}}
	got := s.derivedFrom(tkey{"public", "chunks"}, "public.notes")
	if len(got) != 2 || !contains(got, "embedding") || !contains(got, "part") {
		t.Errorf("built from notes: %v", got)
	}
	if got := s.derivedFrom(tkey{"public", "a"}, "public.notes"); len(got) != 0 {
		t.Errorf("a cycle built from notes: %v", got)
	}
}

// A row goes for a vector that cannot be empty only when it is a piece of
// text; a row about a person is never deleted for it.
func TestOnlyText(t *testing.T) {
	f := func(cat string) []branch.PIIFinding { return []branch.PIIFinding{{Category: cat}} }
	if !onlyText(map[string][]branch.PIIFinding{"part": f(branch.PIIFreeText), "embedding": f(branch.PIIDerived)}) {
		t.Error("a chunk and its embedding are only text")
	}
	if onlyText(map[string][]branch.PIIFinding{"email": f("email"), "embedding": f(branch.PIIDerived)}) {
		t.Error("a row with an email is about a person")
	}
}
