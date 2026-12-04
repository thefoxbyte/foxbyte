//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"fmt"
	"sort"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Data built from the person's (point 4.4): an embedding, a summary or a chunk
// of their text, which a reviewer confirmed as derived. In the person's own
// rows it is a confirmed column like any other. In another table it is reached
// as a foreign key is, by what its rows name their source by, whether or not
// the schema says so with a constraint.

// builtFrom is the link's kind beside a foreign key's delete actions: nothing
// in the database acts on it, so a delete is neither carried nor refused.
const builtFrom byte = 'l'

// derived is a branch's confirmed derived columns.
func (s *state) derived() []branch.PIIFinding {
	var out []branch.PIIFinding
	for _, f := range s.findings {
		if f.State == branch.PIIConfirmed && f.Category == branch.PIIDerived && f.Source != nil {
			out = append(out, f)
		}
	}
	return out
}

// inbound is what refers to a table: its foreign keys, and the tables with a
// column built from it that no foreign key already reaches.
func (s *state) inbound(r *relInfo) []fkInfo {
	out := append([]fkInfo(nil), r.inbound...)
	seen := map[string]bool{}
	id := func(f fkInfo) string {
		on := make([]string, len(f.cols))
		for i := range f.cols {
			on[i] = f.cols[i] + "=" + f.refs[i]
		}
		sort.Strings(on)
		return f.child.String() + "\x00" + strings.Join(on, "\x00")
	}
	for _, f := range out {
		seen[id(f)] = true
	}
	for _, f := range s.derived() {
		child := tkey{f.Schema, f.Table}
		if (tkey{f.Source.Schema, f.Source.Table}) != r.key || child == r.key || len(f.Source.On) == 0 {
			continue
		}
		l := fkInfo{name: f.Column + ", built from it", child: child, delType: builtFrom}
		for _, j := range f.Source.On {
			l.cols, l.refs = append(l.cols, j.Column), append(l.refs, j.Source)
		}
		if seen[id(l)] {
			continue
		}
		seen[id(l)] = true
		if why := s.joinable(r, l); why != "" {
			if w := fmt.Sprintf("%s was built from %s, and its rows could not be found: %s", f.Where(), f.Source, why); !contains(s.limits, w) {
				s.limits = append(s.limits, w)
			}
			continue
		}
		out = append(out, l)
	}
	return out
}

// joinable says why a link recorded by a reviewer no longer reaches its rows.
func (s *state) joinable(parent *relInfo, l fkInfo) string {
	c, err := s.cat.rel(l.child)
	if err != nil {
		return err.Error()
	}
	for i := range l.cols {
		a, ok := c.cols[l.cols[i]]
		b, ok2 := parent.cols[l.refs[i]]
		switch {
		case !ok:
			return l.cols[i] + " is not a column any more"
		case !ok2:
			return l.refs[i] + " is not a column any more"
		case a.typ != b.typ:
			return l.cols[i] + " and " + l.refs[i] + " are of different types"
		}
	}
	return ""
}

// isDerived reports whether a column was built from another.
func isDerived(fs []branch.PIIFinding) bool {
	for _, f := range fs {
		if f.Category == branch.PIIDerived {
			return true
		}
	}
	return false
}

// onlyText reports whether a table holds, of the person, nothing but text and
// what was built from it: its rows are pieces of text, not people.
func onlyText(confirmed map[string][]branch.PIIFinding) bool {
	for _, fs := range confirmed {
		for _, f := range fs {
			if f.Category != branch.PIIDerived && f.Category != branch.PIIFreeText {
				return false
			}
		}
	}
	return true
}

// derivedFrom is a table's columns built, however far, from another table's.
func (s *state) derivedFrom(k tkey, table string) []string {
	ds := s.derived()
	var from func(k tkey, col string, depth int) bool
	from = func(k tkey, col string, depth int) bool {
		for _, f := range ds {
			if (tkey{f.Schema, f.Table}) != k || f.Column != col || depth > maxDepth {
				continue
			}
			src := tkey{f.Source.Schema, f.Source.Table}
			if src.String() == table {
				return true
			}
			for _, c := range f.Source.Columns {
				if from(src, c, depth+1) {
					return true
				}
			}
		}
		return false
	}
	var out []string
	for _, f := range ds {
		if (tkey{f.Schema, f.Table}) == k && from(k, f.Column, 0) && !contains(out, f.Column) {
			out = append(out, f.Column)
		}
	}
	return out
}

// keepOnly narrows a clear to some of its columns. False when none is left.
func (d *decided) keepOnly(cols []string) bool {
	var ec []branch.ErasureColumn
	for _, c := range d.columns {
		if contains(cols, c.Column) {
			ec = append(ec, c)
		}
	}
	var sets []setCol
	for _, c := range d.sets {
		if contains(cols, c.col) {
			sets = append(sets, c)
		}
	}
	d.columns, d.sets, d.paths = ec, sets, map[string][]string{}
	return len(sets) > 0
}

// lineage is what the plan says of derived data: the columns erased with
// their source, and the ones nobody has traced.
func (s *state) lineage() *branch.ErasureLineage {
	var l branch.ErasureLineage
	for _, f := range s.findings {
		if f.Category != branch.PIIDerived {
			continue
		}
		switch {
		case f.State == branch.PIIConfirmed && f.Source != nil:
			l.Traced = append(l.Traced, f.Where()+", built from "+f.Source.String())
		case f.State == branch.PIISuggested:
			l.Undecided = append(l.Undecided, f.Where())
		}
	}
	if len(l.Traced)+len(l.Undecided) == 0 {
		return nil
	}
	return &l
}

// rebuild is what was built from a place's text, to be built again by whoever
// edits it.
func (s *state) rebuild(schema, table, column string) []string {
	var out []string
	for _, f := range s.derived() {
		if f.Source.Holds(schema, table, column) {
			out = append(out, f.Where())
		}
	}
	return out
}
