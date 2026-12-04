// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Data built from other data (point 4.4): an embedding is made from a text,
// and the text can be partly recovered from it. Postgres records neither, so a
// finding of the category derived says what its column was built from: a scan
// suggests it for a vector, and a reviewer confirms it, corrects it, or says
// it of a column no scan would guess (a summary, a cache, a chunk of text).
//
// Confirmed, the column is erased with its source and hidden wherever its
// source is masked. Reading the lineage is free, as every finding is; saying
// it is Enterprise.

// PIIDerived is the category of a column built from another one's text.
const PIIDerived = "derived"

// PIISource is what a derived column was built from: columns of one table,
// which may be its own.
type PIISource struct {
	Schema  string   `json:"schema"`
	Table   string   `json:"table"`
	Columns []string `json:"columns"`
	// On is how a derived row names the row it was built from; empty when
	// both are in the same row.
	On []PIIJoin `json:"on,omitempty"`
}

// PIIJoin is one column of a derived row holding one column of its source's.
type PIIJoin struct {
	Column string `json:"column"`
	Source string `json:"source"`
}

// String is the source in a line: schema.table.column, and how it is joined.
func (s PIISource) String() string {
	out := make([]string, len(s.Columns))
	for i, c := range s.Columns {
		out[i] = s.Schema + "." + s.Table + "." + c
	}
	w := strings.Join(out, ", ")
	if len(s.On) > 0 {
		on := make([]string, len(s.On))
		for i, j := range s.On {
			on[i] = j.Column + " = " + j.Source
		}
		w += " (" + strings.Join(on, ", ") + ")"
	}
	return w
}

// Holds reports whether a column is one of the source's.
func (s PIISource) Holds(schema, table, column string) bool {
	if s.Schema != schema || s.Table != table {
		return false
	}
	for _, c := range s.Columns {
		if c == column {
			return true
		}
	}
	return false
}

// SourceDecl is a reviewer saying what a column was built from.
type SourceDecl struct {
	Column string    `json:"column"` // schema.table.column
	From   []string  `json:"from"`   // schema.table.column, all of one table
	On     []PIIJoin `json:"on"`     // left out: the same row, or the foreign key between the two tables
	Note   string    `json:"note"`
}

// SplitPlace reads schema.table.column, or table.column in public.
func SplitPlace(s string) (schema, table, column string, err error) {
	p := strings.Split(strings.TrimSpace(s), ".")
	for _, x := range p {
		if x == "" {
			p = nil
			break
		}
	}
	switch len(p) {
	case 2:
		return "public", p[0], p[1], nil
	case 3:
		return p[0], p[1], p[2], nil
	}
	return "", "", "", fmt.Errorf("%w: a column is named schema.table.column, not %q", ErrInvalidRequest, s)
}

var declareSource func(name string, d SourceDecl, actor string) (int64, error)

// SetPIILineage installs it. Called from enterprise/pii's init, and from
// nowhere else.
func SetPIILineage(declare func(name string, d SourceDecl, actor string) (int64, error)) {
	declareSource = declare
}

// DeclarePersonalDataSource records what a column was built from, confirmed,
// and returns the finding with its history.
func DeclarePersonalDataSource(name string, d SourceDecl, actor string) (PIIFindingDetail, error) {
	if err := requireFeature(edition.PersonalData); err != nil {
		return PIIFindingDetail{}, err
	}
	if declareSource == nil {
		return PIIFindingDetail{}, ErrPersonalDataNotLicensed
	}
	if len(d.From) == 0 {
		return PIIFindingDetail{}, fmt.Errorf("%w: say what the column was built from (schema.table.column)", ErrInvalidRequest)
	}
	if len(d.Note) > 1000 {
		return PIIFindingDetail{}, fmt.Errorf("%w: a note is at most 1000 characters", ErrInvalidRequest)
	}
	defer forgetPersonalData(name)
	id, err := declareSource(name, d, actor)
	if err != nil {
		return PIIFindingDetail{}, err
	}
	return decidedFinding(name, id, PIIConfirmed, actor)
}

// followMasks has the masks agree with a derived column's decision: hidden
// where its source is masked, and no longer hidden once it is not derived.
func followMasks(name, actor string, d *PIIFindingDetail) {
	if d.Finding.Category != PIIDerived || masker == nil || masker.Follow == nil {
		return
	}
	hidden, err := masker.Follow(name, actor)
	d.Hidden = hidden
	if err != nil {
		d.HideError = err.Error()
	}
}

// MaybeBuiltFromMasked is the columns that seem to be built from a masked one
// and that nobody has decided: until a reviewer does, they are not hidden.
func MaybeBuiltFromMasked(fs []PIIFinding, rules []MaskRule) []PIIFinding {
	ruled := map[[3]string]bool{}
	for _, r := range rules {
		ruled[[3]string{r.Schema, r.Table, r.Column}] = true
	}
	out := []PIIFinding{}
	for _, f := range fs {
		if f.Category != PIIDerived || f.State != PIISuggested || f.Source == nil || ruled[[3]string{f.Schema, f.Table, f.Column}] {
			continue
		}
		for _, c := range f.Source.Columns {
			if ruled[[3]string{f.Source.Schema, f.Source.Table, c}] {
				out = append(out, f)
				break
			}
		}
	}
	return out
}
