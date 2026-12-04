//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package masking

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Columns built from masked ones (point 4.4). A text can be partly recovered
// from its embedding, so a vector a reviewer confirmed as built from a masked
// column is hidden with it: a rule of its own, empty, kept by the engine and
// not by hand. It is set when its source is masked, or when the lineage is
// confirmed after that, and goes when its source is no longer masked.

// ours reports whether a rule is one the engine keeps for a derived column.
func ours(r branch.MaskRule) bool {
	return r.Category == branch.PIIDerived && r.Rule == branch.MaskEmpty && r.Path == ""
}

type column struct{ schema, table, name string }

// hides works out the rules derived columns need and have: those to add, and
// the engine's own whose source is no longer masked. Through a chain (a text's
// chunk, and the chunk's embedding) as far as it goes.
func hides(rules []branch.MaskRule, derived []branch.PIIFinding) (add, drop []branch.MaskRule) {
	masked := map[column]bool{}
	for _, r := range rules {
		if !ours(r) {
			masked[column{r.Schema, r.Table, r.Column}] = true
		}
	}
	need := map[column]bool{}
	for changed := true; changed; {
		changed = false
		for _, f := range derived {
			me := column{f.Schema, f.Table, f.Column}
			if masked[me] || f.Source == nil {
				continue
			}
			for _, c := range f.Source.Columns {
				if masked[column{f.Source.Schema, f.Source.Table, c}] {
					masked[me], need[me], changed = true, true, true
				}
			}
		}
	}
	for _, r := range rules {
		if me := (column{r.Schema, r.Table, r.Column}); ours(r) {
			if !need[me] {
				drop = append(drop, r)
			}
			delete(need, me)
		}
	}
	for _, f := range derived {
		if me := (column{f.Schema, f.Table, f.Column}); need[me] {
			delete(need, me)
			add = append(add, branch.MaskRule{Schema: f.Schema, Table: f.Table, Column: f.Column, Rule: branch.MaskEmpty, Category: branch.PIIDerived})
		}
	}
	return add, drop
}

// derivedOn is a branch's confirmed derived columns.
func derivedOn(b string) ([]branch.PIIFinding, error) {
	rep, err := branch.PersonalDataFindings(b)
	if err != nil {
		return nil, fmt.Errorf("reading what is built from %s's columns: %w", b, err)
	}
	var out []branch.PIIFinding
	for _, f := range rep.Findings {
		if f.Category == branch.PIIDerived && f.State == branch.PIIConfirmed {
			out = append(out, f)
		}
	}
	return out, nil
}

// canHide checks, before a column is masked, that everything built from it can
// be hidden too: masked alone, it could be read back from its embedding.
func canHide(b string, r branch.MaskRule, rules []branch.MaskRule) error {
	fs, err := derivedOn(b)
	if err != nil {
		return err
	}
	add, _ := hides(rules, fs)
	for _, a := range add {
		rules = append(rules, a)
	}
	for _, a := range add {
		cols, err := branch.MaskColumns(b, a.Schema, a.Table)
		if err != nil {
			return err
		}
		if _, err := maskTable(a.Schema, a.Table, cols, rulesFor(rules, a.Schema, a.Table), branch.DefaultMaskDomain); err != nil {
			return fmt.Errorf("%s is built from %s, and could not be hidden with it: %w", a.Where(), r.Where(), err)
		}
	}
	return nil
}

// follow is followRules for a decision on the lineage (branch.Masker).
func follow(b, actor string) ([]string, error) {
	hidden, _, err := followRules(b, actor)
	return hidden, err
}

// followRules makes the engine's own rules match what is masked and what
// reviewers confirmed. It returns the columns it hid, and the tables whose
// masks it made again.
func followRules(b, actor string) ([]string, map[[2]string]bool, error) {
	remade := map[[2]string]bool{}
	if !hasSetup(b) {
		return nil, remade, nil
	}
	rules, err := branch.MaskRulesOn(b)
	if err != nil {
		return nil, remade, err
	}
	fs, err := derivedOn(b)
	if err != nil {
		return nil, remade, err
	}
	add, drop := hides(rules, fs)
	if len(add)+len(drop) == 0 {
		return nil, remade, nil
	}
	var stmts, hidden []string
	var left []branch.MaskRule
	for _, r := range rules {
		keep := true
		for _, d := range drop {
			keep = keep && d != r
		}
		if keep {
			left = append(left, r)
		}
	}
	for _, d := range drop {
		stmts = append(stmts, dropRuleSQL(d.Schema, d.Table, d.Column, d.Path))
	}
	for _, a := range add {
		a.By = actor
		stmts = append(stmts, setRuleSQL(a))
		left = append(left, a)
		hidden = append(hidden, a.Where())
	}
	if err := branch.RunMaskSQL(b, actor, stmts, false); err != nil {
		return nil, remade, fmt.Errorf("hiding what is built from masked columns on %s: %w", b, err)
	}
	for _, t := range tablesOf(append(append([]branch.MaskRule{}, add...), drop...)) {
		if err := remask(b, t[0], t[1], actor, left); err != nil {
			return hidden, remade, err
		}
		remade[t] = true
	}
	return hidden, remade, nil
}

// blank is an empty value of a column's type, for a derived column that cannot
// be NULL: as many zeros as the vector had numbers, so it is still one. Written
// through the value's text, which needs no function of the extension's.
func blank(c branch.MaskColumn, expr string) string {
	typ := strings.ToLower(c.Type)
	if i := strings.LastIndexByte(typ, '.'); i >= 0 {
		typ = typ[i+1:]
	}
	typ = strings.Trim(typ, `"`)
	switch {
	case strings.HasPrefix(typ, "sparsevec"):
		return fmt.Sprintf(`regexp_replace(%s::text, '\{.*\}', '{}')::%s`, expr, c.Type)
	case strings.HasPrefix(typ, "vector"), strings.HasPrefix(typ, "halfvec"):
		return fmt.Sprintf(`regexp_replace(%s::text, '[^][,]+', '0', 'g')::%s`, expr, c.Type)
	case strings.HasSuffix(typ, "[]"):
		return "'{}'::" + c.Type
	case typ == "text", strings.HasPrefix(typ, "character"), strings.HasPrefix(typ, "varchar"):
		return "''::" + c.Type
	case typ == "json", typ == "jsonb":
		return "'{}'::" + c.Type
	}
	return "NULL::" + c.Type
}
