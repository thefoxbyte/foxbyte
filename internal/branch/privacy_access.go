// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func errorsNew(s string) error { return errors.New(s) }

// A person's right of access and to portability (point 16.2; GDPR Articles
// 15 and 20, and the DPDP Act's s.11): every row of theirs on a branch,
// found by the erasure finder (point 11.2) from the values they are known
// by, read and handed over as JSON or CSV with what the inventory says of
// each table. Nothing is kept: the values and the rows go to the caller,
// and the security log records only the values' last four characters and
// the counts. Other branches are searched for whether they hold the person,
// and listed with their counts.

// AccessTable is one table's rows of the person.
type AccessTable struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	// Why the rows are the person's: holding a value, or referring to a row
	// that does.
	Why   string           `json:"why"`
	Depth int              `json:"depth"`
	Rows  []map[string]any `json:"rows"`
	// What the inventory says of the table (Art. 15(1)(a)–(d)): its purpose,
	// basis, recipients and retention; nil when it has no entry.
	Entry *DPDPEntry `json:"entry"`
}

// AccessElsewhere is another branch, and how many of the person's rows it
// holds; or why it was not searched.
type AccessElsewhere struct {
	Branch string `json:"branch"`
	Rows   int    `json:"rows"`
	// Mentions is how many other rows' free text mentions the person.
	Mentions int    `json:"mentions,omitempty"`
	Note     string `json:"note,omitempty"`
}

// AccessExport is what a person's access request hands over.
type AccessExport struct {
	Branch    string            `json:"branch"`
	Made      time.Time         `json:"made"`
	By        string            `json:"by"`
	Laws      []string          `json:"laws"`
	Refs      []ErasureRef      `json:"refs"`
	Tables    []AccessTable     `json:"tables"`
	Rows      int               `json:"rows"`
	Elsewhere []AccessElsewhere `json:"elsewhere"`
	// Mentions are other rows whose free text mentions the person (4.3), by
	// key: their text can hold other people, so a person reads them and
	// decides what to hand over.
	Mentions []ErasureMention `json:"mentions,omitempty"`
	Limits   []string         `json:"limits"`
}

// AccessLimits are what the export cannot claim.
var AccessLimits = []string{
	"Rows are found from the values given, in the places reviewers confirmed hold personal data, and along foreign keys; a row holding the person only in a place not confirmed is not found.",
	"Other rows whose confirmed free text mentions the person are listed by key, not handed over: the text can hold other people, so read it and decide.",
	"Copies outside the database (backups, exports, logs, other systems) are not searched; the erasure evidence lists them.",
	"Rows another person's row refers to through the person's are left out: they are someone else's.",
}

// accessFind is the paid half (enterprise/dpdp): the person's rows on a
// branch, read in one snapshot; and how many rows a branch holds.
var (
	accessFind  func(branch string, values []ErasureValue, actor string) (AccessExport, error)
	accessCount func(branch string, values []ErasureValue, actor string) (rows, mentions int, err error)
)

// SetAccess installs it. Called from enterprise/dpdp's init.
func SetAccess(find func(string, []ErasureValue, string) (AccessExport, error), count func(string, []ErasureValue, string) (int, int, error)) {
	accessFind, accessCount = find, count
}

// ErrAccessNotLicensed refuses an access request without the licence of a
// law the install follows that has the right (both do).
var ErrAccessNotLicensed = notLicensed{edition.GDPR}

// Access finds a person's rows on a branch and lists the other branches
// holding them. It needs the licence of the install's laws.
func Access(name string, values []ErasureValue, actor string) (AccessExport, error) {
	p := LoadPrivacy()
	if err := RequirePrivacyFeatures(p); err != nil {
		return AccessExport{}, err
	}
	if accessFind == nil {
		return AccessExport{}, ErrAccessNotLicensed
	}
	if len(values) == 0 {
		return AccessExport{}, errorsWrap("give the values the person is known by (--value)")
	}
	x, err := accessFind(name, values, actor)
	if err != nil {
		return x, err
	}
	x.Laws, x.Limits = p.Laws, AccessLimits
	x.Elsewhere = []AccessElsewhere{}
	infos, _ := Branches()
	for _, bi := range infos {
		b := bi.Name
		if b == name || bi.Agent {
			continue
		}
		if bi.State != "running" {
			x.Elsewhere = append(x.Elsewhere, AccessElsewhere{Branch: b, Rows: -1, Note: "not searched: " + bi.State})
			continue
		}
		n, text, err := accessCount(b, values, actor)
		if err != nil {
			x.Elsewhere = append(x.Elsewhere, AccessElsewhere{Branch: b, Rows: -1, Note: "not searched: " + err.Error()})
			continue
		}
		if n > 0 || text > 0 {
			x.Elsewhere = append(x.Elsewhere, AccessElsewhere{Branch: b, Rows: n, Mentions: text})
		}
	}
	sort.Slice(x.Elsewhere, func(i, j int) bool { return x.Elsewhere[i].Branch < x.Elsewhere[j].Branch })
	return x, nil
}

func errorsWrap(s string) error { return errors.Join(ErrInvalidRequest, errors.New(s)) }

// WriteAccessCSV writes the export one value a line: table, row, column, value.
func WriteAccessCSV(w io.Writer, x AccessExport) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"schema", "table", "row", "column", "value"}); err != nil {
		return err
	}
	for _, t := range x.Tables {
		for i, r := range t.Rows {
			cols := make([]string, 0, len(r))
			for c := range r {
				cols = append(cols, c)
			}
			sort.Strings(cols)
			for _, c := range cols {
				v := ""
				switch val := r[c].(type) {
				case nil:
				case string:
					v = val
				default:
					b, _ := json.Marshal(val)
					v = string(b)
				}
				if err := cw.Write([]string{t.Schema, t.Table, strconv.Itoa(i + 1), c, dpdpCell(v)}); err != nil {
					return err
				}
			}
		}
	}
	cw.Flush()
	return cw.Error()
}
