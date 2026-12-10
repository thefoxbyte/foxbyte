// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/controlplane"
	"github.com/thefoxbyte/foxbyte/internal/resultfmt"
)

func run(out controlplane.SQLOutput, format string, o resultfmt.Options) (string, string, int) {
	var w, ew bytes.Buffer
	code := printSQL(&w, &ew, out, format, o)
	return w.String(), ew.String(), code
}

func TestPrintSQLTable(t *testing.T) {
	out := controlplane.SQLOutput{Results: []controlplane.SQLResult{
		{Columns: []string{"id", "name"}, Rows: [][]any{{int64(1), "Ada"}, {int64(2), nil}}, Command: "SELECT 2"},
	}}
	got, _, code := run(out, "table", resultfmt.Options{})
	if code != 0 || !strings.Contains(got, "id  name") || !strings.Contains(got, "2   NULL") || !strings.Contains(got, "(2 rows)") {
		t.Errorf("code %d:\n%s", code, got)
	}
}

func TestPrintSQLFormats(t *testing.T) {
	out := controlplane.SQLOutput{Results: []controlplane.SQLResult{
		{Command: "CREATE TABLE"},
		{Columns: []string{"f"}, Rows: [][]any{{"=1+1"}}, Command: "SELECT 1"},
	}}
	got, _, code := run(out, "csv", resultfmt.Options{Header: true, Safe: true})
	if code != 0 || got != "f\n'=1+1\n" {
		t.Errorf("the last result with rows, safe: %q (%d)", got, code)
	}
	got, _, _ = run(out, "csv", resultfmt.Options{Header: false, Safe: false})
	if got != "=1+1\n" {
		t.Errorf("--no-header --raw: %q", got)
	}
	if _, ew, code := run(out, "insert", resultfmt.Options{}); code != 2 || !strings.Contains(ew, "table name") {
		t.Errorf("insert without --table: %q (%d)", ew, code)
	}
	if _, ew, code := run(out, "xml", resultfmt.Options{}); code != 2 || !strings.Contains(ew, "unknown format") {
		t.Errorf("unknown format: %q (%d)", ew, code)
	}
}

func TestPrintSQLFailures(t *testing.T) {
	out := controlplane.SQLOutput{Error: "syntax error at or near \"FORM\"", Hint: "a hint"}
	_, ew, code := run(out, "table", resultfmt.Options{})
	if code != 1 || !strings.Contains(ew, "ERROR: syntax error") || !strings.Contains(ew, "HINT: a hint") {
		t.Errorf("%q (%d)", ew, code)
	}
	script := controlplane.SQLOutput{
		Results: []controlplane.SQLResult{{Command: "INSERT 0 1"}},
		Error:   "relation \"nope\" does not exist",
		Note:    "nothing was applied",
	}
	_, ew, code = run(script, "csv", resultfmt.Options{})
	if code != 1 || !strings.Contains(ew, "nothing was applied") {
		t.Errorf("a failed script: %q (%d)", ew, code)
	}
}

func TestPositionals(t *testing.T) {
	got := positionals([]string{"--branch", "qa", "SELECT", "1", "--raw", "--format", "csv", "-"}, "--branch", "--format", "--table")
	if strings.Join(got, " ") != "SELECT 1 -" {
		t.Errorf("%v", got)
	}
}

// F14: after a bare "--" every argument is one, even an ID that starts with
// '-' (an app key's thumbprint can); before it nothing changes.
func TestPositionalsAfterDoubleDash(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"intake", "revoke", "--", "-AbC12x"}, "intake revoke -AbC12x"},
		{[]string{"shop", "--compromised-since", "now", "--", "-k1"}, "shop -k1"},
		{[]string{"shop", "--", "-k1", "--compromised-since"}, "shop -k1 --compromised-since"},
		{[]string{"intake", "revoke", "-AbC12x"}, "intake revoke"},
		{[]string{"intake", "revoke", "--"}, "intake revoke"},
	} {
		if got := strings.Join(positionals(c.args, "--compromised-since"), " "); got != c.want {
			t.Errorf("%q: %q, want %q", c.args, got, c.want)
		}
	}
}

// A command short of arguments says how to name an ID that starts with '-',
// and only when it was given something that looks like one.
func TestDashIDHint(t *testing.T) {
	use := "fox privacy request intake revoke -- <id>"
	if h := dashIDHint([]string{"intake", "revoke", "-AbC12x"}, use, "--account"); !strings.Contains(h, `-AbC12x is not an option`) || !strings.Contains(h, use) {
		t.Errorf("a dash ID: %q", h)
	}
	for _, args := range [][]string{
		{"intake", "revoke"},
		{"intake", "revoke", "--account", "a@b"},
		{"intake", "revoke", "--account=a@b"},
		{"intake", "revoke", "--", "-AbC12x"},
		{"intake", "revoke", "-"},
	} {
		if h := dashIDHint(args, use, "--account"); h != "" {
			t.Errorf("%q: %q, want no hint", args, h)
		}
	}
}

// An Excel workbook is written as bytes: a zip whose sheet holds the result.
func TestPrintSQLXLSX(t *testing.T) {
	out := controlplane.SQLOutput{Results: []controlplane.SQLResult{
		{Columns: []string{"id"}, Rows: [][]any{{int64(7)}}, Command: "SELECT 1"},
	}}
	got, _, code := run(out, "xlsx", resultfmt.Options{})
	if code != 0 || !strings.HasPrefix(got, "PK\x03\x04") {
		t.Fatalf("code %d, starts %q", code, got[:min(4, len(got))])
	}
	z, err := zip.NewReader(strings.NewReader(got), int64(len(got)))
	if err != nil || len(z.File) != 5 {
		t.Fatalf("not a workbook: %v", err)
	}
}

// Point 9.2: fox sql says what was probably meant, once, under the error.
func TestPrintSQLSuggestion(t *testing.T) {
	sg := &controlplane.Suggestion{Kind: "table", Wrong: "custmers", Right: "Customers", Insert: `"Customers"`}
	var w, ew bytes.Buffer
	out := controlplane.SQLOutput{Error: "x", Suggestion: sg, Results: []controlplane.SQLResult{{Error: "x", Suggestion: sg}}}
	if code := printSQL(&w, &ew, out, "table", sqlOpts(nil)); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if n := strings.Count(ew.String(), `Did you mean "Customers"?`); n != 1 {
		t.Fatalf("printed %d times:\n%s", n, ew.String())
	}
}
