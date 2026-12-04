// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Change data capture's source side (point 2.3, decided 4 Dec 2026): FoxByte
// makes a publication of the pipeline's CDC tables and a logical replication
// slot on the source, the SQL shown first; each run reads the slot without
// consuming it and moves it on only once the branch has committed what it
// read; and a slot that keeps too much of the source's WAL, or has gone unread
// too long, is dropped, the next run reading its tables in full.
//
// Everything here is run by psql inside one of the engine's containers, with
// the source's own connection string and never the container's password.

// CDCBatchSize is how many changes a run reads from the slot at a time; each
// batch is merged and the slot moved on before the next.
const CDCBatchSize = 50000

var cdcNameRe = regexp.MustCompile(`[^a-z0-9_]+`)

// CDCName is the publication's and the slot's name for a pipeline's branch:
// lower case, at most 63 bytes, as a slot name must be.
func CDCName(branchName string) string {
	n := "fox_pl_" + strings.Trim(cdcNameRe.ReplaceAllString(strings.ToLower(branchName), "_"), "_")
	if len(n) > 63 {
		n = n[:63]
	}
	return n
}

// cdcPSQL runs SQL on the source from inside container ctr, returning psql's
// unaligned, tuples-only output.
func cdcPSQL(ctr, source, sql string) (string, error) {
	args := append([]string{"docker", "exec", "-e", "PGCONNECT_TIMEOUT=10"}, noAmbientPasswordEnv...)
	args = append(args, container(ctr), "psql", noAmbientPassword(source), "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-c", sql)
	cmd := exec.Command("sudo", sudoArgs(args)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("the source said: %s", lastLines(strings.TrimSpace(errb.String()+"\n"+out.String()), 3))
	}
	return out.String(), nil
}

// CDCPlan is what setting up CDC on a source would do, and why it cannot yet.
type CDCPlan struct {
	Publication string   `json:"publication"`
	Slot        string   `json:"slot"`
	Tables      []string `json:"tables"`
	SQL         []string `json:"sql"`
	Problems    []string `json:"problems,omitempty"`
	Exists      bool     `json:"exists"` // the slot is already there
}

// PlanCDC checks the source and says what setup would run. Nothing is changed.
func PlanCDC(source, branchName string, tables []string) (CDCPlan, error) {
	sort.Strings(tables)
	name := CDCName(branchName)
	p := CDCPlan{Publication: name, Slot: name, Tables: tables}
	if PipelineSourceKind(source) != "postgres" {
		return p, fmt.Errorf("change data capture reads Postgres sources only; MySQL and MongoDB tables are loaded incrementally by a watermark")
	}
	if len(tables) == 0 {
		return p, fmt.Errorf("the spec has no table whose mode is cdc")
	}
	var lits []string
	for _, t := range tables {
		lits = append(lits, sqlQuote(t))
	}
	q := fmt.Sprintf(`SELECT json_build_object(
  'version', current_setting('server_version_num')::int,
  'wal_level', current_setting('wal_level'),
  'replication', (SELECT rolreplication OR rolsuper FROM pg_roles WHERE rolname = current_user),
  'slot', EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = %s),
  'publication', EXISTS (SELECT 1 FROM pg_publication WHERE pubname = %s),
  'tables', (SELECT coalesce(json_object_agg(t.n, json_build_object('found', c.oid IS NOT NULL, 'identity', c.relreplident,
     'pk', EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary))), '{}')
     FROM unnest(ARRAY[%s]::text[]) AS t(n) LEFT JOIN pg_class c ON c.relname = t.n AND c.relkind IN ('r', 'p')
       AND c.relnamespace = 'public'::regnamespace))`,
		sqlQuote(name), sqlQuote(name), strings.Join(lits, ", "))
	out, err := cdcPSQL("main", source, q)
	if err != nil {
		return p, err
	}
	var st struct {
		Version     int    `json:"version"`
		WALLevel    string `json:"wal_level"`
		Replication bool   `json:"replication"`
		Slot        bool   `json:"slot"`
		Publication bool   `json:"publication"`
		Tables      map[string]struct {
			Found    bool   `json:"found"`
			Identity string `json:"identity"`
			PK       bool   `json:"pk"`
		} `json:"tables"`
	}
	if err := jsonFromPSQL(out, &st); err != nil {
		return p, err
	}
	if st.Version < 100000 {
		p.Problems = append(p.Problems, "the source is older than Postgres 10, which has no pgoutput")
	}
	if st.WALLevel != "logical" {
		p.Problems = append(p.Problems, fmt.Sprintf("the source's wal_level is %s; change data capture needs logical (ALTER SYSTEM SET wal_level = logical, then a restart of the source)", st.WALLevel))
	}
	if !st.Replication {
		p.Problems = append(p.Problems, "the source's role has no REPLICATION attribute (ALTER ROLE … REPLICATION), which reading a slot needs")
	}
	var idents []string
	for _, t := range tables {
		ti := st.Tables[t]
		switch {
		case !ti.Found:
			p.Problems = append(p.Problems, fmt.Sprintf("table public.%s is not on the source", t))
		case ti.Identity == "n" || ti.Identity == "d" && !ti.PK:
			// A table in a publication with no replica identity cannot be
			// updated or deleted from at all: the source's own writes would fail.
			p.Problems = append(p.Problems, fmt.Sprintf("table public.%s has no primary key or replica identity; adding it to a publication would make the source refuse updates and deletes on it", t))
		}
		idents = append(idents, "public."+sqlIdent(t))
	}
	p.Exists = st.Slot
	if st.Publication {
		p.SQL = append(p.SQL, fmt.Sprintf("ALTER PUBLICATION %s SET TABLE %s;", sqlIdent(name), strings.Join(idents, ", ")))
	} else {
		p.SQL = append(p.SQL, fmt.Sprintf("CREATE PUBLICATION %s FOR TABLE %s;", sqlIdent(name), strings.Join(idents, ", ")))
	}
	if !st.Slot {
		p.SQL = append(p.SQL, fmt.Sprintf("SELECT pg_create_logical_replication_slot(%s, 'pgoutput');", sqlQuote(name)))
	}
	return p, nil
}

// ApplyCDC runs a plan on the source.
func ApplyCDC(source string, p CDCPlan) error {
	if len(p.Problems) > 0 {
		return fmt.Errorf("the source is not ready: %s", strings.Join(p.Problems, "; "))
	}
	// One statement at a time: psql runs a -c of several as one transaction,
	// and a slot cannot be made in a transaction that has written (the
	// publication). Run again after a failure, the plan alters the publication.
	for _, q := range p.SQL {
		if _, err := cdcPSQL("main", source, q); err != nil {
			return err
		}
	}
	return nil
}

// TeardownCDCSQL is what removing CDC runs on the source.
func TeardownCDCSQL(branchName string) []string {
	n := CDCName(branchName)
	return []string{
		fmt.Sprintf("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s;", sqlQuote(n)),
		fmt.Sprintf("DROP PUBLICATION IF EXISTS %s;", sqlIdent(n)),
	}
}

// TeardownCDC removes the slot and the publication from the source.
func TeardownCDC(source, branchName string) error {
	for _, q := range TeardownCDCSQL(branchName) {
		if _, err := cdcPSQL("main", source, q); err != nil {
			return err
		}
	}
	return nil
}

// CDCSlot is a slot as the source has it.
type CDCSlot struct {
	Exists      bool   `json:"exists"`
	Lost        bool   `json:"lost"`      // invalidated by the source (max_slot_wal_keep_size)
	Confirmed   string `json:"confirmed"` // where reading resumes
	RetainedWAL int64  `json:"retained_wal"`
	Active      bool   `json:"active"`
}

// CDCSlotState reads the slot from the source.
func CDCSlotState(source, slot string) (CDCSlot, error) {
	q := fmt.Sprintf(`SELECT json_build_object('exists', true, 'lost', %s, 'confirmed', coalesce(confirmed_flush_lsn::text, ''),
  'retained_wal', coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint, 'active', active)
  FROM pg_replication_slots WHERE slot_name = %s`, lostExpr, sqlQuote(slot))
	out, err := cdcPSQL("main", source, q)
	if err != nil {
		// Postgres before 13 has no wal_status: asked again without it.
		if strings.Contains(err.Error(), "wal_status") {
			out, err = cdcPSQL("main", source, strings.Replace(q, lostExpr, "false", 1))
		}
		if err != nil {
			return CDCSlot{}, err
		}
	}
	var s CDCSlot
	if strings.TrimSpace(out) == "" {
		return s, nil
	}
	err = jsonFromPSQL(out, &s)
	return s, err
}

const lostExpr = "coalesce(wal_status = 'lost', false)"

// CreateCDCSlot makes the slot again, after it was dropped.
func CreateCDCSlot(source, slot string) error {
	_, err := cdcPSQL("main", source, fmt.Sprintf("SELECT pg_create_logical_replication_slot(%s, 'pgoutput');", sqlQuote(slot)))
	return err
}

// DropCDCSlot drops the slot, if it is there.
func DropCDCSlot(source, slot string) error {
	_, err := cdcPSQL("main", source, fmt.Sprintf("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = %s;", sqlQuote(slot)))
	return err
}

// PeekCDC reads up to n changes from the slot without consuming them, as
// "lsn|hex" lines for DecodeCDC. It is read from inside the branch's own
// container, as the run's other reads are.
func PeekCDC(source, target, slot, publication string, n int) (string, error) {
	return cdcPSQL(target, source, fmt.Sprintf(
		"SELECT lsn, encode(data, 'hex') FROM pg_logical_slot_peek_binary_changes(%s, NULL, %d, 'proto_version', '1', 'publication_names', %s)",
		sqlQuote(slot), n, sqlQuote(publication)))
}

// AdvanceCDC moves the slot past what the branch has committed.
func AdvanceCDC(source, target, slot, lsn string) error {
	if _, err := ParseLSN(lsn); err != nil {
		return err
	}
	_, err := cdcPSQL(target, source, fmt.Sprintf("SELECT pg_replication_slot_advance(%s, %s::pg_lsn)", sqlQuote(slot), sqlQuote(lsn)))
	return err
}

// RunPipelineScript pipes a prepared psql script into the branch as the run's
// account, COPY data included, and returns what it printed.
func RunPipelineScript(target string, a As, script io.Reader) (string, error) {
	args := []string{"docker", "exec", "-i", "-e", pgImportOptions, container(target),
		"psql", "-X", "-q", "-tA", "-U", a.psqlRole(), "-d", pgDatabase, "-v", "ON_ERROR_STOP=1"}
	cmd := exec.Command("sudo", sudoArgs(args)...)
	cmd.Stdin = a.restricted(script)
	var out, perr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &perr
	if err := cmd.Run(); err != nil {
		return out.String(), explainAs(a, fmt.Errorf("%v: %s", err, lastLines(perr.String(), 4)))
	}
	return out.String(), nil
}

// ParseSize reads a size such as "4GB", "512MB" or "1073741824".
func ParseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		m      int64
	}{{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, u.suffix)), u.m
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("not a size: %q (say 4GB or 512MB)", s)
	}
	return n * mult, nil
}

// HumanSize writes bytes as the sizes above.
func HumanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// jsonFromPSQL reads the one JSON value a query printed, past any notices.
func jsonFromPSQL(out string, v any) error {
	s := strings.TrimSpace(out)
	if i := strings.IndexByte(s, '{'); i > 0 {
		s = s[i:]
	}
	if err := json.Unmarshal([]byte(s), v); err != nil {
		return fmt.Errorf("an unreadable answer from the source: %.80q", s)
	}
	return nil
}

// CDCPublicationExists reports whether the source has the pipeline's
// publication: whether `fox pipeline cdc setup` was run against it.
func CDCPublicationExists(source, publication string) (bool, error) {
	out, err := cdcPSQL("main", source, fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = %s)", sqlQuote(publication)))
	return strings.TrimSpace(out) == "t", err
}
