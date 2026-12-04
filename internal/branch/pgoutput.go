// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Change data capture (point 2.3) reads a logical replication slot with
// Postgres's own output plugin, pgoutput, protocol version 1: built into every
// Postgres from 10 and offered by every managed one. Its messages are read
// here, through SQL (pg_logical_slot_peek_binary_changes), so nothing on the
// source is consumed until the branch has committed what was read.
//
// https://www.postgresql.org/docs/current/protocol-logicalrep-message-formats.html

// CDCRelation is a table as the source described it, in a Relation message.
type CDCRelation struct {
	ID      uint32
	Schema  string
	Name    string
	Columns []string
	Key     []bool // the column is part of the replica identity
}

// CDCRow is one row's last state in a batch: upserted with these values, or
// deleted. A value the source did not send (an unchanged TOASTed one) is
// marked unchanged, and the branch keeps its own.
type CDCRow struct {
	Delete    bool
	Values    map[string]*string // by column name; nil is SQL NULL
	Unchanged map[string]bool
}

// CDCTable is what a batch did to one source table: emptied first or not, then
// these rows, in the order their keys first appeared.
type CDCTable struct {
	Truncated bool
	Keys      []string // the identity columns, as the source named them
	Order     []string
	Rows      map[string]*CDCRow
}

// CDCBatch is a decoded run of whole transactions: what each table ends as,
// and where the slot may be moved to once that is committed.
type CDCBatch struct {
	Tables  map[string]*CDCTable // by "schema.name"
	EndLSN  string               // the last transaction's end, for pg_replication_slot_advance
	Commits int
	Changes int
}

// DecodeCDC reads peek output, one "lsn|hex" line per message, into a batch.
// relations carries what earlier batches learnt: a Relation message is sent
// once per table per session, and each peek is a session of its own, so in
// practice each batch brings its own.
func DecodeCDC(lines string, relations map[uint32]*CDCRelation) (*CDCBatch, error) {
	b := &CDCBatch{Tables: map[string]*CDCTable{}}
	if relations == nil {
		relations = map[uint32]*CDCRelation{}
	}
	for _, line := range strings.Split(lines, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.LastIndexByte(line, '|')
		if i < 0 {
			return nil, fmt.Errorf("change data capture: an unreadable line from the slot: %.60q", line)
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(line[i+1:], `\x`))
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("change data capture: an unreadable message from the slot: %.60q", line)
		}
		if err := b.message(raw, relations); err != nil {
			return nil, fmt.Errorf("change data capture: %w", err)
		}
	}
	return b, nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) need(n int) bool {
	if r.err == nil && len(r.b) < n {
		r.err = fmt.Errorf("a message ended early")
	}
	return r.err == nil
}
func (r *reader) u8() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}
func (r *reader) u16() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}
func (r *reader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}
func (r *reader) u64() uint64 {
	if !r.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}
func (r *reader) str() string {
	if r.err != nil {
		return ""
	}
	i := strings.IndexByte(string(r.b), 0)
	if i < 0 {
		r.err = fmt.Errorf("a name was not terminated")
		return ""
	}
	s := string(r.b[:i])
	r.b = r.b[i+1:]
	return s
}

// tuple is TupleData: per column null, unchanged (a TOASTed value not sent) or text.
type tuple struct {
	vals      []*string
	unchanged []bool
}

func (r *reader) tuple() tuple {
	n := int(r.u16())
	t := tuple{vals: make([]*string, n), unchanged: make([]bool, n)}
	for i := 0; i < n && r.err == nil; i++ {
		switch k := r.u8(); k {
		case 'n':
		case 'u':
			t.unchanged[i] = true
		case 't':
			l := int(r.u32())
			if !r.need(l) {
				break
			}
			s := string(r.b[:l])
			r.b = r.b[l:]
			t.vals[i] = &s
		default:
			r.err = fmt.Errorf("a column of kind %q (only text is asked for)", k)
		}
	}
	return t
}

// LSNString is a log position as Postgres writes it.
func LSNString(v uint64) string { return fmt.Sprintf("%X/%X", v>>32, uint32(v)) }

// ParseLSN reads "16/B374D848".
func ParseLSN(s string) (uint64, error) {
	hi, lo, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return 0, fmt.Errorf("not a log position: %q", s)
	}
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("not a log position: %q", s)
	}
	return h<<32 | l, nil
}

func (b *CDCBatch) message(raw []byte, rels map[uint32]*CDCRelation) error {
	r := &reader{b: raw[1:]}
	switch raw[0] {
	case 'B', 'O', 'Y', 'M':
		// Begin, Origin, Type, a logical decoding message: nothing to apply.
		return nil
	case 'C':
		r.u8()
		r.u64() // the commit's own position
		end := r.u64()
		if r.err != nil {
			return r.err
		}
		b.EndLSN, b.Commits = LSNString(end), b.Commits+1
		return nil
	case 'R':
		rel := &CDCRelation{ID: r.u32(), Schema: r.str(), Name: r.str()}
		r.u8() // replica identity setting
		n := int(r.u16())
		for i := 0; i < n && r.err == nil; i++ {
			flags := r.u8()
			rel.Columns = append(rel.Columns, r.str())
			rel.Key = append(rel.Key, flags&1 == 1)
			r.u32() // type
			r.u32() // typmod
		}
		if r.err != nil {
			return r.err
		}
		rels[rel.ID] = rel
		return nil
	case 'I', 'U', 'D':
		op := raw[0]
		rel, ok := rels[r.u32()]
		if r.err != nil {
			return r.err
		}
		if !ok {
			return fmt.Errorf("a change to a table the slot had not described")
		}
		var old, cur *tuple
		switch op {
		case 'I':
			if r.u8() != 'N' {
				return fmt.Errorf("an insert without its row")
			}
			t := r.tuple()
			cur = &t
		case 'U':
			k := r.u8()
			if k == 'K' || k == 'O' {
				t := r.tuple()
				old = &t
				k = r.u8()
			}
			if k != 'N' {
				return fmt.Errorf("an update without its new row")
			}
			t := r.tuple()
			cur = &t
		case 'D':
			if k := r.u8(); k != 'K' && k != 'O' {
				return fmt.Errorf("a delete without its key (does the table have a replica identity?)")
			}
			t := r.tuple()
			old = &t
		}
		if r.err != nil {
			return r.err
		}
		b.Changes++
		return b.apply(rel, op, old, cur)
	case 'T':
		n := int(r.u32())
		r.u8()
		for i := 0; i < n && r.err == nil; i++ {
			if rel, ok := rels[r.u32()]; ok {
				t := b.table(rel)
				t.Truncated, t.Order, t.Rows = true, nil, map[string]*CDCRow{}
			}
		}
		b.Changes++
		return r.err
	}
	return fmt.Errorf("a message of type %q", raw[0])
}

func (b *CDCBatch) table(rel *CDCRelation) *CDCTable {
	name := rel.Schema + "." + rel.Name
	t := b.Tables[name]
	if t == nil {
		t = &CDCTable{Rows: map[string]*CDCRow{}}
		for i, c := range rel.Columns {
			if rel.Key[i] {
				t.Keys = append(t.Keys, c)
			}
		}
		b.Tables[name] = t
	}
	return t
}

// cdcKey is a row's identity: its key columns' values, each marked null or not.
func cdcKey(rel *CDCRelation, t tuple) (string, error) {
	var sb strings.Builder
	for i, isKey := range rel.Key {
		if !isKey {
			continue
		}
		if i >= len(t.vals) || t.vals[i] == nil {
			return "", fmt.Errorf("%s.%s: a row came without its key %s", rel.Schema, rel.Name, rel.Columns[i])
		}
		fmt.Fprintf(&sb, "%d:%s\x00", len(*t.vals[i]), *t.vals[i])
	}
	if sb.Len() == 0 {
		return "", fmt.Errorf("%s.%s has no replica identity, so its rows cannot be told apart", rel.Schema, rel.Name)
	}
	return sb.String(), nil
}

// apply folds one change into the batch, so a row changed many times in a
// batch is merged once, as it last stood.
func (b *CDCBatch) apply(rel *CDCRelation, op byte, old, cur *tuple) error {
	t := b.table(rel)
	if old != nil {
		k, err := cdcKey(rel, *old)
		if err != nil {
			return err
		}
		if op == 'D' {
			t.put(k, &CDCRow{Delete: true, Values: rowValues(rel, *old)})
			return nil
		}
		// An update that changed the key: the row under the old key is gone.
		if nk, err := cdcKey(rel, *cur); err == nil && nk != k {
			t.put(k, &CDCRow{Delete: true, Values: rowValues(rel, *old)})
		}
	}
	k, err := cdcKey(rel, *cur)
	if err != nil {
		return err
	}
	var prev *CDCRow
	if p := t.Rows[k]; p != nil && !p.Delete {
		prev = p
	}
	row := &CDCRow{Values: rowValues(rel, *cur), Unchanged: map[string]bool{}}
	for i, u := range cur.unchanged {
		if u && i < len(rel.Columns) {
			c := rel.Columns[i]
			if prev != nil && !prev.Unchanged[c] {
				row.Values[c] = prev.Values[c]
			} else {
				row.Unchanged[c] = true
			}
		}
	}
	t.put(k, row)
	return nil
}

func rowValues(rel *CDCRelation, t tuple) map[string]*string {
	v := map[string]*string{}
	for i, c := range rel.Columns {
		if i < len(t.vals) {
			v[c] = t.vals[i]
		}
	}
	return v
}

func (t *CDCTable) put(k string, row *CDCRow) {
	if _, ok := t.Rows[k]; !ok {
		t.Order = append(t.Order, k)
	}
	t.Rows[k] = row
}

// CopyText writes a value in COPY's text format: NULL as \N, and the
// backslash, tab, newline and carriage return escaped.
func CopyText(v *string) string {
	if v == nil {
		return `\N`
	}
	r := strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`)
	return r.Replace(*v)
}
