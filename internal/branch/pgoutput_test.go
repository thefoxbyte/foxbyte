// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// msg builds a pgoutput message the way the protocol lays it out.
type msg struct{ bytes.Buffer }

func (m *msg) b(v byte) *msg     { m.WriteByte(v); return m }
func (m *msg) u16(v uint16) *msg { _ = binary.Write(m, binary.BigEndian, v); return m }
func (m *msg) u32(v uint32) *msg { _ = binary.Write(m, binary.BigEndian, v); return m }
func (m *msg) u64(v uint64) *msg { _ = binary.Write(m, binary.BigEndian, v); return m }
func (m *msg) s(v string) *msg   { m.WriteString(v); m.WriteByte(0); return m }

// tup is TupleData: "n" null, "u" unchanged, anything else text.
func (m *msg) tup(cols ...string) *msg {
	m.u16(uint16(len(cols)))
	for _, c := range cols {
		switch c {
		case "\x00n":
			m.b('n')
		case "\x00u":
			m.b('u')
		default:
			m.b('t').u32(uint32(len(c)))
			m.WriteString(c)
		}
	}
	return m
}

func line(m *msg) string { return "0/1|" + `\x` + hex.EncodeToString(m.Bytes()) }

const null, unch = "\x00n", "\x00u"

func relation() *msg {
	m := (&msg{}).b('R').u32(7).s("public").s("orders").b('d').u16(3)
	m.b(1).s("id").u32(23).u32(0xffffffff)
	m.b(0).s("total").u32(1700).u32(0xffffffff)
	m.b(0).s("note").u32(25).u32(0xffffffff)
	return m
}

func commit(end uint64) *msg { return (&msg{}).b('C').b(0).u64(end - 8).u64(end).u64(0) }

func TestDecodeCDCFoldsEachRowToItsLastState(t *testing.T) {
	lines := []string{
		line((&msg{}).b('B').u64(0x100).u64(0).u32(9)),
		line(relation()),
		line((&msg{}).b('I').u32(7).b('N').tup("1", "10", "a\tb")),
		line((&msg{}).b('I').u32(7).b('N').tup("2", "20", null)),
		line((&msg{}).b('U').u32(7).b('N').tup("1", "11", unch)), // its note unchanged: the insert's value kept
		line((&msg{}).b('D').u32(7).b('K').tup("2", null, null)),
		line((&msg{}).b('U').u32(7).b('N').tup("3", "30", unch)),                            // a row from before the batch: its note kept by the branch
		line((&msg{}).b('U').u32(7).b('K').tup("4", null, null).b('N').tup("5", "50", "x")), // its key changed
		line(commit(0x1_0000_0200)),
	}
	b, err := DecodeCDC(strings.Join(lines, "\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.EndLSN != "1/200" || b.Commits != 1 || b.Changes != 6 {
		t.Errorf("end %s, %d commits, %d changes", b.EndLSN, b.Commits, b.Changes)
	}
	tb := b.Tables["public.orders"]
	if tb == nil || strings.Join(tb.Keys, ",") != "id" || len(tb.Order) != 5 {
		t.Fatalf("%+v", tb)
	}
	get := func(i int) *CDCRow { return tb.Rows[tb.Order[i]] }
	if r := get(0); r.Delete || *r.Values["total"] != "11" || *r.Values["note"] != "a\tb" || r.Unchanged["note"] {
		t.Errorf("row 1: %+v", r)
	}
	if r := get(1); !r.Delete || *r.Values["id"] != "2" {
		t.Errorf("row 2 should be deleted: %+v", r)
	}
	if r := get(2); r.Delete || !r.Unchanged["note"] {
		t.Errorf("row 3 should keep its note: %+v", r)
	}
	if r := get(3); !r.Delete || *r.Values["id"] != "4" {
		t.Errorf("the old key 4 should be deleted: %+v", r)
	}
	if r := get(4); r.Delete || *r.Values["id"] != "5" {
		t.Errorf("the new key 5: %+v", r)
	}
}

func TestDecodeCDCTruncateEmptiesFirst(t *testing.T) {
	lines := []string{
		line(relation()),
		line((&msg{}).b('I').u32(7).b('N').tup("1", "10", null)),
		line((&msg{}).b('T').u32(1).b(0).u32(7)),
		line((&msg{}).b('I').u32(7).b('N').tup("9", "90", null)),
		line(commit(0x300)),
	}
	b, err := DecodeCDC(strings.Join(lines, "\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tb := b.Tables["public.orders"]
	if !tb.Truncated || len(tb.Order) != 1 || *tb.Rows[tb.Order[0]].Values["id"] != "9" {
		t.Errorf("%+v", tb)
	}
}

func TestDecodeCDCRefusesWhatItCannotApply(t *testing.T) {
	for name, lines := range map[string][]string{
		"an unknown table": {line((&msg{}).b('I').u32(8).b('N').tup("1"))},
		"no key on delete": {line(relation()), line((&msg{}).b('D').u32(7).b('N').tup("1", null, null))},
		"a binary column":  {line(relation()), line((&msg{}).b('I').u32(7).b('N').u16(1).b('b'))},
		"a cut message":    {line(relation()), "0/1|\\x4900"},
		"not hex":          {"0/1|zz"},
		"a null key":       {line(relation()), line((&msg{}).b('I').u32(7).b('N').tup(null, "1", null))},
	} {
		if _, err := DecodeCDC(strings.Join(lines, "\n"), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLSN(t *testing.T) {
	v, err := ParseLSN("16/B374D848")
	if err != nil || LSNString(v) != "16/B374D848" {
		t.Errorf("%x %v", v, err)
	}
	if _, err := ParseLSN("16-B3"); err == nil {
		t.Error("a bad position was read")
	}
}

func TestCopyText(t *testing.T) {
	v := "a\\b\tc\nd\re"
	if got := CopyText(&v); got != `a\\b\tc\nd\re` {
		t.Errorf("%q", got)
	}
	if CopyText(nil) != `\N` {
		t.Error("null")
	}
}
