//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pii

import (
	"regexp"
	"strings"
	"testing"
)

func kindsOf(s string) string {
	var out []string
	for _, h := range mentions(s) {
		k := h.kind
		if !h.ident {
			k = "~" + k
		}
		out = append(out, k)
	}
	return strings.Join(out, ",")
}

func TestMentions(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"Please write to asha@example.com.", "email"},
		{"Refund sent to asha.r@okaxis today", "UPI ID"},
		{"mail asha@ybl.example for this", "email"},
		{"thanks @ravi and user@here", ""},
		{"Aadhaar is 2341 2341 2346, keep it", "Aadhaar"},
		{"his PAN ABCPE1234F was checked", "PAN"},
		{"order ABCXE1234F shipped", ""},                    // X is no holder type
		{"paid with 4111-1111-1111-1111 ok", "card number"}, // Luhn
		{"paid with 4111-1111-1111-1112 ok", ""},            // not
		{"call her on 98765 43210", "mobile number"},        // a word says telephone
		{"ring +91 98765-43210 after six", "mobile number"}, // a country code
		{"order 9876543210 shipped", "~mobile number"},      // ten digits alone
		{"tracking 98765432101234567 sent", ""},             // a longer number
		{"Smt. Lakshmi asked for a copy", "~a name"},        //
		{"Dr appointment moved", ""},                        //
		{"Ramesh Kumar s/o Suresh Kumar", "~a name"},        //
		{"Name: ravi, wants a refund", "~a name"},           //
		{"श्रीमती लक्ष्मी ने फोन किया", "~a name"},          //
		{"12 MG Road, Pune 411001", "~an address"},          //
		{"batch 411001 was late", ""},                       // a PIN code with no address word
		{"born on 12/03/1990 in Pune", "~a date of birth"},  //
		{"the parcel was late and the box was damaged", ""}, //
		{"", ""},
	} {
		if got := kindsOf(c.text); got != c.want {
			t.Errorf("mentions(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

func TestClassifyTextRisk(t *testing.T) {
	fill := func(n int, with ...string) []string {
		out := append([]string(nil), with...)
		for len(out) < n {
			out = append(out, "the parcel was late and damaged")
		}
		return out
	}
	for _, c := range []struct {
		name   string
		sample []string
		want   Confidence // "" for no finding
	}{
		{"clean", fill(20), ""},
		{"one value each, not text", []string{"asha@example.com", "ravi@example.com"}, ""},
		{"an identifier in one of ten", fill(10, "write to asha@example.com please"), High},
		{"an identifier in one of fifty", fill(50, "write to asha@example.com please"), Medium},
		{"a cue in one of five", fill(5, "Smt. Lakshmi asked for a copy"), Medium},
		{"a cue in one of fifty", fill(50, "Smt. Lakshmi asked for a copy"), Low},
	} {
		s, ok := ClassifyText("S", c.sample)
		if ok != (c.want != "") || s.Confidence != c.want {
			t.Errorf("%s: %v %q, want %q", c.name, ok, s.Confidence, c.want)
		}
		if strings.Contains(s.Why, "asha") || strings.Contains(s.Why, "Lakshmi") {
			t.Errorf("%s: the reason quotes a value: %s", c.name, s.Why)
		}
	}
	if _, ok := ClassifyText("N", []string{"write to asha@example.com please"}); ok {
		t.Error("a column that is not text was read as text")
	}
}

func TestMaskTextShowsOnlyWhatWasRecognised(t *testing.T) {
	got := MaskText("Smt. Lakshmi (lakshmi@example.com, 98765 43210) has diabetes, call her")
	for _, no := range []string{"Lakshmi", "lakshmi", "diabetes", "98765", "43210"} {
		if strings.Contains(got, no) {
			t.Errorf("%q shows %q", got, no)
		}
	}
	for _, yes := range []string{"email l***@example.com", "mobile number XXXXX X3210", "a name"} {
		if !strings.Contains(got, yes) {
			t.Errorf("%q does not show %q", got, yes)
		}
	}
	if got := MaskText("the box was damaged"); got != "text of 19 characters, nothing recognised" {
		t.Errorf("%q", got)
	}
}

func TestTextPattern(t *testing.T) {
	for _, c := range []struct {
		value string
		text  string
		want  bool
	}{
		{"asha@example.com", "Mail Asha@Example.com.", true},
		{"asha@example.com", "<asha@example.com>", true},
		{"asha@example.com", "x.asha@example.com wrote", false},
		{"asha@example.com", "asha@example.com.au wrote", false},
		{"asha@example.com", "asha@exampleXcom wrote", false},
		{"+91 98765 43210", "call 9876543210 now", true},
		{"9876543210", "call +91-98765-43210", true},
		{"9876543210", "call +919876543210, please", true},
		{"9876543210", "ref 19876543210 closed", false},
		{"9876543210", "ref 98765432101 closed", false},
		{"2341 2341 2346", "Aadhaar 234123412346", true},
		{"ABCPE1234F", "pan abcpe1234f ok", true},
		{"ABCPE1234F", "pan XABCPE1234F ok", false},
	} {
		got := false
		for _, m := range subjectMatches(c.value, "") {
			if p := TextPattern(m); p != "" && regexp.MustCompile("(?i)"+p).MatchString(c.text) {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%q in %q: %v, want %v", c.value, c.text, got, c.want)
		}
	}
	for _, m := range subjectMatches("1990-03-12", Birth) {
		if TextPattern(m) != "" {
			t.Error("a date of birth is searched for in text: it is many people's")
		}
	}
}
