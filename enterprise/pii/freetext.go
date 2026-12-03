//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pii

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Free text (point 4.3): notes, comments, messages, addresses. Classify reads
// a value as one identifier; a person mentioned in the middle of a sentence is
// not one. Here the text is read for what it mentions, by rules and nothing
// else: the identifiers the recognisers know, standing in the text, and cues
// that usually come with a person (Smt. and a name, s/o, a PIN code beside an
// address word).
//
// The result is a risk, not a classification: how much of the sampled text
// mentions somebody, and how. It goes to the same review queue as any other
// finding, for a person to decide. A text with no cue these rules know can
// still name anyone, so none found never means clean, and the scan says so.

// FreeText is the category of a column, or JSON path, whose text mentions
// people. Not a recogniser: no value is free text in the way one is an email.
const FreeText Category = branch.PIIFreeText

// maxText is how much of each value is read: the sample asks for no more.
const maxText = 4096

// hit is one mention found in a text: what kind, where, and whether it
// identifies a person by itself (an email) or suggests one (Smt. Asha).
type hit struct {
	kind  string // as a reviewer reads it: "email", "a name"
	cat   Category
	value string
	ident bool
}

// The kinds that are cues, not categories.
const (
	hitName    = "a name"
	hitAddress = "an address"
	hitBirth   = "a date of birth"
)

var (
	textEmailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	textUPIRE   = regexp.MustCompile(`[A-Za-z0-9.\-_]{2,64}@[A-Za-z][A-Za-z0-9]{1,30}`)
	textPANRE   = regexp.MustCompile(`[A-Za-z]{5}[0-9]{4}[A-Za-z]`)
	textGSTRE   = regexp.MustCompile(`[0-9]{2}[A-Za-z]{5}[0-9]{4}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z]`)
	textCardRE  = regexp.MustCompile(`[2-6](?:[ \-]?[0-9]){12,18}`)
	textPhoneRE = regexp.MustCompile(`(\+?91[ \-]?|0)?[6-9](?:[ \-]?[0-9]){9}`)
	phoneWordRE = regexp.MustCompile(`(?i)\b(?:mob|mobile|phone|ph|call|called|callback|contact|whatsapp|tel|cell|sms)\b`)
	// Titles, the s/o of Indian forms, and a label. The name is capitalised
	// after a title, so "Dr appointment" is not one.
	nameREs = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:Mr|Mrs|Ms|Miss|Dr|Shri|Shree|Sri|Smt|Kum|Kumari)\b\.? ?[A-Z][a-z]+`),
		regexp.MustCompile(`(?i)\b[sdwc]/o\b\.? *[a-z]+`),
		regexp.MustCompile(`(?i)\b(?:full name|name|patient|customer|complainant|nominee|spoke (?:to|with))\b *[:=\-] *[a-z]{3,}`),
		regexp.MustCompile(`(?:श्रीमती|श्री|सुश्री|कुमारी) *\p{Devanagari}+`),
	}
	addressWordRE = regexp.MustCompile(`(?i)\b(?:address|addr|road|rd|street|st|nagar|colony|flat|house|plot|sector|village|vill|taluk|taluka|tehsil|mandal|dist|district|marg|gali|lane|layout|cross|apartment|apartments|society|chowk|bazar|bazaar|near|opp|opposite|pincode|pin)\b`)
	pinRE         = regexp.MustCompile(`[1-9][0-9]{2} ?[0-9]{3}`)
	birthCueRE    = regexp.MustCompile(`(?i)\b(?:dob|d\.o\.b\.?|date of birth|born on|born)\b[ :=\-]*[0-9]{1,4}[ /.\-][0-9A-Za-z]{1,9}[ /.\-][0-9]{2,4}`)
)

// The providers a UPI ID in the middle of a text is trusted for. A column of
// them needs no list (isUPI); a text has handles of every other kind.
var upiProviders = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`upi paytm ptaxis ptyes ptsbi pthdfc ybl ibl axl okaxis oksbi okicici okhdfcbank apl yapl rapl
		waaxis wasbi waicici wahdfcbank sbi hdfcbank icici axisbank kotak barodampay pnb cnrb boi unionbank indus idfcbank
		freecharge jupiteraxis slice airtel postbank fbl federal yesbank rbl aubank naviaxis superyes`) {
		upiProviders[p] = true
	}
}

// isText reports whether a value is text to be read for mentions rather than
// one value: two words or more, or longer than any identifier.
func isText(v string) bool {
	if len(v) > longest {
		return true
	}
	ws := 0
	for _, f := range strings.Fields(v) {
		w := strings.TrimFunc(f, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) })
		if utf8.RuneCountInString(w) >= 3 && !strings.ContainsAny(w, "0123456789@") {
			ws++
		}
	}
	return ws >= 2
}

// alone reports whether s[from:to] is not part of a longer word or number.
func alone(s string, from, to int) bool {
	if r, _ := utf8.DecodeLastRuneInString(s[:from]); from > 0 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s[to:])
	return to >= len(s) || !(unicode.IsLetter(r) || unicode.IsDigit(r))
}

// mentions reads a text for what it mentions, identifiers first.
func mentions(s string) []hit {
	if len(s) > maxText {
		s = s[:maxText]
	}
	var out []hit
	seen := map[string]bool{}
	add := func(kind string, cat Category, v string, ident bool) {
		if k := kind + "\x00" + v; !seen[k] {
			seen[k] = true
			out = append(out, hit{kind, cat, v, ident})
		}
	}
	number := strings.ContainsAny(s, "0123456789")
	if strings.IndexByte(s, '@') >= 0 {
		emails := textEmailRE.FindAllStringIndex(s, -1)
		for _, m := range emails {
			if alone(s, m[0], m[1]) {
				add("email", Email, s[m[0]:m[1]], true)
			}
		}
		for _, m := range textUPIRE.FindAllStringIndex(s, -1) {
			v := s[m[0]:m[1]]
			// asha@ybl.example is an email, not asha@ybl.
			dotted := m[1]+1 < len(s) && s[m[1]] == '.' && isAlnum(s[m[1]+1])
			if alone(s, m[0], m[1]) && !dotted && upiProviders[strings.ToLower(v[strings.LastIndexByte(v, '@')+1:])] {
				add("UPI ID", UPI, v, true)
			}
		}
	}
	if number {
		for _, d := range findAadhaar(s) {
			add("Aadhaar", Aadhaar, d, true)
		}
		for _, m := range textPANRE.FindAllStringIndex(s, -1) {
			if v := s[m[0]:m[1]]; alone(s, m[0], m[1]) && isPAN(v) {
				add("PAN", PAN, v, true)
			}
		}
		for _, m := range textGSTRE.FindAllStringIndex(s, -1) {
			if v := s[m[0]:m[1]]; alone(s, m[0], m[1]) && isGSTIN(v) {
				add("GSTIN", GSTIN, v, true)
			}
		}
		for _, m := range textCardRE.FindAllStringIndex(s, -1) {
			if v := s[m[0]:m[1]]; alone(s, m[0], m[1]) && !joined(s, m[0], -1) && isCard(v) {
				add("card number", Card, v, true)
			}
		}
		phoneWord := phoneWordRE.MatchString(s)
		for _, m := range textPhoneRE.FindAllStringSubmatchIndex(s, -1) {
			v := s[m[0]:m[1]]
			if !alone(s, m[0], m[1]) || joined(s, m[1]-1, +1) || joined(s, m[0], -1) || !isMobile(v) {
				continue
			}
			// Ten digits alone can be an order number: a country code, or a
			// word that says telephone, is what makes it a person's.
			add("mobile number", Mobile, v, m[2] >= 0 || phoneWord)
		}
		if birthCueRE.MatchString(s) {
			add(hitBirth, Birth, "", false)
		}
		if addressWordRE.MatchString(s) {
			for _, m := range pinRE.FindAllStringIndex(s, -1) {
				if alone(s, m[0], m[1]) && !joined(s, m[0], -1) && !joined(s, m[1]-1, +1) {
					add(hitAddress, "", "", false)
					break
				}
			}
		}
	}
	for _, re := range nameREs {
		if re.MatchString(s) {
			add(hitName, "", "", false)
			break
		}
	}
	return out
}

func isAlnum(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// ClassifyText scores a column's, or a JSON path's, sampled values as free
// text: one finding with a risk, or none.
//
//   - high: one text in ten, or more, holds an identifier;
//   - medium: any holds one, or one in ten has a cue;
//   - low: a cue in fewer.
func ClassifyText(typcat string, sample []string) (Signal, bool) {
	if typcat != "S" {
		return Signal{}, false
	}
	texts, with, ident := 0, 0, 0
	kinds := map[string]int{}
	for _, v := range sample {
		if !isText(v) {
			continue
		}
		texts++
		hs := mentions(v)
		if len(hs) == 0 {
			continue
		}
		with++
		once := map[string]bool{}
		id := false
		for _, h := range hs {
			id = id || h.ident
			if !once[h.kind] {
				once[h.kind] = true
				kinds[h.kind]++
			}
		}
		if id {
			ident++
		}
	}
	if with == 0 {
		return Signal{}, false
	}
	s := Signal{Category: FreeText, Rule: "value", Matched: with, Sampled: len(sample)}
	switch {
	case ident*10 >= texts:
		s.Confidence = High
	case ident > 0 || with*10 >= texts:
		s.Confidence = Medium
	default:
		s.Confidence = Low
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		if kinds[names[i]] != kinds[names[j]] {
			return kinds[names[i]] > kinds[names[j]]
		}
		return names[i] < names[j]
	})
	for i, k := range names {
		names[i] = fmt.Sprintf("%s (%d)", k, kinds[k])
	}
	s.Why = fmt.Sprintf("free text: %d of %d sampled texts mention %s", with, texts, strings.Join(names, ", "))
	return s, true
}

// MaskText is a text as a reviewer sees it: what it mentions, each masked as
// its own kind is, and never the words around it, which can name anyone.
func MaskText(v string) string {
	hs := mentions(v)
	if len(hs) == 0 {
		return fmt.Sprintf("text of %d characters, nothing recognised", utf8.RuneCountInString(v))
	}
	parts := make([]string, 0, len(hs))
	for _, h := range hs {
		if h.value == "" {
			parts = append(parts, h.kind)
			continue
		}
		parts = append(parts, h.kind+" "+Mask(h.cat, h.value))
	}
	return fmt.Sprintf("text of %d characters: %s", utf8.RuneCountInString(v), strings.Join(parts, ", "))
}

// --- finding a person in it --------------------------------------------------

// TextPattern is a regular expression, read alike by PostgreSQL (~*) and Go,
// that finds a value standing in a text however its digits are grouped; "" for
// a value too short, or of a kind, that would match by accident.
func TextPattern(m SubjectMatch) string {
	const digit, alnum = "[^0-9]", "[^[:alnum:]]"
	switch m.Category {
	case Aadhaar, Card, Mobile:
		if len(m.Value) < 10 || onlyDigits(m.Value) != m.Value {
			return ""
		}
		body := strings.Join(strings.Split(m.Value, ""), "[ -]?")
		if m.Category == Mobile {
			body = `(\+?91[ -]?|0)?` + body
		}
		return "(^|" + digit + ")" + body + "($|" + digit + ")"
	case Email, UPI:
		if len(m.Value) < 5 {
			return ""
		}
		// Not the end of a longer address, nor the start of one: a full stop
		// after it ends a sentence unless a letter follows.
		return "(^|[^[:alnum:]._%+-])" + escapeRE(m.Value) + `($|[^[:alnum:].-]|[.-]($|` + alnum + "))"
	case PAN, GSTIN, Passport, VoterID, Vehicle:
		if len(m.Value) < 8 {
			return ""
		}
		return "(^|" + alnum + ")" + strings.Join(strings.Split(escapeRE(m.Value), ""), "[ -]?") + "($|" + alnum + ")"
	}
	// A date of birth, an IP address, an IFSC: each is many people's.
	return ""
}

// TextPatterns is one expression finding any of the values; "" when none of
// them can be looked for in text.
func TextPatterns(ms []SubjectMatch) string {
	var ps []string
	seen := map[string]bool{}
	for _, m := range ms {
		if p := TextPattern(m); p != "" && !seen[p] {
			seen[p] = true
			ps = append(ps, p)
		}
	}
	return strings.Join(ps, "|")
}

// TextWhere is the SQL condition that a column's text, or the text at a JSON
// path in it, matches a pattern, with its arguments ($1 on).
func TextWhere(col, path, pattern string) (string, []any) {
	if path == "" {
		return col + "::text ~* $1", []any{pattern}
	}
	return "EXISTS (SELECT 1 FROM jsonb_path_query(" + col + "::jsonb, $2::jsonpath) AS v " +
		"WHERE jsonb_typeof(v) = 'string' AND (v #>> '{}') ~* $1)", []any{pattern, path}
}

// escapeRE quotes every ASCII character that is neither a letter nor a digit;
// both dialects read an escaped one as itself.
func escapeRE(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r < utf8.RuneSelf && !isAlnum(byte(r)) && r != '_' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
