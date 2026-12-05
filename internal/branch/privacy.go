// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Which privacy law an install follows (point 16): the DPDP Act, the GDPR
// (the EU's, or the UK's), or both. Decided 30 Nov 2026: per install, one or
// more; each inventory entry carries the fields of every law chosen, and the
// reports and exports are worded for each. An install that never chose
// follows the DPDP Act, as it did before point 16.
//
// The GDPR's words below are FoxByte's reading of Regulation (EU) 2016/679
// and the UK GDPR (as retained by the European Union (Withdrawal) Act 2018
// and amended). They are not legal advice; docs/gdpr-record.md gives each
// one's article. FoxByte helps with the GDPR; it does not make anyone
// compliant.

// The laws an install may follow.
const (
	LawDPDP   = "dpdp"
	LawGDPR   = "gdpr"    // the EU's
	LawUKGDPR = "uk-gdpr" // the UK's
)

// PrivacyController is who the Article 30 record names (Art. 30(1)(a)).
type PrivacyController struct {
	Name           string `json:"name"`
	Contact        string `json:"contact"`
	DPO            string `json:"dpo"`            // the data protection officer's contact (Art. 37)
	Representative string `json:"representative"` // in the EU or UK, for a controller outside it (Art. 27)
	// Measures are the technical and organisational security measures in
	// general (Art. 30(1)(g)), in the controller's words.
	Measures string `json:"measures"`
}

// PrivacySettings are the install's.
type PrivacySettings struct {
	Laws       []string          `json:"laws"`
	Controller PrivacyController `json:"controller"`
	SetBy      string            `json:"setBy,omitempty"`
	SetAt      *time.Time        `json:"setAt,omitempty"`
}

var privacySettingsPath = func() string { return filepath.Join(brand.StateDir(), "privacy.json") }

// LoadPrivacy is the install's settings; the DPDP Act alone until chosen.
func LoadPrivacy() PrivacySettings {
	var p PrivacySettings
	if b, err := os.ReadFile(privacySettingsPath()); err == nil {
		_ = json.Unmarshal(b, &p)
	}
	if len(p.Laws) == 0 {
		p.Laws = []string{LawDPDP}
	}
	return p
}

// Follows says whether the install follows a law.
func (p PrivacySettings) Follows(law string) bool {
	for _, l := range p.Laws {
		if l == law {
			return true
		}
	}
	return false
}

// GDPR says whether it follows the GDPR, the EU's or the UK's.
func (p PrivacySettings) GDPR() bool { return p.Follows(LawGDPR) || p.Follows(LawUKGDPR) }

// GDPRName is how the record names the law: "the GDPR", "the UK GDPR", or both.
func (p PrivacySettings) GDPRName() string {
	switch {
	case p.Follows(LawGDPR) && p.Follows(LawUKGDPR):
		return "the GDPR and the UK GDPR"
	case p.Follows(LawUKGDPR):
		return "the UK GDPR"
	}
	return "the GDPR"
}

// ErrPrivacyLaws is a choice that is none of the laws.
var ErrPrivacyLaws = errors.New("the laws are one or more of dpdp, gdpr (the EU's) and uk-gdpr")

// SetPrivacyLaws chooses the laws. Choosing needs the licence of each law
// chosen: the gdpr feature for the GDPR, the dpdp feature for the DPDP Act.
func SetPrivacyLaws(laws []string, actor string) (PrivacySettings, error) {
	seen := map[string]bool{}
	var out []string
	for _, l := range laws {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || seen[l] {
			continue
		}
		if l != LawDPDP && l != LawGDPR && l != LawUKGDPR {
			return PrivacySettings{}, fmt.Errorf("%w: %w, not %q", ErrInvalidRequest, ErrPrivacyLaws, l)
		}
		seen[l] = true
		out = append(out, l)
	}
	if len(out) == 0 {
		return PrivacySettings{}, fmt.Errorf("%w: %w", ErrInvalidRequest, ErrPrivacyLaws)
	}
	p := LoadPrivacy()
	p.Laws = out
	if err := RequirePrivacyFeatures(p); err != nil {
		return p, err
	}
	now := time.Now().UTC()
	p.SetBy, p.SetAt = actor, &now
	return p, savePrivacy(p)
}

// SetPrivacyController sets who the record and the breach notices name.
//
// Either law's feature sets it: the DPDP Act asks for the same name and
// contact (Rule 7(1)(e)'s person who answers, in each breach notice), so a
// DPDP-only install names them too (5 Dec 2026, with the notice drafts).
func SetPrivacyController(c PrivacyController, actor string) (PrivacySettings, error) {
	if !edition.Has(edition.DPDP) {
		if err := requireFeature(edition.GDPR); err != nil {
			return PrivacySettings{}, err
		}
	}
	trim := func(s string, max int, what string) (string, error) {
		s = strings.TrimSpace(s)
		if n := len([]rune(s)); n > max {
			return s, fmt.Errorf("%w: the %s is at most %d characters, not %d", ErrInvalidRequest, what, max, n)
		}
		return s, nil
	}
	var err error
	for _, f := range []struct {
		v    *string
		max  int
		what string
	}{{&c.Name, 200, "controller's name"}, {&c.Contact, 500, "contact"}, {&c.DPO, 500, "DPO's contact"},
		{&c.Representative, 500, "representative"}, {&c.Measures, 4000, "measures"}} {
		if *f.v, err = trim(*f.v, f.max, f.what); err != nil {
			return PrivacySettings{}, err
		}
	}
	if c.Name == "" {
		return PrivacySettings{}, fmt.Errorf("%w: the record names the controller: give its name", ErrInvalidRequest)
	}
	p := LoadPrivacy()
	p.Controller = c
	now := time.Now().UTC()
	p.SetBy, p.SetAt = actor, &now
	return p, savePrivacy(p)
}

func savePrivacy(p PrivacySettings) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(privacySettingsPath()), 0o700); err != nil {
		return err
	}
	return writeSecretFile(privacySettingsPath(), b)
}

// RequirePrivacyFeatures is the licence the chosen laws need to record
// anything: the dpdp feature for the DPDP Act, the gdpr feature for the GDPR.
func RequirePrivacyFeatures(p PrivacySettings) error {
	if p.Follows(LawDPDP) {
		if err := requireFeature(edition.DPDP); err != nil {
			return err
		}
	}
	if p.GDPR() {
		if err := requireFeature(edition.GDPR); err != nil {
			return err
		}
	}
	return nil
}

// ---- the GDPR's words -------------------------------------------------------------------

// GDPRVocabulary is every GDPR word an entry may use.
type GDPRVocabulary struct {
	Bases      []DPDPChoice `json:"bases"`
	Conditions []DPDPChoice `json:"conditions"`
	Special    []DPDPChoice `json:"special"`
	Safeguards []DPDPChoice `json:"safeguards"`
}

// GDPRWords: Article 6(1)'s bases, Article 9(2)'s conditions for special
// categories, Article 9(1)'s categories (and Article 10's), and the ways a
// transfer outside the EEA or the UK may be made (Chapter V).
var GDPRWords = GDPRVocabulary{
	Bases: []DPDPChoice{
		{"6a", "Consent (Art. 6(1)(a))"},
		{"6b", "A contract with the person, or steps before one (Art. 6(1)(b))"},
		{"6c", "A legal obligation (Art. 6(1)(c))"},
		{"6d", "Vital interests (Art. 6(1)(d))"},
		{"6e", "A task in the public interest or official authority (Art. 6(1)(e))"},
		{"6f", "Legitimate interests (Art. 6(1)(f))"},
	},
	Conditions: []DPDPChoice{
		{"9a", "Explicit consent (Art. 9(2)(a))"},
		{"9b", "Employment, social security and social protection law (Art. 9(2)(b))"},
		{"9c", "Vital interests, the person unable to consent (Art. 9(2)(c))"},
		{"9d", "A not-for-profit body's members (Art. 9(2)(d))"},
		{"9e", "Made manifestly public by the person (Art. 9(2)(e))"},
		{"9f", "Legal claims, or courts acting judicially (Art. 9(2)(f))"},
		{"9g", "Substantial public interest, on the basis of law (Art. 9(2)(g))"},
		{"9h", "Health or social care, occupational medicine (Art. 9(2)(h))"},
		{"9i", "Public health (Art. 9(2)(i))"},
		{"9j", "Archiving, research or statistics (Art. 9(2)(j))"},
	},
	Special: []DPDPChoice{
		{"racial", "Racial or ethnic origin"},
		{"political", "Political opinions"},
		{"religious", "Religious or philosophical beliefs"},
		{"union", "Trade union membership"},
		{"genetic", "Genetic data"},
		{"biometric", "Biometric data to identify a person"},
		{"health", "Health"},
		{"sexual", "Sex life or sexual orientation"},
		{"criminal", "Criminal convictions and offences (Art. 10)"},
	},
	Safeguards: []DPDPChoice{
		{"adequacy", "An adequacy decision, or UK adequacy regulations (Art. 45)"},
		{"scc", "Standard contractual clauses, or the UK IDTA or Addendum (Art. 46(2)(c))"},
		{"bcr", "Binding corporate rules (Art. 47)"},
		{"other-46", "Another Article 46 safeguard"},
		{"derogation", "A derogation for a specific situation (Art. 49)"},
	},
}

// GDPRTransfer is personal data sent outside the EEA (or the UK): where, and
// on what safeguard (Art. 30(1)(e)).
type GDPRTransfer struct {
	Country   string `json:"country"`
	Safeguard string `json:"safeguard"`
}

// checkGDPR checks an entry's GDPR fields for an install that follows it,
// and that they are empty for one that does not.
func checkGDPR(e DPDPEntry, p PrivacySettings) (DPDPEntry, error) {
	bad := func(f string, a ...any) (DPDPEntry, error) {
		return e, fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(f, a...))
	}
	e.GDPRBasis = strings.TrimSpace(e.GDPRBasis)
	e.GDPRCondition = strings.TrimSpace(e.GDPRCondition)
	if !p.GDPR() {
		if e.GDPRBasis != "" || e.GDPRCondition != "" || len(e.GDPRSpecial) > 0 || len(e.Recipients) > 0 || len(e.Transfers) > 0 {
			return bad("this install does not follow the GDPR (fox privacy laws): its fields are not kept")
		}
		return e, nil
	}
	if _, ok := dpdpFind(GDPRWords.Bases, e.GDPRBasis); !ok {
		return bad("the GDPR basis is one of %s (Art. 6(1)), not %q", dpdpValues(GDPRWords.Bases), e.GDPRBasis)
	}
	seen := map[int]bool{}
	for _, s := range e.GDPRSpecial {
		i, ok := dpdpFind(GDPRWords.Special, strings.TrimSpace(s))
		if !ok {
			return bad("a special category is one of %s, not %q", dpdpValues(GDPRWords.Special), s)
		}
		seen[i] = true
	}
	e.GDPRSpecial = []string{}
	for i, c := range GDPRWords.Special {
		if seen[i] {
			e.GDPRSpecial = append(e.GDPRSpecial, c.Value)
		}
	}
	onlyCriminal := len(e.GDPRSpecial) == 1 && e.GDPRSpecial[0] == "criminal"
	switch {
	case len(e.GDPRSpecial) > 0 && !onlyCriminal && e.GDPRCondition == "":
		return bad("special categories need an Article 9(2) condition: one of %s", dpdpValues(GDPRWords.Conditions))
	case e.GDPRCondition != "":
		if _, ok := dpdpFind(GDPRWords.Conditions, e.GDPRCondition); !ok {
			return bad("the Article 9(2) condition is one of %s, not %q", dpdpValues(GDPRWords.Conditions), e.GDPRCondition)
		}
		if len(e.GDPRSpecial) == 0 {
			return bad("an Article 9(2) condition is for special categories: say which (--special)")
		}
	}
	var rs []string
	for _, r := range e.Recipients {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if n := len([]rune(r)); n > 200 {
			return bad("a recipient is at most 200 characters, not %d", n)
		}
		rs = append(rs, r)
	}
	if len(rs) > 30 {
		return bad("at most 30 recipients, not %d", len(rs))
	}
	e.Recipients = rs
	var ts []GDPRTransfer
	for _, t := range e.Transfers {
		t.Country, t.Safeguard = strings.TrimSpace(t.Country), strings.TrimSpace(t.Safeguard)
		if t.Country == "" && t.Safeguard == "" {
			continue
		}
		if n := len([]rune(t.Country)); n < 2 || n > 60 {
			return bad("a transfer names the country it goes to (2 to 60 characters), not %q", t.Country)
		}
		if _, ok := dpdpFind(GDPRWords.Safeguards, t.Safeguard); !ok {
			return bad("a transfer to %s is on one of %s, not %q", t.Country, dpdpValues(GDPRWords.Safeguards), t.Safeguard)
		}
		ts = append(ts, t)
	}
	if len(ts) > 30 {
		return bad("at most 30 transfers, not %d", len(ts))
	}
	e.Transfers = ts
	return e, nil
}

// ParseTransfer reads COUNTRY:safeguard.
func ParseTransfer(s string) GDPRTransfer {
	c, g, _ := strings.Cut(s, ":")
	return GDPRTransfer{Country: strings.TrimSpace(c), Safeguard: strings.TrimSpace(g)}
}

// addGDPR puts the laws in an inventory, and, for an install that follows
// the GDPR, its words and a notice on each entry with no Article 6 basis.
func addGDPR(inv *DPDPInventory, p PrivacySettings) {
	inv.Laws = p.Laws
	if !p.GDPR() {
		return
	}
	w := GDPRWords
	inv.GDPR = &w
	for i := range inv.Tables {
		t := &inv.Tables[i]
		if t.Entry != nil && t.Entry.GDPRBasis == "" {
			t.Notices = append(t.Notices, "The entry gives no GDPR basis (Article 6(1)): "+p.GDPRName()+" asks one of every processing.")
		}
	}
}
