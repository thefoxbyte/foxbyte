//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func TestTheSDFStatusCyclesAndWarnings(t *testing.T) {
	sdfAt(t)
	s := erasureStore(t)
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	now := time.Date(2029, 5, 10, 9, 0, 0, 0, time.UTC)
	sdfClockAt(t, now)

	if _, err := SetSDF(s, SDFSet{DPO: "x"}, "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no date: %v", err)
	}
	if _, err := SetSDF(s, SDFSet{Notified: "2029-07-01"}, "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a date in the future: %v", err)
	}
	if _, err := SetSDF(s, SDFSet{Notified: "1 June 2027"}, "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not a date: %v", err)
	}
	// Notified 1 June 2027: cycle 1 ended 1 June 2028 with no pack; cycle 2
	// ends 1 June 2029, 22 days away.
	v, err := SetSDF(s, SDFSet{Notified: "2027-06-01", Reference: "G.S.R. 1(E)", DPO: "Asha, dpo@acme.in", Auditor: "Audit LLP"}, "admin@acme")
	if err != nil || !v.On || v.Current == nil || v.Current.N != 2 || v.Current.State != "due" || v.Current.DaysLeft != 22 {
		t.Fatalf("set: %v %+v", err, v.Current)
	}
	if len(v.Unclosed) != 1 || v.Unclosed[0].N != 1 || len(v.Warnings) != 2 {
		t.Fatalf("unclosed: %+v %v", v.Unclosed, v.Warnings)
	}
	// Only what was given changes.
	if v, _ = SetSDF(s, SDFSet{Auditor: "Other LLP"}, "admin@acme"); v.DPO != "Asha, dpo@acme.in" || v.Auditor != "Other LLP" || v.Notified != "2027-06-01" {
		t.Fatalf("partial: %+v", v.SDFStatus)
	}

	// The period of each cycle; the current one ends now.
	if c, since, until, err := SDFPeriod("1", time.Time{}, time.Time{}); err != nil || c != 1 || since.Format("2006-01-02") != "2027-06-01" || until.Format("2006-01-02") != "2028-06-01" {
		t.Fatalf("cycle 1: %v %d %s %s", err, c, since, until)
	}
	if c, _, until, err := SDFPeriod("current", time.Time{}, time.Time{}); err != nil || c != 2 || !until.Equal(now) {
		t.Fatalf("current: %v %d %s", err, c, until)
	}
	if _, _, _, err := SDFPeriod("3", time.Time{}, time.Time{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a cycle not yet begun: %v", err)
	}

	// The warnings by the breach webhook: none without an address; then 30
	// days before cycle 2 ends, and cycle 1's end; each once.
	if n, err := SDFSweep(s); n != 0 || err != nil {
		t.Fatalf("no address: %d %v", n, err)
	}
	dir := t.TempDir()
	oldPath := breachNotifyPathFn
	breachNotifyPathFn = func() string { return filepath.Join(dir, "breach-notify.json") }
	t.Cleanup(func() { breachNotifyPathFn = oldPath })
	if _, err := SetBreachNotify("https://hooks.example/fox"); err != nil {
		t.Fatal(err)
	}
	var sent []SDFWarning
	oldPost := postBreach
	postBreach = func(n BreachNotify, body []byte) error {
		var w SDFWarning
		_ = json.Unmarshal(body, &w)
		sent = append(sent, w)
		return nil
	}
	t.Cleanup(func() { postBreach = oldPost })
	if n, err := SDFSweep(s); n != 2 || err != nil || sent[0].Kind != "sdf-30d" || sent[0].Cycle != 2 || sent[1].Kind != "sdf-due" || sent[1].Cycle != 1 {
		t.Fatalf("sweep: %d %v %+v", n, err, sent)
	}
	if n, _ := SDFSweep(s); n != 0 {
		t.Fatalf("again: %d", n)
	}

	// A pack made for cycle 1 and given closes it.
	c1 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	if err := s.RecordSDFPack(auth.SDFPack{Hash: "abc123abc123abc123", Cycle: 1, Since: c1, Until: c1.AddDate(1, 0, 0), MadeBy: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := GiveSDFPack(s, "abc123abc123abc123", "", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("given to nobody: %v", err)
	}
	if _, err := GiveSDFPack(s, "nope", "Audit LLP", "a"); !errors.Is(err, auth.ErrNoSDFPack) {
		t.Fatalf("no such pack: %v", err)
	}
	if p, err := GiveSDFPack(s, "ABC123abc123abc123", "Audit LLP", "a"); err != nil || p.GivenTo != "Audit LLP" {
		t.Fatalf("given: %v %+v", err, p)
	}
	if _, err := GiveSDFPack(s, "abc123abc123abc123", "Audit LLP", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("given twice: %v", err)
	}
	if v, _ = SDFStatusView(s); len(v.Unclosed) != 0 || len(v.Warnings) != 1 {
		t.Fatalf("after giving: %+v %v", v.Unclosed, v.Warnings)
	}
	// Another notification date starts cycles of its own: the pack given for
	// the old cycle 1 does not close the new one, and its warnings go again.
	if v, err = SetSDF(s, SDFSet{Notified: "2027-07-01"}, "a"); err != nil || len(v.Unclosed) != 1 || v.Unclosed[0].Given != nil {
		t.Fatalf("a new date: %v %+v", err, v.Unclosed)
	}
	sent = nil
	// (its cycle 2 ends 1 July 2029, 52 days away: not yet due)
	if n, _ := SDFSweep(s); n != 1 || sent[0].Kind != "sdf-due" || sent[0].Start != "2027-07-01" {
		t.Fatalf("warned again for the new date's cycle 1: %d %+v", n, sent)
	}
	if _, err := SetSDF(s, SDFSet{Notified: "2027-06-01"}, "a"); err != nil {
		t.Fatal(err)
	}

	// Off, with why; what was recorded stays.
	if err := SDFOff(s, "", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("off without why: %v", err)
	}
	if err := SDFOff(s, "the notification was withdrawn", "a"); err != nil {
		t.Fatal(err)
	}
	if v, _ = SDFStatusView(s); v.On || v.Notified != "2027-06-01" || v.Current != nil || len(v.Packs) != 1 {
		t.Fatalf("off: %+v", v)
	}
	evs, _ := s.SecurityEventsOfKind(auth.EvSDFStatus)
	if len(evs) != 5 || !strings.Contains(evs[4].Detail, "withdrawn") {
		t.Fatalf("the security log: %+v", evs)
	}
}

func TestTheTransfersMapAndIndiaOnly(t *testing.T) {
	sdfAt(t)
	s := erasureStore(t)
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
	t.Cleanup(func() { edition.SetEntitlement(nil) })

	if _, err := SetPlaceCountry(s, "somewhere", "IN", "r", "a"); !errors.Is(err, ErrNoPlace) {
		t.Fatalf("not a place: %v", err)
	}
	if _, err := SetPlaceCountry(s, PlaceInstall, "IN", "", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no reason: %v", err)
	}
	if _, err := SetPlaceCountry(s, PlaceInstall, "India", "r", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not a code: %v", err)
	}
	if _, err := SetPlaceCountry(s, PlaceInstall, "in", "our Mumbai data centre", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := SetPlaceCountry(s, PlaceRealtime, "IE", "the subscribers' contract", "a"); err != nil {
		t.Fatal(err)
	}
	set := LoadTransferSettings()
	if set.Countries[PlaceInstall].Country != "IN" || set.Countries[PlaceRealtime].Reason != "the subscribers' contract" {
		t.Fatalf("recorded: %+v", set.Countries)
	}
	// An India-only table is refused for realtime recorded abroad, or with no
	// country, and allowed once realtime is recorded in India.
	set.IndiaOnly["public.kyc"] = TransferMark{Reason: "Rule 13(4)", By: "a", At: time.Now()}
	if err := saveTransfers(set); err != nil {
		t.Fatal(err)
	}
	if err := IndiaOnlyRealtimeRefusal("public", "orders"); err != nil {
		t.Fatalf("a table not marked: %v", err)
	}
	if err := IndiaOnlyRealtimeRefusal("public", "kyc"); err == nil || !strings.Contains(err.Error(), "recorded in IE") {
		t.Fatalf("abroad: %v", err)
	}
	if _, err := SetPlaceCountry(s, PlaceRealtime, "", "contract ended", "a"); err != nil {
		t.Fatal(err)
	}
	if err := IndiaOnlyRealtimeRefusal("public", "kyc"); err == nil || !strings.Contains(err.Error(), "no country recorded") {
		t.Fatalf("no country: %v", err)
	}
	if _, err := SetPlaceCountry(s, PlaceRealtime, "IN", "subscribers in Pune", "a"); err != nil {
		t.Fatal(err)
	}
	if err := IndiaOnlyRealtimeRefusal("public", "kyc"); err != nil {
		t.Fatalf("in India: %v", err)
	}

	// s.16(1): the list is the admin's, with the notification's reference.
	if _, err := SetRestrictedCountries(s, []string{"XY"}, "G.S.R. 2(E)", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not a code: %v", err)
	}
	if _, err := SetRestrictedCountries(s, []string{"IN"}, "G.S.R. 2(E)", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("India restricted: %v", err)
	}
	if _, err := SetRestrictedCountries(s, []string{"KP"}, "", "a"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no reference: %v", err)
	}
	if set, err := SetRestrictedCountries(s, []string{"kp", "IR", "KP"}, "G.S.R. 2(E)", "a"); err != nil || strings.Join(set.Restricted, ",") != "IR,KP" {
		t.Fatalf("restricted: %v %+v", err, set.Restricted)
	}
	if set, err := SetRestrictedCountries(s, nil, "G.S.R. 3(E): withdrawn", "a"); err != nil || len(set.Restricted) != 0 || set.RestrictedRef != "" {
		t.Fatalf("cleared: %v %+v", err, set)
	}
	for _, k := range []string{auth.EvTransferCountry, auth.EvTransferRestricted} {
		if evs, _ := s.SecurityEventsOfKind(k); len(evs) == 0 {
			t.Errorf("no %s in the security log", k)
		}
	}
}
