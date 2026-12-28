// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// stubPrivacyBranches gives everyBranchOf a list of branches and a wake that
// records, so no stack is needed.
func stubPrivacyBranches(t *testing.T, infos []BranchInfo, wakeErr map[string]error) *[]string {
	t.Helper()
	oldL, oldW := privacyBranchList, privacyWake
	var woken []string
	privacyBranchList = func() ([]BranchInfo, error) { return infos, nil }
	privacyWake = func(n string) error { woken = append(woken, n); return wakeErr[n] }
	t.Cleanup(func() { privacyBranchList, privacyWake = oldL, oldW })
	return &woken
}

func byName(bs []PrivacyBranch) map[string]PrivacyBranch {
	m := map[string]PrivacyBranch{}
	for _, b := range bs {
		m[b.Branch] = b
	}
	return m
}

// F34: a restriction reaches an agent's branch, and a masked one by the keys
// of the rows main's restriction took.
func TestARestrictionReachesAgentAndMaskedBranches(t *testing.T) {
	woken := stubPrivacyBranches(t, []BranchInfo{
		{Name: "main", Primary: true}, {Name: "feat"}, {Name: "agent-7f", Agent: true},
		{Name: "safe", Masked: MaskedOpen}, {Name: "agent-m", Agent: true, Masked: MaskedOpen},
		{Name: "half", Masked: MaskedMaking}, {Name: "broken", Masked: MaskedFailed}, {Name: "standby"},
	}, nil)
	mainKeys := ErasureSeed{"public.people": {`["1"]`}, "public.orders": {`["10"]`, `["11"]`}}
	var byValue []string
	keyed := map[string]ErasureSeed{}
	eng := &PrivacyEngine{RestrictKeys: func(b, uid string, keys ErasureSeed) (PrivacyBranch, error) {
		keyed[b] = keys
		return PrivacyBranch{Rows: 3, Tables: []string{"public.orders", "public.people"}}, nil
	}}
	onValue := func(b string) (PrivacyBranch, error) {
		byValue = append(byValue, b)
		pb := PrivacyBranch{Rows: 3, Tables: []string{"public.people"}}
		if b == "main" {
			pb.Keys = mainKeys
		}
		return pb, nil
	}
	bs := restrictEveryBranch(eng, "u1", onValue, onValue)
	if bs[0].Branch != "main" {
		t.Fatalf("main is not first: %+v", bs)
	}
	if want := []string{"main", "feat", "agent-7f"}; !reflect.DeepEqual(byValue, want) {
		t.Errorf("searched by value: %v, want %v (an agent's branch included, no masked one)", byValue, want)
	}
	for _, b := range []string{"safe", "agent-m"} {
		if !reflect.DeepEqual(keyed[b], mainKeys) {
			t.Errorf("%s was restricted by %v, want main's keys %v", b, keyed[b], mainKeys)
		}
	}
	m := byName(bs)
	if !m["safe"].Masked || m["safe"].Rows != 3 || m["safe"].Note != "" {
		t.Errorf("the masked branch's result: %+v", m["safe"])
	}
	if !strings.Contains(m["half"].Note, "being made") || !strings.Contains(m["broken"].Note, "branch delete broken") {
		t.Errorf("masked branches not open are not listed with why: %+v / %+v", m["half"], m["broken"])
	}
	if _, ok := m["standby"]; ok {
		t.Error("the HA standby was touched; it follows main by replication")
	}
	if strings.Contains(strings.Join(*woken, ","), "half") || strings.Contains(strings.Join(*woken, ","), "standby") {
		t.Errorf("woke %v", *woken)
	}
}

// Nothing restricted on main: a masked branch has no keys to go by, and is
// not touched.
func TestAMaskedBranchIsNotTouchedWhenMainHadNothing(t *testing.T) {
	stubPrivacyBranches(t, []BranchInfo{{Name: "main"}, {Name: "safe", Masked: MaskedOpen}}, nil)
	called := false
	eng := &PrivacyEngine{RestrictKeys: func(string, string, ErasureSeed) (PrivacyBranch, error) { called = true; return PrivacyBranch{}, nil }}
	none := func(string) (PrivacyBranch, error) { return PrivacyBranch{}, nil }
	bs := restrictEveryBranch(eng, "u1", none, none)
	if called {
		t.Error("RestrictKeys was called with nothing from main")
	}
	if m := byName(bs); !m["safe"].Masked || m["safe"].Note != "" || m["safe"].Rows != 0 {
		t.Errorf("safe: %+v", m["safe"])
	}
}

// A build without RestrictKeys says why a masked branch was not reached, and
// a branch that cannot be started says why too.
func TestUnreachedBranchesSayWhy(t *testing.T) {
	stubPrivacyBranches(t, []BranchInfo{{Name: "main"}, {Name: "safe", Masked: MaskedOpen}, {Name: "gone", Agent: true}},
		map[string]error{"gone": errors.New("no such container")})
	main := func(string) (PrivacyBranch, error) {
		return PrivacyBranch{Keys: ErasureSeed{"public.p": {`["1"]`}}}, nil
	}
	bs := restrictEveryBranch(&PrivacyEngine{}, "u1", main, main)
	m := byName(bs)
	if !strings.Contains(m["safe"].Note, "cannot restrict one by main's keys") {
		t.Errorf("safe: %+v", m["safe"])
	}
	if !strings.Contains(m["gone"].Note, "no such container") {
		t.Errorf("gone: %+v", m["gone"])
	}
}

// The keys main's rows were restricted by are never written into the
// request's record of branches.
func TestTheKeysAreNotStored(t *testing.T) {
	b, err := jsonMarshalForTest(PrivacyBranch{Branch: "main", Keys: ErasureSeed{"public.p": {`["1"]`}}})
	if err != nil || strings.Contains(b, "public.p") {
		t.Errorf("stored: %s (%v)", b, err)
	}
}

func jsonMarshalForTest(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}
