// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTextOutcomeWaitsForAPerson(t *testing.T) {
	v := doneRequest()
	if _, ok := reckonOutcomes(v, cleanFacts()).Outcome(OutcomeText); ok {
		t.Fatal("an outcome for text where none was searched")
	}
	v.Result.TextSearched = 1
	if x, _ := reckonOutcomes(v, cleanFacts()).Outcome(OutcomeText); x.State != StateMet {
		t.Fatalf("nothing mentions them: %+v", x)
	}
	v.Result.Mentions = []ErasureMention{{Schema: "public", Table: "tickets", Column: "body", Rows: 2, Keys: []json.RawMessage{json.RawMessage(`["7"]`)}}}
	o := reckonOutcomes(v, cleanFacts())
	x, _ := o.Outcome(OutcomeText)
	if x.State != StateNever || o.ClearsOn != nil || !strings.Contains(x.Why, "2 row(s) of public.tickets.body") || strings.Contains(x.Why, `["7"]`) {
		t.Fatalf("undecided: %+v, clears on %v", x, o.ClearsOn)
	}
	v.Result.Decided = &ErasureDecided{At: t0.Add(2 * time.Hour), By: "dpo@x", Note: "edited both"}
	o = reckonOutcomes(v, cleanFacts())
	if x, _ = o.Outcome(OutcomeText); x.State != StateMet || o.ClearsOn == nil {
		t.Fatalf("decided: %+v, clears on %v", x, o.ClearsOn)
	}
	// A branch applied after the decision has text nobody has decided.
	v.Branches = []ErasureBranch{{Branch: "dev", State: BranchApplied, Result: &ErasureResult{Applied: t0.Add(3 * time.Hour), TextSearched: 1,
		Mentions: v.Result.Mentions}}}
	if x, _ = reckonOutcomes(v, cleanFacts()).Outcome(OutcomeText); x.State != StateNever || strings.Contains(x.Why, "main:") {
		t.Fatalf("a later branch: %+v", x)
	}
}

func TestDecideMentions(t *testing.T) {
	f := &fakeErasure{fp: "fp", plan: ErasurePlan{Rows: 1, Tables: []ErasureTable{}}}
	f.install(t)
	s := erasureStore(t)
	vals := []ErasureValue{{Category: "email", Value: "asha@example.com"}}
	v, err := NewErasure(s, "main", vals, nil, "", "dpo@x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecideMentions(s, v.ID, "edited", "dpo@x"); !errors.Is(err, ErrErasureState) {
		t.Fatalf("before it is applied: %v", err)
	}
	if v, err = ApplyErasure(s, v.ID, vals, "dpo@x"); err != nil {
		t.Fatal(err)
	}
	if _, err := DecideMentions(s, v.ID, "edited", "dpo@x"); !errors.Is(err, ErrErasureState) {
		t.Fatalf("with no text to decide: %v", err)
	}
	v.Result.Mentions = []ErasureMention{{Schema: "public", Table: "tickets", Column: "body", Rows: 1}}
	raw, _ := json.Marshal(v.Result)
	if _, err := s.SaveErasureResult(v.ID, string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecideMentions(s, v.ID, "  ", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("with nothing said: %v", err)
	}
	if v, err = DecideMentions(s, v.ID, " edited it ", "dpo@x"); err != nil {
		t.Fatal(err)
	}
	if d := v.Result.Decided; d == nil || d.Note != "edited it" || d.By != "dpo@x" {
		t.Fatalf("%+v", d)
	}
}
