// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// consentCmd is a consent's withdrawal and its proof (review follow-up A3):
//
//	fox privacy consent withdraw --value email:asha@example.in [--consent c-5521]… [--identifier email:asha@example.in]
//	                             [--law dpdp|gdpr|uk-gdpr] [--ref "…"] [--received <time>] [--note "…"]
//	                             [--verified signed-in|code|document|other [--verified-by "…"] [--verify-note "…"]]
//	fox privacy consent withdraw --request <id> --value … [--consent …]   (a withdrawal filed before, now verified)
//	fox privacy consent show --value email:asha@example.in [--json]
func consentCmd(args []string) {
	ps := positionals(args, "--value", "--consent", "--identifier", "--law", "--ref", "--received", "--note", "--verified",
		"--verified-by", "--verify-note", "--request")
	sub := ""
	if len(ps) > 0 {
		sub = ps[0]
	}
	var values []branch.ErasureValue
	for _, v := range optValues(args, "--value") {
		values = append(values, branch.ParseErasureValue(v))
	}
	st := openStore()
	defer st.Close()
	audit := func(kind, detail string) { st.Audit(kind, cliActor(), "", "", detail) }
	switch sub {
	case "withdraw":
		var out branch.ConsentOutcome
		var err error
		if id := rightsFlag(args); id > 0 {
			out, err = branch.ActOnWithdrawal(st, id, values, optValues(args, "--consent"), cliActor())
			must(err)
		} else {
			w := branch.ConsentWithdrawal{ConsentIDs: optValues(args, "--consent"), Values: values}
			w.Law, w.Ref, w.Note = optValue(args, "--law"), optValue(args, "--ref"), optValue(args, "--note")
			if r := strings.TrimSpace(optValue(args, "--received")); r != "" && r != "now" {
				t, perr := time.Parse(time.RFC3339, r)
				if perr != nil {
					must(fmt.Errorf("--received is a time such as 2026-12-01T09:30:00Z, or now, not %q", r))
				}
				w.ReceivedAt = t
			}
			w.IdentKind, w.Identifier = withdrawalIdentifier(optValue(args, "--identifier"), values)
			if m := optValue(args, "--verified"); m != "" {
				w.Verified = &branch.RightsVerification{Method: m, By: optValue(args, "--verified-by"), Note: optValue(args, "--verify-note")}
			}
			out, err = branch.WithdrawConsent(st, w, cliActor(), "cli")
			must(err)
			audit(auth.EvRightsFile, branch.RightsSummary(out.Request))
			if out.Request.VerifiedAt != nil {
				audit(auth.EvRightsVerify, fmt.Sprintf("request #%d: %s, by %s", out.Request.ID, out.Request.VerifyMethod, out.Request.VerifiedBy))
			}
		}
		if out.Restriction != nil {
			d := fmt.Sprintf("request #%d: restriction #%d, %d row(s) in %s", out.Request.ID, out.Restriction.ID, out.Restriction.Rows,
				strings.Join(out.Restriction.Places, ", "))
			if out.Erasure != nil {
				d += fmt.Sprintf("; erasure #%d made, for an admin to apply", out.Erasure.ID)
			}
			audit(auth.EvConsentWithdraw, d)
		}
		if hasFlag(args, "--json") {
			printJSON(out)
			return
		}
		printWithdrawal(out)
	case "show":
		p, err := branch.ShowConsent(st, values)
		must(err)
		n := 0
		for _, t := range p.Tables {
			n += t.Rows
		}
		var refs []string
		for _, r := range p.Refs {
			refs = append(refs, r.String())
		}
		audit(auth.EvConsentShow, fmt.Sprintf("%s: %d row(s) in %d table(s) resting on consent", strings.Join(refs, ", "), n, len(p.Tables)))
		if hasFlag(args, "--json") {
			printJSON(p)
			return
		}
		printConsentProof(p, refs)
	default:
		fmt.Fprintf(os.Stderr, `usage:
  %[1]s privacy consent withdraw --value [category:]value … [--consent <consent id>]… [--identifier <kind>:<value>]
        [--law dpdp|gdpr|uk-gdpr] [--ref "…"] [--received <time>] [--note "…"]
        [--verified signed-in|code|document|other [--verified-by "…"] [--verify-note "…"]] [--json]
  %[1]s privacy consent withdraw --request <id> --value … [--consent …]   (one filed before, verified since)
  %[1]s privacy consent show --value [category:]value … [--json]
`, brand.CLI)
		os.Exit(2)
	}
}

// withdrawalIdentifier is the person's identifier: --identifier, or the
// first value that is an email address or a mobile number.
func withdrawalIdentifier(flag string, values []branch.ErasureValue) (string, string) {
	if k, v, ok := strings.Cut(flag, ":"); ok {
		return k, v
	}
	if k, v, ok := branch.IdentifierFromValues(values); ok {
		return k, v
	}
	must(fmt.Errorf("--identifier is kind:value (one of %s), or give an email or mobile --value; only its last four characters are kept",
		strings.Join(branch.IdentifierKinds, ", ")))
	return "", ""
}

func printWithdrawal(out branch.ConsentOutcome) {
	printRights(out.Request, false)
	if p := out.Plan; p != nil {
		for _, t := range p.Tables {
			fmt.Printf("  withdrawn from %s: found by %s; on erasure: %s\n", t.Table, t.By, t.Action)
		}
		for _, l := range p.Left {
			fmt.Printf("  left: %s, %s\n", l.Table, l.Why)
		}
		for _, r := range p.Readers {
			fmt.Printf("  read from inside FoxByte: %s\n", r)
		}
	}
	if r := out.Restriction; r != nil {
		fmt.Printf("restriction #%d: %d row(s); no SQL session reads or changes them now\n", r.ID, r.Rows)
		for _, b := range r.Branches {
			line := fmt.Sprintf("  %s: %d row(s)", b.Branch, b.Rows)
			if len(b.Tables) > 0 {
				line += " in " + strings.Join(b.Tables, ", ")
			}
			if len(b.Skipped) > 0 {
				line += "; not named, so not restricted: " + strings.Join(b.Skipped, ", ")
			}
			if b.Note != "" {
				line += "; " + b.Note
			}
			fmt.Println(line)
		}
	}
	if e := out.Erasure; e != nil {
		fmt.Printf("erasure #%d made for those tables: an admin applies it (%s dpdp erase show %d; %s dpdp erase apply %d)\n",
			e.ID, brand.CLI, e.ID, brand.CLI, e.ID)
	}
	if out.Waiting != "" {
		fmt.Println("waiting: " + out.Waiting)
	}
}

func printConsentProof(p branch.ConsentProof, refs []string) {
	fmt.Printf("consent references for %s, on main\n", strings.Join(refs, ", "))
	if len(p.Tables) == 0 {
		fmt.Println("  no table holding personal data rests on consent (an inventory entry with basis consent, or the GDPR's 6a or 9a)")
	}
	for _, t := range p.Tables {
		fmt.Printf("\n%s: %d row(s)\n", t.Table, t.Rows)
		if t.ConsentColumn == "" {
			fmt.Println("  no consent column named (--consent-column)")
		} else {
			ids := make([]string, 0, len(t.IDs))
			for id := range t.IDs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				shown := id
				if shown == "" {
					shown = "(none)"
				}
				fmt.Printf("  %s %s: %d row(s)\n", t.ConsentColumn, shown, t.IDs[id])
			}
		}
		if len(t.Notices) == 0 {
			fmt.Println("  ! no notice version named (--notice)")
		}
		for _, n := range t.Notices {
			ref := ""
			if n.Ref != "" {
				ref = " (" + n.Ref + ")"
			}
			fmt.Printf("  notice %s, from %s%s\n", n.Version, n.From, ref)
		}
	}
	for _, w := range p.Withdrawals {
		fmt.Printf("\nwithdrawal #%d, received %s: %s\n", w.ID, w.ReceivedAt.Format("2006-01-02"), w.State)
	}
	for _, r := range p.Restricted {
		fmt.Printf("restriction #%d (%s): %d row(s)\n", r.ID, r.State, r.Rows)
	}
	fmt.Println("\nWhat this cannot claim:")
	for _, l := range p.Limits {
		fmt.Printf("  - %s\n", l)
	}
}
