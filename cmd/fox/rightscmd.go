// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The rights-request register (review follow-up A2):
//
//	fox privacy request file --kind <kind> --identifier <kind>:<value> [--law dpdp|gdpr|uk-gdpr] [--ref "…"] [--received <time>] [--note "…"]
//	                         [--verified signed-in|code|document|other [--verified-by "…"] [--verify-note "…"]]
//	fox privacy request [list] [--open] [--json] | show <id> [--json] | kinds
//	fox privacy request verify <id> --method signed-in|code|document|other [--by "…"] [--note "…"] [--at <time>]
//	fox privacy request extend <id> --months 1|2 --reason "…"          (the GDPR only, Art. 12(3))
//	fox privacy request close <id> --outcome done|refused|withdrawn --note "…"
//	fox privacy request period <days>                                  (the DPDP Act's, at most 90)
//	fox privacy request notify <https://…> | notify off
//	fox privacy request intake create <name> --account <admin> | intake [list] | intake revoke <id>
//
// An erasure, access export, correction or restriction runs for a request
// with --request <id> on its own command.
func rightsCmd(args []string) {
	valueFlags := []string{"--kind", "--identifier", "--law", "--ref", "--received", "--note", "--verified", "--verified-by", "--verify-note",
		"--method", "--by", "--at", "--months", "--reason", "--outcome", "--account"}
	ps := positionals(args, valueFlags...)
	sub := "list"
	if len(ps) > 0 {
		sub = ps[0]
	}
	st := openStore()
	defer st.Close()
	audit := func(kind, detail string) { st.Audit(kind, cliActor(), "", "", detail) }
	at := func(flag string) time.Time {
		v := strings.TrimSpace(optValue(args, flag))
		if v == "" || v == "now" {
			return time.Time{}
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			must(fmt.Errorf("%s is a time such as 2026-12-01T09:30:00Z, or now, not %q", flag, v))
		}
		return t
	}
	id := func() int64 {
		if len(ps) < 2 {
			must(fmt.Errorf("name the request: %s privacy request %s <id>", brand.CLI, sub))
		}
		n, err := branch.ParseRightsID(ps[1])
		must(err)
		return n
	}
	show := func(v branch.RightsView) {
		if hasFlag(args, "--json") {
			printJSON(v)
			return
		}
		printRights(v, true)
	}
	switch sub {
	case "file", "new":
		f := branch.RightsFile{Law: optValue(args, "--law"), Kind: optValue(args, "--kind"), Ref: optValue(args, "--ref"),
			ReceivedAt: at("--received"), Note: optValue(args, "--note")}
		ik, iv, ok := strings.Cut(optValue(args, "--identifier"), ":")
		if !ok {
			must(fmt.Errorf("--identifier is kind:value, the kind one of %s; only the value's last four characters are kept",
				strings.Join(branch.IdentifierKinds, ", ")))
		}
		f.IdentKind, f.Identifier = ik, iv
		if m := optValue(args, "--verified"); m != "" {
			f.Verified = &branch.RightsVerification{Method: m, By: optValue(args, "--verified-by"), Note: optValue(args, "--verify-note")}
		}
		v, err := branch.FileRights(st, f, cliActor(), "cli")
		must(err)
		audit(auth.EvRightsFile, branch.RightsSummary(v))
		if v.VerifiedAt != nil {
			audit(auth.EvRightsVerify, fmt.Sprintf("request #%d: %s, by %s", v.ID, v.VerifyMethod, v.VerifiedBy))
		}
		show(v)
	case "list":
		vs, err := branch.RightsRequests(st, "")
		must(err)
		if hasFlag(args, "--open") {
			open := []branch.RightsView{}
			for _, v := range vs {
				if v.State == "open" {
					open = append(open, v)
				}
			}
			vs = open
		}
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"requests": vs})
			return
		}
		if len(vs) == 0 {
			fmt.Printf("no rights requests; %s privacy request file records one\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tLAW\tKIND\tPERSON\tREF\tVERIFIED\tDUE\tSTATE")
		for _, v := range vs {
			ver := "no"
			if v.VerifiedAt != nil {
				ver = v.VerifyMethod
			}
			state := v.Clock.State
			if v.Clock.Left != "" {
				state += " (" + v.Clock.Left + ")"
			}
			if v.State == "closed" {
				state = v.Outcome + ", " + v.Clock.State
			}
			fmt.Fprintf(tw, "#%d\t%s\t%s\t%s …%s\t%s\t%s\t%s\t%s\n", v.ID, v.Law, v.Kind, v.IdentKind, v.IdentLast4, v.Ref, ver,
				v.DueAt.Format("2006-01-02"), state)
		}
		tw.Flush()
	case "show":
		v, err := branch.RightsOf(st, id())
		must(err)
		show(v)
	case "kinds":
		ks := branch.RightsKindsFor()
		if hasFlag(args, "--json") {
			printJSON(ks)
			return
		}
		for _, law := range branch.LoadPrivacy().Laws {
			fmt.Printf("%s:\n", law)
			for _, k := range ks[law] {
				fmt.Printf("  %-12s %s (%s)\n", k.ID, k.What, k.Basis)
			}
		}
		fmt.Printf("identifiers: %s\n", strings.Join(branch.IdentifierKinds, ", "))
	case "verify":
		v, err := branch.VerifyRights(st, id(), branch.RightsVerification{Method: optValue(args, "--method"), By: optValue(args, "--by"),
			Note: optValue(args, "--note"), At: at("--at")}, cliActor())
		must(err)
		audit(auth.EvRightsVerify, fmt.Sprintf("request #%d: %s, by %s", v.ID, v.VerifyMethod, v.VerifiedBy))
		show(v)
	case "extend":
		months, err := strconv.Atoi(strings.TrimSpace(optValue(args, "--months")))
		if err != nil {
			must(fmt.Errorf("--months is 1 or 2"))
		}
		v, err := branch.ExtendRights(st, id(), months, optValue(args, "--reason"))
		must(err)
		audit(auth.EvRightsExtend, fmt.Sprintf("request #%d: due %s: %s", v.ID, v.DueAt.Format(time.RFC3339), v.ExtendWhy))
		show(v)
		fmt.Println("tell the person of the extension, with the reasons, within the first month (Art. 12(3))")
	case "close":
		v, err := branch.CloseRights(st, id(), optValue(args, "--outcome"), optValue(args, "--note"), cliActor())
		must(err)
		audit(auth.EvRightsClose, fmt.Sprintf("request #%d: %s, %s", v.ID, v.Outcome, v.Clock.State))
		show(v)
	case "period":
		if len(ps) < 2 {
			r := branch.LoadRightsSettings()
			fmt.Printf("the DPDP Act's requests: %d days (at most 90; Rule 14(3) for grievances)\n", r.DPDPDays)
			return
		}
		days, err := strconv.Atoi(ps[1])
		if err != nil {
			must(fmt.Errorf("the period is a number of days, 1 to 90"))
		}
		r, err := branch.SetRightsPeriod(days, cliActor())
		must(err)
		audit(auth.EvRightsFile, fmt.Sprintf("the DPDP Act's period for new requests: %d days", r.DPDPDays))
		fmt.Printf("new requests under the DPDP Act are due in %d days; requests already filed keep their deadline\n", r.DPDPDays)
	case "notify":
		if len(ps) < 2 {
			r := branch.LoadRightsSettings()
			if r.Notify == "" {
				fmt.Println("warnings: the console and fox check only")
			} else {
				fmt.Printf("warnings: %s, 7 days before a deadline and when it passes\n", r.Notify)
			}
			return
		}
		url := ps[1]
		if url == "off" {
			url = ""
		}
		key, err := branch.SetRightsNotify(url, cliActor())
		must(err)
		if url == "" {
			audit(auth.EvRightsWarn, "the webhook for warnings stopped")
			fmt.Println("warnings stopped; the console and fox check still show them")
			return
		}
		audit(auth.EvRightsWarn, "warnings go to "+url)
		fmt.Printf("warnings go to %s, 7 days before a deadline and when it passes, each once\n", url)
		fmt.Printf("each is signed in %s: HMAC-SHA256 keyed with %s (shown this once)\n", branch.NoticeSignature, key)
	case "intake":
		intakeCmd(st, ps[1:], args, audit)
	default:
		fmt.Fprintf(os.Stderr, "unknown: %s privacy request %s (file, list, show, kinds, verify, extend, close, period, notify, intake)\n", brand.CLI, sub)
		os.Exit(2)
	}
}

func intakeCmd(st *auth.Store, ps, args []string, audit func(kind, detail string)) {
	sub := "list"
	if len(ps) > 0 {
		sub = ps[0]
	}
	switch sub {
	case "create":
		name := "intake"
		if len(ps) > 1 {
			name = ps[1]
		}
		must(branch.RequireRights())
		email := strings.TrimSpace(optValue(args, "--account"))
		u, ok := st.UserByEmail(email)
		if admin, _ := branch.IsAdmin("main", email); !ok || !admin {
			must(fmt.Errorf("an intake key belongs to an admin account, and goes with it: --account <an admin's email>, not %q", email))
		}
		secret, k, err := st.CreateIntakeKey(u.ID, name)
		must(err)
		audit(auth.EvIntakeKey, fmt.Sprintf("made %s (%s)", k.ID, k.Name))
		fmt.Printf("Intake key %s (%s) for %s:\n\n  %s\n\nThis is the only time it is shown.\n", k.ID, k.Name, u.Email, secret)
		fmt.Println("It files rights requests (POST /api/intake/rights) and reads the status of those it filed, and nothing else:")
		fmt.Println("not the console's API, not SQL through the Gateway, not the MCP server.")
	case "list", "ls":
		ks, err := st.IntakeKeys()
		must(err)
		if len(ks) == 0 {
			fmt.Printf("no intake keys; %s privacy request intake create <name> makes one\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tMADE BY\tLAST USED")
		for _, k := range ks {
			used := "never"
			if k.LastUsed > 0 {
				used = time.Unix(k.LastUsed, 0).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s…\t%s\t%s\n", k.ID, k.Name, k.Prefix, k.Owner, used)
		}
		tw.Flush()
	case "revoke":
		if len(ps) < 2 {
			must(fmt.Errorf("name the key: %s privacy request intake revoke <id>%s", brand.CLI,
				dashIDHint(args, brand.CLI+" privacy request intake revoke -- <id>", "--account")))
		}
		k, err := st.RevokeIntakeKey(ps[1])
		must(err)
		audit(auth.EvIntakeKey, fmt.Sprintf("revoked %s (%s)", k.ID, k.Name))
		fmt.Printf("revoked %s (%s)\n", k.ID, k.Name)
	default:
		must(fmt.Errorf("%s privacy request intake create <name> | list | revoke <id>", brand.CLI))
	}
}

func printRights(v branch.RightsView, full bool) {
	fmt.Printf("#%d %s request under %s: %s\n", v.ID, v.Kind, v.LawName, v.What)
	fmt.Printf("  person: %s …%s", v.IdentKind, v.IdentLast4)
	if v.Ref != "" {
		fmt.Printf("; your reference %s", v.Ref)
	}
	fmt.Println()
	fmt.Printf("  received %s, filed by %s (%s)\n", v.ReceivedAt.Format(time.RFC3339), v.FiledBy, v.FiledVia)
	line := fmt.Sprintf("  due %s: %s", v.DueAt.Format(time.RFC3339), v.Clock.State)
	if v.Clock.Left != "" {
		line += ", " + v.Clock.Left
	}
	fmt.Println(line)
	fmt.Printf("    %s\n", v.Clock.Basis)
	if v.VerifiedAt != nil {
		fmt.Printf("  verified %s by %s (%s)", v.VerifiedAt.Format(time.RFC3339), v.VerifiedBy, v.VerifyMethod)
		if v.VerifyNote != "" {
			fmt.Printf(": %s", v.VerifyNote)
		}
		fmt.Println()
	} else if v.State == "open" {
		fmt.Printf("  not verified: nothing runs for it until %s privacy request verify %d\n", brand.CLI, v.ID)
	}
	if full {
		for _, l := range v.Links {
			fmt.Printf("  %s %s by %s: %s %s\n", l.At.Format(time.RFC3339), l.Action, l.By, l.Ref, l.Detail)
		}
		if v.Note != "" {
			fmt.Printf("  note: %s\n", v.Note)
		}
	}
	if v.State == "closed" {
		fmt.Printf("  closed %s by %s: %s: %s\n", v.ClosedAt.Format(time.RFC3339), v.ClosedBy, v.Outcome, v.OutcomeNote)
	}
}

// rightsFlag is --request on an action's own command.
func rightsFlag(args []string) int64 {
	v := strings.TrimSpace(optValue(args, "--request"))
	if v == "" {
		return 0
	}
	n, err := branch.ParseRightsID(v)
	must(err)
	return n
}

func rightsNote(note string) {
	if note != "" {
		fmt.Fprintln(os.Stderr, "note: "+note)
	}
}
