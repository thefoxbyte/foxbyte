// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func campaignUsage() string {
	return fmt.Sprintf(`       %[1]s access campaign start [--name "…"] [--days 14]
       %[1]s access campaign list [--json]
       %[1]s access campaign show <id> [--json | --csv]
       %[1]s access campaign decide <id> <line>[,<line>…] approve|revoke [--note "…"]
       %[1]s access campaign sign <id>
`, brand.CLI)
}

// campaignCmd is `fox access campaign` (point 4.9): the access review as a
// campaign, each line approved or revoked, then signed off. At this machine
// the operator decides as an admin who holds no account, so may decide any
// line; a revoke takes effect when it is decided.
func campaignCmd(args []string) {
	usage := func() {
		fmt.Fprintf(os.Stderr, "usage:\n%s", campaignUsage())
		os.Exit(2)
	}
	if len(args) == 0 {
		usage()
	}
	ps := positionals(args[1:])
	id := func() int64 {
		if len(ps) == 0 {
			usage()
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(ps[0], "#"), 10, 64)
		if err != nil || n < 1 {
			must(fmt.Errorf("a campaign is a number, not %q", ps[0]))
		}
		return n
	}
	switch args[0] {
	case "start":
		requireFeature(edition.AccessReview)
		must(refuseIfAccountsAreACopy("an access review campaign started"))
		days := 14
		if v := optValue(args, "--days"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 365 {
				must(fmt.Errorf("--days is 1 to 365, not %q", v))
			}
			days = n
		}
		s := openStore()
		v, err := access.StartCampaign(s, optValue(args, "--name"), time.Duration(days)*24*time.Hour, cliActor())
		must(err)
		s.Audit(auth.EvCampaignStart, cliActor(), "", "",
			fmt.Sprintf("campaign #%d %q: %d line(s), due %s", v.ID, v.Name, len(v.Lines), v.Deadline.Format("2006-01-02")))
		fmt.Printf("started campaign #%d %q: %d line(s) to decide by %s\n", v.ID, v.Name, len(v.Lines), v.Deadline.Local().Format("2 Jan 2006"))
		fmt.Printf("  %s access campaign show %d\n", brand.CLI, v.ID)
	case "list":
		s := openStore()
		cs, err := access.Campaigns(s)
		must(err)
		if hasFlag(args, "--json") {
			printJSON(cs)
			return
		}
		if len(cs) == 0 {
			fmt.Printf("no campaigns yet (%s access campaign start)\n", brand.CLI)
		} else {
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tSTATE\tLINES\tUNDECIDED\tREVOKED\tDEADLINE\tSIGNED BY")
			for _, c := range cs {
				state := c.State
				if c.Overdue {
					state = "open, overdue"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%d\t%d\t%d\t%s\t%s\n", c.ID, c.Name, state, c.LineCount, c.Undecided, c.Revoked,
					c.Deadline.Local().Format("2 Jan 2006"), dash(c.SignedBy))
			}
			tw.Flush()
		}
		last, due, overdue, err := access.CampaignDue(s)
		must(err)
		printDue(os.Stdout, last, due, len(overdue))
	case "show":
		n := id()
		v, err := access.CampaignOf(openStore(), n)
		must(err)
		switch {
		case hasFlag(args, "--json"):
			printJSON(v)
		case hasFlag(args, "--csv"):
			must(access.WriteCampaignCSV(os.Stdout, v))
		default:
			printCampaign(os.Stdout, v)
		}
	case "decide":
		requireFeature(edition.AccessReview)
		must(refuseIfAccountsAreACopy("an access review line decided"))
		n := id()
		if len(ps) < 3 {
			usage()
		}
		decision := strings.ToLower(ps[2])
		s := openStore()
		failed := false
		for _, part := range strings.Split(ps[1], ",") {
			line, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil {
				must(fmt.Errorf("a line is a number, not %q", part))
			}
			l, err := access.Decide(s, n, line, decision, optValue(args, "--note"), cliActor())
			if err != nil {
				fmt.Fprintf(os.Stderr, "line %d: %v\n", line, err)
				failed = true
				continue
			}
			fmt.Printf("line %d, %s (%s): %s%s\n", l.N, l.What, l.Account, l.Decision, prefixedWith(": ", l.Outcome))
		}
		if failed {
			os.Exit(1)
		}
	case "sign":
		requireFeature(edition.AccessReview)
		must(refuseIfAccountsAreACopy("an access review signed off"))
		v, err := access.Sign(openStore(), id(), cliActor())
		must(err)
		fmt.Printf("signed off campaign #%d %q: %d line(s), %d revoked\n  sha256 %s (in the security log)\n", v.ID, v.Name, len(v.Lines), v.Revoked, v.Digest)
	default:
		usage()
	}
}

func prefixedWith(p, s string) string {
	if s == "" {
		return ""
	}
	return p + s
}

func printDue(w io.Writer, last *time.Time, due bool, overdue int) {
	every := int(access.ReviewEvery().Hours() / 24)
	switch {
	case last == nil:
		fmt.Fprintf(w, "\nNo campaign has been signed off yet; one is due every %d days.\n", every)
	case due:
		fmt.Fprintf(w, "\nThe last sign-off was %s, more than %d days ago: a campaign is due.\n", last.Local().Format("2 Jan 2006"), every)
	default:
		fmt.Fprintf(w, "\nThe last sign-off was %s; the next is due by %s.\n", last.Local().Format("2 Jan 2006"),
			last.Add(access.ReviewEvery()).Local().Format("2 Jan 2006"))
	}
	if overdue > 0 {
		fmt.Fprintf(w, "%d open campaign(s) past their deadline.\n", overdue)
	}
}

func printCampaign(w io.Writer, v access.CampaignView) {
	state := v.State
	if v.Overdue {
		state = "open, past its deadline"
	}
	fmt.Fprintf(w, "Campaign #%d %q: %s\n", v.ID, v.Name, state)
	fmt.Fprintf(w, "  started by %s %s · deadline %s · %d line(s): %d undecided, %d revoked\n",
		v.CreatedBy, v.CreatedAt.Local().Format("2 Jan 2006 15:04"), v.Deadline.Local().Format("2 Jan 2006"), len(v.Lines), v.Undecided, v.Revoked)
	if v.State == "signed" && v.SignedAt != nil {
		fmt.Fprintf(w, "  signed off by %s %s · sha256 %s\n", v.SignedBy, v.SignedAt.Local().Format("2 Jan 2006 15:04"), v.Digest)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nLINE\tACCOUNT\tWHAT\tDETAIL\tDECISION\tBY")
	for _, l := range v.Lines {
		what := l.What
		if l.GroupGiven != "" {
			what += " [given by " + l.GroupGiven + "]"
		}
		dec := dash(l.Decision)
		if l.Outcome != "" {
			dec += ": " + l.Outcome
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", l.N, l.Account, what, l.Detail, dec, dash(l.DecidedBy))
	}
	tw.Flush()
	if v.State == "open" {
		fmt.Fprintf(w, "\nDecide: %s access campaign decide %d <line>[,<line>…] approve|revoke [--note \"…\"]\n", brand.CLI, v.ID)
		fmt.Fprintf(w, "A revoke takes effect at once. Nobody decides their own lines; a grant a group gives is revoked at the group.\n")
	}
}
