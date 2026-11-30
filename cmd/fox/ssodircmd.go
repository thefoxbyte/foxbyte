// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Single sign-on's groups, enforcement and directory at the command line
// (points 14.3 and 14.4). `fox sso enforce off` needs no licence: it is the
// operator's way back in when the company's provider is down.

func ssoReason(args []string) string {
	r := strings.TrimSpace(optValue(args, "--reason"))
	if r == "" {
		must(fmt.Errorf("say why with --reason"))
	}
	return r
}

func ssoGroupsCmd(args []string) {
	s := openStore()
	defer s.Close()
	ps := positionals(args, "--reason")
	if len(ps) == 0 || ps[0] == "list" {
		ms, err := s.GroupMaps()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(ms)
			return
		}
		if len(ms) == 0 {
			fmt.Printf("no group gives anything; add one with: %s sso groups add <provider|ldap> <group> admin --reason …\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSOURCE\tGROUP\tGIVES")
		for _, m := range ms {
			g := m.Grant
			if m.VaultKind != "" {
				g += ":" + m.VaultKind
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", m.ID, m.Source, m.Group, g)
		}
		_ = tw.Flush()
		return
	}
	must(refuseIfAccountsAreACopy("a group mapping changed"))
	switch ps[0] {
	case "add":
		if len(ps) < 4 {
			must(fmt.Errorf("usage: %s sso groups add <provider|ldap> <group> admin|vault-use:<kind>|vault-detokenise:<kind> --reason \"…\"", brand.CLI))
		}
		reason := ssoReason(args)
		grant, kind, err := auth.ParseGroupGrant(ps[3])
		must(err)
		m, err := s.AddGroupMap(ps[1], ps[2], grant, kind, cliActor())
		must(err)
		s.Audit(auth.EvSSOGroups, cliActor(), "", "", fmt.Sprintf("added #%d: group %s (%s) gives %s: %s", m.ID, m.Group, m.Source, ps[3], reason))
		fmt.Printf("added #%d: members of %s (%s) get %s at their next sign-in or sweep\n", m.ID, m.Group, m.Source, ps[3])
	case "remove":
		if len(ps) < 2 {
			must(fmt.Errorf("usage: %s sso groups remove <id> --reason \"…\"", brand.CLI))
		}
		reason := ssoReason(args)
		id, _ := strconv.ParseInt(ps[1], 10, 64)
		m, err := s.RemoveGroupMap(id)
		must(err)
		s.Audit(auth.EvSSOGroups, cliActor(), "", "", fmt.Sprintf("removed #%d: group %s (%s) no longer gives %s: %s", m.ID, m.Group, m.Source, m.Grant, reason))
		fmt.Printf("removed #%d: what it gave is taken back at each member's next sign-in or sweep\n", m.ID)
	default:
		must(fmt.Errorf("usage: %s sso groups [list] | add … | remove <id> --reason \"…\"", brand.CLI))
	}
}

func ssoEnforceCmd(args []string) {
	s := openStore()
	defer s.Close()
	ps := positionals(args, "--reason", "--provider")
	if len(ps) == 0 || ps[0] == "list" {
		es, err := s.EnforcedDomains()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(es)
			return
		}
		if len(es) == 0 {
			fmt.Println("no domain is enforced: its accounts may sign in with a password too")
			return
		}
		for _, e := range es {
			fmt.Printf("%s signs in only through %s (since %s, by %s)\n", e.Domain, e.Provider, time.Unix(e.At, 0).Format("2006-01-02"), e.By)
		}
		return
	}
	must(refuseIfAccountsAreACopy("a domain's enforcement changed"))
	if ps[0] == "off" {
		if len(ps) < 2 {
			must(fmt.Errorf("usage: %s sso enforce off <domain> --reason \"…\"", brand.CLI))
		}
		reason := ssoReason(args)
		must(s.Unenforce(ps[1]))
		s.Audit(auth.EvSSOEnforce, cliActor(), "", "", fmt.Sprintf("%s may sign in other ways again, with %s sso enforce off: %s", strings.ToLower(ps[1]), brand.CLI, reason))
		fmt.Printf("%s may sign in with a password again\n", strings.ToLower(ps[1]))
		return
	}
	reason := ssoReason(args)
	provider := strings.TrimSpace(optValue(args, "--provider"))
	if provider == "" {
		must(fmt.Errorf("name the provider it signs in through with --provider"))
	}
	must(s.Enforce(ps[0], provider, cliActor()))
	s.Audit(auth.EvSSOEnforce, cliActor(), "", "", fmt.Sprintf("%s signs in only through %s: %s", strings.ToLower(ps[0]), provider, reason))
	fmt.Printf("%s signs in only through %s now, admins too; if the provider is down, the way back in is: %s sso enforce off %s --reason \"…\"\n",
		strings.ToLower(ps[0]), provider, brand.CLI, strings.ToLower(ps[0]))
}

func ssoLDAPCmd(args []string) {
	if len(args) == 0 {
		must(fmt.Errorf("usage: %s sso ldap set|show|off …", brand.CLI))
	}
	s := openStore()
	defer s.Close()
	switch args[0] {
	case "show":
		st, ok := s.LDAP()
		if hasFlag(args, "--json") {
			if !ok {
				fmt.Println("null")
				return
			}
			printJSON(st)
			return
		}
		if !ok {
			fmt.Printf("no directory is set up; set one with: %s sso ldap set --url … --bind-dn … --base … --domains … --reason …\n", brand.CLI)
			return
		}
		fmt.Printf("url:             %s (StartTLS: %v)\nservice account: %s\nbase:            %s\nuser filter:     %s\n",
			st.URL, st.StartTLS, st.BindDN, st.Base, st.UserFilter)
		if st.DisabledFilter != "" {
			fmt.Printf("disabled filter: %s\n", st.DisabledFilter)
		}
		if st.GroupBase != "" {
			fmt.Printf("group base:      %s\n", st.GroupBase)
		}
		fmt.Printf("domains:         %s\n", strings.Join(st.Domains, ", "))
		if st.LastSweep > 0 {
			fmt.Printf("last sweep:      %s: %s\n", time.Unix(st.LastSweep, 0).Format("2006-01-02 15:04:05"), st.LastResult)
		}
	case "set":
		must(refuseIfAccountsAreACopy("the directory set"))
		reason := ssoReason(args)
		set := auth.LDAPSet{URL: optValue(args, "--url"), BindDN: optValue(args, "--bind-dn"), Base: optValue(args, "--base"),
			UserFilter: optValue(args, "--user-filter"), DisabledFilter: optValue(args, "--disabled-filter"), GroupBase: optValue(args, "--group-base"),
			StartTLS: hasFlag(args, "--start-tls"), Domains: strings.Split(optValue(args, "--domains"), ",")}
		if !hasFlag(args, "--keep-password") {
			if isTerminal(os.Stdin) {
				fmt.Print("the service account's password: ")
			}
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			set.Password = strings.TrimSpace(line)
			if set.Password == "" {
				must(fmt.Errorf("no password was given on standard input (to keep the one stored, pass --keep-password)"))
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		must(s.SetLDAP(ctx, set, cliActor()))
		st, _ := s.LDAP()
		s.Audit(auth.EvSSODirectory, cliActor(), "", "", fmt.Sprintf("the directory set with %s sso ldap set: %s as %s, under %s, for %s: %s",
			brand.CLI, st.URL, st.BindDN, st.Base, strings.Join(st.Domains, " "), reason))
		fmt.Printf("the directory is set: %s, for %s; it is swept hourly by the control plane (%s sso check runs it now)\n", st.URL, strings.Join(st.Domains, ", "), brand.CLI)
	case "off":
		must(refuseIfAccountsAreACopy("the directory removed"))
		reason := ssoReason(args)
		must(s.RemoveLDAP())
		s.Audit(auth.EvSSODirectory, cliActor(), "", "", fmt.Sprintf("the directory removed with %s sso ldap off: %s", brand.CLI, reason))
		fmt.Println("the directory is removed: nothing is swept, and what its groups gave is taken back at each account's next sign-in")
	default:
		must(fmt.Errorf("usage: %s sso ldap set|show|off …", brand.CLI))
	}
}

func ssoCheckCmd(args []string) {
	must(refuseIfAccountsAreACopy("a sweep run"))
	s := openStore()
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r, err := s.Sweep(ctx)
	must(err)
	if hasFlag(args, "--json") {
		printJSON(r)
		return
	}
	fmt.Printf("checked %d account(s) against the directory\n", r.Checked)
	for _, l := range r.Leavers {
		fmt.Printf("  left: %s (its sessions, keys and group grants are gone)\n", l)
	}
	for _, c := range r.Changes {
		fmt.Printf("  %s\n", c)
	}
	for _, p := range r.Problems {
		fmt.Printf("  could not check %s\n", p)
	}
}
