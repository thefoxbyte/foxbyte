// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The second factor at the command line (point 15), for whoever runs the
// engine: the operator on the machine is never asked for one, so an install
// whose admins lost theirs is never locked out.
//
//	fox mfa policy [none|admins|grants|everyone] --reason "…"
//	fox user mfa status [<email>]
//	fox user mfa reset <email> --reason "…"
func mfaCmd(args []string) {
	if len(args) == 0 || args[0] != "policy" {
		fmt.Fprintf(os.Stderr, "usage: %s mfa policy [none|admins|grants|everyone] --reason \"…\"\n", brand.CLI)
		os.Exit(2)
	}
	s := openStore()
	defer s.Close()
	ps := positionals(args[1:], "--reason")
	if len(ps) == 0 {
		fmt.Printf("second factor required for: %s\n", policyWords(s.MFAPolicy()))
		return
	}
	reason := strings.TrimSpace(optValue(args, "--reason"))
	if reason == "" {
		must(fmt.Errorf("say why the policy changes with --reason"))
	}
	must(refuseIfAccountsAreACopy("change the second-factor policy"))
	was := s.MFAPolicy()
	if err := s.SetMFAPolicy(ps[0]); err != nil {
		must(err)
	}
	s.Audit(auth.EvMFAPolicy, cliActor(), "", "", was+" → "+ps[0]+": "+reason)
	fmt.Printf("second factor required for: %s\n", policyWords(ps[0]))
}

func policyWords(p string) string {
	switch p {
	case auth.MFANone:
		return "nobody (anyone may set one up)"
	case auth.MFAGrants:
		return "admins, and accounts that may read values back from the vault"
	case auth.MFAEveryone:
		return "every console account"
	}
	return "admins (the default; anyone else may set one up)"
}

// userMFA is `fox user mfa`.
func userMFA(args []string) {
	s := openStore()
	defer s.Close()
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "status":
		list, err := s.ListAccounts()
		must(err)
		want := ""
		if len(args) > 1 {
			want = strings.ToLower(strings.TrimSpace(args[1]))
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "EMAIL\tAPP\tPASSKEYS\tRECOVERY CODES\tREQUIRED")
		for _, a := range list {
			if want != "" && a.Email != want {
				continue
			}
			u, _ := s.UserByEmail(a.Email)
			st := s.MFAStatusOf(u)
			app := "no"
			if st.TOTP {
				app = "yes"
			}
			req := "no"
			if st.Required {
				req = "yes"
				if !st.TOTP && len(st.Passkeys) == 0 {
					req = "yes, none set up"
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", a.Email, app, len(st.Passkeys), st.Recovery, req)
		}
		tw.Flush()
		fmt.Printf("policy: %s\n", policyWords(s.MFAPolicy()))
	case "reset":
		if len(args) < 2 {
			must(fmt.Errorf("usage: %s user mfa reset <email> --reason \"…\"", brand.CLI))
		}
		reason := strings.TrimSpace(optValue(args, "--reason"))
		if reason == "" {
			must(fmt.Errorf("say why with --reason"))
		}
		must(refuseIfAccountsAreACopy("reset a second factor"))
		u, ok := s.UserByEmail(strings.ToLower(strings.TrimSpace(args[1])))
		if !ok {
			must(fmt.Errorf("no account %s", args[1]))
		}
		must(s.ResetMFA(u))
		s.Audit(auth.EvMFAReset, cliActor(), u.Email, "", "reset by the operator: "+reason)
		fmt.Printf("%s's second factors and recovery codes are off, and its sessions ended.", u.Email)
		if s.MFARequired(u) {
			fmt.Print(" The policy requires one: it is asked to set one up at its next sign-in.")
		}
		fmt.Println()
	default:
		fmt.Fprintf(os.Stderr, "usage: %[1]s user mfa status [<email>]\n       %[1]s user mfa reset <email> --reason \"…\"\n", brand.CLI)
		os.Exit(2)
	}
}
