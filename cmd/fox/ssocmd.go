// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Single sign-on at the command line (point 14.1):
//
//	fox sso oidc set <name> --issuer <url> --client-id <id> --domains <a.com,b.com> [--label "…"] [--no-trust-mfa] [--keep-secret] --reason "…"
//	fox sso oidc show [<name>] [--json]
//	fox sso oidc off <name> --reason "…"
//
// The client secret is read from standard input, never from an argument,
// where it would stay in the shell's history and the process list.
func ssoCmd(args []string) {
	usage := func() {
		fmt.Fprintf(os.Stderr, "usage: %[1]s sso oidc set <name> --issuer <url> --client-id <id> --domains <a.com,b.com> [--label \"…\"] [--no-trust-mfa] [--keep-secret] --reason \"…\"\n"+
			"       %[1]s sso oidc show [<name>] [--json]\n       %[1]s sso oidc off <name> --reason \"…\"\n"+
			"       %[1]s sso groups [list] | add <provider|ldap> <group> admin|vault-use:<kind>|vault-detokenise:<kind> --reason \"…\" | remove <id> --reason \"…\"\n"+
			"       %[1]s sso enforce [list] | <domain> --provider <name> --reason \"…\" | off <domain> --reason \"…\"\n"+
			"       %[1]s sso ldap set --url <ldaps://…> --bind-dn <dn> --base <dn> --domains <a.com,…> [--start-tls] [--user-filter \"(mail={email})\"] [--disabled-filter \"…\"] [--group-base <dn>] [--keep-password] --reason \"…\"\n"+
			"       %[1]s sso ldap show [--json] | off --reason \"…\"\n"+
			"       %[1]s sso check [--json]\n"+
			"The client secret and the directory's password are read from standard input.\n", brand.CLI)
		os.Exit(2)
	}
	if len(args) > 0 {
		switch args[0] {
		case "groups":
			ssoGroupsCmd(args[1:])
			return
		case "enforce":
			ssoEnforceCmd(args[1:])
			return
		case "ldap":
			ssoLDAPCmd(args[1:])
			return
		case "check":
			ssoCheckCmd(args[1:])
			return
		}
	}
	if len(args) < 2 || args[0] != "oidc" {
		usage()
	}
	valueFlags := []string{"--issuer", "--client-id", "--domains", "--label", "--reason"}
	ps := positionals(args[2:], valueFlags...)
	s := openStore()
	defer s.Close()
	switch args[1] {
	case "show":
		var list []auth.SSOProvider
		if len(ps) > 0 {
			p, err := s.SSOProviderOf(ps[0])
			must(err)
			list = []auth.SSOProvider{p}
		} else {
			l, err := s.SSOProviders()
			must(err)
			list = l
		}
		if hasFlag(args, "--json") {
			b, _ := json.MarshalIndent(list, "", "  ")
			fmt.Println(string(b))
			return
		}
		if len(list) == 0 {
			fmt.Printf("no sign-in providers; add one with: %s sso oidc set <name> --issuer … --client-id … --domains … --reason …\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tLABEL\tISSUER\tCLIENT\tDOMAINS\tPROVIDER'S MFA\tREDIRECT")
		for _, p := range list {
			trust := "trusted"
			if !p.TrustMFA {
				trust = "not trusted"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Label, p.Issuer, p.ClientID, strings.Join(p.Domains, ","), trust, p.Redirect)
		}
		_ = tw.Flush()
	case "set":
		if len(ps) == 0 {
			usage()
		}
		reason := strings.TrimSpace(optValue(args, "--reason"))
		if reason == "" {
			must(fmt.Errorf("say why the provider changes with --reason"))
		}
		must(refuseIfAccountsAreACopy("a sign-in provider set"))
		set := auth.SSOSet{Name: ps[0], Label: optValue(args, "--label"), Issuer: optValue(args, "--issuer"),
			ClientID: optValue(args, "--client-id"), Domains: strings.Split(optValue(args, "--domains"), ","),
			TrustMFA: !hasFlag(args, "--no-trust-mfa")}
		if !hasFlag(args, "--keep-secret") {
			if isTerminal(os.Stdin) {
				fmt.Print("client secret: ")
			}
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			set.Secret = strings.TrimSpace(line)
			if set.Secret == "" {
				must(fmt.Errorf("no client secret was given on standard input (to keep the one stored, pass --keep-secret)"))
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		created, err := s.SetSSOProvider(ctx, set, cliActor())
		must(err)
		p, err := s.SSOProviderOf(set.Name)
		must(err)
		verb := "changed"
		if created {
			verb = "added"
		}
		s.Audit(auth.EvSSOProvider, cliActor(), "", "", fmt.Sprintf("%s %s with %s sso oidc set: %s", verb, p.Name, brand.CLI, reason))
		fmt.Printf("%s %s: %s signs in %s\n", verb, p.Name, p.Issuer, strings.Join(p.Domains, ", "))
		fmt.Printf("register this redirect address with the provider: %s\n", p.Redirect)
		fmt.Printf("only accounts an admin made sign in through it (%s user create <email> --sso)\n", brand.CLI)
	case "off":
		if len(ps) == 0 {
			usage()
		}
		reason := strings.TrimSpace(optValue(args, "--reason"))
		if reason == "" {
			must(fmt.Errorf("say why the provider goes with --reason"))
		}
		must(refuseIfAccountsAreACopy("a sign-in provider removed"))
		must(s.RemoveSSOProvider(ps[0]))
		s.Audit(auth.EvSSOProvider, cliActor(), "", "", "removed "+ps[0]+": "+reason)
		fmt.Printf("removed %s: its accounts stay, and sign in another way\n", ps[0])
	default:
		usage()
	}
}
