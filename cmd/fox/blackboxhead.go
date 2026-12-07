// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// blackboxHeadCmd handles the record of each branch's newest Blackbox entry,
// kept outside the database (review B2), in every edition:
//
//	fox blackbox head [branch] [--json]                 the record(s), and what they found
//	fox blackbox head accept <branch> --reason "…"      accept the Blackbox as it is, once looked into
func blackboxHeadCmd(args []string) {
	if len(args) > 0 && args[0] == "accept" {
		ps := positionals(args[1:], "--reason")
		if len(ps) != 1 {
			fmt.Fprintf(os.Stderr, "usage: %s blackbox head accept <branch> --reason \"…\"\n", brand.CLI)
			os.Exit(2)
		}
		h, err := branch.AcceptBlackboxHead(ps[0], optValue(args, "--reason"), cliActor())
		must(err)
		fmt.Printf("%s: the record now has entry #%d as the newest; recorded in the security log\n", h.Branch, h.ID)
		return
	}
	ps := positionals(args)
	var heads []branch.BlackboxHead
	if len(ps) > 0 {
		h, had, err := branch.ReadBlackboxHead(ps[0])
		must(err)
		if had {
			heads = append(heads, h)
		}
	} else {
		heads = branch.BlackboxHeads()
	}
	if hasFlag(args, "--json") {
		if heads == nil {
			heads = []branch.BlackboxHead{}
		}
		b, _ := json.MarshalIndent(heads, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(heads) == 0 {
		fmt.Printf("no record yet: one is started for each running branch within a minute, or by `%s blackbox verify <branch>`\n", brand.CLI)
		fmt.Printf("kept in %s\n", branch.BlackboxHeadDir())
		return
	}
	for _, h := range heads {
		fmt.Printf("%-20s newest entry #%-8d checked %s\n", h.Branch, h.ID, h.At.Local().Format(time.DateTime))
		if h.Problem != "" {
			fmt.Printf("%-20s FOUND (%s): %s\n", "", h.ProblemAt.Local().Format(time.DateTime), h.Problem)
			fmt.Printf("%-20s once looked into: %s blackbox head accept %s --reason \"…\"\n", "", brand.CLI, h.Branch)
		}
	}
	fmt.Printf("kept in %s, unsigned: it holds against the databases' own users, not against root on this machine\n", branch.BlackboxHeadDir())
}
