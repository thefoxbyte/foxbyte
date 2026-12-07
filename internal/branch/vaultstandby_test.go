// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"strings"
	"testing"
)

func standbyTestConfig() *VaultConfig {
	return &VaultConfig{Subnet: "172.29.213.0/29", DBAddr: "172.29.213.2", SvcAddr: "172.29.213.3", PGMajor: "17"}
}

// The standby takes the address beside the service the database is not on,
// and the volume the database is not on: after a failover the two swap, so a
// new standby never lands on the live database.
func TestVaultStandbyAddrAndVolumeAlternate(t *testing.T) {
	c := standbyTestConfig()
	a, err := vaultStandbyAddr(c)
	if err != nil || a != "172.29.213.4" {
		t.Fatalf("first standby: %q, %v", a, err)
	}
	if c.dbVolume() != VaultDBVolume || c.vaultOtherVolume() != vaultDBVolume2 {
		t.Fatalf("volumes: %s / %s", c.dbVolume(), c.vaultOtherVolume())
	}
	// After a failover: the database is the old standby's.
	c.DBAddr, c.DBVolume = "172.29.213.4", vaultDBVolume2
	a, err = vaultStandbyAddr(c)
	if err != nil || a != "172.29.213.2" {
		t.Fatalf("after a failover: %q, %v", a, err)
	}
	if c.vaultOtherVolume() != VaultDBVolume {
		t.Fatalf("after a failover the standby goes on %s", c.vaultOtherVolume())
	}
	for _, a := range []string{c.DBAddr, c.SvcAddr, "172.29.213.0", "172.29.213.1"} {
		if got, _ := vaultStandbyAddr(c); got == a && a != "172.29.213.2" {
			t.Errorf("the standby took %s", a)
		}
	}
	// A subnet with the service at its top has only the database's side.
	c = &VaultConfig{Subnet: "10.0.0.0/29", DBAddr: "10.0.0.5", SvcAddr: "10.0.0.6"}
	if a, err := vaultStandbyAddr(c); err == nil && (a == "10.0.0.7" || a == "10.0.0.5") {
		t.Fatalf("took %s outside or the database's", a)
	}
}

// The replication role is let in from the standby's address only, before
// the rule that rejects everyone else, and not at all without a standby.
func TestVaultHBAFor(t *testing.T) {
	c := standbyTestConfig()
	if h := vaultHBAFor(c); strings.Contains(h, "replication") {
		t.Fatalf("no standby, no replication rule:\n%s", h)
	}
	c.Standby = &VaultStandby{Mode: "local", Addr: "172.29.213.4"}
	h := vaultHBAFor(c)
	want := "host replication " + vaultReplRole + " 172.29.213.4/32 scram-sha-256\n"
	if !strings.Contains(h, want) || strings.Index(h, want) > strings.Index(h, "host all all all reject") {
		t.Fatalf("the rule, before the reject:\n%s", h)
	}
	if strings.Count(h, "replication") != 1 || !strings.Contains(h, "host vault vault_svc 172.29.213.3/32") {
		t.Fatalf("one replication rule, the service's kept:\n%s", h)
	}
}

// The standby is made as the database is, so a promoted standby is what
// vaultUp would make in its place: only the name, the address and the
// volume differ, and it reads the staged archive too.
func TestVaultStandbyRunArgsMatchTheDatabase(t *testing.T) {
	c := standbyTestConfig()
	c.Standby = &VaultStandby{Mode: "local", Addr: "172.29.213.4", Volume: vaultDBVolume2}
	db := strings.Join(vaultDBRunArgs(c, vaultDBContainer, c.DBAddr, c.dbVolume()), " ")
	sb := strings.Join(vaultStandbyRunArgs(c), " ")
	swapped := strings.NewReplacer(vaultStandbyContainer, vaultDBContainer, "172.29.213.4", c.DBAddr, vaultDBVolume2+":", VaultDBVolume+":").Replace(sb)
	if want := db + " -c restore_command=wal-g wal-fetch %f %p"; swapped != want {
		t.Fatalf("the standby's args differ from the database's beyond name, address and volume:\n%s\n%s", swapped, want)
	}
	for _, a := range vaultStandbyRunArgs(c) {
		if a == "-p" || a == "--publish" || strings.HasPrefix(a, "AWS_") {
			t.Fatalf("the standby publishes or carries %q", a)
		}
	}
	if !strings.Contains(sb, "--network "+VaultNetwork+" ") {
		t.Fatalf("the standby is on the vault's network: %s", sb)
	}
}

func TestVaultDSNHost(t *testing.T) {
	got, err := vaultDSNHost("postgres://vault_svc:pw@172.29.213.2:5432/vault?sslmode=disable", "172.29.213.4")
	if err != nil || got != "postgres://vault_svc:pw@172.29.213.4:5432/vault?sslmode=disable" {
		t.Fatalf("%q, %v", got, err)
	}
}
