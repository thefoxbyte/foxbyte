// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// A provider is checked before it is kept (point 14.1), in every build.
func TestAProviderIsCheckedBeforeItIsKept(t *testing.T) {
	ok := SSOSet{Name: "corp", Issuer: "https://idp.corp.example/realms/staff/", ClientID: "fox", Domains: []string{" Corp.Example", "@b.example", "corp.example"}}
	p, err := normalSSO(ok)
	if err != nil || p.Issuer != "https://idp.corp.example/realms/staff" || p.Label != "corp" || len(p.Domains) != 2 || p.Domains[0] != "b.example" || p.Domains[1] != "corp.example" {
		t.Fatalf("a good provider: %v %+v", err, p)
	}
	for _, c := range []struct {
		what string
		edit func(*SSOSet)
		want error
	}{
		{"a name that cannot be in an address", func(p *SSOSet) { p.Name = "Corp SSO" }, ErrSSOName},
		{"plain http to another machine", func(p *SSOSet) { p.Issuer = "http://idp.corp.example" }, ErrSSOIssuer},
		{"an issuer with a query", func(p *SSOSet) { p.Issuer = "https://idp.corp.example?x=1" }, ErrSSOIssuer},
		{"no domain", func(p *SSOSet) { p.Domains = []string{" "} }, ErrSSODomains},
		{"a domain that is not one", func(p *SSOSet) { p.Domains = []string{"corp"} }, ErrSSODomains},
	} {
		p := ok
		c.edit(&p)
		if _, err := normalSSO(p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.what, err, c.want)
		}
	}
	for _, h := range []string{"http://localhost:8180/realms/fox", "http://127.0.0.1:8180", "http://[::1]:8180"} {
		p := ok
		p.Issuer = h
		if _, err := normalSSO(p); err != nil {
			t.Errorf("plain http to this machine (%s): %v", h, err)
		}
	}
}

// RFC 8176's methods: "mfa", or two kinds of method.
func TestTheProvidersSecondFactorIsReadFromItsMethods(t *testing.T) {
	for _, c := range []struct {
		amr  []string
		want bool
	}{
		{nil, false}, {[]string{"pwd"}, false}, {[]string{"otp"}, false}, {[]string{"pwd", "pin"}, false},
		{[]string{"mfa"}, true}, {[]string{"pwd", "otp"}, true}, {[]string{"hwk", "fpt"}, true}, {[]string{"PWD", "OTP"}, true},
	} {
		if got := amrHasSecondFactor(c.amr); got != c.want {
			t.Errorf("%v: %v, want %v", c.amr, got, c.want)
		}
	}
}

// Without the licence (and in a Standard build), nothing is set and the
// sign-in page offers no provider.
func TestSSONeedsTheLicence(t *testing.T) {
	edition.SetEntitlement(nil)
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	s := testStore(t)
	_, err := s.SetSSOProvider(context.Background(), SSOSet{Name: "corp", Issuer: "https://idp.example", ClientID: "c", Secret: "s", Domains: []string{"corp.example"}}, "me")
	if !errors.Is(err, ErrSSOLicence) {
		t.Fatalf("set without the licence: %v", err)
	}
	if got := s.ssoPublic(); len(got) != 0 {
		t.Fatalf("offered without the licence: %v", got)
	}
}
