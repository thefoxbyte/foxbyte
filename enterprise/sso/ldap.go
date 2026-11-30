//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The directory (point 14.4): LDAP or Active Directory, read with a service
// account for who has left and which groups people are in. Never a sign-in:
// FoxByte takes no directory password but its own service account's.

func init() { auth.SetLDAP(directory{}) }

type directory struct{}

// tlsConfig trusts the machine's authorities, and FOX_SSO_CA_FILE's.
func tlsConfig(host string) *tls.Config {
	c := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if f := brand.Getenv("SSO_CA_FILE"); f != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pem, err := os.ReadFile(f); err == nil && pool.AppendCertsFromPEM(pem) {
			c.RootCAs = pool
		}
	}
	return c
}

func (directory) connect(ctx context.Context, c auth.LDAPConfig) (*ldap.Conn, error) {
	host := c.URL
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(tlsConfig(host)))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(15 * time.Second)
	if c.StartTLS {
		if err := conn.StartTLS(tlsConfig(host)); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	if err := conn.Bind(c.BindDN, c.Password); err != nil {
		conn.Close()
		return nil, fmt.Errorf("the service account could not bind: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(dl))
	}
	return conn, nil
}

func (d directory) Check(ctx context.Context, c auth.LDAPConfig) error {
	conn, err := d.connect(ctx, c)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Search(ldap.NewSearchRequest(c.Base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 15, false,
		"(objectClass=*)", []string{"dn"}, nil))
	if err != nil {
		return fmt.Errorf("the base %q could not be read: %w", c.Base, err)
	}
	return nil
}

func (d directory) Lookup(ctx context.Context, c auth.LDAPConfig, email string) (auth.LDAPPerson, error) {
	conn, err := d.connect(ctx, c)
	if err != nil {
		return auth.LDAPPerson{}, err
	}
	defer conn.Close()
	filter := strings.ReplaceAll(c.UserFilter, "{email}", ldap.EscapeFilter(email))
	res, err := conn.Search(ldap.NewSearchRequest(c.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 15, false,
		filter, []string{"memberOf"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return auth.LDAPPerson{}, err
	}
	switch {
	case res == nil || len(res.Entries) == 0:
		return auth.LDAPPerson{}, nil
	case len(res.Entries) > 1:
		return auth.LDAPPerson{}, errors.New("the directory has more than one entry for " + email)
	}
	e := res.Entries[0]
	p := auth.LDAPPerson{Found: true, DN: e.DN}
	if c.DisabledFilter != "" {
		dis, err := conn.Search(ldap.NewSearchRequest(e.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 15, false,
			c.DisabledFilter, []string{"dn"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return auth.LDAPPerson{}, fmt.Errorf("the disabled filter: %w", err)
		}
		p.Disabled = dis != nil && len(dis.Entries) > 0
	}
	groups := e.GetAttributeValues("memberOf")
	if len(groups) == 0 {
		base := c.GroupBase
		if base == "" {
			base = c.Base
		}
		dn := ldap.EscapeFilter(e.DN)
		gr, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 15, false,
			"(|(member="+dn+")(uniqueMember="+dn+"))", []string{"dn"}, nil))
		if err != nil {
			return auth.LDAPPerson{}, fmt.Errorf("the groups: %w", err)
		}
		for _, g := range gr.Entries {
			groups = append(groups, g.DN)
		}
	}
	// Each group by its name (its first RDN's value) and by its DN, so a
	// mapping may name either.
	for _, g := range groups {
		if dn, err := ldap.ParseDN(g); err == nil && len(dn.RDNs) > 0 && len(dn.RDNs[0].Attributes) > 0 {
			p.Groups = append(p.Groups, dn.RDNs[0].Attributes[0].Value)
		}
		p.Groups = append(p.Groups, g)
	}
	return p, nil
}
