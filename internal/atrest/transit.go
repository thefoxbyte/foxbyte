// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// transit is HashiCorp Vault's Transit secrets engine: encrypt and decrypt on
// a named key, the key never leaving Vault.
//
// Settings:
//   - addr: Vault's address, https (http only to this machine);
//   - key: the Transit key's name;
//   - mount: where Transit is mounted (default "transit");
//   - namespace: a Vault Enterprise namespace;
//   - token_file: a file holding the token; else
//   - token_env: the environment variable holding it (default VAULT_TOKEN);
//   - ca_file: a CA bundle for Vault's certificate.
type transit struct {
	s      map[string]string
	base   *url.URL
	client *http.Client
}

func newTransit(s map[string]string) (Provider, error) {
	if err := checkSettings("vault-transit", s, []string{"addr", "key"},
		[]string{"mount", "namespace", "token_file", "token_env", "ca_file"}); err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimRight(s["addr"], "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("vault-transit: addr %q is not an http(s) address", s["addr"])
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("vault-transit: %s would send the token and the key in the clear; use https", s["addr"])
	}
	// The key is one name; a mount may be nested ("team/transit").
	if strings.ContainsAny(s["key"], "/?#%") || s["key"] == "." || s["key"] == ".." {
		return nil, fmt.Errorf("vault-transit: key %q is not a name", s["key"])
	}
	if strings.ContainsAny(s["mount"], "?#%") || strings.Contains(s["mount"], "..") {
		return nil, fmt.Errorf("vault-transit: mount %q is not a path", s["mount"])
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if s["ca_file"] != "" {
		pem, err := os.ReadFile(s["ca_file"])
		if err != nil {
			return nil, fmt.Errorf("vault-transit: reading ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("vault-transit: no certificate in %s", s["ca_file"])
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &transit{s: copySettings(s), base: u, client: &http.Client{Transport: tr, Timeout: requestTimeout}}, nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (t *transit) Name() string { return "vault-transit" }

func (t *transit) mount() string {
	if m := strings.Trim(t.s["mount"], "/"); m != "" {
		return m
	}
	return "transit"
}

func (t *transit) Describe() string {
	return fmt.Sprintf("Vault Transit at %s, key %s/%s", t.base.Redacted(), t.mount(), t.s["key"])
}

func (t *transit) Settings() map[string]string { return copySettings(t.s) }

func (t *transit) token() (string, error) {
	if f := t.s["token_file"]; f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("reading the Vault token: %w", err)
		}
		if tok := strings.TrimSpace(string(b)); tok != "" {
			return tok, nil
		}
		return "", fmt.Errorf("the Vault token file %s is empty", f)
	}
	env := t.s["token_env"]
	if env == "" {
		env = "VAULT_TOKEN"
	}
	if tok := strings.TrimSpace(os.Getenv(env)); tok != "" {
		return tok, nil
	}
	return "", fmt.Errorf("no Vault token: set token_file, or %s in the environment", env)
}

// call posts body to /v1/<mount>/<op>/<key> and decodes Vault's "data".
func (t *transit) call(ctx context.Context, op string, body any, out any) error {
	tok, err := t.token()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	buf, _ := json.Marshal(body)
	u := *t.base
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/" + t.mount() + "/" + op + "/" + url.PathEscape(t.s["key"])
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", tok)
	req.Header.Set("X-Vault-Request", "true")
	if ns := t.s["namespace"]; ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("reaching Vault at %s: %w", t.base.Redacted(), err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(data, &e)
		msg := strings.Join(e.Errors, "; ")
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return fmt.Errorf("Vault answered %s: %s", resp.Status, msg)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &env); err != nil || len(env.Data) == 0 {
		return fmt.Errorf("Vault's answer has no data: %s", strings.TrimSpace(string(data)))
	}
	return json.Unmarshal(env.Data, out)
}

func (t *transit) Wrap(ctx context.Context, key []byte) (string, string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
		KeyVersion int    `json:"key_version"`
	}
	err := t.call(ctx, "encrypt", map[string]string{"plaintext": base64.StdEncoding.EncodeToString(key)}, &out)
	if err == nil && !strings.HasPrefix(out.Ciphertext, "vault:") {
		err = fmt.Errorf("Vault gave back %q, not a Transit ciphertext", out.Ciphertext)
	}
	if err != nil {
		return "", "", &Error{Provider: t.Name(), Op: "wrap", Err: err}
	}
	version := out.KeyVersion
	if version == 0 {
		fmt.Sscanf(strings.TrimPrefix(out.Ciphertext, "vault:v"), "%d", &version)
	}
	return out.Ciphertext, fmt.Sprintf("%s %s/%s v%d", t.base.Host, t.mount(), t.s["key"], version), nil
}

func (t *transit) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	err := t.call(ctx, "decrypt", map[string]string{"ciphertext": wrapped}, &out)
	if err != nil {
		return nil, &Error{Provider: t.Name(), Op: "unwrap", Err: err}
	}
	key, err := base64.StdEncoding.DecodeString(out.Plaintext)
	if err != nil {
		return nil, &Error{Provider: t.Name(), Op: "unwrap", Err: errors.New("Vault's plaintext is not base64")}
	}
	return key, nil
}
