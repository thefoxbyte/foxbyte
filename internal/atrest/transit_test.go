// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeTransit is a Vault Transit engine: AES-GCM under a key it keeps, the
// token checked, and a switch to revoke.
type fakeTransit struct {
	mu        sync.Mutex
	key       []byte
	token     string
	revoked   bool
	namespace string
	paths     []string
}

func newFakeTransit(t *testing.T, token string) (*fakeTransit, *httptest.Server) {
	f := &fakeTransit{key: make([]byte, 32), token: token}
	rand.Read(f.key)
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeTransit) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	f.namespace = r.Header.Get("X-Vault-Namespace")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string][]string{"errors": {msg}})
	}
	if r.Header.Get("X-Vault-Token") != f.token || f.revoked {
		fail(403, "permission denied")
		return
	}
	var in map[string]string
	json.NewDecoder(r.Body).Decode(&in)
	block, _ := aes.NewCipher(f.key)
	gcm, _ := cipher.NewGCM(block)
	switch {
	case strings.HasSuffix(r.URL.Path, "/encrypt/fox-data"):
		pt, err := base64.StdEncoding.DecodeString(in["plaintext"])
		if err != nil {
			fail(400, "plaintext must be base64")
			return
		}
		nonce := make([]byte, gcm.NonceSize())
		rand.Read(nonce)
		ct := "vault:v3:" + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, pt, nil))
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ciphertext": ct, "key_version": 3}})
	case strings.HasSuffix(r.URL.Path, "/decrypt/fox-data"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(in["ciphertext"], "vault:v3:"))
		if err != nil || len(raw) < gcm.NonceSize() {
			fail(400, "invalid ciphertext")
			return
		}
		pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
		if err != nil {
			fail(400, "cipher: message authentication failed")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
	default:
		fail(404, "no handler for route")
	}
}

func TestTransitRoundTrip(t *testing.T) {
	f, srv := newFakeTransit(t, "s.tok")
	tokFile := filepath.Join(t.TempDir(), "vt")
	os.WriteFile(tokFile, []byte("s.tok\n"), 0o600)
	p, err := New("vault-transit", map[string]string{"addr": srv.URL, "key": "fox-data", "token_file": tokFile, "namespace": "team-a"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := SelfTest(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(id, "transit/fox-data v3") {
		t.Fatalf("key id %q", id)
	}
	key, _ := NewDataKey()
	b, err := Seal(context.Background(), p, key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.Wrapped, "vault:v3:") || b.Settings["token_file"] != tokFile {
		t.Fatalf("boot: %+v", b)
	}
	if raw, _ := json.Marshal(b); bytes.Contains(raw, []byte("s.tok")) {
		t.Fatal("the token is in the boot file")
	}
	got, err := Open(context.Background(), b)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Open: %v", err)
	}
	if f.namespace != "team-a" || f.paths[0] != "/v1/transit/encrypt/fox-data" {
		t.Fatalf("request: ns %q paths %v", f.namespace, f.paths)
	}

	// revoked at Vault: the next unlock fails, saying who and why
	f.revoked = true
	_, err = Open(context.Background(), b)
	if err == nil || !strings.Contains(err.Error(), "vault-transit could not unwrap") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("revoked: %v", err)
	}
}

func TestTransitTokenFromEnvAndMount(t *testing.T) {
	f, srv := newFakeTransit(t, "env-tok")
	t.Setenv("MY_VT", "env-tok")
	p, err := New("vault-transit", map[string]string{"addr": srv.URL + "/", "key": "fox-data", "token_env": "MY_VT", "mount": "team/transit"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SelfTest(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if f.paths[0] != "/v1/team/transit/encrypt/fox-data" {
		t.Fatalf("path %v", f.paths)
	}
	t.Setenv("MY_VT", "")
	if _, err := SelfTest(context.Background(), p); err == nil || !strings.Contains(err.Error(), "no Vault token") {
		t.Fatalf("no token: %v", err)
	}
}

func TestTransitRefusesPlainHTTPAndBadNames(t *testing.T) {
	for _, s := range []map[string]string{
		{"addr": "http://vault.example.com:8200", "key": "k"},
		{"addr": "ftp://vault", "key": "k"},
		{"addr": "https://vault", "key": "a/b"},
		{"addr": "https://vault", "key": "k", "mount": "../sys"},
	} {
		if _, err := New("vault-transit", s); err == nil {
			t.Errorf("accepted %v", s)
		}
	}
	for _, a := range []string{"http://127.0.0.1:8200", "http://localhost:8200", "https://vault.example.com"} {
		if _, err := New("vault-transit", map[string]string{"addr": a, "key": "k"}); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

func TestTransitCAFile(t *testing.T) {
	_, srv := newFakeTransit(t, "tok")
	tls := httptest.NewTLSServer(srv.Config.Handler)
	defer tls.Close()
	t.Setenv("VAULT_TOKEN", "tok")
	// without the CA, the certificate is not trusted
	p, _ := New("vault-transit", map[string]string{"addr": tls.URL, "key": "fox-data"})
	if _, err := SelfTest(context.Background(), p); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate: %v", err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeCertPEM(t, ca, tls)
	p, err := New("vault-transit", map[string]string{"addr": tls.URL, "key": "fox-data", "ca_file": ca})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SelfTest(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}
