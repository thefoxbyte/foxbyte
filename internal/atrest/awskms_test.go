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
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestSignV4MatchesTheAWSCLI checks the signature against a request the AWS
// CLI (2.35.7, botocore) signed: a KMS Encrypt captured at a local listener,
// with the documentation's example keys.
func TestSignV4MatchesTheAWSCLI(t *testing.T) {
	body := []byte(`{"KeyId": "arn:aws:kms:ap-south-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", "Plaintext": "c2l4dGVlbi1ieXRlLWtleQ==", "EncryptionContext": {"purpose": "foxbyte-at-rest"}}`)
	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18777/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService.Encrypt")
	when, _ := time.Parse("20060102T150405Z", "20261207T203729Z")
	signV4(req, body, awsCreds{"AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "tok123"}, "ap-south-1", "kms", when)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261207/ap-south-1/kms/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, " +
		"Signature=0b75ef80f1d6a27e4eeef52acefb4f6d49ae835f45c0846ece960c39b5e67dbd"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("signature differs from the AWS CLI's:\n got %s\nwant %s", got, want)
	}
}

// fakeKMS is KMS's Encrypt and Decrypt: it checks every request's signature
// by signing it again, and binds each ciphertext to its encryption context.
type fakeKMS struct {
	key     []byte
	creds   awsCreds
	denied  bool
	targets []string
}

func newFakeKMS(t *testing.T, c awsCreds) (*fakeKMS, *httptest.Server) {
	f := &fakeKMS{key: make([]byte, 32), creds: c}
	rand.Read(f.key)
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeKMS) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	fail := func(code int, typ, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"__type": "com.amazonaws.kms#" + typ, "message": msg})
	}
	again, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.Path, bytes.NewReader(body))
	again.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	again.Header.Set("X-Amz-Target", r.Header.Get("X-Amz-Target"))
	when, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	signV4(again, body, f.creds, "ap-south-1", "kms", when)
	if again.Header.Get("Authorization") != r.Header.Get("Authorization") {
		fail(400, "InvalidSignatureException", "The request signature we calculated does not match")
		return
	}
	f.targets = append(f.targets, r.Header.Get("X-Amz-Target"))
	if f.denied {
		fail(400, "AccessDeniedException", "User is not authorized to perform kms:Decrypt")
		return
	}
	var in struct {
		KeyID             string            `json:"KeyId"`
		Plaintext         string            `json:"Plaintext"`
		CiphertextBlob    string            `json:"CiphertextBlob"`
		EncryptionContext map[string]string `json:"EncryptionContext"`
	}
	json.Unmarshal(body, &in)
	aad, _ := json.Marshal(in.EncryptionContext)
	block, _ := aes.NewCipher(f.key)
	gcm, _ := cipher.NewGCM(block)
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.Encrypt":
		pt, _ := base64.StdEncoding.DecodeString(in.Plaintext)
		nonce := make([]byte, gcm.NonceSize())
		rand.Read(nonce)
		json.NewEncoder(w).Encode(map[string]string{
			"CiphertextBlob": base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, pt, aad)),
			"KeyId":          "arn:aws:kms:ap-south-1:111122223333:key/k-1",
		})
	case "TrentService.Decrypt":
		raw, _ := base64.StdEncoding.DecodeString(in.CiphertextBlob)
		if len(raw) < gcm.NonceSize() {
			fail(400, "InvalidCiphertextException", "")
			return
		}
		pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
		if err != nil {
			fail(400, "InvalidCiphertextException", "")
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"Plaintext": base64.StdEncoding.EncodeToString(pt), "KeyId": in.KeyID})
	}
}

func clearAWSEnv(t *testing.T) {
	for _, v := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"} {
		t.Setenv(v, "")
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	old := imdsEndpoint
	imdsEndpoint = "http://127.0.0.1:1" // nothing there
	t.Cleanup(func() { imdsEndpoint = old })
}

const testARN = "arn:aws:kms:ap-south-1:111122223333:key/k-1"

func TestKMSRoundTripWithEnvCredentials(t *testing.T) {
	clearAWSEnv(t)
	c := awsCreds{"AKIAENV", "secret-env", "session-1"}
	f, srv := newFakeKMS(t, c)
	t.Setenv("AWS_ACCESS_KEY_ID", c.AccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", c.SecretKey)
	t.Setenv("AWS_SESSION_TOKEN", c.Token)
	p, err := New("aws-kms", map[string]string{"key": testARN, "endpoint": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if p.Settings()["context"] != "purpose=db-encryption-at-rest" {
		t.Fatalf("the context is not fixed in the settings: %v", p.Settings())
	}
	key, _ := NewDataKey()
	b, err := Seal(context.Background(), p, key)
	if err != nil {
		t.Fatal(err)
	}
	if b.KeyID != testARN {
		t.Fatalf("key id %q", b.KeyID)
	}
	if raw, _ := json.Marshal(b); bytes.Contains(raw, []byte("secret-env")) || bytes.Contains(raw, []byte("session-1")) {
		t.Fatal("credentials are in the boot file")
	}
	got, err := Open(context.Background(), b)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Open: %v", err)
	}
	if !reflect.DeepEqual(f.targets, []string{"TrentService.Encrypt", "TrentService.Decrypt"}) {
		t.Fatalf("targets %v", f.targets)
	}

	// another context does not decrypt it
	b2 := b
	b2.Settings = map[string]string{"key": testARN, "endpoint": srv.URL, "context": "purpose=other"}
	if _, err := Open(context.Background(), b2); err == nil || !strings.Contains(err.Error(), "InvalidCiphertextException") {
		t.Fatalf("another context: %v", err)
	}

	// the key disabled or the grant removed: refused, and said so
	f.denied = true
	_, err = Open(context.Background(), b)
	if err == nil || !strings.Contains(err.Error(), "aws-kms could not unwrap") || !strings.Contains(err.Error(), "AccessDeniedException: User is not authorized") {
		t.Fatalf("denied: %v", err)
	}
}

func TestKMSSharedCredentialsFile(t *testing.T) {
	clearAWSEnv(t)
	c := awsCreds{"AKIAFILE", "secret-file", ""}
	_, srv := newFakeKMS(t, c)
	file := filepath.Join(t.TempDir(), "credentials")
	os.WriteFile(file, []byte("[default]\naws_access_key_id = WRONG\naws_secret_access_key = wrong\n\n[fox]\n# the at-rest key\naws_access_key_id = AKIAFILE\naws_secret_access_key = secret-file\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", file)
	p, _ := New("aws-kms", map[string]string{"key": testARN, "endpoint": srv.URL, "profile": "fox"})
	if _, err := SelfTest(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	p, _ = New("aws-kms", map[string]string{"key": testARN, "endpoint": srv.URL, "profile": "nope"})
	if _, err := SelfTest(context.Background(), p); err == nil || !strings.Contains(err.Error(), `no profile "nope"`) {
		t.Fatalf("missing profile: %v", err)
	}
}

func TestKMSInstanceRole(t *testing.T) {
	clearAWSEnv(t)
	c := awsCreds{"ASIAROLE", "secret-role", "role-token"}
	_, srv := newFakeKMS(t, c)
	var sawToken bool
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" && r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "":
			io.WriteString(w, "imds-session")
		case r.Header.Get("X-aws-ec2-metadata-token") != "imds-session":
			w.WriteHeader(401)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			sawToken = true
			io.WriteString(w, "fox-host-role\n")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/fox-host-role":
			json.NewEncoder(w).Encode(map[string]string{"AccessKeyId": c.AccessKey, "SecretAccessKey": c.SecretKey, "Token": c.Token})
		default:
			w.WriteHeader(404)
		}
	}))
	defer imds.Close()
	imdsEndpoint = imds.URL
	p, _ := New("aws-kms", map[string]string{"key": testARN, "endpoint": srv.URL})
	if _, err := SelfTest(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !sawToken {
		t.Fatal("IMDSv2's session token was not used")
	}

	imdsEndpoint = "http://127.0.0.1:1"
	if _, err := SelfTest(context.Background(), p); err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Fatalf("no credentials anywhere: %v", err)
	}
}

func TestKMSSettings(t *testing.T) {
	bad := []map[string]string{
		{"key": "arn:aws:s3:::bucket"},
		{"key": "alias/fox"}, // no region
		{"key": testARN, "region": "eu-west-1"},
		{"key": testARN, "endpoint": "http://kms.internal:443"},
		{"key": testARN, "context": "purpose"},
	}
	for _, s := range bad {
		if _, err := New("aws-kms", s); err == nil {
			t.Errorf("accepted %v", s)
		}
	}
	p, err := New("aws-kms", map[string]string{"key": "alias/fox", "region": "eu-west-1", "context": "purpose=a,install=b"})
	if err != nil {
		t.Fatal(err)
	}
	k := p.(*kms)
	if k.endpoint.String() != "https://kms.eu-west-1.amazonaws.com/" || len(k.context) != 2 {
		t.Fatalf("endpoint %s context %v", k.endpoint, k.context)
	}
	if !strings.Contains(p.Describe(), "alias/fox (eu-west-1)") {
		t.Fatal(p.Describe())
	}
}

// writeCertPEM writes a TLS test server's certificate as a CA bundle.
func writeCertPEM(t *testing.T, path string, srv *httptest.Server) {
	t.Helper()
	c := srv.Certificate()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
}
