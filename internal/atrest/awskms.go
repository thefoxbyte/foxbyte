// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// kms is AWS KMS: Encrypt and Decrypt on a customer-managed key, the key never
// leaving KMS. It is written on the standard library, signing requests with
// Signature Version 4 itself, so the engine carries no SDK.
//
// Settings:
//   - key: the key's ARN or an alias ARN (or an id or alias, with region);
//   - region: when the key is not an ARN;
//   - endpoint: a VPC endpoint or a KMS-compatible service;
//   - profile: a profile in the shared credentials file;
//   - context: the encryption context, "name=value[,name=value]", fixed at
//     setup and needed again for every unwrap.
//
// Credentials come from the environment (AWS_ACCESS_KEY_ID,
// AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN), else the shared credentials
// file, else the machine's role through the instance metadata service
// (IMDSv2).
type kms struct {
	s        map[string]string
	region   string
	endpoint *url.URL
	context  map[string]string
	client   *http.Client
	now      func() time.Time
}

// defaultKMSContext binds a wrapped key to this use: KMS refuses to decrypt it
// without the same context, and CloudTrail records it with every call. It is
// kept in the boot file, and carries no product name, so a rename never
// changes it.
const defaultKMSContext = "purpose=db-encryption-at-rest"

// imdsEndpoint is the instance metadata service; tests point it elsewhere.
var imdsEndpoint = "http://169.254.169.254"

func newKMS(s map[string]string) (Provider, error) {
	if err := checkSettings("aws-kms", s, []string{"key"},
		[]string{"region", "endpoint", "profile", "context"}); err != nil {
		return nil, err
	}
	s = copySettings(s)
	if s["context"] == "" {
		s["context"] = defaultKMSContext
	}
	ctxMap, err := parseKMSContext(s["context"])
	if err != nil {
		return nil, err
	}
	region := s["region"]
	if strings.HasPrefix(s["key"], "arn:") {
		parts := strings.SplitN(s["key"], ":", 6)
		if len(parts) != 6 || parts[2] != "kms" || parts[3] == "" {
			return nil, fmt.Errorf("aws-kms: %q is not a KMS key ARN", s["key"])
		}
		if region != "" && region != parts[3] {
			return nil, fmt.Errorf("aws-kms: the key is in %s, not %s", parts[3], region)
		}
		region = parts[3]
	}
	if region == "" {
		return nil, errors.New("aws-kms: give the key as an ARN, or set region")
	}
	ep := s["endpoint"]
	if ep == "" {
		ep = "https://kms." + region + ".amazonaws.com"
	}
	u, err := url.Parse(strings.TrimRight(ep, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname()))) {
		return nil, fmt.Errorf("aws-kms: endpoint %q must be https (http only to this machine)", ep)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return &kms{s: s, region: region, endpoint: u, context: ctxMap,
		client: &http.Client{Timeout: requestTimeout}, now: time.Now}, nil
}

func parseKMSContext(v string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || k == "" || val == "" {
			return nil, fmt.Errorf("aws-kms: context %q is not name=value[,name=value]", v)
		}
		out[k] = val
	}
	return out, nil
}

func (k *kms) Name() string { return "aws-kms" }

func (k *kms) Describe() string {
	return fmt.Sprintf("AWS KMS key %s (%s)", k.s["key"], k.region)
}

func (k *kms) Settings() map[string]string { return copySettings(k.s) }

func (k *kms) Wrap(ctx context.Context, key []byte) (string, string, error) {
	var out struct {
		CiphertextBlob string `json:"CiphertextBlob"`
		KeyID          string `json:"KeyId"`
	}
	err := k.call(ctx, "Encrypt", map[string]any{
		"KeyId":             k.s["key"],
		"Plaintext":         base64.StdEncoding.EncodeToString(key),
		"EncryptionContext": k.context,
	}, &out)
	if err == nil && out.CiphertextBlob == "" {
		err = errors.New("KMS gave back no ciphertext")
	}
	if err != nil {
		return "", "", &Error{Provider: k.Name(), Op: "wrap", Err: err}
	}
	id := out.KeyID
	if id == "" {
		id = k.s["key"]
	}
	return out.CiphertextBlob, id, nil
}

func (k *kms) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	var out struct {
		Plaintext string `json:"Plaintext"`
	}
	err := k.call(ctx, "Decrypt", map[string]any{
		"KeyId":             k.s["key"],
		"CiphertextBlob":    wrapped,
		"EncryptionContext": k.context,
	}, &out)
	if err != nil {
		return nil, &Error{Provider: k.Name(), Op: "unwrap", Err: err}
	}
	key, err := base64.StdEncoding.DecodeString(out.Plaintext)
	if err != nil {
		return nil, &Error{Provider: k.Name(), Op: "unwrap", Err: errors.New("KMS's plaintext is not base64")}
	}
	return key, nil
}

func (k *kms) call(ctx context.Context, action string, body any, out any) error {
	creds, err := awsCredentials(ctx, k.s["profile"])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	buf, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.endpoint.String(), bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+action)
	signV4(req, buf, creds, k.region, "kms", k.now().UTC())
	resp, err := k.client.Do(req)
	if err != nil {
		return fmt.Errorf("reaching KMS at %s: %w", k.endpoint.Host, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
			Msg     string `json:"Message"`
		}
		_ = json.Unmarshal(data, &e)
		typ := e.Type
		if i := strings.LastIndex(typ, "#"); i >= 0 {
			typ = typ[i+1:]
		}
		msg := e.Message
		if msg == "" {
			msg = e.Msg
		}
		if typ == "" && msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return fmt.Errorf("KMS answered %s: %s", resp.Status, strings.TrimSpace(typ+": "+msg))
	}
	return json.Unmarshal(data, out)
}

// awsCreds are one set of AWS credentials.
type awsCreds struct {
	AccessKey, SecretKey, Token string
}

// awsCredentials finds credentials the way the AWS tools do, in their order:
// the environment, the shared credentials file, the instance's role.
func awsCredentials(ctx context.Context, profile string) (awsCreds, error) {
	if id, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" && profile == "" {
		return awsCreds{id, secret, os.Getenv("AWS_SESSION_TOKEN")}, nil
	}
	if c, ok, err := sharedCredentials(profile); err != nil {
		return awsCreds{}, err
	} else if ok {
		return c, nil
	}
	if profile != "" {
		return awsCreds{}, fmt.Errorf("aws-kms: no profile %q in the shared credentials file", profile)
	}
	c, err := imdsCredentials(ctx)
	if err != nil {
		return awsCreds{}, fmt.Errorf("aws-kms: no credentials: none in the environment or the shared credentials file, and the instance role gave none (%v)", err)
	}
	return c, nil
}

func sharedCredentials(profile string) (awsCreds, bool, error) {
	path := os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return awsCreds{}, false, nil
		}
		path = filepath.Join(home, ".aws", "credentials")
	}
	if profile == "" {
		profile = os.Getenv("AWS_PROFILE")
	}
	if profile == "" {
		profile = "default"
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return awsCreds{}, false, nil
	}
	if err != nil {
		return awsCreds{}, false, fmt.Errorf("aws-kms: reading %s: %w", path, err)
	}
	defer f.Close()
	var c awsCreds
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.TrimSpace(line[1:len(line)-1]) == profile
			continue
		}
		if !in {
			continue
		}
		name, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(name) {
		case "aws_access_key_id":
			c.AccessKey = strings.TrimSpace(val)
		case "aws_secret_access_key":
			c.SecretKey = strings.TrimSpace(val)
		case "aws_session_token":
			c.Token = strings.TrimSpace(val)
		}
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return awsCreds{}, false, nil
	}
	return c, true, nil
}

// imdsCredentials asks the instance metadata service (IMDSv2: a session token
// first) for the role's temporary credentials.
func imdsCredentials(ctx context.Context) (awsCreds, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := &http.Client{}
	do := func(method, path, token string) (string, error) {
		req, err := http.NewRequestWithContext(ctx, method, imdsEndpoint+path, nil)
		if err != nil {
			return "", err
		}
		if token == "" {
			req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
		} else {
			req.Header.Set("X-aws-ec2-metadata-token", token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%s %s: %s", method, path, resp.Status)
		}
		return strings.TrimSpace(string(b)), nil
	}
	token, err := do(http.MethodPut, "/latest/api/token", "")
	if err != nil {
		return awsCreds{}, err
	}
	const base = "/latest/meta-data/iam/security-credentials/"
	role, err := do(http.MethodGet, base, token)
	if err != nil {
		return awsCreds{}, err
	}
	role = strings.TrimSpace(strings.SplitN(role, "\n", 2)[0])
	if role == "" {
		return awsCreds{}, errors.New("the instance has no role")
	}
	raw, err := do(http.MethodGet, base+url.PathEscape(role), token)
	if err != nil {
		return awsCreds{}, err
	}
	var c struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil || c.AccessKeyID == "" {
		return awsCreds{}, errors.New("the instance role's credentials could not be read")
	}
	return awsCreds{c.AccessKeyID, c.SecretAccessKey, c.Token}, nil
}

// signV4 signs a request with AWS Signature Version 4: the content type, the
// host, the date, the session token and every x-amz-* header are signed.
func signV4(req *http.Request, body []byte, c awsCreds, region, service string, t time.Time) {
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	if c.Token != "" {
		req.Header.Set("X-Amz-Security-Token", c.Token)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string]string{"host": host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			values[lk] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
		}
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + values[n] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	bodyHash := sha256.Sum256(body)
	canonical := strings.Join([]string{
		req.Method, path, req.URL.RawQuery, canonHeaders.String(), signed, hex.EncodeToString(bodyHash[:]),
	}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	h := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	key := hmacSHA256([]byte("AWS4"+c.SecretKey), day)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.AccessKey, scope, signed, sig))
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
