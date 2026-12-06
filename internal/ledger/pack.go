// SPDX-License-Identifier: AGPL-3.0-or-later

package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
)

// A signed document (review follow-up A4's audit pack): a JSON body, and a
// signature over its SHA-256 by the anchor key, the Ed25519 key that already
// signs the anchors. The hash is of the body in a canonical form: decoded,
// numbers kept as written, and encoded again by Go with object keys sorted,
// no insignificant white space and Go's string escaping. A pack pretty-printed,
// re-saved by another JSON tool or a browser still checks; a changed value,
// key or array does not. Documented in docs/ledger-anchor-format.md.

// PackSignatureVersion starts what a pack's signature covers.
const PackSignatureVersion = "fox-signed-document/1"

// SignedDocument is the envelope.
type SignedDocument struct {
	Format    string          `json:"format"`
	Body      json.RawMessage `json:"body"`
	Signature PackSignature   `json:"signature"`
}

// PackSignature is the signature, with the public key it checks against.
type PackSignature struct {
	Algorithm string `json:"algorithm"` // ed25519
	Hash      string `json:"hash"`      // SHA-256 of the canonical body, hex
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"` // PEM, as fox-verify --pubkey reads
	Signature string `json:"signature"` // base64
}

func packPayload(format, hash, keyID string) []byte {
	return []byte(PackSignatureVersion + "\n" + format + "\n" + hash + "\n" + keyID + "\n")
}

// CanonicalJSON is a JSON value's canonical form, as BodyHash hashes it.
func CanonicalJSON(body []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the body is not JSON: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("the body is not one JSON value")
	}
	return json.Marshal(v)
}

// BodyHash is the hash a document's body is signed by: SHA-256 of its
// canonical form.
func BodyHash(body []byte) (string, error) {
	c, err := CanonicalJSON(body)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return hex.EncodeToString(h[:]), nil
}

// SignDocument signs body as a document of format, and answers the envelope
// and the body's hash.
func SignDocument(format string, body []byte, key ed25519.PrivateKey) (SignedDocument, error) {
	hash, err := BodyHash(body)
	if err != nil {
		return SignedDocument{}, err
	}
	pub := key.Public().(ed25519.PublicKey)
	sig := PackSignature{Algorithm: "ed25519", Hash: hash, KeyID: KeyID(pub), PublicKey: string(EncodePublicKey(pub))}
	sig.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, packPayload(format, hash, sig.KeyID)))
	return SignedDocument{Format: format, Body: body, Signature: sig}, nil
}

// DocumentCheck is what checking a signed document found.
type DocumentCheck struct {
	Format   string   `json:"format"`
	Hash     string   `json:"hash"`
	KeyID    string   `json:"keyId"`
	Pinned   bool     `json:"pinned"` // checked against a public key given separately
	OK       bool     `json:"ok"`
	Problems []string `json:"problems"`
	Notes    []string `json:"notes"`
}

// VerifyDocument checks a signed document: the body against its hash, the
// signature against the public key, and, given pinned, that key against the
// one the verifier holds. The public key inside proves only that the document
// was not changed after signing; pinned proves who signed it.
func VerifyDocument(data []byte, pinned ed25519.PublicKey) (DocumentCheck, error) {
	var d SignedDocument
	if err := json.Unmarshal(data, &d); err != nil {
		return DocumentCheck{}, fmt.Errorf("not a signed document: %w", err)
	}
	c := DocumentCheck{Format: d.Format, Hash: d.Signature.Hash, KeyID: d.Signature.KeyID, Problems: []string{}, Notes: []string{}}
	if len(d.Body) == 0 || d.Signature.Signature == "" {
		return c, fmt.Errorf("not a signed document: it has no body or no signature")
	}
	if d.Signature.Algorithm != "ed25519" {
		c.Problems = append(c.Problems, fmt.Sprintf("signed with %q, not ed25519", d.Signature.Algorithm))
	}
	hash, err := BodyHash(d.Body)
	if err != nil {
		c.Problems = append(c.Problems, err.Error())
	} else if hash != d.Signature.Hash {
		c.Problems = append(c.Problems, fmt.Sprintf("the body was changed after it was signed: its SHA-256 is %s, the signature's %s", hash, d.Signature.Hash))
	}
	blk, _ := pem.Decode([]byte(d.Signature.PublicKey))
	var pub ed25519.PublicKey
	if blk == nil || blk.Type != pubPEM || len(blk.Bytes) != ed25519.PublicKeySize {
		c.Problems = append(c.Problems, "the public key in the signature cannot be read")
	} else {
		pub = ed25519.PublicKey(blk.Bytes)
		if KeyID(pub) != d.Signature.KeyID {
			c.Problems = append(c.Problems, fmt.Sprintf("the key id %s is not the public key's (%s)", d.Signature.KeyID, KeyID(pub)))
		}
	}
	if pinned != nil {
		c.Pinned = true
		if KeyID(pinned) != d.Signature.KeyID {
			c.Problems = append(c.Problems, fmt.Sprintf("signed by key %s, not the key given (%s)", d.Signature.KeyID, KeyID(pinned)))
		}
		pub = pinned
	} else {
		c.Notes = append(c.Notes, "checked against the public key inside the document: it shows the document was not changed after signing; give the install's key (--pubkey) to show who signed it")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature.Signature)
	if err != nil {
		c.Problems = append(c.Problems, "the signature is not base64")
	} else if pub != nil && !ed25519.Verify(pub, packPayload(d.Format, d.Signature.Hash, d.Signature.KeyID), sig) {
		c.Problems = append(c.Problems, "the signature does not match: the document, its hash or its key id was changed")
	}
	c.OK = len(c.Problems) == 0
	if c.OK {
		c.Notes = append(c.Notes, "signed by key "+d.Signature.KeyID+"; body SHA-256 "+strings.ToLower(d.Signature.Hash))
	}
	return c, nil
}
