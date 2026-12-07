// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// The software token's files, sealed (review follow-up B1, design section 4,
// "The software token's files").
//
// A restored vault backup opens only with the keys it was made under. With a
// real HSM those are the customer's, in the HSM. With FoxByte's software token
// they are files in <state>/vault/tokens, opened with the PIN in
// <state>/vault/secret, and nothing copied them anywhere. Export writes them,
// with the PINs, sealed under a passphrase the admin types, for the admin to
// keep somewhere that is neither this machine nor the bucket. Import puts them
// back: on a rebuilt machine, or on a standby's node.

// VaultTokenFormat is the sealed file's format.
const VaultTokenFormat = "fox-vault-token/1"

const vaultPassphraseMin = 12

// scrypt's cost: about a tenth of a second and 32 MiB here, so a guessed
// passphrase costs the same.
const (
	vaultScryptN = 1 << 15
	vaultScryptR = 8
	vaultScryptP = 1
)

// vaultSealed is the sealed file: what it is in the clear, the token's files
// sealed. The header is bound to the seal, so changing it breaks the open.
type vaultSealed struct {
	Format      string    `json:"format"`
	Token       string    `json:"token"`
	Made        time.Time `json:"made"`
	Fingerprint string    `json:"fingerprint"` // of the token's files, to match an export to the token
	KDF         struct {
		Name string `json:"name"`
		N    int    `json:"n"`
		R    int    `json:"r"`
		P    int    `json:"p"`
		Salt []byte `json:"salt"`
	} `json:"kdf"`
	Nonce []byte `json:"nonce"`
	Data  []byte `json:"data"`
}

func (v vaultSealed) aad() []byte {
	return []byte(v.Format + "\n" + v.Token + "\n" + v.Made.UTC().Format(time.RFC3339Nano) + "\n" + v.Fingerprint + "\n")
}

// vaultTokenFiles are the files a token is: every file under tokens/, and the
// two PINs, by their path relative to the vault's directory.
func vaultTokenFiles() ([]string, error) {
	var out []string
	err := filepath.WalkDir(vaultPath("tokens"), func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.Type().IsRegular() {
			rel, _ := filepath.Rel(vaultPath(), p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, f := range []string{"secret/pin", "secret/so-pin"} {
		if _, err := os.Stat(vaultPath(filepath.FromSlash(f))); err == nil {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out, nil
}

// vaultTokenFingerprint names the token's keys as they are now: a key made,
// rotated or destroyed changes it. Only the key objects count: SoftHSM
// rewrites token.object (the token's own record: its flags as well as its
// wrapped key) and its generation counter whenever the service starts, which
// would make an export look stale after every restart; the lock files are
// empty.
func vaultTokenFingerprint() (string, error) {
	files, err := vaultTokenFiles()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n := 0
	for _, f := range files {
		if !strings.HasPrefix(f, "tokens/") || !vaultTokenKeyFile(f) {
			continue
		}
		b, err := os.ReadFile(vaultPath(filepath.FromSlash(f)))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%d\x00", f, len(b))
		h.Write(b)
		n++
	}
	if n == 0 {
		return "", fmt.Errorf("%w: the software token has no files in %s", ErrInvalidRequest, vaultPath("tokens"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

// vaultTokenKeyFile is a key object: <id>.object, not the token's own
// token.object, its generation counter or a lock.
func vaultTokenKeyFile(f string) bool {
	base := path.Base(f)
	return strings.HasSuffix(base, ".object") && base != "token.object"
}

func requireSoftToken() (*VaultConfig, error) {
	if err := requireFeature(edition.Vault); err != nil {
		return nil, err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return nil, err
	}
	if c.HSM != nil {
		return nil, fmt.Errorf("%w: this vault's keys are in the HSM %s, and cannot leave it: the HSM's own replication copies them to the DR site", ErrInvalidRequest, c.HSM.Lib)
	}
	return c, nil
}

// VaultTokenExport seals the software token's files and PINs under the
// passphrase, and records that it was exported, and of which files.
func VaultTokenExport(passphrase string) ([]byte, string, error) {
	c, err := requireSoftToken()
	if err != nil {
		return nil, "", err
	}
	if len([]rune(passphrase)) < vaultPassphraseMin {
		return nil, "", fmt.Errorf("%w: the passphrase is at least %d characters", ErrInvalidRequest, vaultPassphraseMin)
	}
	fp, err := vaultTokenFingerprint()
	if err != nil {
		return nil, "", err
	}
	files, err := vaultTokenFiles()
	if err != nil {
		return nil, "", err
	}
	plain, err := vaultTarGz(files)
	if err != nil {
		return nil, "", err
	}
	v := vaultSealed{Format: VaultTokenFormat, Token: c.Token, Made: time.Now().UTC(), Fingerprint: fp}
	v.KDF.Name, v.KDF.N, v.KDF.R, v.KDF.P = "scrypt", vaultScryptN, vaultScryptR, vaultScryptP
	v.KDF.Salt = make([]byte, 16)
	v.Nonce = make([]byte, 12)
	if _, err := rand.Read(v.KDF.Salt); err != nil {
		return nil, "", err
	}
	if _, err := rand.Read(v.Nonce); err != nil {
		return nil, "", err
	}
	aead, err := vaultAEAD(passphrase, v)
	if err != nil {
		return nil, "", err
	}
	v.Data = aead.Seal(nil, v.Nonce, plain, v.aad())
	out, _ := json.MarshalIndent(v, "", "  ")
	rec, _ := json.Marshal(vaultTokenExportRecord{At: v.Made, Fingerprint: fp})
	if err := writeSecretFile(vaultPath("token-export.json"), rec); err != nil {
		return nil, "", err
	}
	return append(out, '\n'), fp, nil
}

func vaultAEAD(passphrase string, v vaultSealed) (cipher.AEAD, error) {
	if v.KDF.Name != "scrypt" || v.KDF.N < 1<<14 || v.KDF.N > 1<<20 || v.KDF.R < 1 || v.KDF.R > 32 || v.KDF.P < 1 || v.KDF.P > 4 || len(v.KDF.Salt) < 16 {
		return nil, fmt.Errorf("%w: the sealed file's key derivation is not one FoxByte makes", ErrInvalidRequest)
	}
	key, err := scrypt.Key([]byte(passphrase), v.KDF.Salt, v.KDF.N, v.KDF.R, v.KDF.P, 32)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func vaultTarGz(files []string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		b, err := os.ReadFile(vaultPath(filepath.FromSlash(f)))
		if err != nil {
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: f, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// vaultOpenSealed opens a sealed file with the passphrase: the token's label,
// its fingerprint and its files by name.
func vaultOpenSealed(data []byte, passphrase string) (vaultSealed, map[string][]byte, error) {
	var v vaultSealed
	if err := json.Unmarshal(data, &v); err != nil || v.Format != VaultTokenFormat {
		return v, nil, fmt.Errorf("%w: not a sealed vault token (%s)", ErrInvalidRequest, VaultTokenFormat)
	}
	aead, err := vaultAEAD(passphrase, v)
	if err != nil {
		return v, nil, err
	}
	if len(v.Nonce) != aead.NonceSize() {
		return v, nil, fmt.Errorf("%w: the sealed file is damaged", ErrInvalidRequest)
	}
	plain, err := aead.Open(nil, v.Nonce, v.Data, v.aad())
	if err != nil {
		return v, nil, fmt.Errorf("%w: the passphrase does not open it, or the file was changed", ErrInvalidRequest)
	}
	files, err := vaultUntarGz(plain)
	return v, files, err
}

// vaultUntarGz reads the token's files, refusing any name that is not one a
// token is made of: no directory climbing, no link, nothing outside tokens/
// but the two PINs.
func vaultUntarGz(b []byte) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if !vaultTokenName(h.Name) || h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%w: the sealed file holds %q, which is not part of a token", ErrInvalidRequest, h.Name)
		}
		if h.Size > 16<<20 {
			return nil, fmt.Errorf("%w: %s is too large to be part of a token", ErrInvalidRequest, h.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return nil, err
		}
		out[h.Name] = data
	}
	if out["secret/pin"] == nil {
		return nil, fmt.Errorf("%w: the sealed file holds no PIN", ErrInvalidRequest)
	}
	return out, nil
}

func vaultTokenName(n string) bool {
	if n == "secret/pin" || n == "secret/so-pin" {
		return true
	}
	if !strings.HasPrefix(n, "tokens/") || strings.Contains(n, "\\") || path.Clean(n) != n {
		return false
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// VaultTokenImport puts a sealed token's files and PINs in this machine's
// vault directory. A different token already here is replaced only when
// replace is set; the same one is left as it is.
func VaultTokenImport(data []byte, passphrase string, replace bool) (string, string, error) {
	if err := requireFeature(edition.Vault); err != nil {
		return "", "", err
	}
	if c, err := LoadVaultConfig(); err == nil && c.HSM != nil {
		return "", "", fmt.Errorf("%w: this vault uses the HSM %s, not FoxByte's software token", ErrInvalidRequest, c.HSM.Lib)
	}
	v, files, err := vaultOpenSealed(data, passphrase)
	if err != nil {
		return "", "", err
	}
	if cur, err := vaultTokenFingerprint(); err == nil {
		if cur == v.Fingerprint {
			return v.Token, v.Fingerprint, nil
		}
		if !replace {
			return "", "", fmt.Errorf("%w: this machine has another software token (%s, the file's is %s): --replace puts the file's in its place, and values sealed under this one can no longer be read", ErrInvalidRequest, cur, v.Fingerprint)
		}
		if err := os.RemoveAll(vaultPath("tokens")); err != nil {
			return "", "", err
		}
	}
	for _, d := range []string{"", "tokens", "secret"} {
		if err := os.MkdirAll(vaultPath(d), 0o700); err != nil {
			return "", "", err
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := vaultPath(filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", "", err
		}
		body := files[n]
		if err := writeSecretFile(p, body); err != nil {
			return "", "", err
		}
	}
	got, err := vaultTokenFingerprint()
	if err != nil {
		return "", "", err
	}
	if got != v.Fingerprint {
		return "", "", fmt.Errorf("the token's files were written, but read back as %s, not %s", got, v.Fingerprint)
	}
	rec, _ := json.Marshal(vaultTokenExportRecord{At: v.Made, Fingerprint: v.Fingerprint})
	_ = writeSecretFile(vaultPath("token-export.json"), rec)
	return v.Token, v.Fingerprint, nil
}

type vaultTokenExportRecord struct {
	At          time.Time `json:"at"`
	Fingerprint string    `json:"fingerprint"`
}

// VaultTokenState says whether the software token's files are safe elsewhere:
// exported, and not changed since. A vault with an HSM has nothing to export.
type VaultTokenState struct {
	Software    bool      `json:"software"`
	Exported    bool      `json:"exported"`
	ExportedAt  time.Time `json:"exported_at,omitempty"`
	Current     bool      `json:"current"` // the export holds the token as it is now
	Fingerprint string    `json:"fingerprint,omitempty"`
	Advice      string    `json:"advice,omitempty"`
}

// ReadVaultTokenState reads it.
func ReadVaultTokenState() (VaultTokenState, error) {
	c, err := LoadVaultConfig()
	if err != nil {
		return VaultTokenState{}, err
	}
	if c.HSM != nil {
		return VaultTokenState{Current: true}, nil
	}
	s := VaultTokenState{Software: true}
	fp, err := vaultTokenFingerprint()
	if err != nil {
		return s, err
	}
	s.Fingerprint = fp
	if b, err := os.ReadFile(vaultPath("token-export.json")); err == nil {
		var r vaultTokenExportRecord
		if json.Unmarshal(b, &r) == nil {
			s.Exported, s.ExportedAt, s.Current = true, r.At, r.Fingerprint == fp
		}
	}
	switch {
	case !s.Exported:
		s.Advice = fmt.Sprintf("the software token's files have never been exported: a restored vault backup cannot be read without them. Run %s vault token export --out FILE and keep the file off this machine and out of the bucket", brand.CLI)
	case !s.Current:
		s.Advice = fmt.Sprintf("the software token has changed since it was exported on %s (a key made or rotated): export it again with %s vault token export --out FILE", s.ExportedAt.Format("2006-01-02"), brand.CLI)
	}
	return s, nil
}
