// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Provider wraps and unwraps the data key with a key the customer holds.
type Provider interface {
	// Name is the provider's name in the boot file and on the command line.
	Name() string
	// Describe says where the key is, without any secret.
	Describe() string
	// Settings are what the boot file keeps to make the provider again:
	// never a secret, only where to find one.
	Settings() map[string]string
	// Wrap returns the wrapped key in the provider's text form, and the
	// provider's id for the key that wrapped it.
	Wrap(ctx context.Context, key []byte) (wrapped, keyID string, err error)
	// Unwrap returns the data key.
	Unwrap(ctx context.Context, wrapped string) ([]byte, error)
}

// Error is a provider refusing or failing, with which one and what it said,
// so `fox start` can say why it did not unlock.
type Error struct {
	Provider string
	Op       string // "wrap" or "unwrap"
	Err      error
}

func (e *Error) Error() string {
	return fmt.Sprintf("the key provider %s could not %s the data key: %v", e.Provider, e.Op, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// requestTimeout bounds one call to a provider; a provider that does not
// answer must not hold up a start for ever.
const requestTimeout = 30 * time.Second

// makers are the providers this build has.
var makers = map[string]func(map[string]string) (Provider, error){
	"vault-transit": newTransit,
	"aws-kms":       newKMS,
	"command":       newCommand,
	"pkcs11":        newPKCS11,
}

// Providers lists the providers by name.
func Providers() []string {
	names := make([]string, 0, len(makers))
	for n := range makers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// New makes the named provider from its settings.
func New(name string, settings map[string]string) (Provider, error) {
	mk, ok := makers[name]
	if !ok {
		return nil, fmt.Errorf("no key provider %q in this build (there are %s)", name, strings.Join(Providers(), ", "))
	}
	s := map[string]string{}
	for k, v := range settings {
		if v != "" {
			s[k] = v
		}
	}
	return mk(s)
}

// checkSettings refuses a setting the provider does not know, so a typo is
// not silently ignored, and one it needs that is missing.
func checkSettings(provider string, s map[string]string, required, optional []string) error {
	known := map[string]bool{}
	for _, k := range append(append([]string{}, required...), optional...) {
		known[k] = true
	}
	var unknown []string
	for k := range s {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("%s: unknown setting %s (it takes %s)", provider, strings.Join(unknown, ", "),
			strings.Join(append(append([]string{}, required...), optional...), ", "))
	}
	for _, k := range required {
		if s[k] == "" {
			return fmt.Errorf("%s: %s is required", provider, k)
		}
	}
	return nil
}

// copySettings returns a copy, so a caller cannot change a provider's.
func copySettings(s map[string]string) map[string]string {
	out := make(map[string]string, len(s))
	for k, v := range s {
		out[k] = v
	}
	return out
}
