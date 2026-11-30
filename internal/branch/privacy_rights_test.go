// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"testing"
)

func TestACorrectionNamesAColumn(t *testing.T) {
	got, err := ParseRectifySet("public.customers.email = new@example.eu")
	if err != nil || got.Place() != "public.customers.email" || got.Value != " new@example.eu" {
		t.Fatalf("parsed: %v %+v", err, got)
	}
	for _, bad := range []string{"public.customers.email", "public.customers=x", "customers.phone=+49 1", "=x"} {
		if _, err := ParseRectifySet(bad); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
