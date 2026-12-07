// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// sdfAt moves the SDF status and the transfers settings into a test's own
// directory.
func sdfAt(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oldS, oldT := sdfPathFn, transfersPathFn
	sdfPathFn = func() string { return filepath.Join(dir, "sdf.json") }
	transfersPathFn = func() string { return filepath.Join(dir, "transfers.json") }
	t.Cleanup(func() { sdfPathFn, transfersPathFn = oldS, oldT })
}

func sdfClockAt(t *testing.T, d time.Time) {
	t.Helper()
	old := sdfNow
	sdfNow = func() time.Time { return d }
	t.Cleanup(func() { sdfNow = old })
}

// Rule 13(1): once in every twelve months, counted from the notification.
func TestSDFCyclesCountFromTheNotification(t *testing.T) {
	n := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		now  time.Time
		want int
	}{
		{time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC), 1}, // before: the first, upcoming
		{n, 1}, // the day itself
		{time.Date(2028, 5, 31, 23, 0, 0, 0, time.UTC), 1}, // the last hour of the first
		{time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC), 2},
		{time.Date(2031, 1, 15, 0, 0, 0, 0, time.UTC), 4},
	} {
		if got := currentCycle(n, c.now); got != c.want {
			t.Errorf("%s: cycle %d, want %d", c.now.Format("2006-01-02"), got, c.want)
		}
	}
	// A notification on 29 February: the cycles still follow the date.
	leap := time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)
	if s, e := cycleBounds(leap, 2); s.Format("2006-01-02") != "2029-03-01" || e.Format("2006-01-02") != "2030-03-01" {
		t.Errorf("leap: %s to %s", s, e)
	}
}

// Without a licence nothing is set; reading is free.
func TestSDFNeedsTheLicenceToSet(t *testing.T) {
	sdfAt(t)
	if _, err := SetSDF(nil, SDFSet{Notified: "2027-06-01"}, "a"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("set without a licence: %v", err)
	}
	if _, err := SetPlaceCountry(nil, PlaceBackup, "IN", "r", "a"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("a country without a licence: %v", err)
	}
	if _, err := MarkIndiaOnly(nil, "public.t", "r", "a", false); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("India-only without a licence: %v", err)
	}
	if v, err := SDFStatusView(nil); err != nil || v.On || v.Current != nil {
		t.Fatalf("read: %v %+v", err, v)
	}
	// With no status, a period is the last twelve months; a cycle number is refused.
	sdfClockAt(t, time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC))
	if c, s, u, err := SDFPeriod("", time.Time{}, time.Time{}); err != nil || c != 0 || u.Sub(s) < 365*24*time.Hour {
		t.Fatalf("default period: %v %d %s %s", err, c, s, u)
	}
	if _, _, _, err := SDFPeriod("2", time.Time{}, time.Time{}); !errors.Is(err, ErrNotSDF) {
		t.Fatalf("a cycle with no status: %v", err)
	}
	if _, _, _, err := SDFPeriod("", time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("backwards: %v", err)
	}
}

// A country is suggested from a cloud region, never from a custom endpoint.
func TestCountriesSuggestedFromCloudRegions(t *testing.T) {
	for _, c := range []struct{ endpoint, region, want string }{
		{"https://s3.ap-south-1.amazonaws.com", "ap-south-1", "IN"},
		{"https://s3.eu-west-1.amazonaws.com", "us-east-1", "IE"}, // the host names the region
		{"https://acme.s3.ap-south-2.amazonaws.com", "", "IN"},
		{"https://s3.amazonaws.com", "eu-central-1", "DE"},
		{"", "eu-west-2", "GB"},
		{"https://storage.googleapis.com", "asia-south1", "IN"},
		{"https://storage.googleapis.com", "eu", ""}, // a multi-region is not a country
		{"https://acme.blob.core.windows.net", "centralindia", "IN"},
		{"http://minio:9000", "us-east-1", ""},
		{"https://backups.acme.in", "ap-south-1", ""},
		{"https://hooks.example/fox", "", ""},
	} {
		if got := SuggestCountry(c.endpoint, c.region); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.endpoint, c.region, got, c.want)
		}
	}
	if _, err := checkCountry("XX"); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("XX: %v", err)
	}
	if c, err := checkCountry(" ie "); err != nil || c != "IE" {
		t.Errorf("ie: %v %q", err, c)
	}
}
