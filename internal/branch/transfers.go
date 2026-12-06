// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Where FoxByte sends data (review follow-up A4; DPDP s.16, Rule 13(4)).
//
// Decided 6 Dec 2026: a map of every place FoxByte itself sends data, with its
// endpoint; an admin records each place's country, which FoxByte suggests from
// a cloud region where it can; a table can be marked India-only, and then a
// per-table flow to another country is refused while a flow of the whole
// install (backups) warns.
//
// The countries, the India-only tables and the countries restricted under
// s.16(1) are settings in the state directory (transfers.json), so the
// realtime refusal reads them where it runs, with no store. Setting them is
// Enterprise (the dpdp feature); reading the map is free.

// The places FoxByte configures itself. A pipeline's is "pipeline:<id>".
const (
	PlaceInstall         = "install"
	PlaceBackup          = "backup"
	PlaceAnchors         = "anchors"
	PlaceAuditForward    = "audit-forward"
	PlaceRetentionNotify = "webhook:retention"
	PlaceBreachNotify    = "webhook:breach"
	PlaceRightsNotify    = "webhook:rights"
	PlaceRealtime        = "realtime"
	placePipeline        = "pipeline:"
)

var fixedPlaces = []string{PlaceInstall, PlaceBackup, PlaceAnchors, PlaceAuditForward, PlaceRetentionNotify, PlaceBreachNotify,
	PlaceRightsNotify, PlaceRealtime}

// TransferMark is a country recorded for a place, or a table marked
// India-only: what, why, who and when.
type TransferMark struct {
	Country string    `json:"country,omitempty"`
	Reason  string    `json:"reason"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
}

// TransferSettings are what admins recorded.
type TransferSettings struct {
	Countries     map[string]TransferMark `json:"countries"`
	IndiaOnly     map[string]TransferMark `json:"indiaOnly"`
	Restricted    []string                `json:"restricted"`
	RestrictedRef string                  `json:"restrictedRef,omitempty"`
	RestrictedBy  string                  `json:"restrictedBy,omitempty"`
	RestrictedAt  *time.Time              `json:"restrictedAt,omitempty"`
}

var transfersPathFn = func() string { return brand.StatePath("transfers.json") }

// LoadTransferSettings reads them; none recorded is an empty map.
func LoadTransferSettings() TransferSettings {
	t := TransferSettings{Countries: map[string]TransferMark{}, IndiaOnly: map[string]TransferMark{}, Restricted: []string{}}
	if b, err := os.ReadFile(transfersPathFn()); err == nil {
		_ = json.Unmarshal(b, &t)
	}
	if t.Countries == nil {
		t.Countries = map[string]TransferMark{}
	}
	if t.IndiaOnly == nil {
		t.IndiaOnly = map[string]TransferMark{}
	}
	if t.Restricted == nil {
		t.Restricted = []string{}
	}
	return t
}

func saveTransfers(t TransferSettings) error {
	b, _ := json.MarshalIndent(t, "", "  ")
	if err := os.MkdirAll(filepath.Dir(transfersPathFn()), 0o700); err != nil {
		return err
	}
	return writeSecretFile(transfersPathFn(), b)
}

// ---- the places ----------------------------------------------------------------------------

// TransferPlace is one place FoxByte sends data.
type TransferPlace struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	What      string   `json:"what"`
	Scope     string   `json:"scope"` // install (everything), tables (named tables), metadata (no table data), inbound (data coming in)
	Endpoint  string   `json:"endpoint,omitempty"`
	Region    string   `json:"region,omitempty"`
	Suggested string   `json:"suggested,omitempty"` // a country suggested from a cloud region: not proof
	Country   string   `json:"country,omitempty"`
	Implied   bool     `json:"implied,omitempty"` // on this machine: the install's country
	Reason    string   `json:"reason,omitempty"`
	By        string   `json:"by,omitempty"`
	At        string   `json:"at,omitempty"`
	Tables    []string `json:"tables,omitempty"`
	Gap       bool     `json:"gap"`        // no country recorded
	Abroad    bool     `json:"abroad"`     // recorded outside India
	Restrict  bool     `json:"restricted"` // in a country restricted under s.16(1)
	Notes     []string `json:"notes,omitempty"`
}

// IndiaOnlyTable is a table marked India-only, and what of it leaves India.
type IndiaOnlyTable struct {
	Table    string   `json:"table"`
	Reason   string   `json:"reason"`
	By       string   `json:"by"`
	At       string   `json:"at"`
	Warnings []string `json:"warnings"`
}

// TransferMap is the map.
type TransferMap struct {
	Format        string           `json:"format"`
	Generated     string           `json:"generated"`
	Places        []TransferPlace  `json:"places"` // the install first
	IndiaOnly     []IndiaOnlyTable `json:"indiaOnly"`
	Restricted    []string         `json:"restricted"`
	RestrictedRef string           `json:"restrictedRef,omitempty"`
	Gaps          int              `json:"gaps"`
	Warnings      []string         `json:"warnings"`
	Limits        []string         `json:"limits"`
}

// TransferLimits are what the map cannot show.
var TransferLimits = []string{
	"Only the places FoxByte itself sends data are listed. Applications, Gateway and MCP clients, and people's exports take data where FoxByte cannot see.",
	"A country is what an admin recorded. A suggestion from a cloud region is not proof of where the provider keeps the data.",
	"Rule 13(4) covers traffic data too: the audit log's forwarding and the webhooks carry metadata (places, times, counts), so they are listed.",
	"Lakeflow (point 2.5) is not built; it will be listed, and refuse India-only tables abroad, when it is.",
	"Which data Rule 13(4) covers is for the Government to specify; an admin marks the tables once it is. No country is restricted under s.16(1) unless an admin lists it.",
}

func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// endpointOnly is a URL's scheme and host, without credentials, path or query.
func endpointOnly(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// TransferMapFor builds the map from what is configured now. st, the
// install's store, lists the pipelines; nil leaves them out with a note.
func TransferMapFor(st *auth.Store) TransferMap {
	set := LoadTransferSettings()
	m := TransferMap{Format: "fox-transfers/1", Generated: time.Now().UTC().Format(time.RFC3339), Places: []TransferPlace{},
		IndiaOnly: []IndiaOnlyTable{}, Restricted: append([]string{}, set.Restricted...), RestrictedRef: set.RestrictedRef,
		Warnings: []string{}, Limits: TransferLimits}
	install := set.Countries[PlaceInstall].Country

	add := func(p TransferPlace) {
		if mk, ok := set.Countries[p.ID]; ok && mk.Country != "" {
			p.Country, p.Reason, p.By, p.At = mk.Country, mk.Reason, mk.By, mk.At.Format(time.RFC3339)
			p.Implied = false
		} else if p.Implied {
			p.Country = install
		}
		p.Gap = p.Country == ""
		p.Abroad = p.Country != "" && p.Country != "IN"
		for _, c := range set.Restricted {
			if p.Country == c {
				p.Restrict = true
			}
		}
		if p.Gap {
			m.Gaps++
		}
		m.Places = append(m.Places, p)
	}

	add(TransferPlace{ID: PlaceInstall, Name: "This install", What: "everything FoxByte holds: the branches, the store, the logs", Scope: "install"})

	backup := TransferPlace{ID: PlaceBackup, Name: "The backup target", What: "the whole install: WAL, base backups, anchors", Scope: "install"}
	if t, err := CurrentTarget(); err != nil {
		backup.Notes = append(backup.Notes, "the target could not be read: "+err.Error())
	} else if !t.Remote() {
		backup.Endpoint, backup.Implied = "the local object store, on this machine", true
	} else {
		backup.Endpoint, backup.Region = endpointOnly(t.Endpoint)+" "+t.Root(), t.Region
		backup.Suggested = SuggestCountry(t.Endpoint, t.Region)
	}
	add(backup)

	if a, ok, err := CurrentAnchorTarget(); err == nil && ok {
		add(TransferPlace{ID: PlaceAnchors, Name: "The anchor target", What: "the Blackbox's and the security log's anchors: hashes, no table data",
			Scope: "metadata", Endpoint: endpointOnly(a.Endpoint) + " " + a.Root(), Region: a.Region, Suggested: SuggestCountry(a.Endpoint, a.Region)})
	}
	if f := LoadAuditSettings().Forward; f != nil {
		p := TransferPlace{ID: PlaceAuditForward, Name: "The audit log's forwarding", What: "the audit records: who did what, where and when; statement text is never forwarded",
			Scope: "metadata", Endpoint: endpointOnly(f.URL), Suggested: SuggestCountry(f.URL, "")}
		if f.Text {
			p.What = "the audit records, with forensic mode's statement text, which can hold values"
			p.Scope = "tables"
		}
		add(p)
	}
	for _, w := range []struct{ id, name, url string }{
		{PlaceRetentionNotify, "Retention's notices", LoadRetentionSettings().Notify},
		{PlaceBreachNotify, "The breach register's warnings", LoadBreachNotify().URL},
		{PlaceRightsNotify, "The rights register's warnings", LoadRightsSettings().Notify},
	} {
		if strings.TrimSpace(w.url) == "" {
			continue
		}
		add(TransferPlace{ID: w.id, Name: w.name, What: "notices: places, counts, row keys and times, never a value", Scope: "metadata",
			Endpoint: endpointOnly(w.url), Suggested: SuggestCountry(w.url, "")})
	}
	if RealtimeOn() {
		p := TransferPlace{ID: PlaceRealtime, Name: "Realtime", What: "the change feed of the tables enabled for it", Scope: "tables",
			Notes: []string{"FoxByte does not know where the subscribers are: record the country they are in."}}
		ts, err := PublishedTables("main")
		if err != nil {
			p.Notes = append(p.Notes, "the tables streamed could not be read: "+err.Error())
		}
		p.Tables = ts
		add(p)
	}
	if st != nil {
		ps, err := st.AllPipelines()
		if err != nil {
			m.Warnings = append(m.Warnings, "the pipelines could not be read: "+err.Error())
		}
		for _, pl := range ps {
			var spec PipelineSpec
			_ = json.Unmarshal([]byte(pl.Spec), &spec)
			p := TransferPlace{ID: placePipeline + pl.ID, Name: "Pipeline " + pl.Name, What: "data coming in, held at its source", Scope: "inbound",
				Endpoint: endpointOnly(spec.Source), Suggested: SuggestCountry(spec.Source, "")}
			for t := range spec.Tables {
				p.Tables = append(p.Tables, t)
			}
			sort.Strings(p.Tables)
			add(p)
		}
	}

	byID := map[string]TransferPlace{}
	for _, p := range m.Places {
		byID[p.ID] = p
		if p.Restrict {
			m.Warnings = append(m.Warnings, fmt.Sprintf("%s is recorded in %s, a country restricted under s.16(1)%s: every table it carries leaves India for it",
				p.Name, p.Country, refText(set.RestrictedRef)))
		}
	}
	if m.Gaps > 0 {
		var names []string
		for _, p := range m.Places {
			if p.Gap {
				names = append(names, p.Name)
			}
		}
		m.Warnings = append(m.Warnings, fmt.Sprintf("%d place(s) with no country recorded: %s", m.Gaps, strings.Join(names, ", ")))
	}
	for _, table := range sortedKeys(set.IndiaOnly) {
		mk := set.IndiaOnly[table]
		io := IndiaOnlyTable{Table: table, Reason: mk.Reason, By: mk.By, At: mk.At.Format(time.RFC3339), Warnings: []string{}}
		where := func(p TransferPlace) string {
			if p.Gap {
				return "no country recorded"
			}
			return "in " + p.Country
		}
		if p := byID[PlaceInstall]; p.Gap || p.Abroad {
			io.Warnings = append(io.Warnings, "the install itself is "+where(p))
		}
		if p, ok := byID[PlaceBackup]; ok && (p.Gap || p.Abroad) {
			io.Warnings = append(io.Warnings, "it goes in the backups, to "+p.Endpoint+", "+where(p)+"; backups are not stopped: that would put the data itself at risk")
		}
		for _, p := range m.Places {
			if p.Scope != "tables" || !(p.Gap || p.Abroad) {
				continue
			}
			if p.ID == PlaceRealtime && !dpdpHas(p.Tables, table) {
				continue
			}
			io.Warnings = append(io.Warnings, p.Name+" carries it, "+where(p))
		}
		for _, w := range io.Warnings {
			m.Warnings = append(m.Warnings, table+" is India-only: "+w)
		}
		m.IndiaOnly = append(m.IndiaOnly, io)
	}
	return m
}

func refText(ref string) string {
	if ref == "" {
		return ""
	}
	return " (" + ref + ")"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- recording -----------------------------------------------------------------------------

// ErrNoPlace is a place the map does not have.
var ErrNoPlace = errors.New("no such place")

func checkCountry(c string) (string, error) {
	c = strings.ToUpper(strings.TrimSpace(c))
	if !isoCountry[c] {
		return "", fmt.Errorf("%w: a country is an ISO 3166-1 two-letter code, such as IN, IE or US, not %q", ErrInvalidRequest, c)
	}
	return c, nil
}

func knownPlace(st *auth.Store, place string) bool {
	for _, p := range fixedPlaces {
		if p == place {
			return true
		}
	}
	if id, ok := strings.CutPrefix(place, placePipeline); ok && st != nil {
		ps, _ := st.AllPipelines()
		for _, p := range ps {
			if p.ID == id {
				return true
			}
		}
	}
	return false
}

// SetPlaceCountry records a place's country, or clears it (country "").
// Realtime recorded outside India stops the India-only tables it streams, and
// answers them. Enterprise.
func SetPlaceCountry(st *auth.Store, place, country, reason, by string) ([]string, error) {
	if err := requireFeature(edition.DPDP); err != nil {
		return nil, err
	}
	place = strings.TrimSpace(place)
	if !knownPlace(st, place) {
		return nil, fmt.Errorf("%w: %q: a place is one of %s, or pipeline:<id>", ErrNoPlace, place, strings.Join(fixedPlaces, ", "))
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("%w: say why: --reason \"…\" (a contract, the provider's region, …)", ErrInvalidRequest)
	}
	set := LoadTransferSettings()
	if strings.TrimSpace(country) == "" {
		delete(set.Countries, place)
	} else {
		c, err := checkCountry(country)
		if err != nil {
			return nil, err
		}
		set.Countries[place] = TransferMark{Country: c, Reason: reason, By: by, At: time.Now().UTC()}
	}
	if err := saveTransfers(set); err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s: %s (%s)", place, countryOrNone(set.Countries[place].Country), reason)
	var stopped []string
	if place == PlaceRealtime && set.Countries[place].Country != "IN" {
		stopped = stopIndiaOnlyRealtime(set, "")
		if len(stopped) > 0 {
			detail += "; stopped streaming the India-only " + strings.Join(stopped, ", ")
		}
	}
	if st != nil {
		st.Audit(auth.EvTransferCountry, by, "", "", detail)
	}
	return stopped, nil
}

func countryOrNone(c string) string {
	if c == "" {
		return "no country"
	}
	return c
}

// MarkIndiaOnly marks a table India-only (Rule 13(4), or a sector's stricter
// rule under s.16(2)), or unmarks it (off). Marking stops realtime streaming
// it when realtime is not recorded in India, and answers what was stopped.
// Enterprise.
func MarkIndiaOnly(st *auth.Store, table, reason, by string, off bool) ([]string, error) {
	if err := requireFeature(edition.DPDP); err != nil {
		return nil, err
	}
	s, t, c, err := SplitDPDPPlace(table)
	if err != nil || c != "" {
		return nil, fmt.Errorf("%w: a table is schema.table, not %q", ErrInvalidRequest, table)
	}
	table = s + "." + t
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("%w: say why: --reason \"…\" (the notification, or the sector's rule)", ErrInvalidRequest)
	}
	set := LoadTransferSettings()
	var stopped []string
	if off {
		if _, ok := set.IndiaOnly[table]; !ok {
			return nil, fmt.Errorf("%w: %s is not marked India-only", ErrInvalidRequest, table)
		}
		delete(set.IndiaOnly, table)
	} else {
		if ok, err := tableOnMain(s, t); err != nil {
			return nil, err
		} else if !ok {
			return nil, fmt.Errorf("%w: main has no table %s", ErrInvalidRequest, table)
		}
		set.IndiaOnly[table] = TransferMark{Reason: reason, By: by, At: time.Now().UTC()}
	}
	if err := saveTransfers(set); err != nil {
		return nil, err
	}
	detail := table + " marked India-only (" + reason + ")"
	if off {
		detail = table + " no longer India-only (" + reason + ")"
	} else if set.Countries[PlaceRealtime].Country != "IN" {
		stopped = stopIndiaOnlyRealtime(set, table)
		if len(stopped) > 0 {
			detail += "; stopped streaming it: realtime is " + whereText(set.Countries[PlaceRealtime].Country)
		}
	}
	if st != nil {
		st.Audit(auth.EvTransferIndiaOnly, by, "main", "", detail)
	}
	return stopped, nil
}

func whereText(c string) string {
	if c == "" {
		return "with no country recorded"
	}
	return "recorded in " + c
}

func tableOnMain(schema, table string) (bool, error) {
	ls, err := LedgerQuery(ServingBranch("main"), fmt.Sprintf("SELECT to_regclass(%s) IS NOT NULL",
		QuoteLiteral(QuoteIdent(schema)+"."+QuoteIdent(table))))
	if err != nil {
		return false, err
	}
	return len(ls) > 0 && ls[0] == "t", nil
}

// stopIndiaOnlyRealtime takes the India-only tables (only, when given) out of
// main's publications, and answers those it took out.
func stopIndiaOnlyRealtime(set TransferSettings, only string) []string {
	if !RealtimeOn() {
		return nil
	}
	pub, err := PublishedTables("main")
	if err != nil {
		return nil
	}
	var out []string
	for _, t := range pub {
		if _, ok := set.IndiaOnly[t]; !ok || (only != "" && t != only) {
			continue
		}
		s, n, _ := strings.Cut(t, ".")
		if unpublishTable(ServingBranch("main"), s, n) == nil {
			out = append(out, t)
		}
	}
	return out
}

// unpublishTable takes a table out of every realtime publication carrying it,
// as realtime's Disable does.
func unpublishTable(name, schema, table string) error {
	pubs, err := Publications(name)
	if err != nil {
		return err
	}
	var last error
	for _, pub := range pubs {
		in, err := LedgerQuery(name, fmt.Sprintf(`SELECT 1 FROM pg_publication_tables WHERE pubname = %s AND schemaname = %s AND tablename = %s`,
			QuoteLiteral(pub), QuoteLiteral(schema), QuoteLiteral(table)))
		if err != nil || len(in) == 0 {
			continue
		}
		if err := ExecSQL(name, fmt.Sprintf("ALTER PUBLICATION %s DROP TABLE %s.%s", QuoteIdent(pub), QuoteIdent(schema), QuoteIdent(table))); err != nil {
			last = err
		}
	}
	return last
}

// IndiaOnlyRealtimeRefusal is why realtime may not stream a table: it is
// India-only and realtime is not recorded in India. nil when it may.
func IndiaOnlyRealtimeRefusal(schema, table string) error {
	set := LoadTransferSettings()
	q := schema + "." + table
	if _, ok := set.IndiaOnly[q]; !ok {
		return nil
	}
	c := set.Countries[PlaceRealtime].Country
	if c == "IN" {
		return nil
	}
	return fmt.Errorf("%s is marked India-only (Rule 13(4)) and realtime's subscribers are %s: record them in India with `%s dpdp transfers country realtime IN --reason \"…\"`, or unmark the table",
		q, whereText(c), brand.CLI)
}

// SetRestrictedCountries lists the countries the Government restricted
// transfers to under s.16(1), with the notification's reference; an empty
// list clears it. FoxByte ships no list of its own. Enterprise.
func SetRestrictedCountries(st *auth.Store, countries []string, reference, by string) (TransferSettings, error) {
	if err := requireFeature(edition.DPDP); err != nil {
		return TransferSettings{}, err
	}
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return TransferSettings{}, fmt.Errorf("%w: give the notification's reference: --reference \"…\"", ErrInvalidRequest)
	}
	seen := map[string]bool{}
	list := []string{}
	for _, c := range countries {
		if strings.TrimSpace(c) == "" {
			continue
		}
		cc, err := checkCountry(c)
		if err != nil {
			return TransferSettings{}, err
		}
		if cc == "IN" {
			return TransferSettings{}, fmt.Errorf("%w: s.16(1) restricts transfers outside India; IN is not one", ErrInvalidRequest)
		}
		if !seen[cc] {
			seen[cc] = true
			list = append(list, cc)
		}
	}
	sort.Strings(list)
	set := LoadTransferSettings()
	now := time.Now().UTC()
	set.Restricted, set.RestrictedRef, set.RestrictedBy, set.RestrictedAt = list, reference, by, &now
	if len(list) == 0 {
		set.RestrictedRef, set.RestrictedAt = "", nil
	}
	if err := saveTransfers(set); err != nil {
		return TransferSettings{}, err
	}
	if st != nil {
		st.Audit(auth.EvTransferRestricted, by, "", "", fmt.Sprintf("countries restricted under s.16(1): %s (%s)", orNoneList(list), reference))
	}
	return set, nil
}

func orNoneList(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// ---- countries from regions ------------------------------------------------------------------

var awsHostRegion = regexp.MustCompile(`(?:^|\.)s3[.-]([a-z]{2}(?:-gov)?-[a-z]+-\d)\.amazonaws\.com(?:\.cn)?$`)

// SuggestCountry suggests a country from a cloud endpoint and region: AWS,
// Google Cloud and Azure. A MinIO, self-hosted or custom endpoint gets none.
func SuggestCountry(endpoint, region string) string {
	host := strings.ToLower(hostOf(endpoint))
	region = strings.ToLower(strings.TrimSpace(region))
	switch {
	case strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn"):
		if m := awsHostRegion.FindStringSubmatch(host); m != nil {
			return awsRegions[m[1]]
		}
		return awsRegions[region]
	case host == "" && region != "":
		return awsRegions[region]
	case strings.HasSuffix(host, ".googleapis.com"):
		return gcpRegions[region]
	case strings.HasSuffix(host, ".windows.net"):
		return azureRegions[region]
	}
	return ""
}

var awsRegions = map[string]string{
	"us-east-1": "US", "us-east-2": "US", "us-west-1": "US", "us-west-2": "US", "us-gov-west-1": "US", "us-gov-east-1": "US",
	"af-south-1": "ZA", "ap-east-1": "HK", "ap-east-2": "TW", "ap-south-1": "IN", "ap-south-2": "IN", "ap-southeast-1": "SG",
	"ap-southeast-2": "AU", "ap-southeast-3": "ID", "ap-southeast-4": "AU", "ap-southeast-5": "MY", "ap-southeast-7": "TH",
	"ap-northeast-1": "JP", "ap-northeast-2": "KR", "ap-northeast-3": "JP", "ca-central-1": "CA", "ca-west-1": "CA",
	"eu-central-1": "DE", "eu-central-2": "CH", "eu-west-1": "IE", "eu-west-2": "GB", "eu-west-3": "FR", "eu-south-1": "IT",
	"eu-south-2": "ES", "eu-north-1": "SE", "il-central-1": "IL", "me-south-1": "BH", "me-central-1": "AE", "mx-central-1": "MX",
	"sa-east-1": "BR", "cn-north-1": "CN", "cn-northwest-1": "CN",
}

var gcpRegions = map[string]string{
	"asia-south1": "IN", "asia-south2": "IN", "asia-east1": "TW", "asia-east2": "HK", "asia-northeast1": "JP", "asia-northeast2": "JP",
	"asia-northeast3": "KR", "asia-southeast1": "SG", "asia-southeast2": "ID", "australia-southeast1": "AU", "australia-southeast2": "AU",
	"europe-west1": "BE", "europe-west2": "GB", "europe-west3": "DE", "europe-west4": "NL", "europe-west6": "CH", "europe-west8": "IT",
	"europe-west9": "FR", "europe-west10": "DE", "europe-west12": "IT", "europe-north1": "FI", "europe-north2": "SE", "europe-central2": "PL",
	"europe-southwest1": "ES", "me-west1": "IL", "me-central1": "QA", "me-central2": "SA", "northamerica-northeast1": "CA",
	"northamerica-northeast2": "CA", "northamerica-south1": "MX", "southamerica-east1": "BR", "southamerica-west1": "CL",
	"us-central1": "US", "us-east1": "US", "us-east4": "US", "us-east5": "US", "us-south1": "US", "us-west1": "US", "us-west2": "US",
	"us-west3": "US", "us-west4": "US", "africa-south1": "ZA",
}

var azureRegions = map[string]string{
	"centralindia": "IN", "southindia": "IN", "westindia": "IN", "jioindiacentral": "IN", "jioindiawest": "IN",
	"eastus": "US", "eastus2": "US", "westus": "US", "westus2": "US", "westus3": "US", "centralus": "US", "northcentralus": "US",
	"southcentralus": "US", "westcentralus": "US", "canadacentral": "CA", "canadaeast": "CA", "brazilsouth": "BR",
	"northeurope": "IE", "westeurope": "NL", "uksouth": "GB", "ukwest": "GB", "francecentral": "FR", "germanywestcentral": "DE",
	"switzerlandnorth": "CH", "norwayeast": "NO", "swedencentral": "SE", "polandcentral": "PL", "italynorth": "IT",
	"spaincentral": "ES", "eastasia": "HK", "southeastasia": "SG", "japaneast": "JP", "japanwest": "JP", "koreacentral": "KR",
	"koreasouth": "KR", "australiaeast": "AU", "australiasoutheast": "AU", "australiacentral": "AU", "uaenorth": "AE",
	"qatarcentral": "QA", "southafricanorth": "ZA", "israelcentral": "IL", "mexicocentral": "MX",
}

// isoCountry is ISO 3166-1 alpha-2.
var isoCountry = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range strings.Fields(`AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS
		BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM
		FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
		KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV
		MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD
		SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC
		VE VG VI VN VU WF WS YE YT ZA ZM ZW`) {
		m[c] = true
	}
	return m
}()
