package dynadot

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/certimate-go/certimate/internal/domain"
	dns "github.com/certimate-go/certimate/pkg/core/dnsmanagement"
)

const (
	zone    = "example.test"
	testKey = "synthetic+key&value"
)

type row = map[string]any

func testProvider(t *testing.T, handler http.HandlerFunc) *provider {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || q.Get("key") != testKey || strings.Contains(r.URL.RawQuery, "unused-secret") {
			t.Error("incorrect API3 credentials or method")
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	p, err := New(&domain.Access{Config: row{"apiKey": testKey, "apiSecret": "unused-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	driver := p.(*provider)
	driver.api.Base = server.URL
	return driver
}

// Model the destructive API, rebuilding all records solely from the submitted
// parameters. Dropped fields or stale snapshots are visible on the next read.
type fixture struct {
	mu        sync.Mutex
	ttl       string
	main, sub []row
	writes    []url.Values
	dropFirst bool
}

func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	if q.Get("domain") != zone {
		http.Error(w, "wrong domain", 400)
		return
	}
	switch q.Get("command") {
	case "get_dns":
		settings := row{"Type": "Dynadot DNS", "TTL": f.ttl, "MainDomains": append([]row{}, f.main...), "SubDomains": append([]row{}, f.sub...)}
		json.NewEncoder(w).Encode(row{"GetDnsResponse": row{"ResponseCode": "0", "Status": "success", "GetDns": row{"Domain": zone, "NameServerSettings": settings}}})
	case "set_dns2":
		f.writes = append(f.writes, q)
		f.ttl = q.Get("ttl")
		f.main, f.sub = nil, nil
		for _, prefix := range []string{"main_record", "sub_record"} {
			for i := 0; ; i++ {
				index := strconv.Itoa(i)
				kind := q.Get(prefix + "_type" + index)
				if kind == "" {
					break
				}
				item := row{"RecordType": kind, "Value": q.Get(prefix + index)}
				if q.Has(prefix + "x" + index) {
					item["Value2"] = q.Get(prefix + "x" + index)
				}
				if prefix == "main_record" {
					f.main = append(f.main, item)
				} else {
					item["Subhost"] = q.Get("subdomain" + index)
					f.sub = append(f.sub, item)
				}
			}
		}
		if f.dropFirst && len(f.main) > 0 {
			f.main = f.main[1:]
		}
		fmt.Fprint(w, `{"SetDnsResponse":{"ResponseCode":0,"Status":"success"}}`)
	default:
		http.Error(w, "unexpected command", 400)
	}
}

func (f *fixture) lastWrite(t *testing.T, count int) url.Values {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writes) != count {
		t.Fatalf("got %d writes, want %d", len(f.writes), count)
	}
	if count == 0 {
		return nil
	}
	return f.writes[count-1]
}

func one(t *testing.T, p *provider, name string) dns.DNSRecord {
	t.Helper()
	page, err := p.DNSRecords(t.Context(), zone, 1, name)
	if err != nil || page.Info.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected one record for %s, got %v / %v", name, page, err)
	}
	return page.Items[0]
}

func TestListAndPage(t *testing.T) {
	var domains, records []row
	for i := 0; i < 22; i++ {
		domains = append(domains, row{"Name": fmt.Sprintf("ZONE%d.Test.", i)})
		records = append(records, row{"RecordType": "TXT", "Value": fmt.Sprintf("Test #%d", i), "Subdomain": fmt.Sprintf("rr%d", i)})
	}
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("command") {
		case "list_domain":
			json.NewEncoder(w).Encode(row{"ListDomainInfoResponse": row{"ResponseCode": 0, "MainDomains": domains}})
		case "get_dns":
			json.NewEncoder(w).Encode(row{"ResponseCode": 0, "NameServerSettings": row{"Type": "Dynadot DNS", "TTL": 120,
				"MainDomains": row{"RecordType": "AAAA", "Value": "2001:db8::1"}, "SubDomains": records}})
		default:
			t.Error("unexpected write")
		}
	})
	ctx := t.Context()
	zones, err := p.Zones(ctx, 2)
	if err != nil || zones.Info.Page != 2 || zones.Info.Total != 22 || len(zones.Items) != 2 || zones.Items[0].ID != "zone20.test" || zones.Items[0].Name != "zone20.test" {
		t.Fatalf("zones: %v %v", zones, err)
	}
	page, err := p.DNSRecords(ctx, zone, 2, "")
	if err != nil || page.Info.Total != 23 || len(page.Items) != 3 || page.Items[0].Name != "rr19.example.test" {
		t.Fatalf("records: %v %v", page, err)
	}
	r := one(t, p, "TEST #19")
	if r.ID != page.Items[0].ID || r.Line != "default" || r.Status != "active" || r.TTL != 3600 || r.Priority != nil {
		t.Fatal("filter changed record identity or metadata")
	}
	if got := one(t, p, "RR19.example.test"); got.ID != r.ID {
		t.Fatal("wrong owner filter")
	}
	if got := one(t, p, "@"); got.Name != zone || got.Type != "AAAA" {
		t.Fatal("wrong apex")
	}
	d, err := p.ZoneDetails(ctx, zone)
	if err != nil || d.MinTTL != 300 || len(d.Lines) != 1 || d.Lines[0].ID != "default" || !d.RecordEdit.Retype {
		t.Fatalf("details: %v %v", d, err)
	}
}

func TestRoundTripAndPreserveUnmanaged(t *testing.T) {
	ctx := t.Context()
	f := &fixture{ttl: "1800",
		main: []row{
			{"RecordType": "email", "Value": "ops@example.org", "Alias": "admin"},
			{"RecordType": "MX", "Value": "mx.example.org.", "Distance": 10},
			{"RecordType": "txt", "Value": " leave & = + untouched "},
		},
		sub: []row{
			{"Subhost": "origin", "RecordType": "aname", "Value": "other.example.org", "Value2": "opaque"},
			{"Subhost": "_sip._tcp", "RecordType": "srv", "Priority": 5, "Weight": "0", "Value2": 443, "Value": "sip.example.org."},
			{"Subhost": "go", "RecordType": "forward", "ForwardType": 2, "Value": "https://example.org/"},
			{"Subhost": "masked", "RecordType": "stealth", "Title": "Custom title", "Value": "https://example.org/"},
		},
	}
	p := testProvider(t, f.serve)
	page, err := p.DNSRecords(ctx, zone, 1, "")
	if err != nil || page.Info.Total != 5 {
		t.Fatalf("unexpected inventory %v %v", page, err)
	}
	mx, srv := page.Items[0], page.Items[2]
	if mx.Content != "10 mx.example.org" || mx.Priority == nil || *mx.Priority != 10 || srv.Content != "5 0 443 sip.example.org." {
		t.Fatal("invalid MX or split SRV presentation")
	}
	id, err := p.CreateDNSRecord(ctx, "Example.TEST.", dns.RecordInput{Type: "A", Name: "Web.example.test.", Content: "192.0.2.1"})
	if err != nil || one(t, p, "web.").ID != id {
		t.Fatalf("create: %v", err)
	}
	q := f.lastWrite(t, 1)
	if q.Get("ttl") != "1800" || q.Get("main_record_type0") != "email" || q.Get("main_recordx0") != "admin" ||
		q.Get("main_record2") != " leave & = + untouched " || q.Get("sub_record_type0") != "aname" || q.Get("sub_recordx0") != "opaque" ||
		q.Get("sub_record1") != srv.Content || q.Get("subdomain4") != "web" {
		t.Fatal("lost unrelated records or changed the zone TTL")
	}
	next, err := p.PatchDNSRecord(ctx, zone, id, dns.RecordPatch{Content: "192.0.2.2", TTL: 600})
	if err != nil || next == id || next != one(t, p, "web.").ID {
		t.Fatalf("patch: %v", err)
	}
	if _, err := p.DeleteDNSRecord(ctx, zone, id); !errors.Is(err, domain.ErrRecordNotFound) {
		t.Fatal("stale ID selected another row")
	}
	if got, err := p.DeleteDNSRecord(ctx, zone, next); err != nil || got != next {
		t.Fatalf("delete: %v", err)
	}
	if _, err := p.PatchDNSRecord(ctx, zone, mx.ID, dns.RecordPatch{Content: "another.example.org."}); err != nil {
		t.Fatal(err)
	}
	q = f.lastWrite(t, 4)
	if q.Get("main_recordx1") != "10" || q.Get("main_record1") != "another.example.org" || q.Get("ttl") != "600" {
		t.Fatal("MX patch lost preference or TTL")
	}
	for _, name := range []string{"go.", "masked."} {
		before := one(t, p, name)
		if _, err := p.PatchDNSRecord(ctx, zone, before.ID, dns.RecordPatch{Content: "https://new.test/?a=1&b=2"}); err != nil {
			t.Fatal(err)
		}
	}
	q = f.lastWrite(t, 6)
	if q.Get("sub_recordx2") != "2" || q.Get("sub_recordx3") != "Custom title" || q.Get("sub_record2") != "https://new.test/?a=1&b=2" {
		t.Fatal("forwarding settings changed")
	}
}

func TestReplaceVerifiedAndCollision(t *testing.T) {
	f := &fixture{ttl: "600", main: []row{{"RecordType": "A", "Value": "192.0.2.1"}}, sub: []row{{"Subhost": "taken", "RecordType": "TXT", "Value": "sibling"}}}
	p := testProvider(t, f.serve)
	ctx := t.Context()
	prior := one(t, p, "@")
	priority := 0
	desired := dns.RecordInput{Type: "MX", Name: "mail.example.test", TTL: 600, Content: "mail.example.org.", Line: "default", Priority: &priority}
	id, err := dns.ReplaceVerified(ctx, p, zone, zone, prior, desired, func() bool { return true })
	if err != nil || id == prior.ID || id != one(t, p, "mail.example.test").ID {
		t.Fatalf("rename and retype: %v", err)
	}
	q := f.lastWrite(t, 1)
	if q.Has("main_record0") || q.Get("subdomain1") != "mail" || q.Get("sub_recordx1") != "0" || q.Get("sub_record_type1") != "mx" {
		t.Fatal("incorrect MX or bucket")
	}
	prior = one(t, p, "mail.example.test")
	stale := prior
	stale.TTL = 900
	if _, err := p.ReplaceDNSRecord(ctx, zone, stale, desired); err == nil {
		t.Fatal("stale snapshot accepted")
	}
	bad := dns.RecordInput{Type: "CNAME", Name: "taken.example.test", TTL: 600, Content: "target.example.org", Line: "default"}
	if _, err := p.ReplaceDNSRecord(ctx, zone, prior, bad); !errors.Is(err, dns.ErrRecordEditConflict) {
		t.Fatal("CNAME collision accepted")
	}
	desired.Name = zone
	newPriority := 12
	desired.Priority = &newPriority
	if _, err := dns.ReplaceVerified(ctx, p, zone, zone, prior, desired, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if f.lastWrite(t, 2).Get("main_recordx0") != "12" {
		t.Fatal("priority or owner not updated")
	}
}

func TestCreateFormatsAndZoneTTL(t *testing.T) {
	f := &fixture{}
	p := testProvider(t, f.serve)
	ctx := t.Context()
	for i, tc := range []struct{ kind, host, value, wire, extra string }{
		{"TXT", zone, "txt + & =", "txt", ""},
		{"REDIRECT_URL", "go." + zone, "https://example.org/", "forward", "1"},
		{"FORWARD_URL", "mask." + zone, "https://example.org/page", "stealth", zone},
		{"SRV", "_sip._tcp." + zone, "10 20 443 other.example.", "srv", ""},
		{"CNAME", "www." + zone, "example.org.", "cname", ""},
		{"MX", "mail." + zone, "0 example.org.", "mx", "0"},
		{"AAAA", "v6." + zone, "2001:db8::1", "aaaa", ""},
	} {
		in := dns.RecordInput{Type: tc.kind, Name: tc.host, Content: tc.value}
		id, err := p.CreateDNSRecord(ctx, zone, in)
		if err != nil || id == "" {
			t.Fatalf("%s: %v", tc.kind, err)
		}
		q := f.lastWrite(t, i+1)
		key := "sub_record"
		pos := strconv.Itoa(i - 1)
		if i == 0 {
			key, pos = "main_record", "0"
		}
		if q.Get("ttl") != "3600" || q.Get(key+"_type"+pos) != tc.wire || q.Get(key+"x"+pos) != tc.extra {
			t.Fatalf("%s parameters", tc.kind)
		}
		if _, err := p.CreateDNSRecord(ctx, zone, in); !errors.Is(err, dns.ErrRecordEditConflict) {
			t.Fatalf("duplicate %s: %v", tc.kind, err)
		}
	}
	f.lastWrite(t, 7)
	// A TTL change applies to every record. Rich verification still checks all other fields.
	if _, err := p.CreateDNSRecord(ctx, zone, dns.RecordInput{Type: "TXT", Name: zone, Content: "second"}); err != nil {
		t.Fatal(err)
	}
	prior := one(t, p, "second")
	want := dns.RecordInput{Name: zone, Type: "TXT", Line: "default", Content: "replacement", TTL: 900}
	if _, err := dns.ReplaceVerified(ctx, p, zone, zone, prior, want, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if one(t, p, "v6.").TTL != 900 {
		t.Fatal("zone TTL did not propagate")
	}
}

func TestRejectPartialReadbackAndAmbiguousIDs(t *testing.T) {
	f := &fixture{main: []row{{"RecordType": "email", "Value": "private@example.test", "Alias": "ops"},
		{"RecordType": "A", "Value": "192.0.2.1"}}, dropFirst: true}
	p := testProvider(t, f.serve)
	prior := one(t, p, "@")
	want := dns.RecordInput{Name: zone, Type: "A", Line: "default", Content: "192.0.2.2", TTL: 3600}
	if _, err := dns.ReplaceVerified(t.Context(), p, zone, zone, prior, want, func() bool { return true }); !errors.Is(err, dns.ErrRecordEditUncertain) {
		t.Fatalf("missing hidden sibling incorrectly confirmed: %v", err)
	}
	f.lastWrite(t, 1)
	same := row{"RecordType": "A", "Value": "192.0.2.1"}
	dups := &fixture{main: []row{same, same}}
	p = testProvider(t, dups.serve)
	rows, err := p.DNSRecords(t.Context(), zone, 1, "")
	if err != nil || len(rows.Items) != 2 || rows.Items[0].ID == rows.Items[1].ID || !rows.Items[0].ReadOnly {
		t.Fatalf("ambiguous inventory: %v", err)
	}
	for _, id := range []string{prior.ID, rows.Items[0].ID, rows.Items[1].ID} {
		if _, err := p.DeleteDNSRecord(t.Context(), zone, id); err == nil {
			t.Fatal("ambiguous ID permitted deletion")
		}
	}
	dups.lastWrite(t, 0)
}

func TestRecordLimitsIncludeUnmanagedAndMoves(t *testing.T) {
	for _, apex := range []bool{true, false} {
		f := &fixture{}
		oldName, newName := "old."+zone, zone
		if apex {
			for i := range maxMain {
				f.main = append(f.main, row{"RecordType": "email", "Value": "ops@example.org", "Alias": strconv.Itoa(i)})
			}
			f.sub = []row{{"RecordType": "TXT", "Subhost": "old", "Value": "move"}}
		} else {
			for i := range maxSub {
				f.sub = append(f.sub, row{"Subhost": fmt.Sprintf("sub%d", i), "RecordType": "TXT", "Value": "sibling"})
			}
			f.main = []row{{"RecordType": "TXT", "Value": "move"}}
			oldName, newName = "@", "new."+zone
		}
		p := testProvider(t, f.serve)
		in := dns.RecordInput{Name: newName, Type: "TXT", Content: "new", TTL: 600, Line: "default"}
		if _, err := p.CreateDNSRecord(t.Context(), zone, in); err == nil {
			t.Fatal("limit bypassed by create")
		}
		if _, err := p.ReplaceDNSRecord(t.Context(), zone, one(t, p, oldName), in); err == nil {
			t.Fatal("limit bypassed by move")
		}
		f.lastWrite(t, 0)
	}
}

func TestConcurrentProvidersShareZoneLock(t *testing.T) {
	f := &fixture{ttl: "300"}
	first, second := testProvider(t, f.serve), testProvider(t, f.serve)
	const count = 12
	start := make(chan struct{})
	results := make(chan error, count)
	for i := range count {
		go func() {
			<-start
			p, name := first, zone
			if i%2 == 1 {
				p, name = second, "EXAMPLE.TEST."
			}
			_, err := p.CreateDNSRecord(t.Context(), name, dns.RecordInput{Name: zone, Type: "TXT", Content: strconv.Itoa(i)})
			results <- err
		}()
	}
	close(start)
	for range count {
		if err := <-results; err != nil {
			t.Errorf("concurrent mutation: %v", err)
		}
	}
	f.lastWrite(t, count)
	all, err := first.DNSRecords(t.Context(), zone, 1, "")
	if err != nil || all.Info.Total != count {
		t.Fatalf("lost records: %v %v", all, err)
	}
}
