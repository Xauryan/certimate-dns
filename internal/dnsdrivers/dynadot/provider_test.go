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
	"sync/atomic"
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
	if r.ID != page.Items[0].ID || r.Line != "default" || r.Status != "active" || r.TTL != 120 || r.Priority != nil {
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
			{"Subhost": "_sip._tcp", "RecordType": "srv", "Priority": " 5 ", "Weight": "0", "Value2": 443, "Value": "sip.example.org."},
			{"Subhost": "go", "RecordType": "forward", "ForwardType": 2, "Value": "https://example.org/"},
			{"Subhost": "masked", "RecordType": "stealth", "Title": " Custom title ", "Value": "https://example.org/"},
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
	if q.Get("sub_recordx2") != "2" || q.Get("sub_recordx3") != " Custom title " || q.Get("sub_record2") != "https://new.test/?a=1&b=2" {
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

func TestDuplicateRecords(t *testing.T) {
	ctx := t.Context()
	same := row{"RecordType": "A", "Value": "192.0.2.1"}
	for _, index := range []int{0, 1} {
		f := &fixture{main: []row{same, same, same}}
		p := testProvider(t, f.serve)
		page, err := p.DNSRecords(ctx, zone, 1, "@")
		if err != nil || len(page.Items) != 3 || page.Items[0].ID == page.Items[1].ID || page.Items[index].ReadOnly {
			t.Fatalf("duplicate inventory: %v %v", page, err)
		}
		id := page.Items[2].ID
		if deleted, err := p.DeleteDNSRecord(ctx, zone, id); err != nil || deleted != id {
			t.Fatalf("delete one copy: %v", err)
		}
		if _, err := p.DeleteDNSRecord(ctx, zone, id); !errors.Is(err, domain.ErrRecordNotFound) {
			t.Fatal("deleted occurrence selected another copy")
		}
		page, err = p.DNSRecords(ctx, zone, 1, "")
		if err != nil || len(page.Items) != 2 {
			t.Fatalf("delete changed other copies: %v %v", page, err)
		}
		want := dns.RecordInput{Name: "new." + zone, Type: "A", Line: "default", Content: "192.0.2.2", TTL: 300}
		id, err = dns.ReplaceVerified(ctx, p, zone, zone, page.Items[index], want, func() bool { return true })
		if err != nil || one(t, p, "new.").ID != id || one(t, p, "@").Content != "192.0.2.1" {
			t.Fatalf("replace copy %d: %v", index, err)
		}
		f.lastWrite(t, 2)
	}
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

func TestAPI3EmptyListsAndFirstWrite(t *testing.T) {
	for _, tc := range []struct{ list, ttl, want string }{
		{"", "", "3600"}, {"null", "  ", "3600"}, {`""`, "0", "3600"}, {"{ }", "-1", "3600"}, {"[]", " 300 ", "300"},
	} {
		t.Run(tc.list+" ttl="+tc.ttl, func(t *testing.T) {
			var list, sub string
			if tc.list != "" {
				list, sub = `,"MainDomains": `+tc.list, `,"SubDomains": `+tc.list
			}
			var reads atomic.Int32
			p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch q.Get("command") {
				case "list_domain":
					fmt.Fprintf(w, `{"ListDomainInfoResponse":{"ResponseCode":0%s},"meta":{}}`, list)
				case "get_dns":
					reads.Add(1)
					fmt.Fprintf(w, `{"GetDnsResponse":{"ResponseCode":"0","NameServerSettings":{"Type":" dynadot dns ","TTL":%q%s%s}}}`, tc.ttl, list, sub)
				case "set_dns2":
					if q.Get("ttl") != tc.want || q.Get("main_record0") != "first record" || !strings.Contains(r.URL.RawQuery, "first%20record") {
						t.Error("wrong first record, encoding or TTL")
					}
					fmt.Fprint(w, `{"SetDns2Response":{"ResponseCode":0}}`)
				default:
					t.Error("unexpected API3 command")
				}
			})
			if page, err := p.Zones(t.Context(), 1); err != nil || page.Info.Total != 0 || len(page.Items) != 0 {
				t.Fatalf("empty account: %v %v", page, err)
			}
			if page, err := p.DNSRecords(t.Context(), zone, 1, "absent"); err != nil || page.Info.Total != 0 || strconv.Itoa(page.ZoneTTL) != tc.want {
				t.Fatalf("empty zone: %v %v", page, err)
			}
			id, err := p.CreateDNSRecord(t.Context(), zone, dns.RecordInput{Name: zone, Type: "TXT", Content: "first record"})
			if err != nil || id == "" || reads.Load() != 2 {
				t.Fatalf("first write: %v, reads=%d", err, reads.Load())
			}
		})
	}
}

func TestAPI3AuxiliaryFieldsAndUnmanagedRows(t *testing.T) {
	f := &fixture{ttl: "300", main: []row{
		{"RecordType": "email", "Value": "ops@example.test", "Alias": "ops", "Value2": row{}, "Title": false, "ForwardType": []any{}},
		{"RecordType": "Parking:Custom!", "Value": "", "Value2": " pass through ", "Value3": "ignored"},
		{"RecordType": "aname", "Value": " target.test. ", "Distance": 0, "Priority": 0, "Port": "0", "Weight": " "},
	}, sub: []row{
		{"RecordType": " mx ", "Subhost": " mail ", "Subdomain": "wrong", "Value": "mx.test.", "Value2": " 15 ", "Distance": 6,
			"Priority": 0, "Weight": "0", "Port": 0, "RecordId": 42, "TTL": 100, "Status": "active"},
		{"RecordType": "A", "Subhost": " ", "Subdomain": " web ", "Value": "invalid-at-provider", "Priority": row{}},
	}}
	p := testProvider(t, f.serve)
	if r := one(t, p, "mail."); r.Priority == nil || *r.Priority != 15 {
		t.Fatal("lost first non-empty priority")
	}
	if r := one(t, p, "web."); r.Content != "invalid-at-provider" {
		t.Fatal("existing value must be preserved")
	}
	page, err := p.DNSRecords(t.Context(), zone, 1, "unmatched")
	if err != nil || len(page.Items) != 0 || page.ZoneTTL != 300 {
		t.Fatalf("filtered page lost current zone TTL: %v %v", page, err)
	}
	if _, err := p.CreateDNSRecord(t.Context(), zone, dns.RecordInput{Name: zone, Type: "CNAME", Content: "alias.example.org"}); err != nil {
		t.Fatal(err)
	}
	q := f.lastWrite(t, 1)
	if q.Get("main_recordx0") != "ops" || q.Get("main_record_type1") != "Parking:Custom!" || !q.Has("main_record1") || q.Get("main_record1") != "" ||
		q.Get("main_recordx1") != " pass through " || q.Get("main_record2") != " target.test. " || q.Get("main_recordx2") != "0" ||
		q.Get("main_record_type3") != "cname" || q.Get("subdomain0") != "mail" || q.Get("sub_recordx0") != "15" || q.Get("subdomain1") != "web" {
		t.Fatal("changed unmanaged records or used wrong field precedence")
	}
}

func TestForwardingEditRestoresMissingDefaults(t *testing.T) {
	f := &fixture{main: []row{{"RecordType": "forward", "Value": "https://a.test/"}, {"RecordType": "stealth", "Value": "https://b.test/"}}}
	p := testProvider(t, f.serve)
	for _, host := range []string{"a.test", "b.test"} {
		if _, err := p.PatchDNSRecord(t.Context(), zone, one(t, p, host).ID, dns.RecordPatch{Content: "https://new.test/"}); err != nil {
			t.Fatal(err)
		}
	}
	if q := f.lastWrite(t, 2); q.Get("main_recordx0") != "1" || q.Get("main_recordx1") != zone {
		t.Fatal("empty previous settings overrode forwarding defaults")
	}
}

func TestZoneAlreadyOverBothLimits(t *testing.T) {
	f := &fixture{}
	for i := range maxMain + 2 {
		f.main = append(f.main, row{"RecordType": "TXT", "Value": fmt.Sprintf("main-%d", i)})
	}
	for i := range maxSub + 2 {
		f.sub = append(f.sub, row{"RecordType": "TXT", "Subhost": fmt.Sprintf("s%d", i), "Value": "test"})
	}
	p := testProvider(t, f.serve)
	for _, name := range []string{zone, "new." + zone} {
		if _, err := p.CreateDNSRecord(t.Context(), zone, dns.RecordInput{Name: name, Type: "TXT", Content: "new"}); err == nil {
			t.Fatal("increased overfull bucket")
		}
	}
	if _, err := p.PatchDNSRecord(t.Context(), zone, one(t, p, "main-0").ID, dns.RecordPatch{Content: "updated"}); err != nil {
		t.Fatal(err)
	}
	for _, filter := range []string{"updated", "s0."} {
		if _, err := p.DeleteDNSRecord(t.Context(), zone, one(t, p, filter).ID); err != nil {
			t.Fatal(err)
		}
	}
	q := f.lastWrite(t, 3)
	if !q.Has("main_record20") || !q.Has("sub_record100") || q.Has("main_record21") || q.Has("sub_record101") {
		t.Fatal("unexpected records removed")
	}
}
