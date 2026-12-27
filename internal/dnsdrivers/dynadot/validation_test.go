package dynadot

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/certimate-go/certimate/internal/domain"
	dns "github.com/certimate-go/certimate/pkg/core/dnsmanagement"
)

func TestInvalidInputsDoNotSendRequests(t *testing.T) {
	for _, key := range []any{nil, "", "   ", 123, "bad\nkey"} {
		if _, err := New(&domain.Access{Config: row{"apiKey": key}}); err == nil {
			t.Fatal("invalid API key accepted")
		}
	}
	p := testProvider(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	ctx := t.Context()
	if _, err := p.Zones(ctx, 0); err == nil {
		t.Error("invalid zone page")
	}
	if _, err := p.DNSRecords(ctx, zone, -1, ""); err == nil {
		t.Error("invalid record page")
	}
	if _, err := p.DNSRecords(ctx, "bad/domain", 1, ""); err == nil {
		t.Error("invalid domain")
	}
	if _, err := p.DeleteDNSRecord(ctx, zone, "forged"); err == nil {
		t.Error("invalid ID")
	}
	if _, err := p.PatchDNSRecord(ctx, zone, "", dns.RecordPatch{}); err == nil {
		t.Error("empty ID")
	}
	priority := -1
	for _, in := range []dns.RecordInput{
		{Type: "NS", Name: zone, Content: "ns.example.org"},
		{Type: "TXT", Name: "other.test", Content: "test"},
		{Type: "TXT", Name: zone, Content: ""},
		{Type: "TXT", Name: zone, Content: "x\x00y"},
		{Type: "TXT", Name: zone, Content: "x", TTL: 299},
		{Type: "TXT", Name: zone, Content: "x", Line: "telecom"},
		{Type: "TXT", Name: zone, Content: "x", Description: "y"},
		{Type: "TXT", Name: zone, Content: "x", Weight: &priority},
		{Type: "A", Name: zone, Content: "2001:db8::1"},
		{Type: "AAAA", Name: zone, Content: "192.0.2.1"},
		{Type: "AAAA", Name: zone, Content: "fe80::1%eth0"},
		{Type: "CNAME", Name: zone, Content: "bad host"},
		{Type: "MX", Name: zone, Content: "mail.example.org", Priority: &priority},
		{Type: "MX", Name: zone, Content: "65536 mail.example.org"},
		{Type: "SRV", Name: zone, Content: "0 1 443 target.example."},
		{Type: "SRV", Name: "srv." + zone, Content: "0 1 bad target.example."},
		{Type: "FORWARD_URL", Name: zone, Content: "javascript:alert(1)"},
		{Type: "REDIRECT_URL", Name: zone, Content: "https://user:pass@target.example"},
	} {
		if _, err := p.CreateDNSRecord(ctx, zone, in); !errors.Is(err, dns.ErrInvalidDNSRequest) {
			t.Errorf("invalid %s accepted: %v", in.Type, err)
		}
	}
}

func TestMalformedOrExternalInventoryCannotBeReplaced(t *testing.T) {
	for name, settings := range map[string]string{
		"unrepresentable row": `{"Type":"Dynadot DNS","MainDomains":[{"RecordType":"custom","Value":"a","Value3":"b"}]}`,
		"external":            `{"Type":"Name Servers","MainDomains":[]}`,
		"no buckets":          `{"Type":"Dynadot DNS"}`,
		"truncated":           `{"Type":"Dynadot DNS","MainDomains":`,
		"invalid TTL":         `{"Type":"Dynadot DNS","TTL":"broken","MainDomains":[]}`,
		"sub missing host":    `{"Type":"Dynadot DNS","SubDomains":[{"RecordType":"TXT","Value":"x"}]}`,
		"invalid main":        `{"Type":"Dynadot DNS","MainDomains":[null]}`,
		"invalid address":     `{"Type":"Dynadot DNS","MainDomains":[{"RecordType":"A","Value":"bad"}]}`,
		"missing value":       `{"Type":"Dynadot DNS","MainDomains":[{"RecordType":"unknown"}]}`,
		"bad unknown":         `{"Type":"Dynadot DNS","MainDomains":[{"RecordType":"email","Value":["test"]}]}`,
		"malformed MX":        `{"Type":"Dynadot DNS","MainDomains":{"RecordType":"mx","Value":"mx.test","Distance":"bad"}}`,
		"inconsistent extra":  `{"Type":"Dynadot DNS","MainDomains":{"RecordType":"mx","Value":"mx.test","Value2":5,"Distance":6}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("command") != "get_dns" {
					t.Error("attempted write")
				}
				fmt.Fprintf(w, `{"GetDnsResponse":{"ResponseCode":"0","NameServerSettings":%s}}`, settings)
			})
			_, err := p.CreateDNSRecord(t.Context(), zone, dns.RecordInput{Name: zone, Type: "TXT", Content: "new", TTL: 600})
			if err == nil || name == "external" && !strings.Contains(err.Error(), "not using Dynadot DNS") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestAPIErrorsAreRedacted(t *testing.T) {
	for _, reply := range []string{
		`{"Response":{"ResponseCode":-1,"Error":"` + testKey + `"}}`,
		`{"ResponseCode":0,"Status":"error","Message":"` + testKey + `"}`,
		`{"ResponseCode":0,"Status":"success","Error":"` + testKey + `","MainDomains":[]}`,
		`{"OtherResponse":{"ResponseCode":0,"MainDomains":[]}}`,
		`{"ListDomainInfoResponse":{"Status":"success","MainDomains":[]}}`,
		`{"ResponseCode":0,"MainDomains":[{"Name":"example.test"},{"Name":"EXAMPLE.test."}]}`,
		`{"ResponseCode":0,"MainDomains":{"Name":"invalid/name"}}`,
		`{"ResponseCode":0}`, testKey, "redirect", "503",
	} {
		p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				t.Error("credentialed redirect followed")
			}
			switch reply {
			case "redirect":
				http.Redirect(w, r, "/next", 302)
			case "503":
				http.Error(w, testKey, 503)
			default:
				fmt.Fprint(w, reply)
			}
		})
		if _, err := p.Zones(t.Context(), 1); err == nil || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "key=") {
			t.Errorf("unsafe API response handling")
		}
	}
}

func TestRejectForeignInventoryAndFailedWrite(t *testing.T) {
	ctx := t.Context()
	for _, foreign := range []bool{true, false} {
		var requests atomic.Int32
		p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			switch r.URL.Query().Get("command") {
			case "get_dns":
				name := zone
				if foreign {
					name = "another.test"
				}
				fmt.Fprintf(w, `{"GetDnsResponse":{"ResponseCode":0,"GetDns":{"DomainName":"%s","NameServerSettings":{"Type":"Dynadot DNS","MainDomains":[],"SubDomains":[]}}}}`, name)
			case "set_dns2":
				if foreign {
					t.Error("wrong domain overwrite")
				}
				fmt.Fprintf(w, `{"SetDnsResponse":{"ResponseCode":-1,"Error":"%s"}}`, testKey)
			default:
				t.Error("unexpected command")
			}
		})
		_, err := p.CreateDNSRecord(ctx, zone, dns.RecordInput{Name: zone, Type: "TXT", Content: "new"})
		if err == nil || strings.Contains(err.Error(), testKey) || foreign && requests.Load() != 1 || !foreign && requests.Load() != 2 {
			t.Fatalf("unexpected write outcome: %v", err)
		}
	}
}

func TestAccountTransportErrorDoesNotExposeKey(t *testing.T) {
	tr := &http.Transport{Proxy: func(r *http.Request) (*url.URL, error) { return nil, errors.New(r.URL.String()) }}
	p, err := New(&domain.Access{Config: row{"apiKey": testKey}, DNSManagementTransport: tr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Zones(t.Context(), 1); err == nil || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "key=") {
		t.Fatal("an API3 query string escaped the transport")
	}
}
