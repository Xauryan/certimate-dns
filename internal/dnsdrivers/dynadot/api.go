// Package dynadot manages Dynadot DNS through the API3 JSON endpoint.
// DNS-01 uses a separate REST v2 adapter and needs an additional secret.
package dynadot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/certimate-go/certimate/internal/dnsdrivers/dnsutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/registrarutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/selfhostutil"
	"github.com/certimate-go/certimate/internal/domain"
	dns "github.com/certimate-go/certimate/pkg/core/dnsmanagement"
)

const (
	endpoint = "https://api.dynadot.com/api3.json"
	maxMain  = 20
	maxSub   = 100
)

type provider struct {
	api registrarutil.API
	key string
}

func New(a *domain.Access) (dns.Provider, error) {
	key := strings.TrimSpace(dnsutil.Field(a, "apiKey"))
	if key == "" || len(key) > 16384 || !utf8.ValidString(key) || strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return nil, domain.ErrInvalidParams
	}
	return &provider{api: registrarutil.API{Base: endpoint, Client: dnsutil.HTTPClientFor(a)}, key: key}, nil
}

// API3 may return a single object in place of a one-element array.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '{' {
		var item T
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		*l = []T{item}
		return nil
	}
	if len(data) == 0 || data[0] != '[' {
		return registrarutil.ErrInventory
	}
	return json.Unmarshal(data, (*[]T)(l))
}

type response struct {
	ResponseCode selfhostutil.Text
	Status       string
	Error        string
	MainDomains  list[struct{ Name string }]
	GetDns       *dnsResult
	dnsResult
}

type dnsResult struct {
	Domain, DomainName, Name string
	NameServerSettings       *struct {
		Type        string
		TTL         selfhostutil.Text
		MainDomains list[wireRecord]
		SubDomains  list[wireRecord]
	}
}

func (p *provider) call(ctx context.Context, command, wrapper string, params url.Values) (*response, error) {
	// The API requires the key in the query string. The shared transport
	// suppresses request URLs, disables redirect following and bounds replies.
	params.Set("key", p.key)
	params.Set("command", command)
	body, err := p.api.Do(ctx, http.MethodGet, "?"+strings.ReplaceAll(params.Encode(), "+", "%20"), "", nil)
	if err != nil {
		return nil, err
	}
	var envelope map[string]json.RawMessage
	if !utf8.Valid(body) || json.Unmarshal(body, &envelope) != nil {
		return nil, registrarutil.ErrInventory
	}
	if envelope["ResponseCode"] == nil {
		if len(envelope) != 1 {
			return nil, registrarutil.ErrInventory
		}
		body = envelope[wrapper]
		if body == nil {
			body = envelope["Response"]
		}
	}
	var reply response
	if json.Unmarshal(body, &reply) != nil || reply.ResponseCode == "" {
		return nil, registrarutil.ErrInventory
	}
	if reply.ResponseCode != "0" || reply.Error != "" || reply.Status != "" && !strings.EqualFold(reply.Status, "success") {
		return nil, errors.New("Dynadot rejected the DNS operation")
	}
	return &reply, nil
}

func (p *provider) Zones(ctx context.Context, page int) (*dns.DNSPage[dns.Zone], error) {
	if !dnsutil.ValidPage(page) {
		return nil, dns.ErrInvalidDNSRequest
	}
	reply, err := p.call(ctx, "list_domain", "ListDomainInfoResponse", url.Values{})
	if err != nil {
		return nil, err
	}
	if reply.MainDomains == nil {
		return nil, registrarutil.ErrInventory
	}
	zones := make([]dns.Zone, 0, len(reply.MainDomains))
	seen := make(map[string]bool)
	for _, item := range reply.MainDomains {
		name, err := dnsutil.ZoneName(item.Name)
		if err != nil || seen[name] {
			return nil, registrarutil.ErrInventory
		}
		seen[name] = true
		zones = append(zones, dns.Zone{ID: name, Name: name, Status: "active"})
	}
	return dnsutil.SlicePage(zones, page)
}

type settings struct {
	ttl     int
	records []record
}

func (p *provider) read(ctx context.Context, zone string) (*settings, error) {
	reply, err := p.call(ctx, "get_dns", "GetDnsResponse", url.Values{"domain": {zone}})
	if err != nil {
		return nil, err
	}
	result := &reply.dnsResult
	if reply.GetDns != nil {
		if result.NameServerSettings != nil {
			return nil, registrarutil.ErrInventory
		}
		result = reply.GetDns
	}
	for _, domainName := range []string{result.Domain, result.DomainName, result.Name} {
		if domainName != "" {
			name, err := dnsutil.ZoneName(domainName)
			if err != nil || name != zone {
				return nil, registrarutil.ErrInventory
			}
		}
	}
	ns := result.NameServerSettings
	if ns == nil || ns.Type == "" {
		return nil, registrarutil.ErrInventory
	}
	if !strings.EqualFold(strings.TrimSpace(ns.Type), "Dynadot DNS") {
		return nil, domain.NewError(400, "This domain is not using Dynadot DNS. Select Dynadot DNS at the registrar first.")
	}
	if ns.MainDomains == nil && ns.SubDomains == nil || len(ns.MainDomains) > maxMain || len(ns.SubDomains) > maxSub {
		return nil, registrarutil.ErrInventory
	}
	caps, _ := dns.ProviderCapabilities("dynadot")
	s := &settings{ttl: caps.DefaultTTL}
	if ns.TTL != "" {
		ttl, err := strconv.ParseUint(string(ns.TTL), 10, 31)
		if err != nil {
			return nil, registrarutil.ErrInventory
		}
		if caps.AllowsTTL(int(ttl)) {
			s.ttl = int(ttl)
		}
	}
	for bucket, rows := range []list[wireRecord]{ns.MainDomains, ns.SubDomains} {
		for _, row := range rows {
			rec, err := row.parse(zone, bucket == 1)
			if err != nil {
				// Never drop a malformed row in a whole-zone replacement.
				return nil, registrarutil.ErrInventory
			}
			s.records = append(s.records, rec)
		}
	}
	return s, nil
}

// set_dns2 replaces both buckets, including email forwarding and other rows
// which have no editable equivalent in the common record model.
func (p *provider) save(ctx context.Context, zone string, s *settings) error {
	params := url.Values{"domain": {zone}, "ttl": {strconv.Itoa(s.ttl)}}
	main, sub := 0, 0
	for _, rec := range s.records {
		prefix, index := "main_record", strconv.Itoa(main)
		if rec.host == "@" {
			main++
		} else {
			prefix, index = "sub_record", strconv.Itoa(sub)
			params.Set("subdomain"+index, rec.host)
			sub++
		}
		params.Set(prefix+"_type"+index, rec.kind)
		params.Set(prefix+index, rec.value)
		if rec.extra != "" || rec.kind == "mx" || rec.kind == "forward" || rec.kind == "stealth" || rec.kind == "email" {
			params.Set(prefix+"x"+index, rec.extra)
		}
	}
	if main > maxMain || sub > maxSub {
		return domain.NewError(400, "Dynadot allows up to 20 apex and 100 subdomain records")
	}
	if _, err := p.call(ctx, "set_dns2", "SetDnsResponse", params); err != nil {
		// A failed reply cannot prove which rows survived the replacement.
		return dns.ErrRecordEditUncertain
	}
	after, err := p.read(ctx, zone)
	if err != nil || !s.matches(after) {
		return dns.ErrRecordEditUncertain
	}
	return nil
}

// Compare the complete zone, independent of response order, retaining duplicates.
func (s *settings) matches(other *settings) bool {
	if s.ttl != other.ttl || len(s.records) != len(other.records) {
		return false
	}
	counts := make(map[record]int)
	for _, r := range s.records {
		counts[r]++
	}
	for _, r := range other.records {
		counts[r]--
		if counts[r] < 0 {
			return false
		}
	}
	return true
}
