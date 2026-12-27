// Package dynadot manages Dynadot DNS through the API3 JSON endpoint.
// DNS-01 uses a separate REST v2 adapter and needs an additional secret.
package dynadot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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
	if key == "" {
		return nil, domain.ErrInvalidParams
	}
	return &provider{api: registrarutil.API{Base: endpoint, Client: dnsutil.HTTPClientFor(a)}, key: key}, nil
}

// API3 may return a single object in place of a one-element array.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	emptyObject := len(data) >= 2 && data[0] == '{' && len(bytes.TrimSpace(data[1:len(data)-1])) == 0
	if emptyObject || string(data) == "null" || string(data) == `""` {
		*l = []T{}
		return nil
	}
	if len(data) > 0 && data[0] == '{' {
		var item T
		if err := json.Unmarshal(data, &item); err != nil {
			return err
		}
		*l = []T{item}
		return nil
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
		body = envelope[wrapper]
		if body == nil && len(envelope) == 1 {
			for _, value := range envelope {
				body = value
			}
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
	caps, _ := dns.ProviderCapabilities("dynadot")
	s := &settings{ttl: caps.DefaultTTL}
	if raw := strings.TrimSpace(string(ns.TTL)); raw != "" {
		ttl, err := strconv.Atoi(raw)
		if err != nil {
			return nil, registrarutil.ErrInventory
		}
		if ttl > 0 {
			s.ttl = ttl
		}
	}
	for bucket, rows := range []list[wireRecord]{ns.MainDomains, ns.SubDomains} {
		for _, row := range rows {
			rec, err := row.parse(bucket == 1)
			if err != nil {
				return nil, err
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
	_, err := p.call(ctx, "set_dns2", "SetDnsResponse", params)
	return err
}
