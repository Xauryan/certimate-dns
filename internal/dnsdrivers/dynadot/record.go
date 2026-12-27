package dynadot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/certimate-go/certimate/internal/dnsdrivers/dnsutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/registrarutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/selfhostutil"
	dns "github.com/certimate-go/certimate/pkg/core/dnsmanagement"
)

var (
	recordType = regexp.MustCompile("^[a-z][a-z0-9_-]*$")
	recordID   = regexp.MustCompile("^[0-9a-f]{64}$")
	managed    = map[string]string{
		"a": "A", "aaaa": "AAAA", "cname": "CNAME", "txt": "TXT", "mx": "MX", "srv": "SRV",
		"forward": "REDIRECT_URL", "stealth": "FORWARD_URL",
	}
)

type wireRecord struct {
	RecordType, Subhost, Subdomain                     string
	Value, Value2, Distance, ForwardType, Title, Alias selfhostutil.Text
	Priority, Weight, Port                             selfhostutil.Text
}

// A previously unseen data field may be essential to a record. Refuse to
// serialize a lossy zone instead of silently discarding it during set_dns2.
func (r *wireRecord) UnmarshalJSON(data []byte) error {
	type fields wireRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*fields)(r))
}

type record struct {
	host, kind, value, extra string
}

func (row wireRecord) parse(zone string, sub bool) (record, error) {
	r := record{host: "@", kind: strings.ToLower(row.RecordType), value: string(row.Value)}
	if !recordType.MatchString(r.kind) || row.Subhost != "" && row.Subdomain != "" && !strings.EqualFold(row.Subhost, row.Subdomain) {
		return record{}, registrarutil.ErrInventory
	}
	host := row.Subhost
	if host == "" {
		host = row.Subdomain
	}
	if sub {
		if host == "" || host == "@" || strings.HasSuffix(host, ".") {
			return record{}, registrarutil.ErrInventory
		}
		var err error
		r.host, err = dnsutil.RelativeName(dnsutil.FullName(host, zone), zone)
		if err != nil || r.host == "@" {
			return record{}, registrarutil.ErrInventory
		}
	} else if host != "" && host != "@" {
		return record{}, registrarutil.ErrInventory
	}
	for _, field := range []selfhostutil.Text{row.Value2, row.Distance, row.ForwardType, row.Title, row.Alias} {
		if field != "" {
			if r.extra != "" && r.extra != string(field) {
				return record{}, registrarutil.ErrInventory
			}
			r.extra = string(field)
		}
	}
	if row.Priority != "" || row.Weight != "" || row.Port != "" {
		if r.kind != "srv" || row.Priority == "" || row.Weight == "" || row.Port != "" && r.extra != "" && string(row.Port) != r.extra {
			return record{}, registrarutil.ErrInventory
		}
		if r.extra == "" {
			r.extra = string(row.Port)
		}
		r.value = strings.Join([]string{string(row.Priority), string(row.Weight), r.extra, r.value}, " ")
		r.extra = ""
	}
	if r.kind == "mx" && r.extra == "" {
		r.extra = "0"
	}
	if err := r.validate(); err != nil {
		return record{}, err
	}
	return r, nil
}

func validText(s string) bool {
	return len(s) <= 65535 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validTarget(s string) bool {
	if s == "" || s == "@" || strings.HasPrefix(s, "*") {
		return false
	}
	// CNAME targets can include service labels such as _acme-challenge.
	name := strings.TrimSuffix(s, ".")
	_, err := dnsutil.RelativeName(name, name[strings.LastIndexByte(name, '.')+1:])
	return err == nil
}

func (r *record) validate() error {
	if !validText(r.value) || strings.TrimSpace(r.value) == "" || !validText(r.extra) {
		return dns.ErrInvalidDNSRequest
	}
	switch r.kind {
	case "a", "aaaa":
		ip, err := netip.ParseAddr(r.value)
		if err != nil || ip.Zone() != "" || ip.Is4() != (r.kind == "a") {
			return dns.ErrInvalidDNSRequest
		}
		r.value = ip.String()
	case "mx":
		n, err := strconv.ParseUint(r.extra, 10, 16)
		if err != nil {
			return dns.ErrInvalidDNSRequest
		}
		r.extra = strconv.Itoa(int(n))
		if n == 0 && r.value == "." {
			break
		}
		fallthrough
	case "cname":
		if !validTarget(r.value) {
			return dns.ErrInvalidDNSRequest
		}
		r.value = strings.TrimSuffix(r.value, ".")
	case "srv":
		priority, weight, port, target, err := registrarutil.ParseSRV(r.value)
		if err != nil || r.host == "@" || target != "." && !validTarget(target) {
			return dns.ErrInvalidDNSRequest
		}
		r.value = fmt.Sprintf("%d %d %d %s", priority, weight, port, target)
	case "forward", "stealth":
		u, err := url.Parse(r.value)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil ||
			strings.IndexFunc(r.value, unicode.IsSpace) >= 0 {
			return dns.ErrInvalidDNSRequest
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			if _, err := dnsutil.ZoneName(u.Hostname()); err != nil {
				return dns.ErrInvalidDNSRequest
			}
		}
		if u.Port() != "" {
			if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
				return dns.ErrInvalidDNSRequest
			}
		}
	}
	return nil
}

func prepare(zone string, in dns.RecordInput, old record) (record, error) {
	caps, _ := dns.ProviderCapabilities("dynadot")
	if !caps.AllowsType(in.Type) || in.TTL != 0 && !caps.AllowsTTL(in.TTL) || in.Description != "" ||
		in.Weight != nil || in.Line != "" && in.Line != "default" || in.Type != "MX" && in.Priority != nil || !validText(in.Content) {
		return record{}, dns.ErrInvalidDNSRequest
	}
	host, err := dnsutil.RelativeName(in.Name, zone)
	if err != nil {
		return record{}, err
	}
	r := record{host: host, kind: strings.ToLower(in.Type), value: in.Content}
	switch in.Type {
	case "MX":
		preference := 1
		if old.kind == "mx" {
			preference, _ = strconv.Atoi(old.extra)
		}
		r.value, preference, err = dnsutil.MXParts(in.Content, in.Priority, preference, 65535)
		if err != nil {
			return record{}, err
		}
		r.extra = strconv.Itoa(preference)
	case "REDIRECT_URL":
		r.kind, r.extra = "forward", "1"
	case "FORWARD_URL":
		r.kind, r.extra = "stealth", zone
	}
	if r.kind == old.kind && r.kind != "mx" {
		r.extra = old.extra
	}
	if err := r.validate(); err != nil {
		return record{}, err
	}
	return r, nil
}

// Bind the ID to the zone and the exact provider fields, including invisible
// redirect settings. A stale ID never falls back to a similarly named row.
func (r record) view(zone string, ttl, occurrence int) dns.DNSRecord {
	id := selfhostutil.ID(zone, r.host, r.kind, r.value+"\x00"+r.extra+"\x00"+strconv.Itoa(occurrence))
	content := r.value
	if r.kind == "mx" {
		content = r.extra + " " + r.value
	}
	typ := managed[r.kind]
	return dns.DNSRecord{ID: id, Name: dnsutil.FullName(r.host, zone), Type: typ, Content: content,
		Priority: dnsutil.MXPriority(typ, content), TTL: ttl, Line: "default", Status: "active"}
}
