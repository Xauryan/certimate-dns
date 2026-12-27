package dynadot

import (
	"context"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsdrivers/dnsutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/registrarutil"
	"github.com/certimate-go/certimate/internal/dnsdrivers/selfhostutil"
	"github.com/certimate-go/certimate/internal/domain"
	dns "github.com/certimate-go/certimate/pkg/core/dnsmanagement"
)

var _ dns.RecordEditor = (*provider)(nil)

func (p *provider) RecordEditCapabilities() dns.RecordEditCapabilities {
	return dns.RecordEditCapabilities{Rename: true, Retype: true, Priority: true, ZoneTTL: true}
}

func (p *provider) ZoneDetails(ctx context.Context, zone string) (*dns.ZoneDetails, error) {
	z, err := dnsutil.ZoneName(zone)
	if err != nil {
		return nil, err
	}
	if _, err := p.read(ctx, z); err != nil {
		return nil, err
	}
	caps, _ := dns.ProviderCapabilities("dynadot")
	edit := p.RecordEditCapabilities()
	return &dns.ZoneDetails{Name: z, Status: "active", MinTTL: caps.MinTTL, RecordEdit: &edit,
		Lines: []dns.RecordLine{{ID: "default", Name: "Default"}}}, nil
}

// Keep indices aligned with the unfiltered wire rows. Number identical records
// before pagination and filtering. Only the final occurrence disappears on edit.
func (s *settings) views(zone string) []dns.DNSRecord {
	counts := make(map[record]int)
	for _, r := range s.records {
		counts[r]++
	}
	seen := make(map[record]int)
	rows := make([]dns.DNSRecord, len(s.records))
	for i, r := range s.records {
		if managed[r.kind] == "" {
			continue
		}
		rows[i] = r.view(zone, s.ttl, seen[r])
		seen[r]++
		if seen[r] < counts[r] {
			rows[i].LastOccurrenceID = r.id(zone, counts[r]-1)
		}
	}
	return rows
}

func (p *provider) DNSRecords(ctx context.Context, zone string, page int, filter string) (*dns.DNSPage[dns.DNSRecord], error) {
	z, err := dnsutil.ZoneName(zone)
	if err != nil || !dnsutil.ValidPage(page) {
		return nil, dns.ErrInvalidDNSRequest
	}
	s, err := p.read(ctx, z)
	if err != nil {
		return nil, err
	}
	filter = strings.ToLower(filter)
	var items []dns.DNSRecord
	for i, r := range s.views(z) {
		if r.ID == "" {
			continue
		}
		if filter == "@" && s.records[i].host != "@" {
			continue
		}
		if filter == "" || filter == "@" || strings.Contains(r.Name, filter) || strings.Contains(strings.ToLower(r.Content), filter) {
			items = append(items, r)
		}
	}
	out, err := dnsutil.SlicePage(items, page)
	if err == nil {
		out.ZoneTTL = s.ttl
	}
	return out, err
}

func (p *provider) CreateDNSRecord(ctx context.Context, zone string, in dns.RecordInput) (string, error) {
	z, err := dnsutil.ZoneName(zone)
	if err != nil {
		return "", err
	}
	next, err := prepare(z, in, record{})
	if err != nil {
		return "", err
	}
	defer selfhostutil.LockZone("dynadot", z)()
	s, err := p.read(ctx, z)
	if err != nil {
		return "", err
	}
	return p.put(ctx, z, s, -1, next, in.TTL)
}

func (p *provider) PatchDNSRecord(ctx context.Context, zone, id string, patch dns.RecordPatch) (string, error) {
	return p.change(ctx, zone, id, func(z string, s *settings, i int, current dns.DNSRecord) (string, error) {
		in := dns.RecordInput{Name: current.Name, Type: current.Type, Content: patch.Content, TTL: patch.TTL}
		next, err := prepare(z, in, s.records[i])
		if err != nil {
			return "", err
		}
		return p.put(ctx, z, s, i, next, in.TTL)
	})
}

func (p *provider) ReplaceDNSRecord(ctx context.Context, zone string, prior dns.DNSRecord, desired dns.RecordInput) (string, error) {
	return p.change(ctx, zone, prior.ID, func(z string, s *settings, i int, current dns.DNSRecord) (string, error) {
		_, content, err := registrarutil.EditValue("dynadot", z, p.RecordEditCapabilities(), prior, current, desired)
		if err != nil {
			return "", err
		}
		desired.Content = content
		next, err := prepare(z, desired, s.records[i])
		if err != nil {
			return "", err
		}
		return p.put(ctx, z, s, i, next, desired.TTL)
	})
}

func (p *provider) DeleteDNSRecord(ctx context.Context, zone, id string) (string, error) {
	return p.change(ctx, zone, id, func(z string, s *settings, i int, _ dns.DNSRecord) (string, error) {
		s.records = append(s.records[:i], s.records[i+1:]...)
		if err := p.save(ctx, z, s); err != nil {
			return "", err
		}
		return id, nil
	})
}

func (p *provider) change(ctx context.Context, zone, id string, apply func(string, *settings, int, dns.DNSRecord) (string, error)) (string, error) {
	z, err := dnsutil.ZoneName(zone)
	if err != nil || !recordID.MatchString(id) {
		return "", dns.ErrInvalidDNSRequest
	}
	defer selfhostutil.LockZone("dynadot", z)()
	s, err := p.read(ctx, z)
	if err != nil {
		return "", err
	}
	for i, r := range s.views(z) {
		if r.ID == id {
			return apply(z, s, i, r)
		}
	}
	return "", domain.ErrRecordNotFound
}

func (p *provider) put(ctx context.Context, zone string, s *settings, index int, next record, ttl int) (string, error) {
	want := next.view(zone, ttl, 0)
	input := dns.RecordInput{Type: want.Type, Content: want.Content, Priority: want.Priority}
	apex, count := next.host == "@", 0
	for i, existing := range s.records {
		if i == index {
			continue
		}
		if (existing.host == "@") == apex {
			count++
		}
		if managed[existing.kind] != "" && dnsutil.RecordDestinationConflict(existing.view(zone, s.ttl, 0), "", want.Name, input) {
			return "", dns.ErrRecordEditConflict
		}
	}
	if index >= 0 && (s.records[index].host == "@") != apex {
		s.records = append(s.records[:index], s.records[index+1:]...)
		index = -1
	}
	if index < 0 {
		if apex && count >= maxMain || !apex && count >= maxSub {
			return "", domain.NewError(400, "Dynadot allows up to 20 apex and 100 subdomain records")
		}
		s.records = append(s.records, next)
	} else {
		s.records[index] = next
	}
	// API3 has a single zone-wide TTL. Omission preserves the current setting.
	if ttl != 0 {
		s.ttl = ttl
	}
	if err := p.save(ctx, zone, s); err != nil {
		return "", err
	}
	return want.ID, nil
}
