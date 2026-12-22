package authority

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/store"
)

// ImportBIND parses an RFC 1035 BIND zone master file and creates or updates the zone in storage.
func (e *Engine) ImportBIND(ctx context.Context, origin, view string, r io.Reader) (*store.Zone, int, error) {
	origin = strings.ToLower(dns.Fqdn(origin))
	zp := dns.NewZoneParser(r, origin, "")

	var soa *dns.SOA
	var records []store.Record
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if s, isSOA := rr.(*dns.SOA); isSOA {
			soa = s
			continue
		}
		if rec, valid := dnsRRToRecord(0, rr); valid {
			records = append(records, rec)
		}
	}
	if err := zp.Err(); err != nil {
		return nil, 0, fmt.Errorf("parse BIND zone %s: %w", origin, err)
	}

	z, err := e.store.GetZoneByName(ctx, origin, view)
	if err != nil {
		z = &store.Zone{
			Name:       origin,
			Type:       "primary",
			View:       view,
			PrimaryNS:  "ns1." + origin,
			AdminEmail: "hostmaster." + origin,
			Serial:     BumpSerial(0),
			Refresh:    3600,
			Retry:      600,
			Expire:     604800,
			MinTTL:     300,
		}
		if soa != nil {
			z.PrimaryNS = soa.Ns
			z.AdminEmail = soa.Mbox
			z.Serial = soa.Serial
			z.Refresh = soa.Refresh
			z.Retry = soa.Retry
			z.Expire = soa.Expire
			z.MinTTL = soa.Minttl
		}
		if err := e.store.CreateZone(ctx, z); err != nil {
			return nil, 0, err
		}
	} else if soa != nil {
		z.PrimaryNS = soa.Ns
		z.AdminEmail = soa.Mbox
		z.Serial = soa.Serial
		z.Refresh = soa.Refresh
		z.Retry = soa.Retry
		z.Expire = soa.Expire
		z.MinTTL = soa.Minttl
		if err := e.store.UpdateZone(ctx, z); err != nil {
			return nil, 0, err
		}
	}

	if err := e.store.ReplaceZoneRecords(ctx, z.ID, z.Serial, records); err != nil {
		return nil, 0, err
	}
	if err := e.Reload(ctx); err != nil {
		return z, len(records), err
	}
	return z, len(records), nil
}

// ExportBIND serializes a stored authoritative zone into standard BIND master file syntax.
func (e *Engine) ExportBIND(ctx context.Context, zoneID int64) (string, error) {
	z, err := e.store.GetZone(ctx, zoneID)
	if err != nil {
		return "", err
	}
	recs, err := e.store.ListRecords(ctx, zoneID)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "$ORIGIN %s\n", dns.Fqdn(z.Name))
	fmt.Fprintf(&buf, "$TTL %d\n\n", z.MinTTL)

	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(z.Name), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: z.MinTTL},
		Ns:      dns.Fqdn(z.PrimaryNS),
		Mbox:    dns.Fqdn(z.AdminEmail),
		Serial:  z.Serial,
		Refresh: z.Refresh,
		Retry:   z.Retry,
		Expire:  z.Expire,
		Minttl:  z.MinTTL,
	}
	buf.WriteString(soa.String())
	buf.WriteByte('\n')

	for _, r := range recs {
		if r.Disabled {
			continue
		}
		rt := strings.ToUpper(strings.TrimSpace(r.Type))
		if rt == "ANAME" || rt == "ALIAS" {
			fmt.Fprintf(&buf, "%s\t%d\tIN\t%s\t%s\n", normalizeRecordOwner(z.Name, r.Name), r.TTL, rt, dns.Fqdn(r.Value))
			continue
		}
		rr, err := recordToDNSRR(z.Name, r)
		if err != nil {
			continue
		}
		buf.WriteString(rr.String())
		buf.WriteByte('\n')
	}
	return buf.String(), nil
}

func dnsRRToRecord(zoneID int64, rr dns.RR) (store.Record, bool) {
	hdr := rr.Header()
	rtype := dns.TypeToString[hdr.Rrtype]
	if rtype == "" {
		return store.Record{}, false
	}
	rec := store.Record{
		ZoneID: zoneID,
		Name:   strings.ToLower(dns.Fqdn(hdr.Name)),
		Type:   rtype,
		TTL:    hdr.Ttl,
	}
	switch v := rr.(type) {
	case *dns.A:
		rec.Value = v.A.String()
	case *dns.AAAA:
		rec.Value = v.AAAA.String()
	case *dns.CNAME:
		rec.Value = v.Target
	case *dns.NS:
		rec.Value = v.Ns
	case *dns.PTR:
		rec.Value = v.Ptr
	case *dns.MX:
		rec.Priority = v.Preference
		rec.Value = v.Mx
	case *dns.SRV:
		rec.Priority = v.Priority
		rec.Weight = v.Weight
		rec.Port = v.Port
		rec.Value = v.Target
	case *dns.TXT:
		rec.Value = strings.Join(v.Txt, " ")
	case *dns.CAA:
		rec.Value = fmt.Sprintf(`%d %s %q`, v.Flag, v.Tag, v.Value)
	default:
		// Generic RDATA extraction from string form
		full := rr.String()
		prefix := hdr.String()
		rec.Value = strings.TrimSpace(strings.TrimPrefix(full, prefix))
	}
	return rec, true
}
