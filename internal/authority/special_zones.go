package authority

import (
	"net"
	"strings"

	"github.com/miekg/dns"
)

// RFC 6303 locally served reverse zones (never leak private/link-local/loopback PTRs upstream).
var rfc6303ReverseZones = []string{
	"10.in-addr.arpa.",
	"16.172.in-addr.arpa.", "17.172.in-addr.arpa.", "18.172.in-addr.arpa.", "19.172.in-addr.arpa.",
	"20.172.in-addr.arpa.", "21.172.in-addr.arpa.", "22.172.in-addr.arpa.", "23.172.in-addr.arpa.",
	"24.172.in-addr.arpa.", "25.172.in-addr.arpa.", "26.172.in-addr.arpa.", "27.172.in-addr.arpa.",
	"28.172.in-addr.arpa.", "29.172.in-addr.arpa.", "30.172.in-addr.arpa.", "31.172.in-addr.arpa.",
	"168.192.in-addr.arpa.",
	"254.169.in-addr.arpa.",
	"0.in-addr.arpa.",
	"2.0.192.in-addr.arpa.",
	"100.51.198.in-addr.arpa.",
	"113.0.203.in-addr.arpa.",
	"d.f.ip6.arpa.",
	"8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.",
	"8.b.d.0.1.0.0.2.ip6.arpa.",
}

const ipv6LoopbackPTR = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."

// lookupLocalSpecialZone answers RFC 6303 locally served reverse zones and RFC 6761/7686
// special-use domains (localhost., invalid., onion.) when no user-configured authoritative zone
// claims the name. Fast-path returns (nil, false) with zero allocations for ordinary public names.
func lookupLocalSpecialZone(req *dns.Msg, qname string, qtype uint16) (*dns.Msg, bool) {
	// Fast suffix filter: skip immediately for standard public TLDs.
	switch {
	case qname == "localhost." || strings.HasSuffix(qname, ".localhost."):
		return buildLocalhostResponse(req, qname, qtype), true

	case qname == "invalid." || strings.HasSuffix(qname, ".invalid."):
		return buildSpecialNXDOMAIN(req, "invalid.", qname, qtype), true

	case qname == "onion." || strings.HasSuffix(qname, ".onion."):
		return buildSpecialNXDOMAIN(req, "onion.", qname, qtype), true

	case qname == "127.in-addr.arpa." || strings.HasSuffix(qname, ".127.in-addr.arpa."):
		return buildIPv4LoopbackReverseResponse(req, qname, qtype), true

	case qname == ipv6LoopbackPTR:
		return buildIPv6LoopbackReverseResponse(req, qname, qtype), true

	case strings.HasSuffix(qname, ".in-addr.arpa.") || strings.HasSuffix(qname, ".ip6.arpa."):
		for _, zone := range rfc6303ReverseZones {
			if qname == zone || strings.HasSuffix(qname, "."+zone) {
				return buildSpecialNXDOMAIN(req, zone, qname, qtype), true
			}
		}
	}
	return nil, false
}

func makeLocalSOA(zone string) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 10800},
		Ns:      "localhost.",
		Mbox:    "nobody.invalid.",
		Serial:  1,
		Refresh: 3600,
		Retry:   1200,
		Expire:  604800,
		Minttl:  10800,
	}
}

func buildLocalhostResponse(req *dns.Msg, qname string, qtype uint16) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	origOwner := req.Question[0].Name
	switch qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: origOwner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10800},
			A:   net.IPv4(127, 0, 0, 1),
		})
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: origOwner, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 10800},
			AAAA: net.IPv6loopback,
		})
	case dns.TypeSOA:
		if qname == "localhost." {
			resp.Answer = append(resp.Answer, makeLocalSOA("localhost."))
		} else {
			resp.Ns = append(resp.Ns, makeLocalSOA("localhost."))
		}
	case dns.TypeNS:
		if qname == "localhost." {
			resp.Answer = append(resp.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: "localhost.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 10800},
				Ns:  "localhost.",
			})
		} else {
			resp.Ns = append(resp.Ns, makeLocalSOA("localhost."))
		}
	case dns.TypeANY:
		resp.Answer = append(resp.Answer,
			&dns.A{
				Hdr: dns.RR_Header{Name: origOwner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10800},
				A:   net.IPv4(127, 0, 0, 1),
			},
			&dns.AAAA{
				Hdr:  dns.RR_Header{Name: origOwner, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 10800},
				AAAA: net.IPv6loopback,
			},
		)
	default:
		resp.Ns = append(resp.Ns, makeLocalSOA("localhost."))
	}
	return resp
}

func buildIPv4LoopbackReverseResponse(req *dns.Msg, qname string, qtype uint16) *dns.Msg {
	if qname == "1.0.0.127.in-addr.arpa." {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		resp.RecursionAvailable = true
		if qtype == dns.TypePTR || qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 10800},
				Ptr: "localhost.",
			})
		} else {
			resp.Ns = append(resp.Ns, makeLocalSOA("127.in-addr.arpa."))
		}
		return resp
	}
	return buildSpecialNXDOMAIN(req, "127.in-addr.arpa.", qname, qtype)
}

func buildIPv6LoopbackReverseResponse(req *dns.Msg, qname string, qtype uint16) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	if qtype == dns.TypePTR || qtype == dns.TypeANY {
		resp.Answer = append(resp.Answer, &dns.PTR{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 10800},
			Ptr: "localhost.",
		})
		return resp
	}
	resp.Ns = append(resp.Ns, makeLocalSOA(ipv6LoopbackPTR))
	return resp
}

func buildSpecialNXDOMAIN(req *dns.Msg, zone, qname string, qtype uint16) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	if qname == zone {
		switch qtype {
		case dns.TypeSOA:
			resp.Answer = append(resp.Answer, makeLocalSOA(zone))
			return resp
		case dns.TypeNS:
			resp.Answer = append(resp.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 10800},
				Ns:  "localhost.",
			})
			return resp
		default:
			// Zone apex exists -> NODATA
			resp.Rcode = dns.RcodeSuccess
			resp.Ns = append(resp.Ns, makeLocalSOA(zone))
			return resp
		}
	}
	resp.Rcode = dns.RcodeNameError
	resp.Ns = append(resp.Ns, makeLocalSOA(zone))
	return resp
}
