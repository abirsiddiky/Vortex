package resolver

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ParsedUpstreamAddress is the normalized result of validating an upstream address string.
type ParsedUpstreamAddress struct {
	Raw          string   `json:"raw"`
	Address      string   `json:"address"`       // Normalized transport address (without [/domain/] prefix)
	Protocol     string   `json:"protocol"`      // "udp", "tcp", "dot", "doh", "h3", "doq", "default"
	Host         string   `json:"host"`          // Hostname or literal IP
	Port         string   `json:"port"`          // Resolved port number
	Path         string   `json:"path,omitempty"` // DoH/H3 HTTP path
	BootstrapIP  string   `json:"bootstrap_ip,omitempty"`
	Domains      []string `json:"domains,omitempty"` // Non-empty for [/domain/]addr conditional rules
	IsDefaultRef bool     `json:"is_default_ref,omitempty"` // True for [/domain/]#
}

// ParseUpstreamAddress validates and normalizes all supported upstream formats:
//   - Plain IPv4/IPv6 with optional port (1.1.1.1, 1.1.1.1:5353, [2606:4700::1111]:53)
//   - udp://host[:53], tcp://host[:53]
//   - tls://host[:853] (DoT)
//   - https://host[:443][/dns-query] (DoH)
//   - h3://host[:443][/dns-query] (DoH over HTTP/3)
//   - quic://host[:853] (DoQ)
//   - sdns://... (DNS Stamp v2 for Plain/DoH/DoT/DoQ)
//   - AdGuard domain-specific rules: [/example.com/]10.0.0.1, [/lan/local/]192.168.1.1, [/example.com/]#
func ParseUpstreamAddress(raw string) (ParsedUpstreamAddress, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedUpstreamAddress{}, errors.New("upstream address must not be empty")
	}

	domains, inner, isCond, err := ParseInlineConditional(s)
	if err != nil {
		return ParsedUpstreamAddress{}, err
	}
	if isCond && inner == "#" {
		return ParsedUpstreamAddress{
			Raw:          s,
			Address:      "#",
			Protocol:     "default",
			Domains:      domains,
			IsDefaultRef: true,
		}, nil
	}

	if strings.HasPrefix(strings.ToLower(inner), "sdns://") {
		parsed, derr := decodeDNSStamp(inner)
		if derr != nil {
			return ParsedUpstreamAddress{}, derr
		}
		parsed.Raw = s
		parsed.Domains = domains
		return parsed, nil
	}

	parsed, err := parseTransportAddress(inner)
	if err != nil {
		return ParsedUpstreamAddress{}, err
	}
	parsed.Raw = s
	parsed.Domains = domains
	return parsed, nil
}

func parseTransportAddress(inner string) (ParsedUpstreamAddress, error) {
	s := strings.TrimSpace(inner)
	if s == "" {
		return ParsedUpstreamAddress{}, errors.New("upstream address must not be empty")
	}

	// Plain IP literal (IPv4 or IPv6) without scheme.
	if !strings.Contains(s, "://") {
		if ip, err := netip.ParseAddr(s); err == nil {
			u := ip.Unmap()
			return ParsedUpstreamAddress{
				Address:  net.JoinHostPort(u.String(), "53"),
				Protocol: "udp",
				Host:     u.String(),
				Port:     "53",
			}, nil
		}
		if host, port, err := net.SplitHostPort(s); err == nil {
			if err := validatePort(port); err != nil {
				return ParsedUpstreamAddress{}, err
			}
			if ip, ierr := netip.ParseAddr(host); ierr == nil {
				u := ip.Unmap()
				return ParsedUpstreamAddress{
					Address:  net.JoinHostPort(u.String(), port),
					Protocol: "udp",
					Host:     u.String(),
					Port:     port,
				}, nil
			}
			if !isValidUpstreamHost(host) {
				return ParsedUpstreamAddress{}, fmt.Errorf("invalid upstream host %q", host)
			}
			return ParsedUpstreamAddress{
				Address:  "udp://" + net.JoinHostPort(host, port),
				Protocol: "udp",
				Host:     host,
				Port:     port,
			}, nil
		}
		return ParsedUpstreamAddress{}, fmt.Errorf("invalid upstream address %q (use IP[:port] or udp://, tcp://, tls://, https://, h3://, quic://, sdns://)", s)
	}

	u, err := url.Parse(s)
	if err != nil {
		return ParsedUpstreamAddress{}, fmt.Errorf("parse upstream URL %q: %w", s, err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return ParsedUpstreamAddress{}, fmt.Errorf("missing host in upstream %q", s)
	}
	if _, err := netip.ParseAddr(host); err != nil && !isValidUpstreamHost(host) {
		return ParsedUpstreamAddress{}, fmt.Errorf("invalid host %q in upstream %q", host, s)
	}
	port := u.Port()
	if port != "" {
		if err := validatePort(port); err != nil {
			return ParsedUpstreamAddress{}, err
		}
	}

	switch scheme {
	case "udp":
		if port == "" {
			port = "53"
		}
		return ParsedUpstreamAddress{
			Address:  "udp://" + net.JoinHostPort(host, port),
			Protocol: "udp",
			Host:     host,
			Port:     port,
		}, nil

	case "tcp":
		if port == "" {
			port = "53"
		}
		return ParsedUpstreamAddress{
			Address:  "tcp://" + net.JoinHostPort(host, port),
			Protocol: "tcp",
			Host:     host,
			Port:     port,
		}, nil

	case "tls", "dot":
		if port == "" {
			port = "853"
		}
		return ParsedUpstreamAddress{
			Address:  "tls://" + net.JoinHostPort(host, port),
			Protocol: "dot",
			Host:     host,
			Port:     port,
		}, nil

	case "https", "doh":
		if port == "" {
			port = "443"
		}
		path := u.EscapedPath()
		if path == "" || path == "/" {
			path = "/dns-query"
		}
		normURL := "https://" + u.Host + path
		if u.RawQuery != "" {
			normURL += "?" + u.RawQuery
		}
		return ParsedUpstreamAddress{
			Address:  normURL,
			Protocol: "doh",
			Host:     host,
			Port:     port,
			Path:     path,
		}, nil

	case "h3":
		if port == "" {
			port = "443"
		}
		path := u.EscapedPath()
		if path == "" || path == "/" {
			path = "/dns-query"
		}
		normURL := "h3://" + u.Host + path
		if u.RawQuery != "" {
			normURL += "?" + u.RawQuery
		}
		return ParsedUpstreamAddress{
			Address:  normURL,
			Protocol: "h3",
			Host:     host,
			Port:     port,
			Path:     path,
		}, nil

	case "quic", "doq":
		if port == "" {
			port = "853"
		}
		return ParsedUpstreamAddress{
			Address:  "quic://" + net.JoinHostPort(host, port),
			Protocol: "doq",
			Host:     host,
			Port:     port,
		}, nil

	default:
		return ParsedUpstreamAddress{}, fmt.Errorf("unsupported upstream protocol %q (supported: udp, tcp, tls, https, h3, quic, sdns)", scheme)
	}
}

// decodeDNSStamp decodes a DNSCrypt/AdGuard DNS Stamp v2 (`sdns://...`) for
// Plain (0x00), DoH (0x02), DoT (0x03), and DoQ (0x04).
func decodeDNSStamp(raw string) (ParsedUpstreamAddress, error) {
	b64 := strings.TrimSpace(raw[len("sdns://"):])
	b64 = strings.TrimRight(b64, "=")
	data, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return ParsedUpstreamAddress{}, fmt.Errorf("invalid sdns:// base64 encoding: %w", err)
	}
	if len(data) < 9 {
		return ParsedUpstreamAddress{}, errors.New("invalid sdns:// stamp: payload too short")
	}

	proto := data[0]
	// Bytes 1..8 are uint64 props flags.
	_ = binary.LittleEndian.Uint64(data[1:9])
	pos := 9

	readLP := func() ([]byte, error) {
		if pos >= len(data) {
			return nil, errors.New("truncated sdns:// stamp")
		}
		n := int(data[pos])
		pos++
		if pos+n > len(data) {
			return nil, errors.New("truncated sdns:// length-prefixed field")
		}
		out := data[pos : pos+n]
		pos += n
		return out, nil
	}

	readVLP := func() ([][]byte, error) {
		var items [][]byte
		for {
			if pos >= len(data) {
				return nil, errors.New("truncated sdns:// VLP field")
			}
			b := data[pos]
			pos++
			more := (b & 0x80) != 0
			n := int(b & 0x7f)
			if pos+n > len(data) {
				return nil, errors.New("truncated sdns:// VLP item")
			}
			if n > 0 {
				items = append(items, data[pos:pos+n])
			}
			pos += n
			if !more {
				break
			}
		}
		return items, nil
	}

	addrBytes, err := readLP()
	if err != nil {
		return ParsedUpstreamAddress{}, err
	}
	addrStr := strings.TrimSpace(string(addrBytes))

	extractBootstrapIP := func(s string) (string, string) {
		if s == "" {
			return "", ""
		}
		if h, p, err := net.SplitHostPort(s); err == nil {
			return strings.Trim(h, "[]"), p
		}
		return strings.Trim(s, "[]"), ""
	}

	switch proto {
	case 0x00: // Plain UDP/TCP
		bootIP, port := extractBootstrapIP(addrStr)
		if bootIP == "" {
			return ParsedUpstreamAddress{}, errors.New("sdns:// plain stamp missing IP address")
		}
		if port == "" {
			port = "53"
		}
		return ParsedUpstreamAddress{
			Address:     "udp://" + net.JoinHostPort(bootIP, port),
			Protocol:    "udp",
			Host:        bootIP,
			Port:        port,
			BootstrapIP: bootIP,
		}, nil

	case 0x02: // DoH
		if _, err := readVLP(); err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostBytes, err := readLP()
		if err != nil {
			return ParsedUpstreamAddress{}, err
		}
		pathBytes, err := readLP()
		if err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostPort := strings.TrimSpace(string(hostBytes))
		path := strings.TrimSpace(string(pathBytes))
		if path == "" {
			path = "/dns-query"
		}
		host, port := hostPort, "443"
		if h, p, serr := net.SplitHostPort(hostPort); serr == nil {
			host, port = h, p
		}
		if host == "" {
			return ParsedUpstreamAddress{}, errors.New("sdns:// DoH stamp missing hostname")
		}
		bootIP, _ := extractBootstrapIP(addrStr)
		urlHost := host
		if port != "443" {
			urlHost = net.JoinHostPort(host, port)
		}
		return ParsedUpstreamAddress{
			Address:     "https://" + urlHost + path,
			Protocol:    "doh",
			Host:        host,
			Port:        port,
			Path:        path,
			BootstrapIP: bootIP,
		}, nil

	case 0x03: // DoT
		if _, err := readVLP(); err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostBytes, err := readLP()
		if err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostPort := strings.TrimSpace(string(hostBytes))
		host, port := hostPort, "853"
		if h, p, serr := net.SplitHostPort(hostPort); serr == nil {
			host, port = h, p
		}
		if host == "" {
			return ParsedUpstreamAddress{}, errors.New("sdns:// DoT stamp missing hostname")
		}
		bootIP, _ := extractBootstrapIP(addrStr)
		return ParsedUpstreamAddress{
			Address:     "tls://" + net.JoinHostPort(host, port),
			Protocol:    "dot",
			Host:        host,
			Port:        port,
			BootstrapIP: bootIP,
		}, nil

	case 0x04: // DoQ
		if _, err := readVLP(); err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostBytes, err := readLP()
		if err != nil {
			return ParsedUpstreamAddress{}, err
		}
		hostPort := strings.TrimSpace(string(hostBytes))
		host, port := hostPort, "853"
		if h, p, serr := net.SplitHostPort(hostPort); serr == nil {
			host, port = h, p
		}
		if host == "" {
			return ParsedUpstreamAddress{}, errors.New("sdns:// DoQ stamp missing hostname")
		}
		bootIP, _ := extractBootstrapIP(addrStr)
		return ParsedUpstreamAddress{
			Address:     "quic://" + net.JoinHostPort(host, port),
			Protocol:    "doq",
			Host:        host,
			Port:        port,
			BootstrapIP: bootIP,
		}, nil

	default:
		return ParsedUpstreamAddress{}, fmt.Errorf("unsupported sdns:// stamp protocol 0x%02x (supported: Plain, DoH, DoT, DoQ)", proto)
	}
}

func validatePort(port string) error {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port %q (must be 1..65535)", port)
	}
	return nil
}

func isValidUpstreamHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
