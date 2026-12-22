package filter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/netutil"
)

// ErrInvalidListPayload is returned when a remote blocklist returns HTML, XML, binary data, or an empty body.
var ErrInvalidListPayload = errors.New("invalid or corrupt blocklist payload")

// DNSRewriteSpec defines a synthetic DNS answer produced by $dnsrewrite or a DNSRewrite record.
type DNSRewriteSpec struct {
	Rcode int    // -1 or dns.RcodeSuccess for answer records; or NXDOMAIN/REFUSED/etc.
	QType uint16 // 0 = auto-infer from Value (A, AAAA, CNAME); or explicit dns.TypeA/AAAA/CNAME/TXT
	Value string // IP address, target FQDN, or TXT content
}

// AdblockModRule captures Adblock-style DNS rules carrying $important, $badfilter,
// $dnsrewrite, $dnstype, or $client modifiers.
type AdblockModRule struct {
	Domain         string // normalized domain suffix ("" if Regex != "")
	Regex          string
	IsAllow        bool
	Important      bool
	Badfilter      bool
	IncludeTypes   []uint16
	ExcludeTypes   []uint16
	IncludeClients []string
	ExcludeClients []string
	Rewrite        *DNSRewriteSpec
}

// ParsedList holds domains, regexes, and modifier rules extracted from a subscription file.
type ParsedList struct {
	BlockDomains          []string
	AllowDomains          []string
	ImportantBlockDomains []string
	ImportantAllowDomains []string
	BlockRegex            []string
	AllowRegex            []string
	ModRules              []AdblockModRule
	BadfilterKeys         []string // canonical rule keys disabled via $badfilter
}

// DownloadResult describes the outcome of a conditional HTTP blocklist download.
type DownloadResult struct {
	Content      string
	ETag         string
	LastModified string
	SHA256       string
	NotModified  bool
}

// DialContextFunc allows overriding how remote blocklist downloads dial upstream hosts
// (e.g. via BootstrapResolver to bypass self-blocking when Vortex is the host's DNS server).
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ParseList parses hosts, plain/wildcard domains, or Adblock Plus syntax (including
// $important, $badfilter, $dnsrewrite, $dnstype, and $client modifiers).
func ParseList(r io.Reader, format string) ParsedList {
	var out ParsedList
	sc := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)

	format = strings.ToLower(strings.TrimSpace(format))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		// Skip Adblock cosmetic/element-hiding rules before stripping inline '#' comments
		if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#") {
			continue
		}
		// Strip inline comments
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		switch format {
		case "adblock":
			parseAdblockLine(line, &out)
		case "hosts":
			parseHostsLine(line, &out)
		default:
			// Auto-detect domains / wildcard / adblock / hosts
			if strings.HasPrefix(line, "||") || strings.HasPrefix(line, "@@") ||
				strings.ContainsRune(line, '$') || (strings.HasPrefix(line, "/") && strings.HasSuffix(line, "/")) {
				parseAdblockLine(line, &out)
			} else if strings.ContainsAny(line, " \t") {
				parseHostsLine(line, &out)
			} else if dom := cleanDomain(line); dom != "" {
				out.BlockDomains = append(out.BlockDomains, dom)
			}
		}
	}
	return out
}

func parseHostsLine(line string, out *ParsedList) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	startIdx := 0
	if fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1" {
		startIdx = 1
	}
	for i := startIdx; i < len(fields); i++ {
		d := cleanDomain(fields[i])
		if d == "" || d == "localhost" || d == "localhost.localdomain" || d == "broadcasthost" || d == "local" {
			continue
		}
		out.BlockDomains = append(out.BlockDomains, d)
	}
}

func parseAdblockLine(line string, out *ParsedList) {
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#") {
		return
	}
	isAllow := false
	if strings.HasPrefix(line, "@@") {
		isAllow = true
		line = line[2:]
	}

	// Regex rule: /pattern/ or /pattern/$options
	var rxExpr, optPart string
	if len(line) > 2 && line[0] == '/' {
		if lastSlash := strings.LastIndexByte(line, '/'); lastSlash > 0 {
			rxExpr = line[1:lastSlash]
			rest := line[lastSlash+1:]
			if strings.HasPrefix(rest, "$") {
				optPart = rest[1:]
			} else if rest != "" {
				return
			}
			if _, err := regexp.Compile(rxExpr); err != nil {
				return
			}
			if optPart == "" {
				if isAllow {
					out.AllowRegex = append(out.AllowRegex, rxExpr)
				} else {
					out.BlockRegex = append(out.BlockRegex, rxExpr)
				}
				return
			}
			mod, ok := parseAdblockOptions(optPart, "", rxExpr, isAllow)
			if !ok {
				return
			}
			if mod.Badfilter {
				out.BadfilterKeys = append(out.BadfilterKeys, badfilterRuleKey(isAllow, "", rxExpr))
				return
			}
			out.ModRules = append(out.ModRules, mod)
			return
		}
	}

	// Split domain pattern and optional $options
	patternPart := line
	if idx := strings.IndexByte(line, '$'); idx >= 0 {
		patternPart = line[:idx]
		optPart = line[idx+1:]
	}

	patternPart = strings.TrimPrefix(patternPart, "||")
	patternPart = strings.TrimSuffix(patternPart, "^")
	if strings.ContainsAny(patternPart, "/?*") && !strings.HasPrefix(patternPart, "*.") {
		return
	}
	dom := cleanDomain(patternPart)
	if dom == "" {
		return
	}

	if optPart == "" {
		if isAllow {
			out.AllowDomains = append(out.AllowDomains, dom)
		} else {
			out.BlockDomains = append(out.BlockDomains, dom)
		}
		return
	}

	mod, ok := parseAdblockOptions(optPart, dom, "", isAllow)
	if !ok {
		return
	}
	if mod.Badfilter {
		out.BadfilterKeys = append(out.BadfilterKeys, badfilterRuleKey(isAllow, dom, ""))
		return
	}
	// Pure $important domain rule (no dnstype/client/dnsrewrite) goes into the zero-alloc DomainSet!
	if mod.Important && mod.Rewrite == nil && len(mod.IncludeTypes) == 0 && len(mod.ExcludeTypes) == 0 &&
		len(mod.IncludeClients) == 0 && len(mod.ExcludeClients) == 0 {
		if isAllow {
			out.ImportantAllowDomains = append(out.ImportantAllowDomains, dom)
		} else {
			out.ImportantBlockDomains = append(out.ImportantBlockDomains, dom)
		}
		return
	}
	// If no supported DNS modifiers were present (only ignored browser modifiers), fall back cleanly.
	if !mod.Important && mod.Rewrite == nil && len(mod.IncludeTypes) == 0 && len(mod.ExcludeTypes) == 0 &&
		len(mod.IncludeClients) == 0 && len(mod.ExcludeClients) == 0 {
		if isAllow {
			out.AllowDomains = append(out.AllowDomains, dom)
		} else {
			out.BlockDomains = append(out.BlockDomains, dom)
		}
		return
	}
	out.ModRules = append(out.ModRules, mod)
}

func parseAdblockOptions(optPart, dom, rx string, isAllow bool) (AdblockModRule, bool) {
	mod := AdblockModRule{
		Domain:  dom,
		Regex:   rx,
		IsAllow: isAllow,
	}
	for _, rawOpt := range splitOptions(optPart) {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			continue
		}
		lower := strings.ToLower(opt)
		switch {
		case lower == "important":
			mod.Important = true
		case lower == "badfilter":
			mod.Badfilter = true
		case strings.HasPrefix(lower, "dnstype="):
			val := opt[len("dnstype="):]
			for _, tok := range strings.Split(val, "|") {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				neg := strings.HasPrefix(tok, "~")
				if neg {
					tok = tok[1:]
				}
				if qt, ok := dns.StringToType[strings.ToUpper(tok)]; ok {
					if neg {
						mod.ExcludeTypes = append(mod.ExcludeTypes, qt)
					} else {
						mod.IncludeTypes = append(mod.IncludeTypes, qt)
					}
				}
			}
		case strings.HasPrefix(lower, "client="):
			val := opt[len("client="):]
			for _, tok := range strings.Split(val, "|") {
				tok = strings.TrimSpace(tok)
				tok = strings.Trim(tok, `"'`)
				if tok == "" {
					continue
				}
				neg := strings.HasPrefix(tok, "~")
				if neg {
					tok = strings.Trim(tok[1:], `"'`)
				}
				if tok == "" {
					continue
				}
				if neg {
					mod.ExcludeClients = append(mod.ExcludeClients, tok)
				} else {
					mod.IncludeClients = append(mod.IncludeClients, tok)
				}
			}
		case strings.HasPrefix(lower, "dnsrewrite="):
			rw, ok := parseDNSRewriteOption(opt[len("dnsrewrite="):])
			if !ok {
				return AdblockModRule{}, false
			}
			mod.Rewrite = rw
		}
	}
	return mod, true
}

// splitOptions splits comma-separated Adblock options while respecting single/double quotes.
func splitOptions(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ',' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// parseDNSRewriteOption parses AdGuard $dnsrewrite syntax:
//   - "1.2.3.4" / "2001:db8::1" / "target.example.com"
//   - "NXDOMAIN" / "REFUSED" / "SERVFAIL" / "NOERROR"
//   - "NOERROR;A;1.2.3.4" / "NOERROR;CNAME;target.example.com" / "NOERROR;TXT;hello"
func parseDNSRewriteOption(raw string) (*DNSRewriteSpec, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ";")
	if len(parts) == 1 {
		upper := strings.ToUpper(s)
		if rc, ok := dns.StringToRcode[upper]; ok {
			return &DNSRewriteSpec{Rcode: rc}, true
		}
		return &DNSRewriteSpec{Rcode: dns.RcodeSuccess, Value: s}, true
	}
	if len(parts) >= 3 {
		rc := dns.RcodeSuccess
		if p0 := strings.ToUpper(strings.TrimSpace(parts[0])); p0 != "" {
			if parsedRC, ok := dns.StringToRcode[p0]; ok {
				rc = parsedRC
			} else {
				return nil, false
			}
		}
		var qt uint16
		if p1 := strings.ToUpper(strings.TrimSpace(parts[1])); p1 != "" {
			if parsedQT, ok := dns.StringToType[p1]; ok {
				qt = parsedQT
			} else {
				return nil, false
			}
		}
		val := strings.TrimSpace(strings.Join(parts[2:], ";"))
		return &DNSRewriteSpec{Rcode: rc, QType: qt, Value: val}, true
	}
	return nil, false
}

func badfilterRuleKey(isAllow bool, dom, rx string) string {
	prefix := "b:"
	if isAllow {
		prefix = "a:"
	}
	if rx != "" {
		return prefix + "rx:" + rx
	}
	return prefix + "d:" + dom
}

func cleanDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if strings.ContainsRune(d, ':') {
		if ip := net.ParseIP(d); ip != nil && ip.To4() == nil {
			return ip.String()
		}
		return ""
	}
	if len(d) < 2 || len(d) > 253 || !strings.ContainsRune(d, '.') {
		return ""
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return d
}

// DownloadList fetches a remote blocklist URL with HTML/binary validation and a 64 MB cap.
func DownloadList(ctx context.Context, rawURL string) (string, error) {
	res, err := DownloadListConditional(ctx, rawURL, "", "", nil)
	if err != nil {
		return "", err
	}
	return res.Content, nil
}

// DownloadOptions configures resilient conditional blocklist downloads.
type DownloadOptions struct {
	ETag         string
	LastModified string
	DialContext  DialContextFunc
	Outbound     *netutil.OutboundDialer
	UserAgent    string
	MaxBytes     int64
	Timeout      time.Duration
	MaxRetries   int
	RetryBase    time.Duration
}

const (
	defaultListMaxBytes   = 128 * 1024 * 1024 // 128 MB hard body cap
	defaultListTimeout    = 90 * time.Second
	defaultListMaxRetries = 3
	defaultListRetryBase  = 1 * time.Second
)

// DownloadListConditional fetches a remote blocklist using conditional HTTP headers
// (ETag / If-Modified-Since), SHA-256 hashing, HTML/binary payload rejection, and an
// optional custom dialer (used to bypass self-blocking via BootstrapResolver).
func DownloadListConditional(
	ctx context.Context,
	rawURL, etag, lastModified string,
	dialCtx DialContextFunc,
) (DownloadResult, error) {
	return DownloadListWithOptions(ctx, rawURL, DownloadOptions{
		ETag:         etag,
		LastModified: lastModified,
		DialContext:  dialCtx,
	})
}

// DownloadListWithOptions fetches a blocklist using the shared Happy-Eyeballs OutboundDialer,
// 10s connect timeout, 90s overall timeout, 128 MB body limit, gzip support, conditional
// ETag/If-Modified-Since headers, and 3 retries with exponential backoff and jitter.
func DownloadListWithOptions(ctx context.Context, rawURL string, opts DownloadOptions) (DownloadResult, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultListMaxBytes
	}
	totalTimeout := opts.Timeout
	if totalTimeout <= 0 {
		totalTimeout = defaultListTimeout
	}
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultListMaxRetries
	}
	retryBase := opts.RetryBase
	if retryBase <= 0 {
		retryBase = defaultListRetryBase
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "Vortex/dev"
	}

	var client *http.Client
	if opts.Outbound != nil {
		client = opts.Outbound.NewHTTPClient(totalTimeout, nil)
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSHandshakeTimeout = 10 * time.Second
		tr.ResponseHeaderTimeout = 30 * time.Second
		tr.DisableCompression = false
		if opts.DialContext != nil {
			tr.DialContext = opts.DialContext
		}
		client = &http.Client{Timeout: totalTimeout, Transport: tr}
	}

	overallCtx, cancelOverall := context.WithTimeout(ctx, totalTimeout)
	defer cancelOverall()

	var lastErr error
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := retryBase * time.Duration(1<<(attempt-1))
			// Add ±25% jitter.
			jitter := time.Duration(float64(backoff) * (0.75 + rand.Float64()*0.5))
			timer := time.NewTimer(jitter)
			select {
			case <-overallCtx.Done():
				timer.Stop()
				if lastErr != nil {
					return DownloadResult{}, lastErr
				}
				return DownloadResult{}, overallCtx.Err()
			case <-timer.C:
			}
		}

		res, retryable, err := downloadListOnce(overallCtx, client, rawURL, opts.ETag, opts.LastModified, ua, maxBytes)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !retryable || overallCtx.Err() != nil {
			break
		}
	}
	return DownloadResult{}, lastErr
}

func downloadListOnce(
	ctx context.Context,
	client *http.Client,
	rawURL, etag, lastModified, userAgent string,
	maxBytes int64,
) (DownloadResult, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return DownloadResult{}, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}

	resp, err := client.Do(req)
	if err != nil {
		retryable := !errors.Is(err, context.Canceled)
		return DownloadResult{}, retryable, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return DownloadResult{
			NotModified:  true,
			ETag:         firstNonEmpty(resp.Header.Get("ETag"), etag),
			LastModified: firstNonEmpty(resp.Header.Get("Last-Modified"), lastModified),
		}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return DownloadResult{}, retryable, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return DownloadResult{}, false, fmt.Errorf("%w: unexpected content-type %q", ErrInvalidListPayload, ct)
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return DownloadResult{}, true, err
	}
	if int64(len(data)) > maxBytes {
		return DownloadResult{}, false, fmt.Errorf("%w: list exceeds max size of %d MB", ErrInvalidListPayload, maxBytes/(1024*1024))
	}
	if err := validateListPayload(data); err != nil {
		return DownloadResult{}, false, err
	}

	sum := sha256.Sum256(data)
	return DownloadResult{
		Content:      string(data),
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		SHA256:       hex.EncodeToString(sum[:]),
	}, false, nil
}

// validateListPayload rejects empty bodies, NUL-containing binary blobs, and HTML/XML error pages.
func validateListPayload(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("%w: empty body", ErrInvalidListPayload)
	}
	sampleLen := len(trimmed)
	if sampleLen > 4096 {
		sampleLen = 4096
	}
	if bytes.IndexByte(trimmed[:sampleLen], 0) >= 0 {
		return fmt.Errorf("%w: binary NUL byte detected", ErrInvalidListPayload)
	}
	headLen := len(trimmed)
	if headLen > 256 {
		headLen = 256
	}
	head := strings.ToLower(string(trimmed[:headLen]))
	if strings.HasPrefix(head, "<!doctype html") ||
		strings.HasPrefix(head, "<html") ||
		strings.HasPrefix(head, "<?xml") ||
		strings.HasPrefix(head, "<head") ||
		strings.HasPrefix(head, "<body") {
		return fmt.Errorf("%w: HTML/XML page returned instead of filter list", ErrInvalidListPayload)
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
