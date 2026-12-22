package authority

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/store"
)

// HandleTransfer serves inbound AXFR and IXFR zone transfer requests over TCP/DoT,
// enforcing RFC 8945 TSIG authentication (when configured or presented), CIDR ACLs,
// RFC 7314 EDNS EXPIRE responses, secondary expiry checks, and IXFR diff condensation.
func (e *Engine) HandleTransfer(ctx context.Context, w dns.ResponseWriter, req *dns.Msg, clientIP netip.Addr) {
	s := e.snap.Load()
	if s == nil || !s.enabled || len(req.Question) == 0 {
		refuse(w, req)
		return
	}
	q := req.Question[0]
	zoneName := strings.ToLower(dns.Fqdn(q.Name))
	view := e.MatchView(clientIP)
	zr := s.findZone(zoneName, view)
	if zr == nil || zr.zone.Name != zoneName {
		refuse(w, req)
		return
	}

	// Refuse outbound transfers of expired secondary zones (IsActive = false).
	if zr.isExpired(time.Now().UTC()) {
		servfail(w, req)
		return
	}

	// RFC 8945 TSIG & CIDR authorization check.
	reqTSIG := req.IsTsig()
	if !e.authorizeTransfer(w, reqTSIG, zr, clientIP) {
		e.logger.Warn("zone transfer refused (ACL/TSIG)", "zone", zoneName, "client", clientIP.String())
		refuse(w, req)
		return
	}

	tr := &dns.Transfer{TsigProvider: e.TSIGProvider()}

	// IXFR requested: check if client sent its current SOA in Authority section and we have journal deltas.
	if q.Qtype == dns.TypeIXFR && len(req.Ns) > 0 {
		if clientSOA, ok := req.Ns[0].(*dns.SOA); ok {
			if clientSOA.Serial == zr.soa.Serial {
				// Client already up to date: return single SOA.
				ch := make(chan *dns.Envelope, 1)
				ch <- &dns.Envelope{RR: []dns.RR{dns.Copy(zr.soa)}}
				close(ch)
				_ = tr.Out(w, req, ch)
				return
			}
			if e.tryServeIXFR(ctx, w, req, tr, zr, clientSOA.Serial) {
				return
			}
		}
	}

	// Full AXFR transfer: SOA -> all zone RRs (incl. delegation NS + glue) -> closing SOA.
	allRRs := make([]dns.RR, 0, 128)
	allRRs = append(allRRs, dns.Copy(zr.soa))
	for _, owner := range zr.names {
		for rtype, rrs := range zr.records[owner] {
			if owner == zr.zone.Name && rtype == dns.TypeSOA {
				continue
			}
			for _, rr := range rrs {
				allRRs = append(allRRs, dns.Copy(rr))
			}
		}
		if cut, isCut := zr.delegations[owner]; isCut {
			for _, rr := range cut.ns {
				allRRs = append(allRRs, dns.Copy(rr))
			}
			for _, rr := range cut.glue {
				allRRs = append(allRRs, dns.Copy(rr))
			}
		}
	}
	allRRs = append(allRRs, dns.Copy(zr.soa))

	ch := make(chan *dns.Envelope, 4)
	go func() {
		defer close(ch)
		const chunkSize = 100
		for i := 0; i < len(allRRs); i += chunkSize {
			end := i + chunkSize
			if end > len(allRRs) {
				end = len(allRRs)
			}
			ch <- &dns.Envelope{RR: allRRs[i:end]}
		}
	}()

	if err := tr.Out(w, req, ch); err != nil {
		e.logger.Warn("AXFR out error", "zone", zoneName, "client", clientIP.String(), "err", err)
	}
}

func (e *Engine) authorizeTransfer(w dns.ResponseWriter, reqTSIG *dns.TSIG, zr *zoneRuntime, clientIP netip.Addr) bool {
	// If a TSIG RR was presented on the request, its cryptographic verification MUST pass.
	if reqTSIG != nil {
		if w.TsigStatus() != nil {
			return false
		}
	}
	requiredKey := strings.TrimSpace(zr.zone.TSIGKeyName)
	if requiredKey != "" {
		if reqTSIG == nil {
			return false
		}
		return strings.EqualFold(dns.Fqdn(reqTSIG.Hdr.Name), dns.Fqdn(requiredKey))
	}
	// No zone-pinned TSIG key: accept either a valid TSIG key from the store OR matching CIDR ACL.
	if reqTSIG != nil && w.TsigStatus() == nil {
		return true
	}
	return prefixAllows(zr.allowTx, clientIP)
}

func (e *Engine) tryServeIXFR(
	ctx context.Context,
	w dns.ResponseWriter,
	req *dns.Msg,
	tr *dns.Transfer,
	zr *zoneRuntime,
	fromSerial uint32,
) bool {
	if e.store == nil {
		return false
	}
	changes, err := e.store.ListZoneChangesSince(ctx, zr.zone.ID, fromSerial)
	if err != nil || len(changes) == 0 || changes[0].FromSerial != fromSerial {
		return false
	}

	// Condense multi-serial journal diffs (canceling transient add->delete pairs & duplicate deletes).
	deletes, adds := CondenseIXFRChanges(changes)

	// RFC 1995 condensed IXFR format: current SOA, old SOA, condensed deletes..., current SOA, condensed adds..., current SOA.
	rrs := make([]dns.RR, 0, len(deletes)+len(adds)+4)
	rrs = append(rrs, dns.Copy(zr.soa))

	oldSOA := dns.Copy(zr.soa).(*dns.SOA)
	oldSOA.Serial = fromSerial
	rrs = append(rrs, oldSOA)

	for _, c := range deletes {
		if rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", c.RecordName, c.RecordTTL, c.RecordType, c.RecordData)); err == nil && rr != nil {
			rrs = append(rrs, rr)
		}
	}
	rrs = append(rrs, dns.Copy(zr.soa))
	for _, c := range adds {
		if rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", c.RecordName, c.RecordTTL, c.RecordType, c.RecordData)); err == nil && rr != nil {
			rrs = append(rrs, rr)
		}
	}
	rrs = append(rrs, dns.Copy(zr.soa))

	ch := make(chan *dns.Envelope, 1)
	ch <- &dns.Envelope{RR: rrs}
	close(ch)
	return tr.Out(w, req, ch) == nil
}

// CondenseIXFRChanges collapses a chronological sequence of ZoneChange entries across one or more
// SOA serials into a minimal deduplicated (deletes, adds) pair:
//   - An add followed by an identical delete cancels out completely (net no-op).
//   - A delete followed by an identical add cancels out completely (net no-op).
//   - Duplicate deletes or duplicate adds collapse into a single record.
func CondenseIXFRChanges(changes []store.ZoneChange) (deletes []store.ZoneChange, adds []store.ZoneChange) {
	type rrKey struct {
		name  string
		rtype string
		ttl   uint32
		data  string
	}
	makeKey := func(c store.ZoneChange) rrKey {
		return rrKey{
			name:  strings.ToLower(dns.Fqdn(c.RecordName)),
			rtype: strings.ToUpper(strings.TrimSpace(c.RecordType)),
			ttl:   c.RecordTTL,
			data:  strings.TrimSpace(c.RecordData),
		}
	}

	delOrder := make([]rrKey, 0)
	delMap := make(map[rrKey]store.ZoneChange)
	addOrder := make([]rrKey, 0)
	addMap := make(map[rrKey]store.ZoneChange)

	for _, c := range changes {
		k := makeKey(c)
		switch strings.ToLower(c.Action) {
		case "add":
			if _, wasDel := delMap[k]; wasDel {
				delete(delMap, k)
				continue
			}
			if _, exists := addMap[k]; !exists {
				addOrder = append(addOrder, k)
			}
			addMap[k] = c
		case "delete":
			if _, wasAdd := addMap[k]; wasAdd {
				delete(addMap, k)
				continue
			}
			if _, exists := delMap[k]; !exists {
				delOrder = append(delOrder, k)
			}
			delMap[k] = c
		}
	}

	deletes = make([]store.ZoneChange, 0, len(delMap))
	for _, k := range delOrder {
		if c, ok := delMap[k]; ok {
			deletes = append(deletes, c)
		}
	}
	adds = make([]store.ZoneChange, 0, len(addMap))
	for _, k := range addOrder {
		if c, ok := addMap[k]; ok {
			adds = append(adds, c)
		}
	}
	return deletes, adds
}

// SendNotify sends RFC 1996 DNS NOTIFY packets to every secondary server listed on the zone,
// signing with the zone's RFC 8945 TSIG key when configured.
func (e *Engine) SendNotify(z *store.Zone) {
	if z == nil || len(z.NotifyTargets) == 0 {
		return
	}
	m := new(dns.Msg)
	m.SetNotify(dns.Fqdn(z.Name))
	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}

	if key, ok := e.lookupZoneTSIGKey(z.TSIGKeyName); ok {
		m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
		client.TsigProvider = e.TSIGProvider()
	}

	for _, target := range z.NotifyTargets {
		addr := target
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		if _, _, err := client.Exchange(m, addr); err != nil {
			e.logger.Warn("NOTIFY failed", "zone", z.Name, "target", addr, "err", err)
		} else {
			e.logger.Info("NOTIFY acknowledged", "zone", z.Name, "target", addr)
		}
	}
}

// HandleNotify processes an incoming DNS NOTIFY from a primary server (verifying TSIG and/or ACL)
// and triggers an asynchronous secondary AXFR sync.
func (e *Engine) HandleNotify(ctx context.Context, w dns.ResponseWriter, req *dns.Msg, clientIP netip.Addr) {
	s := e.snap.Load()
	if s == nil || !s.enabled || len(req.Question) == 0 {
		refuse(w, req)
		return
	}
	zoneName := strings.ToLower(dns.Fqdn(req.Question[0].Name))
	reqTSIG := req.IsTsig()
	if reqTSIG != nil && w.TsigStatus() != nil {
		e.logger.Warn("NOTIFY refused: invalid TSIG signature", "zone", zoneName, "client", clientIP.String(), "err", w.TsigStatus())
		refuse(w, req)
		return
	}

	// Check zone-specific TSIG requirement if zone is loaded.
	authorized := false
	zr := s.findZone(zoneName, e.MatchView(clientIP))
	if zr != nil && zr.zone.Name == zoneName && zr.zone.TSIGKeyName != "" {
		authorized = reqTSIG != nil && w.TsigStatus() == nil &&
			strings.EqualFold(dns.Fqdn(reqTSIG.Hdr.Name), dns.Fqdn(zr.zone.TSIGKeyName))
	} else {
		authorized = (reqTSIG != nil && w.TsigStatus() == nil) || prefixAllows(s.allowNotifyFrom, clientIP)
	}
	if !authorized {
		e.logger.Warn("NOTIFY refused by ACL/TSIG", "zone", zoneName, "client", clientIP.String())
		refuse(w, req)
		return
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	if reqTSIG != nil {
		resp.SetTsig(reqTSIG.Hdr.Name, reqTSIG.Algorithm, 300, time.Now().Unix())
	}
	_ = w.WriteMsg(resp)

	go func() {
		pullCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := e.PullSecondaryZone(pullCtx, zoneName); err != nil {
			e.logger.Error("secondary zone pull failed after NOTIFY", "zone", zoneName, "err", err)
		}
	}()
}

// PullSecondaryZone performs an AXFR (signed with TSIG if configured, and honoring RFC 7314 EDNS EXPIRE)
// from the secondary zone's configured master server and atomically replaces records in storage.
func (e *Engine) PullSecondaryZone(ctx context.Context, zoneName string) error {
	if e.store == nil {
		return nil
	}
	zones, err := e.store.ListZones(ctx)
	if err != nil {
		return err
	}
	var target *store.Zone
	for i := range zones {
		if strings.EqualFold(dns.Fqdn(zones[i].Name), dns.Fqdn(zoneName)) && zones[i].Type == "secondary" {
			target = &zones[i]
			break
		}
	}
	if target == nil || target.MasterAddr == "" {
		return fmt.Errorf("secondary zone %q not found or missing master_addr", zoneName)
	}
	addr := target.MasterAddr
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}

	// Probe master SOA with RFC 7314 EDNS EXPIRE to obtain remaining expire timer if supported.
	ednsExpireSec := e.probeMasterEDNSExpire(ctx, target, addr)

	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(target.Name))
	tr := &dns.Transfer{DialTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second}
	if key, ok := e.lookupZoneTSIGKey(target.TSIGKeyName); ok {
		m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
		tr.TsigProvider = e.TSIGProvider()
	}
	ch, err := tr.In(m, addr)
	if err != nil {
		return fmt.Errorf("axfr in %s from %s: %w", target.Name, addr, err)
	}

	var newSerial uint32
	var soaExpire uint32
	var records []store.Record
	for env := range ch {
		if env.Error != nil {
			return fmt.Errorf("axfr stream error: %w", env.Error)
		}
		for _, rr := range env.RR {
			if soa, ok := rr.(*dns.SOA); ok {
				newSerial = soa.Serial
				if soa.Expire > 0 {
					soaExpire = soa.Expire
				}
				continue
			}
			rec, ok := dnsRRToRecord(target.ID, rr)
			if ok {
				records = append(records, rec)
			}
		}
	}
	if newSerial == 0 {
		newSerial = BumpSerial(target.Serial)
	}
	if err := e.store.ReplaceZoneRecords(ctx, target.ID, newSerial, records); err != nil {
		return err
	}
	if err := e.Reload(ctx); err != nil {
		return err
	}

	// Apply RFC 7314 EDNS EXPIRE cap if master reported a shorter remaining expire than SOA.Expire.
	if ednsExpireSec > 0 {
		effective := ednsExpireSec
		if soaExpire > 0 && soaExpire < effective {
			effective = soaExpire
		}
		e.SetSecondaryExpireAt(target.Name, target.View, time.Now().UTC().Add(time.Duration(effective)*time.Second))
	}
	return nil
}

// probeMasterEDNSExpire sends an SOA query carrying an empty RFC 7314 EDNS0_EXPIRE option
// to learn the master's remaining expire duration (especially important for multi-hop secondaries).
func (e *Engine) probeMasterEDNSExpire(ctx context.Context, z *store.Zone, addr string) uint32 {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(z.Name), dns.TypeSOA)
	q.SetEdns0(1232, false)
	if opt := q.IsEdns0(); opt != nil {
		opt.Option = append(opt.Option, &dns.EDNS0_EXPIRE{Code: dns.EDNS0EXPIRE, Empty: true})
	}
	client := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
	if key, ok := e.lookupZoneTSIGKey(z.TSIGKeyName); ok {
		q.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
		client.TsigProvider = e.TSIGProvider()
	}
	resp, _, err := client.ExchangeContext(ctx, q, addr)
	if err != nil || resp == nil {
		return 0
	}
	if opt := resp.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if ex, ok := o.(*dns.EDNS0_EXPIRE); ok && !ex.Empty && ex.Expire > 0 {
				return ex.Expire
			}
		}
	}
	return 0
}

func (e *Engine) lookupZoneTSIGKey(keyName string) (loadedTSIGKey, bool) {
	if strings.TrimSpace(keyName) == "" {
		return loadedTSIGKey{}, false
	}
	s := e.snap.Load()
	if s == nil {
		return loadedTSIGKey{}, false
	}
	k, ok := s.tsigKeys[strings.ToLower(dns.Fqdn(keyName))]
	return k, ok
}

func hasEDNSExpireRequest(opt *dns.OPT) bool {
	if opt == nil {
		return false
	}
	for _, o := range opt.Option {
		if _, ok := o.(*dns.EDNS0_EXPIRE); ok {
			return true
		}
	}
	return false
}

func attachEDNSExpire(resp *dns.Msg, expireSec uint32, wantDO bool) {
	opt := resp.IsEdns0()
	if opt == nil {
		resp.SetEdns0(1232, wantDO)
		opt = resp.IsEdns0()
		if opt == nil {
			return
		}
	}
	for _, o := range opt.Option {
		if _, exists := o.(*dns.EDNS0_EXPIRE); exists {
			return
		}
	}
	opt.Option = append(opt.Option, &dns.EDNS0_EXPIRE{
		Code:   dns.EDNS0EXPIRE,
		Expire: expireSec,
	})
}

// StartSecondarySyncLoop periodically refreshes secondary zones from their masters.
func (e *Engine) StartSecondarySyncLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if e.store == nil {
					continue
				}
				zones, err := e.store.ListZones(ctx)
				if err != nil {
					continue
				}
				for _, z := range zones {
					if z.Type == "secondary" && z.MasterAddr != "" {
						interval := time.Duration(z.Refresh) * time.Second
						if interval <= 0 {
							interval = 3600 * time.Second
						}
						if !e.ZoneIsActive(z.Name, z.View) && z.Retry > 0 {
							interval = time.Duration(z.Retry) * time.Second
						}
						if time.Since(z.UpdatedAt) >= interval {
							_ = e.PullSecondaryZone(ctx, z.Name)
						}
					}
				}
			}
		}
	}()
}

func prefixAllows(prefixes []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func refuse(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeRefused)
	_ = w.WriteMsg(resp)
}

func servfail(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeServerFailure)
	_ = w.WriteMsg(resp)
}
