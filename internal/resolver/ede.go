package resolver

import (
	"github.com/miekg/dns"
)

const maxEDEExtraTextLen = 128

// AttachEDE appends an RFC 8914 Extended DNS Error (OPT code 15) to resp
// iff req advertised EDNS0 support (RFC 8914 §2). Duplicate InfoCodes are skipped.
func AttachEDE(req, resp *dns.Msg, code uint16, extraText string) {
	if req == nil || resp == nil {
		return
	}
	reqOpt := req.IsEdns0()
	if reqOpt == nil {
		return
	}
	if len(extraText) > maxEDEExtraTextLen {
		extraText = extraText[:maxEDEExtraTextLen]
	}

	opt := resp.IsEdns0()
	if opt == nil {
		udpSize := reqOpt.UDPSize()
		if udpSize < 512 {
			udpSize = 1232
		}
		resp.SetEdns0(udpSize, reqOpt.Do())
		opt = resp.IsEdns0()
		if opt == nil {
			return
		}
	}

	for _, existing := range opt.Option {
		if ede, ok := existing.(*dns.EDNS0_EDE); ok && ede.InfoCode == code {
			return
		}
	}
	opt.Option = append(opt.Option, &dns.EDNS0_EDE{
		InfoCode:  code,
		ExtraText: extraText,
	})
}

// ExtractEDE returns the first RFC 8914 Extended DNS Error present on msg, if any.
func ExtractEDE(msg *dns.Msg) (code uint16, extraText string, ok bool) {
	if msg == nil {
		return 0, "", false
	}
	opt := msg.IsEdns0()
	if opt == nil {
		return 0, "", false
	}
	for _, o := range opt.Option {
		if ede, matched := o.(*dns.EDNS0_EDE); matched {
			return ede.InfoCode, ede.ExtraText, true
		}
	}
	return 0, "", false
}
