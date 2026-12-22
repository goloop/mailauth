package mailauth

import (
	"context"
	"slices"
	"strings"
)

// ReportDestinations applies the external destination check in RFC 9990
// section 4, including same-host overrides. Authorization must be fresh
// when a report is sent. Only mailto destinations are supported.
func ReportDestinations(ctx context.Context, dns TXTResolver, p Policy) ([]string, error) {
	sender := domain(p.Domain)
	if sender == "" || dns == nil {
		return nil, ErrPolicy
	}
	w, err := TreeWalk(ctx, dns, sender)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, addr := range p.RUA[:min(16, len(p.RUA))] {
		if !slices.Contains(reportAddresses("mailto:"+addr), addr) {
			continue
		}
		_, host, _ := strings.Cut(addr, "@")
		if host != sender {
			other, e := TreeWalk(ctx, dns, host)
			if e != nil {
				return nil, e
			}
			if other.Organization != w.Organization {
				target := sender + "._report._dmarc." + host
				if len(target) > 253 {
					continue
				}
				records, e := dns.LookupTXT(ctx, target+".")
				if e != nil && !noData(e) {
					return nil, e
				}
				allowed, overridden := false, false
				var overrides []string
				for _, record := range records {
					if !version(record) {
						continue
					}
					values, ok := tags(record)
					if !ok {
						continue
					}
					allowed = true
					for key, value := range values {
						if !strings.EqualFold(key, "rua") {
							continue
						}
						overridden = true
						candidates := reportAddresses(value)
						if len(candidates) == 0 {
							return nil, ErrPolicy
						}
						for _, replacement := range candidates {
							_, dest, _ := strings.Cut(replacement, "@")
							if dest != host {
								return nil, ErrPolicy
							}
							if len(overrides) >= 16 {
								return nil, ErrLimit
							}
							overrides = append(overrides, replacement)
						}
					}
				}
				if !allowed {
					continue
				}
				if overridden {
					out = append(out, overrides...)
					continue
				}
			}
		}
		out = append(out, addr)
	}
	// Process recipients in published order, including replacements.
	unique := out[:0]
	for _, addr := range out {
		if !slices.Contains(unique, addr) {
			unique = append(unique, addr)
		}
		if len(unique) == 16 {
			break
		}
	}
	return unique, nil
}
