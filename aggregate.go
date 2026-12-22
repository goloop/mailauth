package mailauth

import (
	"net/netip"
	"slices"
)

// AggregateRecord builds a single RFC 9990 observation for later counting.
// applied is the actual DMARC action taken on failure (none, quarantine or
// reject). On success the disposition is pass. Pass a domain only for the
// envelope sender or leave it empty for a null reverse path. The record has
// no mailbox names, recipient details, header values or message identifiers.
func (d DMARCResult) AggregateRecord(ip netip.Addr, applied, envelopeDomain string, spf Result, dkim []Result) (Record, error) {
	var rec Record
	if !ip.IsValid() || ip.Zone() != "" || !disposition(applied) || domain(d.Policy.Domain) == "" ||
		!childOf(domain(d.Author), domain(d.Policy.Domain)) || d.Status != Pass && d.Status != Fail ||
		envelopeDomain != "" && domain(envelopeDomain) == "" || (d.Status == Pass) != (d.SPFAligned || d.DKIMAligned) {
		return rec, ErrReport
	}
	rec.Identifiers = Identifiers{HeaderFrom: domain(d.Author), EnvelopeFrom: domain(envelopeDomain)}
	eval := Evaluation{DKIM: Fail, SPF: Fail, Disposition: applied}
	if d.DKIMAligned {
		eval.DKIM = Pass
	}
	if d.SPFAligned {
		eval.SPF = Pass
	}
	switch {
	case d.Status == Pass:
		eval.Disposition = "pass"
	case d.Policy.Testing == "y" && (d.Policy.P != "none" || d.Policy.SP != "" || d.Policy.NP != ""):
		eval.Reasons = []Reason{{Type: "policy_test_mode"}}
	case applied != d.Requested:
		eval.Reasons = []Reason{{Type: "local_policy"}}
	}
	rec.Row = Row{IP: ip.Unmap().String(), Count: 1, Evaluated: eval}
	if name := domain(spf.Domain); name != "" && spf.Status != "" {
		rec.Results.SPF = &SPFAuth{Domain: name, Scope: "mfrom", Result: spf.Status}
	}
	for _, sig := range dkim {
		name, selector := domain(sig.Domain), domain(sig.Selector)
		if name == "" || selector == "" {
			continue
		}
		if len(rec.Results.DKIM) >= 64 {
			return Record{}, ErrLimit
		}
		rec.Results.DKIM = append(rec.Results.DKIM, DKIMAuth{Domain: name, Selector: selector, Result: sig.Status})
	}
	rank := func(v DKIMAuth) int {
		switch {
		case v.Result != Pass:
			return 3
		case v.Domain == d.Author:
			return 0
		case d.Organization != "" && childOf(v.Domain, d.Organization):
			return 1
		default:
			return 2
		}
	}
	slices.SortStableFunc(rec.Results.DKIM, func(a, b DKIMAuth) int { return rank(a) - rank(b) })
	return rec, nil
}
