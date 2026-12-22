package mailauth

import (
	"context"
	"errors"
	"net/mail"
	"strings"
)

var (
	ErrNoPolicy = errors.New("mailauth: no DMARC policy")
	ErrPolicy   = errors.New("mailauth: invalid DMARC record")
)

// Policy describes a DMARC policy at its publication point.
type Policy struct {
	Domain    string   `xml:"domain"`
	P         string   `xml:"p"`
	SP        string   `xml:"sp,omitempty"`
	NP        string   `xml:"np,omitempty"`
	ADKIM     string   `xml:"adkim,omitempty"`
	ASPF      string   `xml:"aspf,omitempty"`
	Discovery string   `xml:"discovery_method,omitempty"`
	Testing   string   `xml:"testing,omitempty"`
	PSD       string   `xml:"-"`
	RUA       []string `xml:"-"`
	// Fallback means invalid policy tags were reduced to monitoring because
	// a valid aggregate destination was supplied.
	Fallback bool   `xml:"-"`
	Raw      string `xml:"-"`
}

func disposition(p string) bool { return p == "none" || p == "quarantine" || p == "reject" }
func optional(p string) bool    { return p == "" || disposition(p) }
func version(raw string) bool {
	first, _, _ := strings.Cut(raw, ";")
	k, v, _ := strings.Cut(first, "=")
	return strings.EqualFold(strings.TrimSpace(k), "v") && strings.TrimSpace(v) == "DMARC1"
}

func reportAddresses(s string) []string {
	var list []string
	for _, uri := range strings.Split(s, ",") {
		addr, _, _ := strings.Cut(strings.TrimSpace(uri), "!")
		scheme, v, _ := strings.Cut(addr, ":")
		if !strings.EqualFold(scheme, "mailto") || len(v) > 254 || strings.ContainsAny(v, "\r\n\t ?#<>") {
			continue
		}
		a, err := mail.ParseAddress(v)
		if err != nil || a.Address != v {
			continue
		}
		local, host, ok := strings.Cut(v, "@")
		if ok && domain(host) != "" {
			list = append(list, local+"@"+domain(host))
		}
	}
	return list
}

// ParsePolicy parses a single DMARC1 TXT record. RUA contains bare mailboxes.
// Legacy reporting size hints are ignored.
func ParsePolicy(name, raw string) (Policy, error) {
	p := Policy{Domain: domain(name), P: "none", ASPF: "r", ADKIM: "r", PSD: "u", Testing: "n", Discovery: "treewalk", Raw: raw}
	if !version(raw) || p.Domain == "" || len(raw) > 65535 {
		return p, ErrPolicy
	}
	haveP := false
	seen := map[string]bool{}
	for _, item := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if seen[key] {
			return p, ErrPolicy
		}
		seen[key] = true
		v := strings.ToLower(value)
		switch key {
		case "p":
			p.P = v
			haveP = true
		case "sp":
			p.SP = v
		case "np":
			p.NP = v
		case "t":
			if v == "y" {
				p.Testing = v
			}
		case "adkim":
			if v == "s" {
				p.ADKIM = v
			}
		case "aspf":
			if v == "s" {
				p.ASPF = v
			}
		case "psd":
			if v == "y" || v == "n" {
				p.PSD = v
			}
		case "rua":
			p.RUA = reportAddresses(value)
		}
	}
	if !haveP || !disposition(p.P) || !optional(p.SP) || !optional(p.NP) || seen["sp"] && p.SP == "" || seen["np"] && p.NP == "" {
		if len(p.RUA) == 0 {
			return p, ErrPolicy
		}
		p.P, p.SP, p.NP, p.Fallback = "none", "", "", true
	}
	return p, nil
}

// Requested selects the requested disposition, including test-mode reduction.
// nonexistent means NXDOMAIN for the author itself, not a missing TXT record.
func (p Policy) Requested(author string, nonexistent bool) string {
	v := p.P
	if domain(author) != p.Domain {
		if p.SP != "" {
			v = p.SP
		}
		if nonexistent && p.NP != "" {
			v = p.NP
		}
	}
	if p.Testing == "y" {
		if v == "reject" {
			return "quarantine"
		}
		return "none"
	}
	return v
}

// Walk contains the RFC 9989 organizational domain and the applicable record.
// Policy.Domain is empty if there is no applicable record.
type Walk struct {
	Organization string
	Policy       Policy
	Queries      []string
}

// TreeWalk implements RFC 9989 section 4.10. It visits at most eight names
// and stops at an explicit PSD boundary. A transient DNS error is returned.
func TreeWalk(ctx context.Context, dns TXTResolver, name string) (Walk, error) {
	name = domain(name)
	walk := Walk{Organization: name}
	if name == "" || dns == nil {
		return walk, ErrPolicy
	}
	parts := strings.Split(name, ".")
	records := map[string]Policy{}
	var psd string
	for i := len(parts); i > 0; i = min(i-1, 7) {
		target := strings.Join(parts[len(parts)-i:], ".")
		q := "_dmarc." + target + "."
		walk.Queries = append(walk.Queries, q)
		values, err := dns.LookupTXT(ctx, q)
		if err != nil && !noData(err) {
			return walk, err
		}
		var found string
		for _, v := range values {
			if version(v) {
				if found != "" {
					found = ""
					break
				}
				found = v
			}
		}
		if found == "" {
			continue
		}
		policy, err := ParsePolicy(target, found)
		if err != nil {
			// A lone record with unusable policy tags and no valid
			// reporting address disables processing at that location.
			// Do not silently substitute an ancestor's stricter policy.
			records[target] = Policy{}
			if policy.PSD == "n" {
				walk.Organization = target
				break
			}
			if policy.PSD == "y" {
				if target != name {
					walk.Organization = strings.Join(parts[len(parts)-i-1:], ".")
				}
				break
			}
			continue
		}
		records[target] = policy
		walk.Organization = target
		if policy.PSD == "n" {
			break
		}
		if policy.PSD == "y" {
			psd = target
			if target != name {
				walk.Organization = strings.Join(parts[len(parts)-i-1:], ".")
			}
			break
		}
	}
	if p, ok := records[name]; ok {
		walk.Policy = p
	} else if p, ok := records[walk.Organization]; ok {
		walk.Policy = p
	} else if psd != "" {
		walk.Policy = records[psd]
	}
	return walk, nil
}

// DMARCResult separates authentication, alignment and the domain owner's
// preference. A preference alone is insufficient to refuse a message.
type DMARCResult struct {
	Status                          Status
	Author, Organization, Requested string
	Policy                          Policy
	SPFAligned, DKIMAligned         bool
}

// DMARC evaluates a single author domain against the MAIL FROM SPF result and
// the DKIM results. It ignores unverified domains and bounds separate walks.
func DMARC(ctx context.Context, dns TXTResolver, author string, nonexistent bool, spf Result, dkim []Result) DMARCResult {
	result := DMARCResult{Author: domain(author), Status: None, Requested: "none"}
	if result.Author == "" {
		result.Status = PermError
		return result
	}
	w, err := TreeWalk(ctx, dns, result.Author)
	if err != nil {
		result.Status = TempError
		return result
	}
	p := w.Policy
	result.Policy, result.Organization = p, w.Organization
	if p.Domain == "" {
		return result
	}
	result.Requested = p.Requested(result.Author, nonexistent)
	temporary := false
	checked := map[string]string{}
	aligned := func(v Result, mode string) bool {
		if v.Status == TempError {
			temporary = true
		}
		d := domain(v.Domain)
		if v.Status != Pass || d == "" {
			return false
		}
		if d == result.Author {
			return true
		}
		if mode == "s" || !childOf(d, w.Organization) {
			return false
		}
		if org, ok := checked[d]; ok {
			return org == w.Organization
		}
		if len(checked) >= 8 {
			temporary = true
			return false
		}
		t, e := TreeWalk(ctx, dns, d)
		if e != nil {
			temporary = true
			checked[d] = ""
			return false
		}
		checked[d] = t.Organization
		return t.Organization == w.Organization
	}
	result.SPFAligned = aligned(spf, p.ASPF)
	for _, sig := range dkim {
		if aligned(sig, p.ADKIM) {
			result.DKIMAligned = true
			break
		}
	}
	switch {
	case result.SPFAligned || result.DKIMAligned:
		result.Status = Pass
	case temporary:
		result.Status = TempError
	default:
		result.Status = Fail
	}
	return result
}

// AssessDMARC uses the author domain's DNS response code when the np tag
// would change the handling of a failure. The callback receives an absolute
// DNS name. Return true only for NXDOMAIN at that name, never for an empty
// record set or a missing target of a CNAME. An indeterminate result yields
// TempError without a requested disposition. Use DMARC instead if the
// existence of the author domain is already known.
func AssessDMARC(ctx context.Context, dns TXTResolver, author string, spf Result, dkim []Result, nxDomain func(context.Context, string) (bool, error)) DMARCResult {
	r := DMARC(ctx, dns, author, false, spf, dkim)
	if r.Status != Fail || r.Policy.NP == "" || r.Author == r.Policy.Domain {
		return r
	}
	np := r.Policy.Requested(r.Author, true)
	if np == r.Requested {
		return r
	}
	if nxDomain != nil {
		nx, err := nxDomain(ctx, r.Author+".")
		if err == nil {
			if nx {
				r.Requested = np
			}
			return r
		}
	}
	r.Status, r.Requested = TempError, "none"
	return r
}
