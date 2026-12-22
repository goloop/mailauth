// Package mailauth evaluates SPF, DKIM, DMARC and ARC with caller-provided DNS.
// It also signs complete messages and reads and writes aggregate reports.
// A validation result describes authentication. The receiver decides what
// to accept after considering the rest of its local policy.
package mailauth

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// TXTResolver returns records, with all chunks of each record joined.
// An empty answer or a net.DNSError with IsNotFound means no records.
type TXTResolver interface {
	LookupTXT(context.Context, string) ([]string, error)
}

// Resolver supplies the DNS operations used by SPF.
type Resolver interface {
	TXTResolver
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupAddr(context.Context, string) ([]string, error)
}

// Status records the outcome of one authentication method.
type Status string

const (
	None      Status = "none"
	Pass      Status = "pass"
	Fail      Status = "fail"
	SoftFail  Status = "softfail"
	Neutral   Status = "neutral"
	TempError Status = "temperror"
	PermError Status = "permerror"
)

// Result describes one identifier. Selector is set for DKIM.
type Result struct {
	Status   Status
	Domain   string
	Selector string
	Reason   string
}

func noData(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func international(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// Keep DNS and alignment identities in A-label form. Registration validation
// prevents a malformed U-label from being silently mapped to another name.
func domain(s string) string {
	s = strings.TrimSuffix(s, ".")
	if len(s) > 1024 || !utf8.ValidString(s) {
		return ""
	}
	if international(s) || strings.Contains(strings.ToLower(s), "xn--") {
		converted, err := idna.Registration.ToASCII(strings.ToLower(s))
		if err != nil {
			return ""
		}
		s = converted
	}
	if len(s) < 1 || len(s) > 253 {
		return ""
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(s)
}
func childOf(s, parent string) bool {
	return parent != "" && (s == parent || strings.HasSuffix(s, "."+parent))
}

// AuthenticationResults returns an RFC 8601 field including its final CRLF.
// Only validated DNS names and known result tokens are emitted.
func AuthenticationResults(host string, spf Result, dkim []Result, dmarc DMARCResult) string {
	host = domain(host)
	if host == "" {
		host = "localhost"
	}
	var b strings.Builder
	b.WriteString("Authentication-Results: " + host)
	appendResult := func(method, prop string, r Result) {
		switch r.Status {
		case Pass, Fail, SoftFail, None, Neutral, TempError, PermError:
		default:
			r.Status = None
		}
		b.WriteString(";\r\n\t" + method + "=" + string(r.Status))
		if v := domain(r.Domain); v != "" {
			b.WriteString(" " + prop + "=" + v)
		}
		if method == "dkim" && domain(r.Selector) != "" {
			b.WriteString(" header.s=" + domain(r.Selector))
		}
	}
	appendResult("spf", "smtp.mailfrom", spf)
	if len(dkim) == 0 {
		dkim = []Result{{Status: None}}
	}
	for _, sig := range dkim[:min(len(dkim), 8)] {
		appendResult("dkim", "header.d", sig)
	}
	appendResult("dmarc", "header.from", Result{Status: dmarc.Status, Domain: dmarc.Author})
	b.WriteString("\r\n")
	return b.String()
}
