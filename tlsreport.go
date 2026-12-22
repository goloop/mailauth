package mailauth

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// TLSReport holds the RFC 8460 SMTP TLS summary for one policy domain.
type TLSReport struct {
	Organization string       `json:"organization-name"`
	DateRange    TLSDateRange `json:"date-range"`
	Contact      string       `json:"contact-info"`
	ID           string       `json:"report-id"`
	Policies     []TLSResult  `json:"policies"`
}

type TLSDateRange struct {
	Start time.Time `json:"start-datetime"`
	End   time.Time `json:"end-datetime"`
}
type TLSResult struct {
	Policy   TLSPolicy    `json:"policy"`
	Summary  TLSSummary   `json:"summary"`
	Failures []TLSFailure `json:"failure-details,omitempty"`
}
type TLSPolicy struct {
	Type   string   `json:"policy-type"`
	Lines  []string `json:"policy-string"`
	Domain string   `json:"policy-domain"`
	MX     []string `json:"mx-host"`
}
type TLSSummary struct {
	Success int64 `json:"total-successful-session-count"`
	Failure int64 `json:"total-failure-session-count"`
}
type TLSFailure struct {
	Type       string `json:"result-type"`
	SenderIP   string `json:"sending-mta-ip,omitempty"`
	Host       string `json:"receiving-mx-hostname,omitempty"`
	HELO       string `json:"receiving-mx-helo,omitempty"`
	ReceiverIP string `json:"receiving-ip,omitempty"`
	Count      int64  `json:"failed-session-count"`
	Info       string `json:"additional-information,omitempty"`
	Code       string `json:"failure-reason-code,omitempty"`
}

// TLSReportDestinations returns up to 16 mailto and https URIs in DNS
// order. An empty result means no usable record. Apply destination and
// rate limits, including network address checks, before making requests.
func TLSReportDestinations(ctx context.Context, dns TXTResolver, host string) ([]string, error) {
	name := domain(host)
	if dns == nil || name == "" || len(name) > 242 {
		return nil, ErrPolicy
	}
	records, e := dns.LookupTXT(ctx, "_smtp._tls."+name+".")
	if e != nil && !noData(e) {
		return nil, e
	}
	var policy string
	for _, line := range records {
		if !strings.HasPrefix(line, "v=TLSRPTv1;") {
			continue
		}
		if policy != "" || len(line) > 65535 {
			return nil, ErrPolicy
		}
		policy = line
	}
	if policy == "" {
		return nil, nil
	}
	fields := strings.Split(strings.TrimSuffix(strings.TrimSpace(policy), ";"), ";")
	var out []string
	found := false
	for _, f := range fields[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(f), "=")
		if !ok || k == "" || v == "" {
			return nil, ErrPolicy
		}
		if k != "rua" {
			continue
		}
		found = true
		for _, raw := range strings.Split(v, ",") {
			s := strings.TrimSpace(raw)
			if len(s) > 2048 || strings.ContainsAny(s, "!\r\n\t #") {
				continue
			}
			u, err := url.Parse(s)
			if err != nil || u.User != nil || u.Fragment != "" {
				continue
			}
			switch u.Scheme {
			case "mailto":
				addr, err := url.PathUnescape(u.Opaque)
				if err != nil || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(addr, "\r\n?#") {
					continue
				}
				if _, ok := reportMailbox(addr); !ok {
					continue
				}
				s = "mailto:" + addr
			case "https":
				if domain(u.Hostname()) == "" || u.Opaque != "" {
					continue
				}
				s = u.String()
			default:
				continue
			}
			if !slices.Contains(out, s) && len(out) < 16 {
				out = append(out, s)
			}
		}
	}
	if !found {
		return nil, ErrPolicy
	}
	return out, nil
}

func reportMailbox(addr string) (string, bool) {
	if len(addr) > 254 || strings.ContainsAny(addr, "\r\n\x00") {
		return "", false
	}
	a, e := mail.ParseAddress(addr)
	if e != nil || a.Address != addr {
		return "", false
	}
	_, host, ok := strings.Cut(addr, "@")
	return domain(host), ok && domain(host) != ""
}

// Submitter returns the contact's DNS domain. Require the signed
// TLS-Report-Submitter header and the DKIM signing domain to match.
func (r TLSReport) Submitter() string {
	contact := r.Contact
	if strings.HasPrefix(strings.ToLower(contact), "mailto:") {
		contact = contact[7:]
	}
	h, _ := reportMailbox(contact)
	return h
}

// Domain returns the common policy domain of a validated report.
func (r TLSReport) Domain() string {
	if len(r.Policies) == 0 {
		return ""
	}
	return domain(r.Policies[0].Policy.Domain)
}

func tlsField(s string, max int) bool {
	return len(s) <= max && strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "\x00\r\n")
}
func validIP(s string) bool {
	if s == "" {
		return true
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

func (r TLSReport) validate() error {
	sender, receiver := r.Submitter(), r.Domain()
	if sender == "" || receiver == "" || !tlsField(r.Organization, 256) || !tlsField(r.ID, 512) ||
		r.DateRange.Start.Unix() < 0 || !r.DateRange.End.After(r.DateRange.Start) {
		return ErrReport
	}
	if len(r.Policies) > 256 {
		return ErrLimit
	}
	failures := 0
	for _, p := range r.Policies {
		if domain(p.Policy.Domain) != receiver || !slices.Contains([]string{"no-policy-found", "sts", "tlsa"}, p.Policy.Type) ||
			p.Summary.Success < 0 || p.Summary.Failure < 0 || p.Summary.Success > 1<<40 || p.Summary.Failure > 1<<40 ||
			p.Summary.Success+p.Summary.Failure == 0 {
			return ErrReport
		}
		if len(p.Policy.MX) > 256 || len(p.Policy.Lines) > 1024 {
			return ErrLimit
		}
		for _, h := range p.Policy.MX {
			if domain(strings.TrimPrefix(h, "*.")) == "" {
				return ErrReport
			}
		}
		for _, s := range p.Policy.Lines {
			if len(s) > 65536 {
				return ErrLimit
			}
		}
		failures += len(p.Failures)
		if failures > 10000 {
			return ErrLimit
		}
		for _, v := range p.Failures {
			if !tlsField(v.Type, 128) || v.Count < 1 || v.Count > p.Summary.Failure ||
				!validIP(v.SenderIP) || !validIP(v.ReceiverIP) || v.Host != "" && domain(v.Host) == "" ||
				len(v.HELO) > 512 || len(v.Code) > 1024 || len(v.Info) > 2048 {
				return ErrReport
			}
		}
	}
	return nil
}

// ReadTLSReport accepts uncompressed JSON or gzip. Limit compressed input
// to 4 MiB and expanded input to 8 MiB. Never follow links in report data.
func ReadTLSReport(rd io.Reader) (TLSReport, error) {
	data, e := readBounded(rd, 4<<20)
	if e != nil {
		return TLSReport{}, e
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		z, e := gzip.NewReader(bytes.NewReader(data))
		if e != nil {
			return TLSReport{}, ErrReport
		}
		defer z.Close()
		data, e = readBounded(z, 8<<20)
		if e != nil {
			return TLSReport{}, e
		}
	}
	var r TLSReport
	if !utf8.Valid(data) || !validReportJSON(data) || json.Unmarshal(data, &r) != nil {
		return TLSReport{}, ErrReport
	}
	if e := r.validate(); e != nil {
		return TLSReport{}, e
	}
	return r, nil
}

// Do not accept duplicate object members, even with the case-insensitive
// matches used by encoding/json. Bound work before allocating typed slices.
func validReportJSON(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	budget := 250000
	var parse func(int) bool
	parse = func(depth int) bool {
		budget--
		if depth > 12 || budget < 0 {
			return false
		}
		token, e := d.Token()
		if e != nil {
			return false
		}
		if token != json.Delim('{') && token != json.Delim('[') {
			return true
		}
		var seen map[string]bool
		if token == json.Delim('{') {
			seen = make(map[string]bool)
		}
		for d.More() {
			if seen != nil {
				k, e := d.Token()
				s, ok := k.(string)
				if e != nil || !ok || len(s) > 256 {
					return false
				}
				s = strings.ToLower(s)
				if seen[s] {
					return false
				}
				seen[s] = true
			}
			if !parse(depth + 1) {
				return false
			}
		}
		_, e = d.Token()
		return e == nil
	}
	if !parse(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

// WriteJSON validates and writes a TLS report as JSON or gzip.
func (r TLSReport) WriteJSON(w io.Writer, compressed bool) error {
	if e := r.validate(); e != nil {
		return e
	}
	var z *gzip.Writer
	if compressed {
		z = gzip.NewWriter(w)
		w = z
	}
	if e := json.NewEncoder(w).Encode(r); e != nil {
		return e
	}
	if z != nil {
		return z.Close()
	}
	return nil
}

// Filename returns the RFC 8460 attachment name.
func (r TLSReport) Filename(compressed bool) (string, error) {
	if err := r.validate(); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s!%s!%d!%d.json", r.Submitter(), r.Domain(), r.DateRange.Start.Unix(), r.DateRange.End.Unix())
	if compressed {
		name += ".gz"
	}
	return name, nil
}
