package mailauth

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
)

const ReportNamespace = "urn:ietf:params:xml:ns:dmarc-2.0"

var (
	ErrReport = errors.New("mailauth: invalid aggregate report")
	ErrLimit  = errors.New("mailauth: aggregate report limit exceeded")
)

// Report is the aggregate feedback format of RFC 9990.
type Report struct {
	XMLName   xml.Name `xml:"feedback"`
	Namespace string   `xml:"xmlns,attr,omitempty"`
	Version   string   `xml:"version,omitempty"`
	Metadata  Metadata `xml:"report_metadata"`
	Policy    Policy   `xml:"policy_published"`
	Records   []Record `xml:"record"`
}

type Metadata struct {
	Organization string `xml:"org_name"`
	Email        string `xml:"email"`
	ID           string `xml:"report_id"`
	Begin        int64  `xml:"date_range>begin"`
	End          int64  `xml:"date_range>end"`
	Generator    string `xml:"generator,omitempty"`
}
type Record struct {
	Row         Row         `xml:"row"`
	Identifiers Identifiers `xml:"identifiers"`
	Results     AuthResults `xml:"auth_results"`
}
type Row struct {
	IP        string     `xml:"source_ip"`
	Count     int64      `xml:"count"`
	Evaluated Evaluation `xml:"policy_evaluated"`
}
type Evaluation struct {
	Disposition string   `xml:"disposition"`
	DKIM        Status   `xml:"dkim"`
	SPF         Status   `xml:"spf"`
	Reasons     []Reason `xml:"reason,omitempty"`
}
type Reason struct {
	Type    string `xml:"type"`
	Comment string `xml:"comment,omitempty"`
}
type Identifiers struct {
	HeaderFrom   string `xml:"header_from"`
	EnvelopeFrom string `xml:"envelope_from,omitempty"`
	EnvelopeTo   string `xml:"envelope_to,omitempty"`
}
type AuthResults struct {
	DKIM []DKIMAuth `xml:"dkim,omitempty"`
	SPF  *SPFAuth   `xml:"spf,omitempty"`
}
type DKIMAuth struct {
	Domain   string `xml:"domain"`
	Selector string `xml:"selector"`
	Result   Status `xml:"result"`
}
type SPFAuth struct {
	Domain string `xml:"domain"`
	Scope  string `xml:"scope,omitempty"`
	Result Status `xml:"result"`
}

// ReportLimits controls both the input stream and its expanded content.
type ReportLimits struct {
	MaxInput, MaxXML int64
	MaxRecords       int
}

func (l ReportLimits) defaults() ReportLimits {
	if l.MaxInput <= 0 {
		l.MaxInput = 4 << 20
	}
	if l.MaxXML <= 0 {
		l.MaxXML = 16 << 20
	}
	if l.MaxRecords <= 0 {
		l.MaxRecords = 10000
	}
	return l
}
func readBounded(r io.Reader, max int64) ([]byte, error) {
	if max > 1<<30 {
		return nil, ErrLimit
	}
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(b)) > max {
		return nil, ErrLimit
	}
	if err != nil {
		return nil, ErrReport
	}
	return b, nil
}

// ReadReport accepts XML, gzip and legacy single-file ZIP input. It checks
// structural and semantic bounds before returning data. The caller remains
// responsible for sender authorization and deduplication.
func ReadReport(r io.Reader, limits ReportLimits) (Report, error) {
	l := limits.defaults()
	raw, e := readBounded(r, l.MaxInput)
	if e != nil {
		return Report{}, e
	}
	var payload io.ReadCloser
	switch {
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		payload, e = gzip.NewReader(bytes.NewReader(raw))
	case bytes.HasPrefix(raw, []byte{'P', 'K', 3, 4}):
		ar, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(ar.File) != 1 || ar.File[0].FileInfo().IsDir() {
			return Report{}, ErrReport
		}
		if ar.File[0].UncompressedSize64 > uint64(l.MaxXML) {
			return Report{}, ErrLimit
		}
		payload, e = ar.File[0].Open()
	}
	if e != nil {
		return Report{}, ErrReport
	}
	if payload != nil {
		defer payload.Close()
		raw, e = readBounded(payload, l.MaxXML)
		if e != nil {
			return Report{}, e
		}
	}
	if int64(len(raw)) > l.MaxXML {
		return Report{}, ErrLimit
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if err := checkXML(raw, l.MaxRecords); err != nil {
		return Report{}, err
	}
	var report Report
	if e = xml.Unmarshal(raw, &report); e != nil {
		return Report{}, ErrReport
	}
	if err := report.validate(report.XMLName.Space != ReportNamespace); err != nil {
		return Report{}, err
	}
	return report, nil
}

func checkXML(data []byte, limit int) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots, rows, nodes := 0, 0, 0, 0
	var path [33]string
	var seen [33]map[string]bool
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ErrReport
		}
		switch v := tok.(type) {
		case xml.Directive:
			return ErrReport
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(v)) > 0 {
				return ErrReport
			}
		case xml.StartElement:
			nodes++
			if depth >= 32 || nodes > 500000 || len(v.Attr) > 32 {
				return ErrLimit
			}
			if depth == 0 {
				roots++
				if roots != 1 || v.Name.Local != "feedback" || v.Name.Space != "" && v.Name.Space != ReportNamespace && v.Name.Space != "urn:ietf:params:xml:ns:dmarc-1.0" {
					return ErrReport
				}
			} else {
				parent := path[depth]
				k := v.Name.Local
				repeat := parent == "feedback" && k == "record" || parent == "auth_results" && k == "dkim" || parent == "policy_evaluated" && k == "reason" || k == "error" || parent == "extension"
				if seen[depth][k] && !repeat {
					return ErrReport
				}
				if seen[depth] == nil {
					seen[depth] = map[string]bool{}
				}
				seen[depth][k] = true
			}
			if depth == 1 && v.Name.Local == "record" {
				rows++
				if rows > limit {
					return ErrLimit
				}
			}
			depth++
			path[depth] = v.Name.Local
			seen[depth] = nil
		case xml.EndElement:
			if depth == 0 {
				return ErrReport
			}
			if path[depth] == "record" && (!seen[depth]["row"] || !seen[depth]["identifiers"] || !seen[depth]["auth_results"]) {
				return ErrReport
			}
			if path[depth] == "date_range" && (!seen[depth]["begin"] || !seen[depth]["end"]) {
				return ErrReport
			}
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		return ErrReport
	}
	return nil
}

func (r Report) validate(legacy bool) error {
	meta, p := r.Metadata, r.Policy
	email, err := mail.ParseAddress(meta.Email)
	if err != nil || email.Address != meta.Email || len(meta.Email) > 254 || strings.TrimSpace(meta.Organization) == "" || len(meta.Organization) > 256 || strings.TrimSpace(meta.ID) == "" || len(meta.ID) > 512 || meta.Begin < 0 || meta.End <= meta.Begin || meta.End > 253402300799 || len(r.Records) == 0 {
		return ErrReport
	}
	if domain(p.Domain) == "" || !disposition(p.P) || !optional(p.SP) || !optional(p.NP) {
		return ErrReport
	}
	for _, v := range []string{p.ASPF, p.ADKIM} {
		if v != "" && v != "r" && v != "s" {
			return ErrReport
		}
	}
	if p.Discovery != "" && p.Discovery != "psl" && p.Discovery != "treewalk" || p.Testing != "" && p.Testing != "y" && p.Testing != "n" {
		return ErrReport
	}
	allowed := []Status{Pass, Fail, None, TempError, PermError, Neutral, "policy"}
	for _, rec := range r.Records {
		row := rec.Row
		ip, e := netip.ParseAddr(row.IP)
		if e != nil || ip.Zone() != "" || row.Count <= 0 || row.Count > 1<<40 || !childOf(domain(rec.Identifiers.HeaderFrom), domain(p.Domain)) {
			return ErrReport
		}
		ev := row.Evaluated
		if !disposition(ev.Disposition) && ev.Disposition != "pass" || ev.DKIM != Pass && ev.DKIM != Fail || ev.SPF != Pass && ev.SPF != Fail {
			return ErrReport
		}
		if len(rec.Results.DKIM) > 64 || len(ev.Reasons) > 32 {
			return ErrLimit
		}
		for _, d := range rec.Results.DKIM {
			if domain(d.Domain) == "" || !legacy && domain(d.Selector) == "" || !slices.Contains(allowed, d.Result) {
				return ErrReport
			}
		}
		if !legacy {
			for _, reason := range ev.Reasons {
				switch reason.Type {
				case "local_policy", "mailing_list", "other", "policy_test_mode", "trusted_forwarder":
				default:
					return ErrReport
				}
			}
		}
		if a := rec.Results.SPF; a != nil {
			if domain(a.Domain) == "" || a.Scope != "" && a.Scope != "mfrom" && !(legacy && a.Scope == "helo") || a.Result != SoftFail && !slices.Contains(allowed, a.Result) {
				return ErrReport
			}
		}
	}
	return nil
}

// WriteToXML validates and serializes a current report. compressed selects
// application/gzip instead of text/xml.
func (r Report) WriteToXML(w io.Writer, compressed bool) error {
	if err := r.validate(false); err != nil {
		return err
	}
	r.XMLName = xml.Name{Local: "feedback"}
	r.Namespace = ReportNamespace
	r.Version = "1.0"
	var gz *gzip.Writer
	if compressed {
		gz = gzip.NewWriter(w)
		w = gz
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	encoder := xml.NewEncoder(w)
	encoder.Indent("", "  ")
	if err := encoder.Encode(r); err != nil {
		return err
	}
	if gz != nil {
		return gz.Close()
	}
	return nil
}

// Filename constructs the attachment name in RFC 9990 section 3.
func (r Report) Filename(receiver string, compressed bool) (string, error) {
	host, d := domain(receiver), domain(r.Policy.Domain)
	if host == "" || d == "" {
		return "", ErrReport
	}
	name := fmt.Sprintf("%s!%s!%d!%d.xml", host, d, r.Metadata.Begin, r.Metadata.End)
	if compressed {
		name += ".gz"
	}
	return name, nil
}
