package mailauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type records map[string][]string

func (r records) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if name == "_dmarc.timeout.test." || name == "timeout.test." {
		return nil, &net.DNSError{IsTimeout: true}
	}
	return r[strings.TrimSuffix(name, ".")], nil
}
func (r records) LookupNetIP(_ context.Context, network, name string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range r[network+":"+strings.TrimSuffix(name, ".")] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}
func (r records) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	var out []*net.MX
	for _, s := range r["mx:"+strings.TrimSuffix(name, ".")] {
		out = append(out, &net.MX{Host: s})
	}
	return out, nil
}
func (r records) LookupAddr(_ context.Context, ip string) ([]string, error) { return r["ptr:"+ip], nil }

func TestTreeWalk(t *testing.T) {
	name := "a.b.c.d.e.f.g.h.i.j.mail.example.com"
	r := records{"_dmarc.mail.example.com": {"v=DMARC1; p=none"}, "_dmarc.example.com": {"v=DMARC1; p=reject;sp=quarantine;np=reject"}, "_dmarc.com": {"v=DMARC1;p=none;psd=y"}}
	w, e := TreeWalk(t.Context(), r, name)
	if e != nil || len(w.Queries) != 8 || w.Queries[1] != "_dmarc.g.h.i.j.mail.example.com." || w.Organization != "example.com" || w.Policy.Domain != "example.com" {
		t.Fatal(w, e)
	}
	if w.Policy.Requested(name, false) != "quarantine" || w.Policy.Requested(name, true) != "reject" {
		t.Fatal(w.Policy)
	}
	r["_dmarc.mail.example.com"] = []string{"v=DMARC1;p=reject;psd=n;t=y"}
	w, e = TreeWalk(t.Context(), r, name)
	if e != nil || w.Organization != "mail.example.com" || w.Policy.Requested(name, false) != "quarantine" {
		t.Fatal(w, e)
	}
	delete(r, "_dmarc.example.com")
	w, e = TreeWalk(t.Context(), r, "a.example.com")
	if e != nil || w.Policy.Domain != "com" || w.Organization != "example.com" {
		t.Fatal(w, e)
	}
	r["_dmarc.com"] = []string{"v=DMARC1;p=reject", "v=DMARC1;p=none"}
	w, e = TreeWalk(t.Context(), r, "example.com")
	if e != nil || w.Policy.Domain != "" {
		t.Fatal(w, e)
	}
}
func TestDMARC(t *testing.T) {
	r := records{"_dmarc.example.com": {"v=DMARC1; p=reject; aspf=s; adkim=r; psd=n"}}
	checked := Result{Status: Pass, Domain: "example.com"}
	d := DMARC(t.Context(), r, "a.example.com", false, checked, nil)
	if d.Status != Fail || d.SPFAligned {
		t.Fatal(d)
	}
	d = DMARC(t.Context(), r, "a.example.com", false, checked, []Result{checked})
	if d.Status != Pass || !d.DKIMAligned {
		t.Fatal(d)
	}
	r["_dmarc.b.example.com"] = []string{"v=DMARC1;p=none;psd=n"}
	d = DMARC(t.Context(), r, "a.example.com", false, checked, []Result{{Status: Pass, Domain: "b.example.com"}})
	if d.Status != Fail {
		t.Fatal(d)
	}
	if DMARC(t.Context(), r, "timeout.test", false, checked, nil).Status != TempError {
		t.Fatal("timeout")
	}
	if DMARC(t.Context(), r, "other.com", false, checked, nil).Status != None {
		t.Fatal("no policy")
	}
	p, e := ParsePolicy("example.com", "v=DMARC1;p=bad;rua=mailto:a@example.com!10m")
	if e != nil || p.P != "none" || !p.Fallback || !slices.Equal(p.RUA, []string{"a@example.com"}) {
		t.Fatal(p, e)
	}
	if _, e = ParsePolicy("example.com", "v=dmarc1; p=none"); !errors.Is(e, ErrPolicy) {
		t.Fatal(e)
	}
	if s := AuthenticationResults("mx.test", checked, []Result{{Status: Pass, Domain: "a\r\nX: injected"}}, d); strings.Contains(s, "injected") || !strings.Contains(s, "spf=pass") {
		t.Fatal(s)
	}
}

func TestSPF(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.44")
	r := records{
		"_spf.example.org":                {"v=spf1 ip4:192.0.2.0/24 -all"},
		"mail.example.org":                {"v=spf1 mx -all"},
		"mx:mail.example.org":             {"out.example.org."},
		"ip4:out.example.org":             {"192.0.2.44"},
		"ip4:44.2.0.192.host.example.org": {"127.0.0.2"},
		"ptr:192.0.2.44":                  {"out.example.org."},
	}
	for _, tc := range []struct {
		rule   string
		want   Status
		unsafe bool
	}{
		{"include:_spf.example.org -all", Pass, false}, {"redirect=_spf.example.org", Pass, false}, {"include:mail.example.org ~all", Pass, false},
		{"redirect=missing.example.org", PermError, false}, {"include:example.org", PermError, false}, {"include:timeout.test", TempError, false},
		{"a:a.test a:b.test a:c.test -all", PermError, false}, {"?all", Neutral, false}, {"~all", SoftFail, false}, {"ip6:2001:db8::/32 -all", Fail, false},
		{"a:out.example.org/28//64 -all", Pass, false}, {"mx/2 -all", Fail, false}, {"ip4:192.0.2.44 +all", Pass, true}, {"all", Pass, true},
		{"ip4:0.0.0.0/0 -all", Pass, true}, {"ip4:192.0.2.44 broken", PermError, false}, {"ptr -all", Pass, false},
		{"exists:%{ir}.host.%{d2} -all", Pass, false}, {"include:", PermError, false}, {"a/33 -all", PermError, false},
		{"ip6:192.0.2.44", PermError, false}, {"-all redirect=_spf.example.org", Fail, false},
		{"ip4:192.0.2.44 -all broken:", PermError, false}, {"-all ip4:", PermError, false},
		{"ip4:192.0.2.44 note= -all", Pass, false}, {"ip4:192.0.2.44 note=%x -all", PermError, false},
		{"redirect= -all", PermError, false}, {"exp= ip4:192.0.2.44", PermError, false},
		{"-all +all", Fail, false}, {"-all ip4:0.0.0.0/0", Fail, false}, {"~all ip6:::/0", SoftFail, false},
		{"+all -all", Pass, true}, {"ip4:0.0.0.0/0 -all +all", Pass, true},
		{"exists:%{ir}.host.%{d2} x=a=b -all", Pass, false}, {"exists:%{ir}=host.example.org -all", PermError, false},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			r["example.org"] = []string{"v=spf1 " + tc.rule}
			got := SPF(t.Context(), r, ip, "name@example.org", "client.test")
			if got.Status != tc.want || got.Unsafe != tc.unsafe {
				t.Fatal(got)
			}
		})
	}
	r["example.org"] = []string{"v=spf1 -all", "v=spf1 +all"}
	if got := SPF(t.Context(), r, ip, "", "example.org"); got.Status != PermError {
		t.Fatal(got)
	}
	r["example.org"] = []string{"v=spf1 exists:%{l}.%{ir}.host.example.org -all"}
	r["ip4:postmaster.44.2.0.192.host.example.org"] = []string{"127.0.0.2"}
	if got := SPF(t.Context(), r, ip, "@example.org", "client.test"); got.Status != Pass {
		t.Fatal("no postmaster for an empty local part:", got)
	}
	r["example.org"] = []string{"v=spf1 ptr:example.org -all"}
	r["ip4:out.example.org"] = []string{"::ffff:192.0.2.44"}
	if got := SPF(t.Context(), r, ip, "\"odd@name\"@example.org", "client.test"); got.Status != Pass || got.Domain != "example.org" {
		t.Fatal(got)
	}
	r["v6.test"] = []string{"v=spf1 ip6:2001:db8::/32 -all"}
	if got := SPF(t.Context(), r, netip.MustParseAddr("2001:db8::1"), "", "v6.test"); got.Status != Pass {
		t.Fatal(got)
	}
}

func TestSignature(t *testing.T) {
	if bodyDigest(nil, true) != "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" || bodyDigest(nil, false) != "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=" {
		t.Fatal("empty body")
	}
	_, ed, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	for _, key := range []crypto.Signer{ed, rsaKey} {
		t.Run(fmt.Sprintf("%T", key), func(t *testing.T) {
			raw := []byte("From: Jane <a@example.com>\r\nSubject: hello\r\n world\r\nTo: b@example.org\r\n\r\n  Test\r\n\r\n")
			sig, e := (Signer{Domain: "example.com", Selector: "s1", Key: key}).Sign(raw)
			if e != nil {
				t.Fatal(e)
			}
			dns, e := PublicRecord(key.Public())
			if e != nil {
				t.Fatal(e)
			}
			r := records{"s1._domainkey.example.com": {dns}}
			signed := append(sig, raw...)
			check := func(msg []byte, want Status) {
				t.Helper()
				results := Verify(t.Context(), r, msg, time.Time{})
				if len(results) != 1 || results[0].Status != want {
					t.Fatal(results)
				}
			}
			check(signed, Pass)
			for _, relay := range []bool{true, false} {
				original := append([]byte("Date: Wed, 09 Dec 2026 18:00:00 +0000\r\nMessage-ID: <local@example.com>\r\n"), raw...)
				sig, err := (Signer{Domain: "example.com", Selector: "s1", Key: key, RelayRewritesDateAndID: relay}).Sign(original)
				if err != nil {
					t.Fatal(err)
				}
				check(append(sig, original...), Pass)
				replaced := bytes.Replace(original, []byte("local@"), []byte("relay@"), 1)
				replaced = bytes.Replace(replaced, []byte("18:00:00"), []byte("18:00:01"), 1)
				expected := Fail
				if relay {
					expected = Pass
				}
				check(append(sig, replaced...), expected)
				check(append(sig, bytes.Replace(replaced, []byte("Subject: hello"), []byte("Subject: other"), 1)...), Fail)
			}
			check(bytes.Replace(signed, []byte("  Test"), []byte("\t Test  "), 1), Pass)
			check(bytes.Replace(signed, []byte("Test"), []byte("Other"), 1), Fail)
			check(append([]byte("From: other@test\r\n"), signed...), Fail)
			check(bytes.Replace(signed, []byte("hello"), []byte("hi"), 1), Fail)
			check(bytes.Replace(signed, []byte("Test"), []byte("Te\nst"), 1), Fail)
			check(bytes.Replace(signed, []byte("Test"), []byte("Te\rst"), 1), Fail)
			check(bytes.Replace(signed, []byte("Test"), []byte("Test\r"), 1), Fail)
			check(bytes.Replace(signed, []byte("; t="), []byte("; l=0; t="), 1), PermError)
			r["s1._domainkey.example.com"] = []string{"v=DKIM1; p="}
			check(signed, PermError)
		})
	}
}
func FuzzPolicy(f *testing.F) {
	f.Add("v=spf1 a:/0 -all")
	f.Add("v=DMARC1; p=reject; rua=mailto:a@b.test")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		_, _ = ParsePolicy("example.org", s)
		_ = SPF(t.Context(), records{"example.org": {s}}, netip.MustParseAddr("192.0.2.3"), "a@example.org", "test")
		_ = Verify(t.Context(), records{}, []byte("DKIM-Signature: "+s+"\r\nFrom: a@example.org\r\n\r\n"), time.Time{})
	})
}

func TestReportService(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: reports@example.org\r\nTo: tlsrpt@example.net\r\nTLS-Report-Domain: example.net\r\nTLS-Report-Submitter: example.org\r\nSubject: Report\r\n\r\nReport\r\n")
	sig, err := (Signer{Domain: "example.org", Selector: "s1", Key: key}).Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	signed := append(sig, raw...)
	txt, err := PublicRecord(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	for service, want := range map[string][2]Status{
		"email": {Pass, PermError}, "tlsrpt": {PermError, Pass}, "*": {Pass, Pass}, "email:tlsrpt": {Pass, Pass},
	} {
		r := records{"s1._domainkey.example.org": {txt + "; s=" + service}}
		normal := Verify(t.Context(), r, signed, time.Time{})
		report := VerifyTLSReport(t.Context(), r, signed, time.Time{})
		if len(normal) != 1 || len(report) != 1 || normal[0].Status != want[0] || report[0].Status != want[1] {
			t.Fatal(service, normal, report)
		}
		changed := bytes.Replace(signed, []byte("TLS-Report-Domain: example.net"), []byte("TLS-Report-Domain: other.net"), 1)
		if VerifyTLSReport(t.Context(), r, changed, time.Time{})[0].Status == Pass {
			t.Fatal("uncovered report domain")
		}
	}
}

func TestAggregateRecord(t *testing.T) {
	dns := records{"_dmarc.example.org": {"v=DMARC1; p=reject; rua=mailto:z@example.org,mailto:a@example.org,mailto:z@example.org"}}
	source := netip.MustParseAddr("::ffff:192.0.2.7")
	spf := Result{Domain: "other.test", Status: Pass}
	sigs := []Result{{Domain: "other.test", Selector: "x", Status: Pass}, {Status: PermError}}
	d := DMARC(t.Context(), dns, "example.org", false, spf, sigs)
	dest, err := ReportDestinations(t.Context(), dns, d.Policy)
	if err != nil || !slices.Equal(dest, []string{"z@example.org", "a@example.org"}) {
		t.Fatal(dest, err)
	}
	row, err := d.AggregateRecord(source, "quarantine", "other.test", spf, sigs)
	if err != nil || row.Row.IP != "192.0.2.7" || row.Row.Evaluated.SPF != Fail || row.Results.SPF.Result != Pass || len(row.Row.Evaluated.Reasons) != 1 || row.Row.Evaluated.Reasons[0].Type != "local_policy" {
		t.Fatal(row, err)
	}
	d.Policy.Testing = "y"
	row, err = d.AggregateRecord(source, "none", "", spf, sigs)
	if err != nil || row.Row.Evaluated.Reasons[0].Type != "policy_test_mode" {
		t.Fatal(row, err)
	}
	sigs = append(sigs, Result{Domain: "example.org", Selector: "s", Status: Pass})
	d = DMARC(t.Context(), dns, "example.org", false, spf, sigs)
	row, err = d.AggregateRecord(source, "none", "", spf, sigs)
	if err != nil || row.Row.Evaluated.Disposition != "pass" || row.Row.Evaluated.DKIM != Pass || len(row.Results.DKIM) != 2 || row.Results.DKIM[0].Selector != "s" {
		t.Fatal(row, err)
	}
	if _, err = d.AggregateRecord(source, "none", "mailbox@example.org", spf, sigs); !errors.Is(err, ErrReport) {
		t.Fatal(err)
	}
}

func TestAuthorExistence(t *testing.T) {
	r := records{"_dmarc.example.org": {"v=DMARC1; p=none; sp=quarantine; np=reject; psd=n"}}
	author := "mail.example.org"
	for _, tc := range []struct {
		nx     bool
		err    error
		status Status
		want   string
	}{
		{true, nil, Fail, "reject"}, {false, nil, Fail, "quarantine"}, {false, context.DeadlineExceeded, TempError, "none"},
	} {
		n := 0
		d := AssessDMARC(t.Context(), r, author, Result{Status: Fail}, nil, func(_ context.Context, q string) (bool, error) {
			n++
			if q != author+"." {
				t.Fatal(q)
			}
			return tc.nx, tc.err
		})
		if d.Requested != tc.want || d.Status != tc.status || n != 1 {
			t.Fatal(n, d)
		}
	}
	if d := AssessDMARC(t.Context(), r, author, Result{Status: Fail}, nil, nil); d.Status != TempError {
		t.Fatal(d)
	}
	skip := func(context.Context, string) (bool, error) { t.Fatal("irrelevant lookup"); return false, nil }
	if d := AssessDMARC(t.Context(), r, author, Result{Status: Pass, Domain: author}, nil, skip); d.Status != Pass {
		t.Fatal(d)
	}
	if d := AssessDMARC(t.Context(), r, "example.org", Result{Status: Fail}, nil, skip); d.Requested != "none" {
		t.Fatal(d)
	}
	r["_dmarc.mail.example.org"] = []string{"v=DMARC1; p=invalid"}
	if d := AssessDMARC(t.Context(), r, author, Result{Status: Fail}, nil, skip); d.Status != None {
		t.Fatal(d)
	}
	r["_dmarc.mail.example.org"] = []string{"v=DMARC1; sp=quarantine; rua=mailto:a@example.org"}
	if d := AssessDMARC(t.Context(), r, author, Result{Status: Fail}, nil, skip); d.Status != Fail || d.Requested != "none" {
		t.Fatal(d)
	}
	r["_dmarc.mail.example.org"] = []string{"v=DMARC1; p=none; np=none; psd=n"}
	if d := AssessDMARC(t.Context(), r, "sub.mail.example.org", Result{Status: Fail}, nil, skip); d.Requested != "none" {
		t.Fatal(d)
	}
}

// plainDigest is the canonicalization of RFC 6376 section 3.4 written line
// by line, as a reference for the block-wise bodyDigest.
func plainDigest(body []byte, relaxed bool) string {
	var lines [][]byte
	for len(body) > 0 {
		line, rest, _ := bytes.Cut(body, []byte("\r\n"))
		body = rest
		if relaxed {
			var out []byte
			space := false
			for _, c := range line {
				if c == ' ' || c == '\t' {
					space = true
					continue
				}
				if space {
					out = append(out, ' ')
				}
				out = append(out, c)
				space = false
			}
			line = out
		}
		lines = append(lines, line)
	}
	for len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	var text []byte
	for _, line := range lines {
		text = append(append(text, line...), '\r', '\n')
	}
	if len(text) == 0 && !relaxed {
		text = []byte("\r\n")
	}
	sum := sha256.Sum256(text)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestBodyDigest(t *testing.T) {
	pieces := []string{"a", "text", " ", "  ", "\t", "\r\n", "\r\n\r\n", "\r", "\n", " \r\n", strings.Repeat("long line ", 400), strings.Repeat("x\r\n", 5000)}
	seed := uint32(1)
	for round := 0; round < 500; round++ {
		var body []byte
		for n := round % 9; n > 0; n-- {
			seed = seed*1664525 + 1013904223
			body = append(body, pieces[int(seed>>16)%len(pieces)]...)
		}
		for _, relaxed := range []bool{false, true} {
			if got, want := bodyDigest(body, relaxed), plainDigest(body, relaxed); got != want {
				t.Fatalf("relaxed=%v body=%q", relaxed, body[:min(len(body), 80)])
			}
		}
	}
}

func FuzzBodyDigest(f *testing.F) {
	f.Add([]byte(" a  b \r\n\r\n\tc\r\n\r\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, relaxed := range []bool{false, true} {
			if bodyDigest(body, relaxed) != plainDigest(body, relaxed) {
				t.Fatalf("relaxed=%v body=%q", relaxed, body)
			}
		}
	})
}
