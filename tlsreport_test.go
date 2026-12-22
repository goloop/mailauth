package mailauth

import (
	"bytes"
	"compress/gzip"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func exampleTLS() TLSReport {
	start := time.Unix(1688888000, 0).UTC()
	return TLSReport{Organization: "Sender", Contact: "postmaster@sender.test", ID: "1@sender.test",
		DateRange: TLSDateRange{Start: start, End: start.Add(24*time.Hour - time.Second)},
		Policies: []TLSResult{{
			Policy:   TLSPolicy{Type: "sts", Domain: "example.org", Lines: []string{"version: STSv1", "mode: enforce", "max_age: 300", "mx: *.example.org"}, MX: []string{"*.example.org"}},
			Summary:  TLSSummary{Success: 2, Failure: 1},
			Failures: []TLSFailure{{Type: "certificate-expired", Count: 1, SenderIP: "192.0.2.3", Host: "mx.example.org", ReceiverIP: "2001:db8::1"}},
		}},
	}
}

func TestTLSReport(t *testing.T) {
	sample := exampleTLS()
	for _, z := range []bool{true, false} {
		var buf bytes.Buffer
		if err := sample.WriteJSON(&buf, z); err != nil {
			t.Fatal(err)
		}
		r, e := ReadTLSReport(bytes.NewReader(buf.Bytes()))
		if e != nil || r.Submitter() != "sender.test" || r.Domain() != "example.org" || r.Policies[0].Summary.Success != 2 || r.Policies[0].Failures[0].Count != 1 {
			t.Fatal(r, e)
		}
		name, e := r.Filename(z)
		expected := "sender.test!example.org!1688888000!1688974399.json"
		if z {
			expected += ".gz"
		}
		if e != nil || name != expected {
			t.Fatal(name, e)
		}
		if !z {
			for _, s := range []string{
				strings.Replace(buf.String(), "{", `{"report-id":"b",`, 1),
				strings.Replace(buf.String(), "{", `{"REPORT-ID":"b",`, 1),
				buf.String() + "{}",
				strings.Replace(buf.String(), `"policies"`, strings.Repeat("[", 14), 1),
			} {
				if _, err := ReadTLSReport(strings.NewReader(s)); err == nil {
					t.Fatal("malformed report accepted")
				}
			}
		}
		if _, e := ReadTLSReport(bytes.NewReader(buf.Bytes()[:buf.Len()/2])); e == nil {
			t.Fatal("truncation")
		}
	}
	for _, change := range []func(*TLSReport){
		func(r *TLSReport) { r.ID = "" },
		func(r *TLSReport) { r.Policies = nil },
		func(r *TLSReport) {
			r.Policies = append(r.Policies, r.Policies[0])
			r.Policies[1].Policy.Domain = "other.test"
		},
		func(r *TLSReport) { r.Policies[0].Policy.MX[0] = "bad..example.org" },
		func(r *TLSReport) { r.Policies[0].Failures[0].SenderIP = "masked" },
		func(r *TLSReport) { r.Policies[0].Failures[0].Count = 22 },
		func(r *TLSReport) { r.Policies[0].Summary.Failure = -1 },
		func(r *TLSReport) { r.Contact = "alice@example.org\n" },
	} {
		r := exampleTLS()
		change(&r)
		if _, err := r.Filename(false); err == nil {
			t.Fatal("invalid output")
		}
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(make([]byte, (8<<20)+1))
	_ = w.Close()
	if _, err := ReadTLSReport(&buf); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}

func TestTLSReportDestinations(t *testing.T) {
	const key = "_smtp._tls.example.org"
	record := "v=TLSRPTv1; rua=mailto:tls@receiver.test,https://collector.test/feedback; ext=ok; rua=mailto:tls@receiver.test;"
	dns := records{key: {"unrelated", record}}
	out, e := TLSReportDestinations(t.Context(), dns, "Example.org")
	if e != nil || !slices.Equal(out, []string{"mailto:tls@receiver.test", "https://collector.test/feedback"}) {
		t.Fatal(out, e)
	}
	dns[key] = []string{record, record}
	if _, err := TLSReportDestinations(t.Context(), dns, "example.org"); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	dns[key] = []string{"v=TLSRPTv1; rua=http://host.test,mailto:a@b.test?cc=x,https://test@host.test/,mailto:x%0A@receiver.test,mailto:ok%2Btls@receiver.test"}
	out, e = TLSReportDestinations(t.Context(), dns, "example.org")
	if e != nil || !slices.Equal(out, []string{"mailto:ok+tls@receiver.test"}) {
		t.Fatal(out, e)
	}
	out, e = TLSReportDestinations(t.Context(), dns, "unrelated.test")
	if len(out) != 0 || e != nil {
		t.Fatal(out, e)
	}
	dns[key] = []string{"v=TLSRPTv1; ext=word"}
	if _, err := TLSReportDestinations(t.Context(), dns, "example.org"); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
}

func FuzzTLSReport(f *testing.F) {
	var buf bytes.Buffer
	_ = exampleTLS().WriteJSON(&buf, false)
	f.Add(buf.Bytes())
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		r, e := ReadTLSReport(bytes.NewReader(data))
		if e == nil && r.Domain() == "" {
			t.Fatal("missing receiver")
		}
	})
}
