package mailauth

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

func sampleReport() Report {
	return Report{Metadata: Metadata{Organization: "Reporting Org", ID: "id-1", Email: "abuse@receiver.example", Begin: 1688888000, End: 1688974399}, Policy: Policy{Domain: "example.org", P: "reject", Testing: "n", Discovery: "treewalk"}, Records: []Record{{
		Row:         Row{IP: "192.0.2.3", Count: 12, Evaluated: Evaluation{Disposition: "pass", DKIM: Pass, SPF: Fail}},
		Identifiers: Identifiers{HeaderFrom: "sub.example.org", EnvelopeFrom: "example.net"},
		Results:     AuthResults{DKIM: []DKIMAuth{{Domain: "sub.example.org", Selector: "s1", Result: Pass}}, SPF: &SPFAuth{Domain: "example.net", Result: SoftFail, Scope: "mfrom"}},
	}}}
}
func TestReport(t *testing.T) {
	r := sampleReport()
	for _, compressed := range []bool{false, true} {
		var buf bytes.Buffer
		if err := r.WriteToXML(&buf, compressed); err != nil {
			t.Fatal(err)
		}
		payload := buf.Bytes()
		read, err := ReadReport(bytes.NewReader(payload), ReportLimits{})
		if err != nil || read.XMLName.Space != ReportNamespace || len(read.Records) != 1 || read.Records[0].Row.Count != 12 || read.Policy.Domain != r.Policy.Domain || read.Metadata.ID != "id-1" {
			t.Fatal(read, err)
		}
		if _, err = ReadReport(bytes.NewReader(payload), ReportLimits{MaxXML: 120}); !errors.Is(err, ErrLimit) {
			t.Fatal(err)
		}
		if !compressed {
			legacy := strings.ReplaceAll(buf.String(), ` xmlns="`+ReportNamespace+`"`, "")
			if _, err = ReadReport(strings.NewReader(legacy), ReportLimits{}); err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{legacy + "<foo/>", strings.ReplaceAll(legacy, "192.0.2.3", "bad-IP"), strings.ReplaceAll(legacy, "<count>12", "<count>0"), strings.ReplaceAll(legacy, "</row>", "<count>2</count></row>"), "<!DOCTYPE feedback>" + legacy, strings.Repeat("<a>", 44)} {
				if _, err := ReadReport(strings.NewReader(bad), ReportLimits{}); err == nil {
					t.Fatal("accepted invalid XML")
				}
			}
		}
	}
	if f, e := r.Filename("mx.test", true); e != nil || f != "mx.test!example.org!1688888000!1688974399.xml.gz" {
		t.Fatal(f, e)
	}
}
func TestReportDestinations(t *testing.T) {
	r := records{"_dmarc.example.org": {"v=DMARC1; p=none; psd=n"}}
	p := Policy{Domain: "example.org", RUA: []string{"a@example.org", "r@reports.example.org", "x@external.test"}}
	hosts, e := ReportDestinations(t.Context(), r, p)
	if e != nil || !slices.Equal(hosts, p.RUA[:2]) {
		t.Fatal(hosts, e)
	}
	key := "example.org._report._dmarc.external.test"
	r[key] = []string{"v=DMARC1;rua=mailto:y@external.test"}
	hosts, e = ReportDestinations(t.Context(), r, p)
	if e != nil || len(hosts) != 3 || !slices.Contains(hosts, "y@external.test") {
		t.Fatal(hosts, e)
	}
	r[key] = []string{"v=DMARC1;rua=mailto:z@other.test"}
	if _, e = ReportDestinations(t.Context(), r, p); e == nil {
		t.Fatal("wrong host")
	}
}

func FuzzReport(f *testing.F) {
	var buf bytes.Buffer
	_ = sampleReport().WriteToXML(&buf, false)
	f.Add(buf.Bytes())
	f.Add([]byte("<feedback/>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ReadReport(bytes.NewReader(data), ReportLimits{MaxXML: 65536, MaxRecords: 32, MaxInput: 65536})
	})
}
