package mailauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestInternationalMail(t *testing.T) {
	const u = "приклад.укр"
	const a = "xn--80aikifvh.xn--j1amh"
	const selector = "xn--80aairftm"
	ctx := t.Context()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record, err := PublicRecord(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	dns := records{
		selector + "._domainkey." + a: {record},
		"_dmarc." + a:                 {"v=DMARC1; p=reject; adkim=s; aspf=s"},
		a:                             {"v=spf1 exists:%{l}.state.test include:%{s1r}.example.org ip4:192.0.2.1 -all"},
	}
	ip := netip.MustParseAddr("192.0.2.1")
	spf := SPF(ctx, dns, ip, "марія@"+u, "mx.test")
	if spf.Status != Pass || spf.Domain != a || spf.Void != 0 {
		t.Fatal(spf)
	}
	msg := []byte("From: Марія <марія@" + u + ">\r\nSubject: Вітаю\r\nTo: john@mx.test\r\n\r\nТекст\r\n")
	for _, form := range []string{u, a} {
		sig, e := (Signer{Domain: form, Selector: "магазин", Key: priv}).Sign(msg)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Contains(sig, []byte("d="+form+"; s=магазин;")) {
			t.Fatal("wire domain changed")
		}
		checks := Verify(ctx, dns, append(sig, msg...), time.Time{})
		if len(checks) != 1 || checks[0].Domain != a || checks[0].Selector != selector || checks[0].Status != Pass {
			t.Fatal(checks)
		}
		dm := DMARC(ctx, dns, u, false, spf.Result, checks)
		if dm.Status != Pass || !dm.SPFAligned || !dm.DKIMAligned || dm.Author != a {
			t.Fatal(dm)
		}
		if v := AuthenticationResults("mx."+u, spf.Result, checks, dm); international(v) || !strings.Contains(v, "header.from="+a) {
			t.Fatal(v)
		}
		if form == u {
			// DNS uses the same A-label. Rewriting the signed field still
			// changes the message and must fail DKIM verification.
			edited := bytes.Replace(sig, []byte(u), []byte(a), 1)
			if Verify(ctx, dns, append(edited, msg...), time.Time{})[0].Status != Fail {
				t.Fatal("rewritten wire form passed")
			}
		}
	}
	for _, v := range []string{"mail\u200b.test", "ｅxample.org", "приклад..укр", "xn--.test", "\xff.test"} {
		if name := domain(v); name != "" {
			t.Fatalf("invalid domain %q became %q", v, name)
		}
	}
	dns[a] = []string{"v=spf1 redirect=%{l}.invalid.test"}
	if v := SPF(ctx, dns, ip, "імя@"+a, "mx.test"); v.Status != Neutral {
		t.Fatal(v)
	}
	dns[a] = []string{"v=spf1 exists:%{L}.example.org -all"}
	if v := SPF(ctx, dns, ip, "імя@"+a, "mx.test"); v.Status != Fail {
		t.Fatal(v)
	}
	dns[a] = []string{"v=spf1 include:приклад.укр -all"}
	if v := SPF(ctx, dns, ip, "імя@"+a, "mx.test"); v.Status != PermError {
		t.Fatal("non-ASCII SPF policy accepted")
	}
}
