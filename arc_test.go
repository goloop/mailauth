package mailauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var arcTestBody = []byte("From: Example <person@sender.test>\r\nTo: recipient@test.example\r\nDate: Tue, 22 Dec 2026 10:00:00 +0200\r\nSubject: Mail\r\n\r\nFirst\r\n")

func TestARC(t *testing.T) {
	ctx := t.Context()
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	_, edKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	dns := records{}
	first := Signer{Domain: "sender.test", Selector: "s", Key: rsaKey}
	second := Signer{Domain: "second.test", Selector: "arc", Key: edKey}
	third := Signer{Domain: "пошта.test", Selector: "s", Key: rsaKey}
	for _, s := range []Signer{first, second, third} {
		txt, e := PublicRecord(s.Key.Public())
		if e != nil {
			t.Fatal(e)
		}
		dns[s.Selector+"._domainkey."+domain(s.Domain)] = []string{txt}
	}
	verify := func(m []byte) ARCResult { return VerifyARC(ctx, dns, m, time.Time{}) }
	check := Assessment{Host: "mx.example.org", SPF: Result{Status: Pass, Domain: "sender.test"}, DMARC: DMARCResult{Status: Pass, Author: "sender.test"}}
	add := func(s Signer, m []byte, expected Status) []byte {
		t.Helper()
		v := verify(m)
		if v.Status != expected {
			t.Fatal(v)
		}
		prefix, e := s.SealARC(m, v, check)
		if e != nil {
			t.Fatal(e)
		}
		return append(prefix, m...)
	}
	dkim, e := first.Sign(arcTestBody)
	if e != nil {
		t.Fatal(e)
	}
	input := append(dkim, arcTestBody...)
	check.DKIM = Verify(ctx, dns, input, time.Time{})
	if v := verify(input); v.Status != None || v.Last() != "" || v.Instances != 0 {
		t.Fatal(v)
	}
	a := add(first, input, None)
	if !bytes.Contains(a, []byte("dkim-signature")) || !bytes.Contains(a, []byte("arc=none")) {
		t.Fatal("missing signed fields")
	}
	r := verify(a)
	if r.Status != Pass || r.Last() != "sender.test" {
		t.Fatal(r)
	}
	b := add(second, a, Pass)
	v := verify(b)
	if v.Status != Pass || v.Instances != 2 || v.Last() != "second.test" || !slices.Equal(v.Sealers, []string{"sender.test", "second.test"}) {
		t.Fatal(v)
	}
	if Verify(ctx, dns, b, time.Time{})[0].Status != Pass {
		t.Fatal("DKIM destroyed")
	}
	// A participating intermediary can change the body after verifying it.
	// Every seal still has to pass. Only the latest AMS protects the result.
	changed := append(bytes.Clone(b), []byte("Footer\r\n")...)
	if verify(changed).Status != Fail {
		t.Fatal("invalid AMS accepted")
	}
	h, e := third.SealARC(changed, v, check)
	if e != nil {
		t.Fatal(e)
	}
	c := append(h, changed...)
	if n := verify(c); n.Status != Pass || n.Instances != 3 || n.Last() != domain(third.Domain) {
		t.Fatal(n)
	}
	bad := bytes.Replace(c, []byte("arc=none"), []byte("arc=pass"), 1)
	if n := verify(bad); n.Status != Fail || n.Last() != "" || n.Sealers != nil {
		t.Fatal(n)
	}
	if _, e = second.SealARC(bad, verify(c), check); !errors.Is(e, ErrARC) {
		t.Fatal("changed sets accepted")
	}
	failed := add(first, changed, Fail)
	if !bytes.Contains(failed, []byte("cv=fail")) {
		t.Fatal("failure not propagated")
	}
	if _, e = first.SealARC(failed, verify(failed), check); !errors.Is(e, ErrARC) {
		t.Fatal("terminal chain extended")
	}
	if _, e = first.SealARC(input, ARCResult{Status: Pass}, check); !errors.Is(e, ErrARC) {
		t.Fatal("unchecked status")
	}
	if _, e = first.SealARC(input, verify(input), Assessment{Host: "bad\r\nInjected: value"}); !errors.Is(e, ErrARC) {
		t.Fatal("invalid host")
	}
	if VerifyARC(ctx, nil, a, time.Time{}).Status != Fail {
		t.Fatal("missing DNS")
	}
	deadline, cancel := context.WithCancel(ctx)
	cancel()
	if VerifyARC(deadline, dns, a, time.Time{}).Status != Fail {
		t.Fatal("canceled DNS")
	}
	delete(dns, "s._domainkey.sender.test")
	if n := verify(b); n.Status != Fail || !strings.Contains(n.Reason, "seal 1") {
		t.Fatal("first seal", n)
	}
}

func TestARCStructure(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := Signer{Domain: "example.org", Key: priv, Selector: "one"}
	txt, _ := PublicRecord(priv.Public())
	dns := records{"one._domainkey.example.org": {txt}}
	a := Assessment{Host: s.Domain}
	check := func(m []byte) ARCResult { return VerifyARC(t.Context(), dns, m, time.Time{}) }
	p, e := s.SealARC(arcTestBody, check(arcTestBody), a)
	if e != nil {
		t.Fatal(e)
	}
	raw := append(p, arcTestBody...)
	changes := [][2]string{
		{"cv=none", "cv=pass"}, {"cv=none", "cv=fail"}, {"cv=none", "cv=none; h=from"},
		{"i=1;", "i=2;"}, {"i=1;", "i=51;"}, {"i=1;", "i=0;"}, {"i=1;", "i=1; i=1;"},
		{"ARC-Seal:", "Wrong:"}, {"ARC-Authentication-Results:", "Wrong:"},
		{"h=from", "h=authentication-results:from"}, {"h=from", "h=arc-seal:from"},
		{"h=from", "h=arc-message-signature:from"}, {"h=from", "h=arc-authentication-results:from"},
		{"a=ed25519-sha256", "a=invalid"}, {"t=", "t=x"}, {"s=one", "s="}, {"b=", "b=??"},
	}
	for _, pair := range changes {
		m := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(m, raw) || check(m).Status != Fail {
			t.Errorf("accepted %q", pair)
		}
	}
	if check(append(bytes.Clone(p), raw...)).Status != Fail {
		t.Fatal("duplicate instance")
	}
	if i, v := instance(" (a (b)) i = (test) 01 (quoted\\)) ; x"); i != 1 || v != " x" {
		t.Fatal(i, v)
	}
	if check([]byte("broken")).Status != Fail {
		t.Fatal("broken")
	}
	if v := a.Header(ARCResult{Status: Pass}); !strings.Contains(v, "arc=fail") {
		t.Fatal(v)
	}
}

func TestARCInstanceLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("long chain")
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	s := Signer{Domain: "hop.test", Selector: "ed", Key: key}
	pub, _ := PublicRecord(key.Public())
	dns := records{"ed._domainkey.hop.test": {pub}}
	m := bytes.Clone(arcTestBody)
	v := VerifyARC(t.Context(), dns, m, time.Time{})
	for i := 1; i <= maxARC; i++ {
		h, e := s.SealARC(m, v, Assessment{Host: fmt.Sprintf("mx%d.example.org", i)})
		if e != nil {
			t.Fatal(i, e)
		}
		m = append(h, m...)
		v = VerifyARC(t.Context(), dns, m, time.Time{})
		if v.Status != Pass || v.Instances != i {
			t.Fatal(i, v)
		}
	}
	if _, err := s.SealARC(m, v, Assessment{Host: "over.test"}); !errors.Is(err, ErrARC) {
		t.Fatal(err)
	}
}

func FuzzARC(f *testing.F) {
	for _, s := range []string{"", "i=1; example.test; none", "i=1; cv=none; a=rsa-sha256; b=bad; d=a; s=b", "((((", "i=09; x", "i=500;", "(x\\)x)i=(sample)2;test"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 8192 {
			return
		}
		msg := []byte("ARC-Seal: " + s + "\r\nARC-Message-Signature: " + s + "\r\nARC-Authentication-Results: " + s + "\r\n" + string(arcTestBody))
		r := VerifyARC(t.Context(), records{}, msg, time.Time{})
		if r.Status == Pass || r.Last() != "" {
			t.Fatal("validation without keys")
		}
	})
}

// The tags of ARC-Seal and ARC-Message-Signature have no fixed order.
func TestARCTagOrder(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := Signer{Domain: "example.org", Key: priv, Selector: "one"}
	txt, _ := PublicRecord(priv.Public())
	dns := records{"one._domainkey.example.org": {txt}}
	check := func(m []byte) ARCResult { return VerifyARC(t.Context(), dns, m, time.Time{}) }
	p, e := s.SealARC(arcTestBody, check(arcTestBody), Assessment{Host: s.Domain})
	if e != nil {
		t.Fatal(e)
	}
	fields, _, e := splitMail(append(p, arcTestBody...))
	if e != nil || fields[0].key != arcSeal || fields[1].key != arcMessage || fields[2].key != arcResults {
		t.Fatal(fields, e)
	}
	seal := "ARC-Seal: a=ed25519-sha256; cv=none; d=example.org;\r\n\ts=one; i=1; b="
	digest := arcDigest([]arcSet{{aar: fields[2].raw, ams: fields[1].raw, seal: seal}}, true)
	seal += base64.StdEncoding.EncodeToString(ed25519.Sign(priv, digest[:]))
	raw := []byte(seal + "\r\n" + fields[1].raw + "\r\n" + fields[2].raw + "\r\n" + string(arcTestBody))
	if v := check(raw); v.Status != Pass || v.Instances != 1 || v.Last() != "example.org" {
		t.Fatal(v)
	}
	for _, change := range [][2]string{{"i=1; b=", "b="}, {"i=1; b=", "i=1; i=1; b="}, {"i=1; b=", "i=x; b="}, {"i=1; b=", "i=100; b="}, {"i=1; b=", "i=2; b="}} {
		m := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(m, raw) || check(m).Status != Fail {
			t.Errorf("accepted %q", change)
		}
	}
}
