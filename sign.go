package mailauth

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// PublicRecord returns a DNS TXT value for a signing key. Publish long values
// as adjacent character strings within a single resource record.
func PublicRecord(key crypto.PublicKey) (string, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 || k.N.BitLen() > 4096 {
			return "", ErrDKIM
		}
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return "", err
		}
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", ErrDKIM
		}
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(k), nil
	}
	return "", ErrDKIM
}

// Signer signs complete messages with relaxed header and body canonicalization.
type Signer struct {
	Domain, Selector string
	Key              crypto.Signer
	// Time can be set for reproducible tests. Zero uses the current time.
	Time time.Time
	// RelayRewritesDateAndID is for submission providers that replace
	// Date and Message-ID before onward delivery, including SES.
	RelayRewritesDateAndID bool
}

var signedNames = []string{"from", "to", "cc", "subject", "date", "message-id", "reply-to", "sender", "mime-version", "content-type", "content-transfer-encoding", "content-disposition", "in-reply-to", "references", "list-unsubscribe", "list-unsubscribe-post", "auto-submitted", "tls-report-domain", "tls-report-submitter"}

// Sign returns the DKIM-Signature header including its final CRLF.
// Prepend it only after all other changes to the message are complete.
func (s Signer) Sign(raw []byte) ([]byte, error) { return s.sign(raw, 0) }

func (s Signer) sign(raw []byte, instance int) ([]byte, error) {
	d, sel := domain(s.Domain), domain(s.Selector)
	if s.Key == nil || d == "" || sel == "" || len(d)+len(sel) > 240 {
		return nil, ErrDKIM
	}
	// The signature input includes the exact wire spelling, even when DNS
	// uses an A-label for the corresponding international domain.
	if international(s.Domain) {
		d = strings.TrimSuffix(s.Domain, ".")
	}
	if international(s.Selector) {
		sel = strings.TrimSuffix(s.Selector, ".")
	}
	if len(d)+len(sel) > 900 {
		return nil, ErrDKIM
	}
	pub := s.Key.Public()
	if _, err := PublicRecord(pub); err != nil {
		return nil, err
	}
	alg, opts := "rsa-sha256", crypto.SHA256
	if _, ok := pub.(ed25519.PublicKey); ok {
		alg, opts = "ed25519-sha256", crypto.Hash(0)
	}
	fields, body, err := splitMail(raw)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, h := range fields {
		counts[h.key]++
	}
	if counts["from"] != 1 || counts["bcc"] != 0 {
		return nil, ErrDKIM
	}
	names := make([]string, 0, len(signedNames))
	for _, k := range signedNames {
		if s.RelayRewritesDateAndID && (k == "date" || k == "message-id") {
			continue
		}
		n := counts[k]
		if k == "from" || k == "reply-to" || k == "sender" || k == "subject" || k == "to" || k == "cc" {
			n++
		}
		for range n {
			names = append(names, k)
		}
	}
	if instance > 0 {
		for range counts["dkim-signature"] {
			names = append(names, "dkim-signature")
		}
	}
	ts := s.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	var b strings.Builder
	if instance == 0 {
		b.WriteString("DKIM-Signature: v=1; ")
	} else {
		fmt.Fprintf(&b, "ARC-Message-Signature: i=%d; ", instance)
	}
	fmt.Fprintf(&b, "a=%s; c=relaxed/relaxed;\r\n\td=%s; s=%s; t=%d;\r\n\th=", alg, d, sel, ts.Unix())
	used := 3
	for i, k := range names {
		if i > 0 {
			b.WriteByte(':')
			used++
		}
		if used+len(k) > 73 {
			b.WriteString("\r\n\t")
			used = 1
		}
		b.WriteString(k)
		used += len(k)
	}
	b.WriteString(";\r\n\tbh=" + bodyDigest(body, true) + ";\r\n\tb=")
	digest, err := signedDigest(fields, -1, names, b.String(), true)
	if err != nil {
		return nil, err
	}
	return s.complete(&b, digest, opts)
}
func (s Signer) complete(b *strings.Builder, digest []byte, opts crypto.Hash) ([]byte, error) {
	sig, err := s.Key.Sign(rand.Reader, digest, opts)
	if err != nil {
		return nil, err
	}
	v := base64.StdEncoding.EncodeToString(sig)
	for len(v) > 0 {
		n := min(len(v), 70)
		b.WriteString(v[:n])
		v = v[n:]
		if len(v) > 0 {
			b.WriteString("\r\n\t")
		}
	}
	b.WriteString("\r\n")
	return []byte(b.String()), nil
}
