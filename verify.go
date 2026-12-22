package mailauth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Verify evaluates up to eight signatures in wire order. No signatures
// results in an empty slice. The verifier requires full body coverage and
// SHA-256. now may be zero to use the current time.
func Verify(ctx context.Context, dns TXTResolver, raw []byte, now time.Time) []Result {
	return verify(ctx, dns, raw, now, "email")
}

// VerifyTLSReport applies DKIM service restrictions for an RFC 8460 report.
// Require a passing signature from the reporting domain. These results
// must not authorize ordinary email or be used for its DMARC evaluation.
func VerifyTLSReport(ctx context.Context, dns TXTResolver, raw []byte, now time.Time) []Result {
	return verify(ctx, dns, raw, now, "tlsrpt")
}

func verify(ctx context.Context, dns TXTResolver, raw []byte, now time.Time, service string) []Result {
	fields, body, err := splitMail(raw)
	if err != nil {
		return []Result{{Status: PermError, Reason: "invalid headers"}}
	}
	if now.IsZero() {
		now = time.Now()
	}
	var results []Result
	hashes := map[bool]string{}
	for i, h := range fields {
		if h.key != "dkim-signature" {
			continue
		}
		results = append(results, verifyOne(ctx, dns, fields, i, now, service, func(relaxed bool) string {
			if hashes[relaxed] == "" {
				hashes[relaxed] = bodyDigest(body, relaxed)
			}
			return hashes[relaxed]
		}))
		if len(results) == 8 {
			break
		}
	}
	return results
}

func verifyOne(ctx context.Context, dns TXTResolver, fields []header, index int, now time.Time, service string, hash func(bool) string) Result {
	signature := fields[index].raw
	_, body, _ := strings.Cut(signature, ":")
	m, ok := tags(body)
	d, s := domain(m["d"]), domain(m["s"])
	result := Result{Domain: d, Selector: s, Status: PermError, Reason: "invalid signature fields"}
	ams := fields[index].key == arcMessage
	if !ok || (!ams && m["v"] != "1") || m["b"] == "" || m["bh"] == "" || m["h"] == "" || s == "" || d == "" || len(s)+len(d) > 240 {
		return result
	}
	if m["a"] != "rsa-sha256" && m["a"] != "ed25519-sha256" {
		return result
	}
	if _, partial := m["l"]; partial {
		result.Reason = "partial body signature"
		return result
	}
	if q := m["q"]; q != "" && !slices.Contains(strings.Split(strip(q), ":"), "dns/txt") {
		return result
	}
	identity := d
	if i, present := m["i"]; present && !ams {
		_, v, at := strings.Cut(strip(i), "@")
		identity = domain(v)
		if !at || !childOf(identity, d) {
			return result
		}
	}
	var issued int64
	if t, present := m["t"]; present {
		n, e := strconv.ParseInt(t, 10, 64)
		if e != nil || n < 0 {
			return result
		}
		issued = n
	}
	if expires, present := m["x"]; present {
		n, e := strconv.ParseInt(expires, 10, 64)
		if e != nil || n <= issued {
			return result
		}
		if n < now.Unix() {
			result.Status = Fail
			result.Reason = "expired"
			return result
		}
	}
	c := m["c"]
	if c == "" {
		c = "simple/simple"
	}
	head, content, both := strings.Cut(c, "/")
	if !both {
		content = "simple"
	}
	if head != "simple" && head != "relaxed" || content != "simple" && content != "relaxed" {
		return result
	}
	if strip(m["bh"]) != hash(content == "relaxed") {
		result.Status = Fail
		result.Reason = "body hash mismatch"
		return result
	}
	sig, err := base64.StdEncoding.DecodeString(strip(m["b"]))
	if err != nil {
		return result
	}
	digest, err := signedDigest(fields, index, strings.Split(m["h"], ":"), removeB(signature), head == "relaxed")
	if err != nil {
		return result
	}
	return verifyDigest(ctx, dns, service, result, identity, m["a"], digest, sig)
}

func verifyDigest(ctx context.Context, dns TXTResolver, service string, result Result, identity, algorithm string, digest, sig []byte) Result {
	d, s := result.Domain, result.Selector
	if dns == nil {
		result.Status = TempError
		result.Reason = "resolver unavailable"
		return result
	}
	txt, err := dns.LookupTXT(ctx, s+"._domainkey."+d+".")
	if err != nil && !noData(err) {
		result.Status = TempError
		result.Reason = "key lookup"
		return result
	}
	result.Reason = "invalid or missing public key"
	if len(txt) != 1 {
		return result
	}
	key, ok := tags(txt[0])
	if !ok || key["p"] == "" {
		return result
	}
	if v, present := key["v"]; present && (v != "DKIM1" || !strings.HasPrefix(strings.TrimSpace(txt[0]), "v")) {
		return result
	}
	if v, present := key["h"]; present && !slices.Contains(strings.Split(strip(v), ":"), "sha256") {
		return result
	}
	if v, present := key["s"]; present {
		services := strings.Split(strip(v), ":")
		if !slices.Contains(services, "*") && !slices.Contains(services, service) {
			return result
		}
	}
	if slices.Contains(strings.Split(strip(key["t"]), ":"), "s") && identity != d {
		return result
	}
	der, err := base64.StdEncoding.DecodeString(strip(key["p"]))
	if err != nil || len(der) > 2048 {
		return result
	}
	var valid bool
	switch key["k"] {
	case "rsa", "":
		if algorithm != "rsa-sha256" {
			return result
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			pub, err = x509.ParsePKCS1PublicKey(der)
		}
		rsaKey, ok := pub.(*rsa.PublicKey)
		if err != nil || !ok || rsaKey.N.BitLen() < 1024 || rsaKey.N.BitLen() > 4096 {
			return result
		}
		valid = rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, digest, sig) == nil
	case "ed25519":
		if algorithm != "ed25519-sha256" || len(der) != ed25519.PublicKeySize {
			return result
		}
		valid = ed25519.Verify(ed25519.PublicKey(der), digest, sig)
	default:
		return result
	}
	if !valid {
		result.Status = Fail
		result.Reason = "signature mismatch"
		return result
	}
	result.Status = Pass
	result.Reason = ""
	return result
}
