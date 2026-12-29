package mailauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"
)

// ErrARC indicates a chain that cannot safely be extended.
var ErrARC = errors.New("mailauth: invalid ARC input")

const (
	arcResults = "arc-authentication-results"
	arcMessage = "arc-message-signature"
	arcSeal    = "arc-seal"
	maxARC     = 50
)

// ARCResult is the technical chain validation status (RFC 8617 section 5.2).
// Pass says nothing about whether to trust the authenticated intermediaries.
// Sealers are listed oldest first only after full validation. They are the
// d= domains of the ARC-Seal fields, not necessarily those of the AMS.
type ARCResult struct {
	Status     Status
	Instances  int
	Sealers    []string
	Reason     string
	chainID    [32]byte
	validation Status
	last       string
}

// Last returns the DNS name of the latest verified sealer, or an empty
// string. A trust policy should use exact, explicitly enrolled names.
func (r ARCResult) Last() string {
	if r.validation != Pass {
		return ""
	}
	return r.last
}

type arcSet struct {
	aar, ams, seal string
	index          int
	tags           map[string]string
}

// cfws strips folding white space and nested comments around an instance.
func cfws(s string) string {
	for {
		s = strings.TrimLeft(s, " \r\n\t")
		if !strings.HasPrefix(s, "(") {
			return s
		}
		depth := 1
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 {
				s = s[i+1:]
				break
			}
		}
		if depth != 0 {
			return ""
		}
	}
}

func instance(value string) (int, string) {
	after, ok := strings.CutPrefix(cfws(value), "i")
	if !ok {
		return 0, ""
	}
	after, ok = strings.CutPrefix(cfws(after), "=")
	if !ok {
		return 0, ""
	}
	after = cfws(after)
	i, n := 0, 0
	for i < len(after) && i < 2 && after[i] >= '0' && after[i] <= '9' {
		n = n*10 + int(after[i]-'0')
		i++
	}
	rest, ok := strings.CutPrefix(cfws(after[i:]), ";")
	if !ok || n < 1 || n > maxARC {
		return 0, ""
	}
	return n, rest
}

// instanceTag reads the value of an i= tag: one or two digits, 1 to 50.
func instanceTag(s string) int {
	if len(s) < 1 || len(s) > 2 {
		return 0
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
		n = n*10 + int(s[i]-'0')
	}
	if n > maxARC {
		return 0
	}
	return n
}

func arcCovered(names string) bool {
	seen := false
	for _, v := range strings.Split(names, ":") {
		switch strings.ToLower(strings.Trim(v, " \r\n\t")) {
		case "", arcResults, arcMessage, arcSeal, "authentication-results":
			return false
		case "from":
			seen = true
		}
	}
	return seen
}

func collectARC(fields []header) ([]arcSet, error) {
	var sets []arcSet
	for i, h := range fields {
		if h.key != arcResults && h.key != arcMessage && h.key != arcSeal {
			continue
		}
		_, value, _ := strings.Cut(h.raw, ":")
		var n int
		var rest string
		var v map[string]string
		if h.key == arcResults {
			n, rest = instance(value)
		} else {
			// The tags of a signature or a seal come in any order.
			var ok bool
			if v, ok = tags(value); ok {
				n = instanceTag(v["i"])
			}
		}
		if n == 0 {
			return nil, ErrARC
		}
		for len(sets) < n {
			sets = append(sets, arcSet{})
		}
		set := &sets[n-1]
		if h.key == arcResults {
			service, assessment, found := strings.Cut(cfws(rest), ";")
			if !found || strings.TrimSpace(service) == "" || cfws(assessment) == "" || set.aar != "" {
				return nil, ErrARC
			}
			set.aar = h.raw
			continue
		}
		if domain(v["s"]) == "" || domain(v["d"]) == "" || v["b"] == "" || v["a"] == "" {
			return nil, ErrARC
		}
		if h.key == arcMessage {
			if set.ams != "" || v["bh"] == "" || !arcCovered(v["h"]) {
				return nil, ErrARC
			}
			set.ams, set.index = h.raw, i
			continue
		}
		if set.seal != "" || v["cv"] == "" {
			return nil, ErrARC
		}
		for k := range v {
			switch k {
			case "i", "d", "s", "b", "a", "cv", "t":
			default:
				return nil, ErrARC
			}
		}
		if stamp, ok := v["t"]; ok {
			if _, err := strconv.ParseUint(stamp, 10, 63); err != nil {
				return nil, ErrARC
			}
		}
		set.seal, set.tags = h.raw, v
	}
	for _, v := range sets {
		if v.aar == "" || v.ams == "" || v.seal == "" {
			return nil, ErrARC
		}
	}
	return sets, nil
}

// The last AS contributes its own header with an empty b= value and no
// trailing CRLF. All other fields include their CRLF in the digest.
func arcDigest(sets []arcSet, partial bool) [32]byte {
	h := sha256.New()
	for i, v := range sets {
		writeARC(h, v.aar)
		writeARC(h, v.ams)
		if partial && i == len(sets)-1 {
			io.WriteString(h, canonical(removeB(v.seal), true))
		} else {
			writeARC(h, v.seal)
		}
	}
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}
func writeARC(h hash.Hash, field string) {
	io.WriteString(h, canonical(field, true))
	io.WriteString(h, "\r\n")
}

type arcDNS struct {
	next  TXTResolver
	cache map[string][]string
}

func (d arcDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if v, ok := d.cache[name]; ok {
		return v, nil
	}
	if d.next == nil {
		return nil, ErrARC
	}
	v, err := d.next.LookupTXT(ctx, name)
	if err == nil {
		d.cache[name] = v
	}
	return v, err
}

// VerifyARC checks only the most recent message signature and checks each
// seal, newest first. Supply a DNS deadline in ctx. RFC 8617 treats even
// temporary DNS failures as a failed chain. Nothing here changes DMARC.
func VerifyARC(ctx context.Context, dns TXTResolver, raw []byte, now time.Time) ARCResult {
	failed := ARCResult{Status: Fail, Reason: "invalid ARC structure"}
	fields, body, err := splitMail(raw)
	if err != nil {
		return failed
	}
	sets, err := collectARC(fields)
	if err != nil {
		return failed
	}
	if len(sets) == 0 {
		return ARCResult{Status: None, validation: None}
	}
	failed.Instances = len(sets)
	last := sets[len(sets)-1]
	if last.tags["cv"] == "fail" {
		failed.Reason = "previously failed"
		return failed
	}
	for i, set := range sets {
		cv := set.tags["cv"]
		if i == 0 && cv != "none" || i != 0 && cv != "pass" {
			return failed
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	failed.chainID = arcDigest(sets, false)
	failed.validation = Fail
	resolver := arcDNS{dns, map[string][]string{}}
	ams := verifyOne(ctx, resolver, fields, last.index, now, "email", func(relaxed bool) string { return bodyDigest(body, relaxed) })
	if ams.Status != Pass {
		failed.Reason = "ARC message signature: " + ams.Reason
		return failed
	}
	sealers := make([]string, len(sets))
	for i := len(sets) - 1; i >= 0; i-- {
		v := sets[i].tags
		d, s := domain(v["d"]), domain(v["s"])
		sig, e := base64.StdEncoding.DecodeString(strip(v["b"]))
		if e != nil || len(d)+len(s) > 240 || len(sig) > 512 || v["a"] != "rsa-sha256" && v["a"] != "ed25519-sha256" {
			failed.Reason = "invalid ARC seal"
			return failed
		}
		digest := arcDigest(sets[:i+1], true)
		key := Result{Domain: d, Selector: s, Status: PermError, Reason: "invalid ARC key"}
		result := verifyDigest(ctx, resolver, "email", key, d, v["a"], digest[:], sig)
		if result.Status != Pass {
			failed.Reason = "ARC seal " + strconv.Itoa(i+1) + ": " + result.Reason
			return failed
		}
		sealers[i] = d
	}
	return ARCResult{Status: Pass, Instances: len(sets), Sealers: sealers, last: sealers[len(sealers)-1], chainID: failed.chainID, validation: Pass}
}
