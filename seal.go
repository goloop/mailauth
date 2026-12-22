package mailauth

import (
	"crypto"
	"fmt"
	"strings"
)

// Assessment is the receiver's local evidence. Populate it with results
// obtained at ingress, never from an untrusted Authentication-Results field.
type Assessment struct {
	Host  string
	SPF   Result
	DKIM  []Result
	DMARC DMARCResult
}

// Header returns a fresh Authentication-Results field including the chain
// status and a terminating CRLF. It omits unverified intermediate claims.
func (a Assessment) Header(arc ARCResult) string {
	status := arc.Status
	if status != Pass && status != Fail {
		status = None
	}
	if status == Pass && arc.validation != Pass {
		status = Fail
	}
	v := AuthenticationResults(a.Host, a.SPF, a.DKIM, a.DMARC)
	return strings.TrimSuffix(v, "\r\n") + ";\r\n\tarc=" + string(status) + "\r\n"
}

// SealARC returns the three fields to prepend after the last modification
// to a message. Pass the original result of VerifyARC at ingress. The ARC
// set sequence must still match. A failed signature produces a cv=fail seal
// covering only the new set. A malformed, terminal or full chain is refused.
func (s Signer) SealARC(raw []byte, prior ARCResult, a Assessment) ([]byte, error) {
	if domain(a.Host) == "" || s.RelayRewritesDateAndID || prior.validation == "" || prior.validation != prior.Status {
		return nil, ErrARC
	}
	fields, _, err := splitMail(raw)
	if err != nil {
		return nil, ErrARC
	}
	sets, err := collectARC(fields)
	if err != nil || len(sets) != prior.Instances || len(sets) >= maxARC || len(sets) > 0 && arcDigest(sets, false) != prior.chainID {
		return nil, ErrARC
	}
	if len(sets) == 0 && prior.validation != None || len(sets) > 0 && prior.validation == None {
		return nil, ErrARC
	}
	i := len(sets) + 1
	aar := fmt.Sprintf("ARC-Authentication-Results: i=%d; ", i) + strings.TrimPrefix(a.Header(prior), "Authentication-Results: ")
	ms, err := s.sign(raw, i)
	if err != nil {
		return nil, err
	}
	ams := string(ms)
	_, params, _ := strings.Cut(ams, ":")
	v, ok := tags(params)
	if !ok {
		return nil, ErrARC
	}
	opts := crypto.SHA256
	if v["a"] == "ed25519-sha256" {
		opts = crypto.Hash(0)
	}
	var as strings.Builder
	fmt.Fprintf(&as, "ARC-Seal: i=%d; a=%s; cv=%s;\r\n\td=%s; s=%s; t=%s;\r\n\tb=", i, v["a"], prior.validation, v["d"], v["s"], v["t"])
	if prior.validation == Fail {
		sets = nil
	}
	sets = append(sets, arcSet{aar: strings.TrimSuffix(aar, "\r\n"), ams: strings.TrimSuffix(ams, "\r\n"), seal: as.String()})
	digest := arcDigest(sets, true)
	sig, err := s.complete(&as, digest[:], opts)
	if err != nil {
		return nil, err
	}
	prefix := append(append(sig, ams...), aar...)
	// A complete result must remain within the receiving parser's bounds.
	end := 0
	for _, h := range fields {
		end += len(h.raw) + 2
	}
	if end-2+len(prefix) > 256<<10 || len(fields)+3 > 1024 {
		return nil, ErrARC
	}
	return prefix, nil
}
