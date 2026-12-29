# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-29

### Fixed
- `Unsafe` is no longer set by a mechanism that follows the first `all` of an
  SPF record. Such a mechanism never takes part in the decision, so
  `v=spf1 -all +all` is a plain fail. Its syntax is still checked.

## [1.0.1] - 2026-12-29

### Fixed
- DKIM relaxed body canonicalization no longer drops a stray CR or LF inside
  a line. Line breaks could be inserted into a signed body without breaking
  the signature.
- SPF reports a syntax error in terms that follow `all` (RFC 7208 section 4.6).
- SPF ignores an unknown modifier with an empty value and rejects one with an
  invalid macro string.
- SPF accepts `=` inside the domain of a mechanism.
- SPF checks a sender without a local part as postmaster and takes the domain
  after the last `@`.
- SPF matches `ptr` when the resolver returns IPv4 addresses in mapped form.
- ARC accepts the instance tag at any position in ARC-Seal and
  ARC-Message-Signature (RFC 8617).

### Changed
- Body hashing works on blocks instead of single lines: about three times
  faster for relaxed and 1.6 times for simple canonicalization.

## [1.0.0] - 2026-12-23

First release.

### Added
- SPF, DKIM and DMARC verification for complete message bytes with a caller-provided DNS resolver.
- DKIM signing with RSA and Ed25519, and an explicit profile for relays that replace Date and Message-ID.
- `VerifyARC`, `Assessment.Header` and `Signer.SealARC` for ARC chains (RFC 8617).
- DMARC policy discovery with DNS Tree Walk and the `np` policy for non-existent subdomains.
- DMARC observations and bounded aggregate reports.
- SMTP TLS reports with URI discovery and DKIM service separation.
- International identifiers in SPF, DKIM and DMARC (RFC 8616).
