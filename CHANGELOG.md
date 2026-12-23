# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
