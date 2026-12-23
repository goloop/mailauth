# Changelog

## [Unreleased]

- Update golang.org/x/net for the December 2026 IDNA security fix.

Add VerifyARC, Assessment.Header and Signer.SealARC for RFC 8617. Verify
the latest message and all seals. Keep forwarding trust separate.

`mailauth` authenticates mail with SPF, DKIM and DMARC. It works with complete message bytes, a source IP and an injected DNS resolver.

Add an explicit profile for relays that replace Date and Message-ID.

Add aligned DMARC observations and preserve DNS destination order.
Support bounded SMTP TLS reports, URI discovery and DKIM service separation.

Evaluate np using the author domain's DNS status when it changes a failure
policy. Avoid substituting an ancestor for an invalid direct policy.

Support international identifiers in SPF, DKIM and DMARC under RFC 8616.
The module now requires Go 1.26.
