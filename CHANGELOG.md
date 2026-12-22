# Changelog

## [Unreleased]

`mailauth` authenticates mail with SPF, DKIM and DMARC. It works with complete message bytes, a source IP and an injected DNS resolver.

Add an explicit profile for relays that replace Date and Message-ID.

Add aligned DMARC observations and preserve DNS destination order.
Support bounded SMTP TLS reports, URI discovery and DKIM service separation.
