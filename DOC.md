# mailauth

## Checking inbound mail

Pass the actual peer IP and envelope, including an empty reverse path, to `SPF`.
The resolver must return absolute names consistently. An empty answer or a
DNS error with IsNotFound indicates absence. Includes share ten DNS terms and
two void lookups. Check Unsafe before approving a local sender. Avoid using
a single SPF sample as authorization for a range of relay IPs.

Call `Verify` on the complete original CRLF bytes. The verifier checks up to
eight signatures, supports simple and relaxed canonicalization, requires
SHA-256 and full body coverage, and accepts RSA keys of 1024 to 4096 bits.
The caller bounds message size. Sign after editing headers using `Signer.Sign`
and prepend the result. New RSA signatures require at least 2048 bits.

## Policy

Use `DMARC` with the single author domain, whether it is known not to exist,
the SPF result and DKIM results. TreeWalk checks up to eight names per
identifier, follows psd boundaries and keeps the publication point separate
from the organizational domain. Testing lowers the requested policy by one
level. A fail result alone does not mandate rejection. Apply receiver policy
and remove untrusted local Authentication-Results assertions before adding a
new field.

## Reports

Use `ReportDestinations` with fresh DNS evidence before sending an RFC 9990
report. Only mailto targets are returned. `WriteToXML` emits the dmarc-2.0
namespace. `ReadReport` accepts this format and legacy XML, gzip and
single-entry ZIP. Defaults allow 4 MiB of input, 16 MiB of XML and 10000
records. The decoder validates key fields, structure and limits. It does
not perform full schema validation or attest reported observations. Store
an idempotency key scoped to the domain, reporting organization and report
identifier. Authenticate the transport separately.

References include RFC 7208, RFC 6376, RFC 8301, RFC 8463, RFC 8601,
RFC 9989 and RFC 9990. Failure reports and ARC are outside this package.

Leave Signer.RelayRewritesDateAndID false by default. Enable it only for
providers that replace Date and Message-ID, such as Amazon SES raw delivery.
The signature still covers the subject, sender, recipients and message body.

## Generating feedback

Use `DMARCResult.AggregateRecord` with the peer IP, applied disposition,
envelope domain and original authentication results. Sum identical records
within one policy domain and reporting period. The evaluated SPF and DKIM
fields reflect alignment. The underlying results remain separate. Preserve
the originally published order of destinations. Recheck authorization on
each attempt.

## SMTP TLS reports

`TLSReportDestinations` discovers RFC 8460 mailto and HTTPS destinations.
Apply local network restrictions and rate limits to every request. Use
`TLSReport.WriteJSON` and `Filename` for delivery. Sign the full message
including both TLS-Report headers. For incoming mail, require a passing
`VerifyTLSReport` result for the submitter. Keep these results separate from
ordinary mail. `ReadTLSReport` checks JSON and gzip input, duplicate keys,
one policy domain, 4 MiB input and 8 MiB expanded limits. Compare the
headers with `Domain` and `Submitter`, then deduplicate. Report statistics
are claims by the reporter. Never fetch URLs from failure details.

### Author domain existence

Pass a DNS response code lookup to AssessDMARC for policies with np. It is
called only for a failure when an absent author would change the requested
handling. A missing TXT, A or MX record alone does not establish NXDOMAIN.
A CNAME owner exists even if its target does not. A temporary error here
requests no disposition and returns TempError.

## International mail

Follow [RFC 8616](https://www.rfc-editor.org/rfc/rfc8616). DNS lookup and
alignment use validated ASCII A-labels, as do results. DKIM signs the
specified Unicode or ASCII spelling and verifies the exact bytes supplied
on the wire. Always verify the original, unmodified message. SPF records
remain ASCII. Terms expanding the local part of an international address
via %{s} or %{l} are skipped. The SMTP transport controls SMTPUTF8 and
the separate validation of envelope addresses.
