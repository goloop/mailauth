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
