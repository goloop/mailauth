[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fmailauth) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/mailauth/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/mailauth) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# mailauth

`mailauth` authenticates mail with SPF, DKIM, DMARC and ARC. It works with complete message bytes, a source IP and an injected DNS resolver.

## Features

- **International identifiers** for SPF, DKIM and DMARC (RFC 8616).
- **SPF** with nested DNS budgets, includes, redirection and macros.
- **DKIM** signing and verification for RSA and Ed25519 with SHA-256.
- **ARC** chain validation and sealing with typed local evidence.
- **DMARC** policy discovery, DNS Tree Walk, strict and relaxed alignment.
- **SMTP TLS reports** with scoped DKIM, JSON, gzip and URI discovery.
- **Aggregate reports** with XML, gzip, mailto authorization and input bounds.

## Installation

```sh
go get github.com/goloop/mailauth
```

```go
import "github.com/goloop/mailauth"
```

Requires Go 1.26 or newer. International domain validation uses Go's extended networking library.

## Quick start

```go
package main

import (
    "context"
    "fmt"
    "net"
    "net/netip"
    "time"

    "github.com/goloop/mailauth"
)

func main() {
    ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
    defer cancel()
    ip := netip.MustParseAddr("192.0.2.4")
    spf := mailauth.SPF(ctx, net.DefaultResolver, ip, "a@example.org", "mx.example.org")
    fmt.Println(spf.Status, spf.Terms)
}
```

## Documentation

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/mailauth](https://pkg.go.dev/github.com/goloop/mailauth)
- [CHANGELOG.md](CHANGELOG.md)

## Contributing

Before submitting a change, run `go test -race ./...`, `go vet ./...` and `gofmt -l .`.

## License

MIT - [LICENSE](LICENSE).

## Release v1.0.1

Stricter DKIM body canonicalization, SPF record parsing closer to RFC 7208 and ARC tags in any order.
