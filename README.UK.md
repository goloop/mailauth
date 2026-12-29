[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fmailauth) [![License](https://img.shields.io/badge/license-MIT-brightgreen)](https://github.com/goloop/mailauth/blob/master/LICENSE) [![Go Reference](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/goloop/mailauth) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20%E2%99%A5&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# mailauth

`mailauth` перевіряє SPF, DKIM, DMARC та ARC за байтами листа, IP-адресою та відповідями DNS.

## Можливості

- Міжнародні ідентифікатори для SPF, DKIM і DMARC за RFC 8616.
- SPF з обмеженням запитів, include, redirect та макросами.
- Підписи RSA та Ed25519 з SHA-256.
- Перевірка ланцюга ARC та додавання печатки з локальними результатами.
- Пошук політики DMARC за деревом DNS і перевірка узгодження.
- Звіти SMTP TLS з перевіркою призначення DKIM, JSON, gzip і пошуком URI.
- Агреговані звіти XML та gzip з перевіркою дозволу одержувача.

## Встановлення

```sh
go get github.com/goloop/mailauth
```

```go
import "github.com/goloop/mailauth"
```

Потрібен Go 1.26 або новіший. Для перевірки міжнародних доменів використовується розширена мережева бібліотека Go.

## Швидкий старт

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

## Документація

- [DOC.md](DOC.md) / [DOC.UK.md](DOC.UK.md)
- [pkg.go.dev/github.com/goloop/mailauth](https://pkg.go.dev/github.com/goloop/mailauth)
- [CHANGELOG.md](CHANGELOG.md)

## Як долучитися

Перед змінами перевірте `go test -race ./...`, `go vet ./...` та `gofmt -l .`.

## Ліцензія

MIT - [LICENSE](LICENSE).

## Реліз v1.0.1

Суворіша канонікалізація тіла для DKIM, розбір записів SPF ближче до RFC 7208 та довільний порядок тегів ARC.
