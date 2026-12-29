package mailauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

var ErrDKIM = errors.New("mailauth: invalid DKIM input")

type header struct{ key, raw string }

func splitMail(raw []byte) ([]header, []byte, error) {
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i <= 0 || i > 256<<10 {
		return nil, nil, ErrDKIM
	}
	block := string(raw[:i])
	var h []header
	start := 0
	for start < len(block) {
		j := start
		for {
			k := strings.Index(block[j:], "\r\n")
			if k < 0 {
				j = len(block)
				break
			}
			j += k
			if block[j+2] != ' ' && block[j+2] != '\t' {
				break
			}
			j += 2
		}
		field := block[start:j]
		name, _, ok := strings.Cut(field, ":")
		if !ok || len(h) >= 1024 || len(name) == 0 || strings.ContainsAny(strings.ReplaceAll(field, "\r\n", ""), "\x00\r\n") {
			return nil, nil, ErrDKIM
		}
		for _, ch := range name {
			if ch < 33 || ch > 126 {
				return nil, nil, ErrDKIM
			}
		}
		h = append(h, header{strings.ToLower(name), field})
		start = j + 2
	}
	return h, raw[i+4:], nil
}

// compact collapses ASCII folding whitespace only. Unicode spaces are data.
// A header value is unfolded and loses its leading whitespace. In a body
// line a stray CR or LF is data: dropping it would let a relay insert line
// breaks into signed text without breaking the signature.
func compact(dst, src []byte, body bool) []byte {
	space := false
	start := len(dst)
	for _, c := range src {
		if c == ' ' || c == '\t' {
			space = true
			continue
		}
		if !body && (c == '\r' || c == '\n') {
			continue
		}
		if space && (body || len(dst) > start) {
			dst = append(dst, ' ')
		}
		dst = append(dst, c)
		space = false
	}
	return dst
}

var twoSpaces = []byte("  ")

func bodyDigest(body []byte, relaxed bool) string {
	hash := sha256.New()
	crlf := []byte("\r\n")
	if !relaxed {
		// Simple: drop empty lines at the end and close the last line.
		end := len(body)
		for end >= 2 && body[end-2] == '\r' && body[end-1] == '\n' {
			end -= 2
		}
		hash.Write(body[:end])
		hash.Write(crlf)
		return base64.StdEncoding.EncodeToString(hash.Sum(nil))
	}
	// Collect canonical lines and hash them in large blocks.
	buf := make([]byte, 0, 32<<10)
	empty := 0
	for len(body) > 0 {
		line := body
		if i := bytes.Index(body, crlf); i >= 0 {
			line, body = body[:i], body[i+2:]
		} else {
			body = nil
		}
		start := len(buf)
		if n := len(line); n > 0 && line[n-1] != ' ' && bytes.IndexByte(line, '\t') < 0 && !bytes.Contains(line, twoSpaces) {
			buf = append(buf, line...) // already canonical
		} else {
			buf = compact(buf, line, true)
		}
		if len(buf) == start {
			empty++
			continue
		}
		if empty > 0 {
			// Empty lines count only when text follows them.
			n := len(buf) - start
			buf = append(buf, bytes.Repeat(crlf, empty)...)
			copy(buf[start+2*empty:], buf[start:start+n])
			copy(buf[start:], bytes.Repeat(crlf, empty))
			empty = 0
		}
		buf = append(buf, crlf...)
		if len(buf) >= 24<<10 {
			hash.Write(buf)
			buf = buf[:0]
		}
	}
	hash.Write(buf)
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

func canonical(field string, relaxed bool) string {
	if !relaxed {
		return field
	}
	key, value, _ := strings.Cut(field, ":")
	return strings.ToLower(strings.Trim(key, " \t")) + ":" + string(compact(nil, []byte(value), false))
}
func signedDigest(fields []header, skip int, names []string, signature string, relaxed bool) ([]byte, error) {
	if len(names) > 512 {
		return nil, ErrDKIM
	}
	h := sha256.New()
	indices := map[string]int{}
	hasFrom := false
	for _, name := range names {
		key := strings.ToLower(strings.Trim(name, " \r\n\t"))
		if key == "" {
			return nil, ErrDKIM
		}
		i, ok := indices[key]
		if !ok {
			i = len(fields)
		}
		for i > 0 {
			i--
			if i == skip || fields[i].key != key {
				continue
			}
			if key == "from" {
				hasFrom = true
			}
			h.Write([]byte(canonical(fields[i].raw, relaxed)))
			h.Write([]byte("\r\n"))
			break
		}
		indices[key] = i
	}
	if !hasFrom {
		return nil, ErrDKIM
	}
	h.Write([]byte(canonical(signature, relaxed)))
	return h.Sum(nil), nil
}

func removeB(field string) string {
	index := strings.IndexByte(field, ':') + 1
	for index < len(field) {
		tag, _, more := strings.Cut(field[index:], ";")
		k, _, found := strings.Cut(tag, "=")
		if found && strings.Trim(k, " \r\n\t") == "b" {
			return field[:index+len(k)+1] + field[index+len(tag):]
		}
		if !more {
			break
		}
		index += len(tag) + 1
	}
	return field
}
func strip(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

func tags(s string) (map[string]string, bool) {
	m := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.Trim(k, " \t\r\n")
		if !ok || k == "" {
			return nil, false
		}
		if _, duplicate := m[k]; duplicate {
			return nil, false
		}
		m[k] = strings.Trim(v, " \t\r\n")
	}
	return m, true
}
