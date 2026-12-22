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
func compact(dst, src []byte, leading bool) []byte {
	space := false
	for _, c := range src {
		switch c {
		case '\r', '\n':
			continue
		case ' ', '\t':
			space = true
		default:
			if space && (leading || len(dst) > 0) {
				dst = append(dst, ' ')
			}
			dst = append(dst, c)
			space = false
		}
	}
	return dst
}

func bodyDigest(body []byte, relaxed bool) string {
	hash := sha256.New()
	crlf := []byte("\r\n")
	var scratch []byte
	empty := 0
	nonempty := false
	for len(body) > 0 {
		line, rest, _ := bytes.Cut(body, crlf)
		body = rest
		if relaxed {
			scratch = compact(scratch[:0], line, true)
			line = scratch
		}
		if len(line) == 0 {
			empty++
			continue
		}
		nonempty = true
		for ; empty > 0; empty-- {
			hash.Write(crlf)
		}
		hash.Write(line)
		hash.Write(crlf)
	}
	if !nonempty && !relaxed {
		hash.Write(crlf)
	}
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
