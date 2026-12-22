package mailauth

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func validMacro(s string) bool {
	_, ok := macros(s, func(byte) string { return "value" })
	return ok
}

// RFC 8616 section 4 makes a term using an international local part
// inapplicable, even for transforms that would otherwise remove it.
func (c *spfCheck) inapplicable(target string) bool {
	if target == "" || !international(c.local) {
		return false
	}
	used := false
	_, _ = macros(target, func(ch byte) string {
		if ch == 's' || ch == 'l' {
			used = true
		}
		return "value"
	})
	return used
}

func (c *spfCheck) expand(s, current string) string {
	expanded, ok := macros(s, func(ch byte) string {
		switch ch {
		case 's':
			return c.local + "@" + c.origin
		case 'l':
			return c.local
		case 'o':
			return c.origin
		case 'd':
			return current
		case 'h':
			return c.hello
		case 'v':
			if c.ip.Is4() {
				return "in-addr"
			}
			return "ip6"
		case 'i':
			if c.ip.Is4() {
				return c.ip.String()
			}
			return strings.Join(strings.Split(fmt.Sprintf("%x", c.ip.As16()), ""), ".")
		case 'p':
			names := c.validatedPTR()
			if slices.Contains(names, current) {
				return current
			}
			for _, name := range names {
				if childOf(name, current) {
					return name
				}
			}
			if len(names) > 0 {
				return names[0]
			}
			return "unknown"
		}
		return ""
	})
	if !ok {
		return ""
	}
	name := strings.ToLower(strings.TrimSuffix(expanded, "."))
	for len(name) > 253 {
		_, tail, found := strings.Cut(name, ".")
		if !found {
			return ""
		}
		name = tail
	}
	// SPF targets often use underscore labels such as _spf.example.org.
	if domain(strings.ReplaceAll(name, "_", "a")) == "" {
		return ""
	}
	return name
}

func macros(s string, lookup func(byte) string) (string, bool) {
	var b strings.Builder
	for len(s) > 0 {
		if b.Len() > 4096 {
			return "", false
		}
		if s[0] != '%' {
			b.WriteByte(s[0])
			s = s[1:]
			continue
		}
		if len(s) < 2 {
			return "", false
		}
		c := s[1]
		s = s[2:]
		switch c {
		case '%':
			b.WriteByte('%')
		case '-':
			b.WriteString("%20")
		case '_':
			b.WriteByte(' ')
		case '{':
			v, rest, ok := strings.Cut(s, "}")
			if !ok || v == "" || !strings.ContainsRune("slodipvhSLODIPVH", rune(v[0])) {
				return "", false
			}
			s = rest
			upper := v[0] < 'a'
			value := lookup(v[0] | 32)
			v = v[1:]
			i := 0
			for i < len(v) && v[i] >= '0' && v[i] <= '9' {
				i++
			}
			n := 0
			if i > 0 {
				var err error
				n, err = strconv.Atoi(v[:i])
				if err != nil || n <= 0 {
					return "", false
				}
			}
			v = v[i:]
			reverse := strings.HasPrefix(v, "r") || strings.HasPrefix(v, "R")
			if reverse {
				v = v[1:]
			}
			if v == "" {
				v = "."
			}
			for _, r := range v {
				if !strings.ContainsRune(".-+,/_=", r) {
					return "", false
				}
			}
			parts := strings.Split(strings.Map(func(r rune) rune {
				if strings.ContainsRune(v, r) {
					return 0
				}
				return r
			}, value), "\x00")
			if reverse {
				slices.Reverse(parts)
			}
			if n > 0 && n < len(parts) {
				parts = parts[len(parts)-n:]
			}
			result := strings.Join(parts, ".")
			if upper {
				result = strings.ReplaceAll(url.QueryEscape(result), "+", "%20")
			}
			b.WriteString(result)
		default:
			return "", false
		}
	}
	return b.String(), true
}
