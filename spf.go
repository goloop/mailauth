package mailauth

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// SPFResult includes counts across nested includes and redirections. Unsafe
// is true when a visited policy explicitly permits arbitrary sources.
type SPFResult struct {
	Result
	Terms, Void int
	Unsafe      bool
	Record      string
}

type spfCheck struct {
	ctx                           context.Context
	dns                           Resolver
	ip                            netip.Addr
	network, hello, local, origin string
	result                        SPFResult
	ptr                           []string
	ptrDone                       bool
}

// SPF checks the source address against the envelope sender's policy. Pass
// the empty string for a null reverse path, in which case HELO is used.
func SPF(ctx context.Context, dns Resolver, ip netip.Addr, from, hello string) SPFResult {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	// The domain follows the last "@": a quoted local part may hold one.
	at := strings.LastIndexByte(from, '@')
	local, d, ok := from[:max(at, 0)], from[at+1:], at >= 0
	if from == "" {
		local, d, ok = "postmaster", hello, true
	}
	if ok && local == "" {
		local = "postmaster" // RFC 7208 section 4.3
	}
	d = domain(d)
	if !ok || d == "" || local == "" || len(local) > 64 || !ip.IsValid() || dns == nil {
		return SPFResult{Result: Result{Status: None, Reason: "missing identifier"}}
	}
	c := &spfCheck{ctx: ctx, dns: dns, ip: ip.Unmap(), network: "ip4", hello: hello, local: local, origin: d}
	if c.ip.Is6() {
		c.network = "ip6"
	}
	c.result.Domain = d
	c.result.Status = c.eval(d, 0)
	if ctx.Err() != nil {
		c.result.Status = TempError
	}
	return c.result
}

type mechanism struct {
	name, target string
	qualifier    Status
	prefix       netip.Prefix
	ipv4, ipv6   int
}

func cidr(s string, limit int) (int, bool) {
	v, err := strconv.ParseUint(s, 10, 8)
	return int(v), err == nil && int(v) <= limit
}

// Split outside macro braces, where "/" and "=" can be delimiters.
func splitTerm(s string, sep byte) (string, string, bool) {
	braced := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			braced = true
		case '}':
			braced = false
		case sep:
			if !braced {
				return s[:i], s[i+1:], true
			}
		}
	}
	return s, "", false
}

func parseSPF(record string) ([]mechanism, string, bool) {
	if len(record) > 65535 {
		return nil, "", false
	}
	for _, c := range record {
		if c < 32 || c > 126 {
			return nil, "", false
		}
	}
	var terms []mechanism
	var redirect string
	exp, all := false, false
	for _, term := range strings.Fields(record)[1:] {
		// A modifier is a valid name before "=". Anything else is a
		// mechanism, whose domain-spec may itself contain "=".
		if k, v, ok := splitTerm(term, '='); ok && k != "" && validModifier(k) {
			if !validMacro(v) {
				return nil, "", false
			}
			switch strings.ToLower(k) {
			case "redirect":
				if redirect != "" || v == "" {
					return nil, "", false
				}
				redirect = v
			case "exp":
				if exp || v == "" {
					return nil, "", false
				}
				exp = true
			}
			continue // an unknown modifier is ignored, even when empty
		}
		// Terms after "all" never match, yet a syntax error anywhere in
		// the record is still an error (RFC 7208 section 4.6).
		m := mechanism{qualifier: Pass, ipv4: 32, ipv6: 128}
		switch term[0] {
		case '+':
			term = term[1:]
		case '-':
			m.qualifier = Fail
			term = term[1:]
		case '~':
			m.qualifier = SoftFail
			term = term[1:]
		case '?':
			m.qualifier = Neutral
			term = term[1:]
		}
		name, arg, has := strings.Cut(term, ":")
		key, bits, mask := splitTerm(name, '/')
		m.name = strings.ToLower(key)
		if (has && arg == "") || mask && has {
			return nil, "", false
		}
		switch m.name {
		case "all":
			if has || mask {
				return nil, "", false
			}
			all = true
		case "ip4", "ip6":
			if !has || mask {
				return nil, "", false
			}
			if !strings.Contains(arg, "/") {
				if m.name == "ip4" {
					arg += "/32"
				} else {
					arg += "/128"
				}
			}
			prefix, err := netip.ParsePrefix(arg)
			if err != nil || prefix.Addr().Is4() != (m.name == "ip4") {
				return nil, "", false
			}
			m.prefix = prefix.Masked()
		case "a", "mx":
			if has {
				arg, bits, mask = splitTerm(arg, '/')
			}
			if mask {
				v4, v6, has6 := strings.Cut(bits, "//")
				if strings.HasPrefix(bits, "/") {
					v4, v6, has6 = "", bits[1:], true
				}
				if v4 == "" && !has6 {
					return nil, "", false
				}
				var valid bool
				if v4 != "" {
					m.ipv4, valid = cidr(v4, 32)
					if !valid {
						return nil, "", false
					}
				}
				if has6 {
					m.ipv6, valid = cidr(v6, 128)
					if !valid {
						return nil, "", false
					}
				}
			}
			if has && (arg == "" || !validMacro(arg)) {
				return nil, "", false
			}
			m.target = arg
		case "include", "ptr", "exists":
			if mask || !has && m.name != "ptr" || !validMacro(arg) {
				return nil, "", false
			}
			m.target = arg
		default:
			return nil, "", false
		}
		terms = append(terms, m)
	}
	if all {
		redirect = ""
	}
	return terms, redirect, true
}

func validModifier(key string) bool {
	for i, r := range key {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && (r >= '0' && r <= '9' || strings.ContainsRune("-_.", r)) {
			continue
		}
		return false
	}
	return true
}

func (c *spfCheck) lookup(n int, err error) Status {
	if err != nil && !noData(err) {
		return TempError
	}
	if n == 0 || noData(err) {
		c.result.Void++
		if c.result.Void > 2 {
			return PermError
		}
	}
	return ""
}
func (c *spfCheck) spend() bool {
	c.result.Terms++
	if c.result.Terms > 10 {
		c.result.Reason = "DNS term limit"
		return false
	}
	return true
}
func (c *spfCheck) eval(name string, depth int) Status {
	if name == "" || depth > 10 {
		return PermError
	}
	values, err := c.dns.LookupTXT(c.ctx, name+".")
	if status := c.lookup(len(values), err); status != "" {
		return status
	}
	record := ""
	for _, v := range values {
		version, _, _ := strings.Cut(v, " ")
		if !strings.EqualFold(version, "v=spf1") {
			continue
		}
		if record != "" {
			return PermError
		}
		record = v
	}
	if record == "" {
		return None
	}
	if depth == 0 {
		c.result.Record = record
	}
	mechanisms, redirect, ok := parseSPF(record)
	if !ok {
		return PermError
	}
	// Nothing after the first all takes part in the decision, so nothing
	// after it can make the policy unsafe either.
	for _, m := range mechanisms {
		if m.qualifier == Pass && (m.name == "all" || m.prefix.IsValid() && m.prefix.Bits() == 0) {
			c.result.Unsafe = true
		}
		if m.name == "all" {
			break
		}
	}
	for _, m := range mechanisms {
		match, status := c.match(m, name, depth)
		if status != "" {
			return status
		}
		if match {
			return m.qualifier
		}
	}
	if redirect != "" && !c.inapplicable(redirect) {
		if !c.spend() {
			return PermError
		}
		v := c.eval(c.expand(redirect, name), depth+1)
		if v == None {
			return PermError
		}
		return v
	}
	return Neutral
}
func (c *spfCheck) match(m mechanism, current string, depth int) (bool, Status) {
	switch m.name {
	case "all":
		return true, ""
	case "ip4", "ip6":
		return m.prefix.Contains(c.ip), ""
	}
	if !c.spend() {
		return false, PermError
	}
	if c.inapplicable(m.target) {
		return false, ""
	}
	name := current
	if m.target != "" {
		name = c.expand(m.target, current)
		if name == "" {
			return false, PermError
		}
	}
	bits := m.ipv4
	if c.ip.Is6() {
		bits = m.ipv6
	}
	switch m.name {
	case "include":
		switch v := c.eval(name, depth+1); v {
		case Pass:
			return true, ""
		case TempError:
			return false, TempError
		case PermError, None:
			return false, PermError
		default:
			return false, ""
		}
	case "exists":
		ips, e := c.dns.LookupNetIP(c.ctx, "ip4", name+".")
		return len(ips) > 0, c.lookup(len(ips), e)
	case "a":
		return c.addressMatch(name, bits, false)
	case "mx":
		mx, e := c.dns.LookupMX(c.ctx, name+".")
		if status := c.lookup(len(mx), e); status != "" {
			return false, status
		}
		if len(mx) > 10 {
			return false, PermError
		}
		for _, host := range mx {
			if host == nil || host.Host == "." {
				continue
			}
			d := domain(host.Host)
			if d == "" {
				return false, PermError
			}
			if yes, status := c.addressMatch(d, bits, true); yes || status != "" {
				return yes, status
			}
		}
	case "ptr":
		for _, ptr := range c.validatedPTR() {
			if childOf(ptr, name) {
				return true, ""
			}
		}
	}
	return false, ""
}

func (c *spfCheck) addressMatch(name string, bits int, mx bool) (bool, Status) {
	addrs, e := c.dns.LookupNetIP(c.ctx, c.network, name+".")
	if status := c.lookup(len(addrs), e); status != "" {
		return false, status
	}
	if mx && len(addrs) > 10 {
		return false, PermError
	}
	for _, addr := range addrs {
		if netip.PrefixFrom(addr.Unmap(), bits).Contains(c.ip) {
			return true, ""
		}
	}
	return false, ""
}

func (c *spfCheck) validatedPTR() []string {
	if c.ptrDone {
		return c.ptr
	}
	c.ptrDone = true
	names, err := c.dns.LookupAddr(c.ctx, c.ip.String())
	if err != nil {
		return nil
	}
	for _, host := range names[:min(10, len(names))] {
		name := domain(host)
		if name == "" {
			continue
		}
		ips, e := c.dns.LookupNetIP(c.ctx, c.network, name+".")
		if e != nil {
			continue
		}
		for _, ip := range ips[:min(len(ips), 10)] {
			if ip.Unmap() == c.ip {
				c.ptr = append(c.ptr, name)
				break
			}
		}
	}
	return c.ptr
}

var _ Resolver = (*net.Resolver)(nil)
