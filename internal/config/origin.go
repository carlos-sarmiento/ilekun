package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Origin spelling (behind the reverse proxy the request Host is not a trust
// check). The MCP Origin guard compares the request header byte for
// byte with server.public_origin, so startup accepts public_origin only in the
// exact serialization a browser emits (WHATWG URL): lowercase host, IPv4 in
// dotted decimal, IPv6 compressed in brackets, a DNS trailing dot kept, the
// port in plain decimal and dropped when it is the scheme default. Any other
// spelling is refused with the value to write. Request headers are never
// normalised. Nebartva's internal/config.BrowserOrigin applies the same rule.

var defaultPorts = map[string]int{"http": 80, "https": 443}

// originSpellingError returns "" when raw is already the browser
// serialization, and otherwise the reason, naming the value to use when one
// exists.
//
// The message never quotes raw: a rejected value may be a URL pasted with
// credentials or a token, and startup errors reach container logs. A
// suggested value is safe to show, because browserOrigin refuses userinfo,
// queries and fragments, so it holds only scheme, host and port.
func originSpellingError(raw string) string {
	expected, problem := browserOrigin(raw)
	switch {
	case problem == errNeedsPunycode:
		return problem
	case problem != "":
		return "no browser can send an Origin for it (" + problem + ")"
	case raw != expected:
		return fmt.Sprintf("the Origin check is exact; write it as a browser sends it: use %q", expected)
	}
	return ""
}

// errNeedsPunycode is returned for a non-ASCII host. A browser does send an
// Origin for it (the A-label: https://💡.example is https://xn--ds8h.example),
// Ilekun just cannot compute that label, so the message claims nothing more.
const errNeedsPunycode = "write the non-ASCII host in Punycode (its A-label, as a browser sends it); Ilekun cannot compute it for this name"

// browserOrigin returns the serialization a browser emits in Origin for raw,
// or a problem when no browser can send an Origin for it.
func browserOrigin(raw string) (string, string) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Host == "" {
		return "", "not an origin"
	}
	scheme := strings.ToLower(u.Scheme)
	defaultPort, ok := defaultPorts[scheme]
	if !ok {
		return "", "not an http(s) origin"
	}
	rawHost := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		if strings.Contains(rawHost, "%") {
			// A zone ID is never part of an origin, and dropping it would
			// name a different, unscoped host, so nothing is suggested.
			return "", "an IPv6 zone ID is not part of an origin"
		}
	} else {
		decoded, err := url.PathUnescape(rawHost)
		if err != nil {
			return "", "the host is not valid percent-encoding"
		}
		rawHost = decoded
	}
	host, problem := browserHost(rawHost)
	if problem != "" {
		return "", problem
	}
	// An empty port ("https://host:") is the default port.
	if port := u.Port(); port != "" {
		if strings.Trim(port, "0123456789") != "" {
			return "", "the port is not a decimal number"
		}
		digits := strings.TrimLeft(port, "0")
		if digits == "" || len(digits) > 5 {
			return "", "the port is out of range"
		}
		number, _ := strconv.Atoi(digits)
		if number < 1 || number > 65535 {
			return "", "the port is out of range"
		}
		if number != defaultPort {
			host += ":" + strconv.Itoa(number)
		}
	}
	return scheme + "://" + host, ""
}

func browserHost(host string) (string, string) {
	if strings.Contains(host, ":") {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() {
			return "", "not a valid IPv6 address"
		}
		if address.Zone() != "" {
			return "", "an IPv6 zone ID is not part of an origin"
		}
		return "[" + whatwgIPv6(address.As16()) + "]", ""
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			// The Origin header is ASCII; a browser sends the A-label, which
			// Ilekun has no IDNA converter to compute, so nothing is
			// suggested and nothing is claimed about browsers.
			return "", errNeedsPunycode
		}
	}
	if forbiddenDomainCodePoint(host) {
		return "", "the host contains a character a browser refuses in a domain"
	}
	host = strings.ToLower(host)
	if endsInNumber(host) {
		address, ok := whatwgIPv4(host)
		if !ok {
			return "", "not a valid IPv4 address"
		}
		return address, ""
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" {
			return "", "the host has an empty label"
		}
	}
	return host, ""
}

// forbiddenDomainCodePoint reports a WHATWG forbidden domain code point: a
// forbidden host code point (NUL, tab, LF, CR, space, # / : < > ? @ [ \ ] ^ |),
// any other C0 control, %, or DEL. A browser's URL parser refuses a domain
// holding one, so no Origin can carry it. (":" only reaches here outside an
// IPv6 literal.)
func forbiddenDomainCodePoint(host string) bool {
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte("#%/:<>?@[\\]^|", c) >= 0 {
			return true
		}
	}
	return false
}

// endsInNumber is the WHATWG "ends in a number" check: a host whose last label
// (ignoring one trailing empty label) is numeric is parsed as IPv4.
func endsInNumber(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last == "" {
		return false
	}
	// Syntax only, never range: a part too large for any integer type
	// (0xfffffffffffffffffffff) still ends in a number, and whatwgIPv4 then
	// refuses it, as a browser does.
	if strings.Trim(last, "0123456789") == "" {
		return true
	}
	return len(last) >= 2 && (last[:2] == "0x" || last[:2] == "0X") && strings.Trim(last[2:], "0123456789abcdefABCDEF") == ""
}

// ipv4Number parses one IPv4 part in decimal, octal (leading 0) or hex (0x),
// accepting only ASCII digits of that radix.
func ipv4Number(part string) (uint64, bool) {
	digits, base := "0123456789", 10
	switch {
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
		part, digits, base = part[2:], "0123456789abcdefABCDEF", 16
		if part == "" {
			return 0, true
		}
	case len(part) >= 2 && part[0] == '0':
		part, digits, base = part[1:], "01234567", 8
	}
	if part == "" || strings.Trim(part, digits) != "" {
		return 0, false
	}
	value, err := strconv.ParseUint(part, base, 64)
	return value, err == nil
}

// whatwgIPv4 parses an IPv4 host the way a browser does and returns it in
// dotted decimal.
func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return "", false
	}
	numbers := make([]uint64, len(parts))
	for i, part := range parts {
		number, ok := ipv4Number(part)
		if !ok {
			return "", false
		}
		numbers[i] = number
	}
	for _, number := range numbers[:len(numbers)-1] {
		if number > 255 {
			return "", false
		}
	}
	last := numbers[len(numbers)-1]
	if last >= uint64(1)<<(8*(5-len(numbers))) {
		return "", false
	}
	value := last
	for i, number := range numbers[:len(numbers)-1] {
		value += number << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d", value>>24, value>>16&0xff, value>>8&0xff, value&0xff), true
}

// whatwgIPv6 serializes an IPv6 address the way a browser does: lowercase hex
// pieces without leading zeros, the first longest run of two or more zero
// pieces compressed to "::", and never an embedded dotted IPv4 part.
func whatwgIPv6(address [16]byte) string {
	var pieces [8]uint16
	for i := range pieces {
		pieces[i] = uint16(address[2*i])<<8 | uint16(address[2*i+1])
	}
	start, length := -1, 1
	for i := 0; i < 8; {
		if pieces[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && pieces[j] == 0 {
			j++
		}
		if j-i > length {
			start, length = i, j-i
		}
		i = j
	}
	var out strings.Builder
	for i := 0; i < 8; i++ {
		if i == start {
			out.WriteString("::")
			i += length - 1
			continue
		}
		if out.Len() > 0 && !strings.HasSuffix(out.String(), ":") {
			out.WriteByte(':')
		}
		out.WriteString(strconv.FormatUint(uint64(pieces[i]), 16))
	}
	return out.String()
}

// canonicalHost returns the browser serialization of an authority
// (host[:port]) as it appears in an Origin for scheme, or false when no
// browser can send it.
func canonicalHost(scheme, authority string) (string, bool) {
	origin, problem := browserOrigin(scheme + "://" + authority)
	if problem != "" {
		return "", false
	}
	return strings.TrimPrefix(origin, scheme+"://"), true
}

// TrustedProxies returns browser.trusted_proxy_ips as addresses, IPv4-mapped
// entries unmapped so they match the IPv4 socket peer they stand for. Validate
// refuses unparsable and zoned entries first, so every entry parses here.
func (c *Config) TrustedProxies() []netip.Addr {
	out := make([]netip.Addr, 0, len(c.Browser.TrustedProxyIPs))
	for _, raw := range c.Browser.TrustedProxyIPs {
		if addr, err := netip.ParseAddr(raw); err == nil {
			out = append(out, addr.Unmap())
		}
	}
	return out
}
