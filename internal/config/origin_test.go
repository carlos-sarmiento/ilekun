package config

import (
	"net/netip"
	"strings"
	"testing"
)

func withOrigin(origin, proxies string) string {
	return "server:\n  public_origin: '" + origin + "'\n  data_dir: /data\nbrowser:\n  host: ilekun.example\n  issuer: https://id.example\n  trusted_proxy_ips: " + proxies + "\n"
}

func TestPublicOriginInBrowserSpellingIsAccepted(t *testing.T) {
	for _, origin := range []string{
		"https://ilekun.example",
		"https://ilekun.example/",
		"https://ilekun.example:8443",
		"https://xn--nbartva-bya.example",
		"http://127.0.0.1:8690",
		"http://localhost:8690",
		"http://[::1]:8690",
		"https://ilekun.example.",
		"https://[2001:db8::1]",
	} {
		host := strings.TrimSuffix(strings.SplitN(origin, "://", 2)[1], "/")
		doc := strings.Replace(withOrigin(origin, "[10.0.0.1]"), "host: ilekun.example", "host: '"+host+"'", 1)
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s refused: %v", origin, err)
		}
	}
}

func TestPublicOriginInAnotherSpellingNamesTheValueToUse(t *testing.T) {
	for origin, use := range map[string]string{
		"https://ILEKUN.example":       "https://ilekun.example",
		"https://ilekun.example:443":   "https://ilekun.example",
		"https://ilekun.example:08443": "https://ilekun.example:8443",
		"http://127.0.0.1:80":          "http://127.0.0.1",
		"http://127.1:8690":            "http://127.0.0.1:8690",
		"http://0x7f000001:8690":       "http://127.0.0.1:8690",
		"http://0177.0.0.1:8690":       "http://127.0.0.1:8690",
		"http://127.0.0.1.:8690":       "http://127.0.0.1:8690",
		"http://[0:0::1]:8690":         "http://[::1]:8690",
		"https://ilekun.example//":     "",
	} {
		_, err := Parse([]byte(withOrigin(origin, "[10.0.0.1]")))
		if err == nil {
			t.Errorf("%s accepted", origin)
			continue
		}
		if use != "" && !strings.Contains(err.Error(), "use \""+use+"\"") {
			t.Errorf("%s: error does not name %s: %v", origin, use, err)
		}
	}
}

func TestPublicOriginNoBrowserCanSendIsRefusedWithoutSuggestion(t *testing.T) {
	for _, origin := range []string{
		"https://1_2.1",
		"https://0x_7f.1",
		"https://09.1",
		"https://ex.09",
		"https://ex.09.",
		"https://1.2.3.4.5",
		"https://256.1.1.1",
		"https://[fe80::1%25eth0]",
		"https://ilekun.example:0",
		"https://ilekun.example:65536",
		"https://xn--9ca.1",
		"https://%69lekun.example", // Go's URL parser refuses it outright
	} {
		_, err := Parse([]byte(withOrigin(origin, "[10.0.0.1]")))
		if err == nil {
			t.Errorf("%s accepted", origin)
			continue
		}
		if strings.Contains(err.Error(), "use \"") {
			t.Errorf("%s: a suggestion was made: %v", origin, err)
		}
	}
}

func TestUnicodePublicOriginAsksForPunycodeAndClaimsNothing(t *testing.T) {
	// Ilekun has no IDNA converter: it cannot name the A-label, and a
	// browser may well send one (https://💡.example is
	// https://xn--ds8h.example), so it suggests nothing and claims nothing.
	for _, origin := range []string{"https://nébartva.example", "https://\U0001F4A1.example", "https://\u00e9.1"} {
		_, err := Parse([]byte(withOrigin(origin, "[10.0.0.1]")))
		if err == nil {
			t.Fatalf("%s accepted", origin)
		}
		msg := err.Error()
		if !strings.Contains(msg, "Punycode") || !strings.Contains(msg, "cannot compute it") || strings.Contains(msg, "use \"") ||
			strings.Contains(msg, "no browser can send") {
			t.Errorf("%s: %v", origin, msg)
		}
	}
}

func TestBrowserOriginMatchesWHATWGSerialization(t *testing.T) {
	for in, want := range map[string]string{
		"https://EXAMPLE.test.":        "https://example.test.",
		"https://192.168.257":          "https://192.168.1.1",
		"https://192.168.0.257":        "",
		"https://0xC0.0250.1":          "https://192.168.0.1",
		"https://[::FFFF:192.0.2.1]":   "https://[::ffff:c000:201]",
		"https://[2001:db8:0:0:1::1]":  "https://[2001:db8::1:0:0:1]",
		"https://[0:0:0:0:0:0:0:0]:99": "https://[::]:99",
		"https://ex.0x1.":              "",
	} {
		got, problem := browserOrigin(in)
		if got != want || (want == "") != (problem != "") {
			t.Errorf("%s: got %q %q, want %q", in, got, problem, want)
		}
	}
}

func TestTrustedProxyEntries(t *testing.T) {
	// A zoned entry is refused before parsing: unmapping would drop the
	// zone and silently trust a different address.
	for _, proxies := range []string{"['::ffff:192.0.2.1%eth0']", "['fe80::1%eth0']"} {
		if _, err := Parse([]byte(withOrigin("https://ilekun.example", proxies))); err == nil || !strings.Contains(err.Error(), "zone") {
			t.Errorf("%s: %v", proxies, err)
		}
	}
	cfg, err := Parse([]byte(withOrigin("https://ilekun.example", "['::ffff:192.0.2.2', '::1']")))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.TrustedProxies()
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.2") || got[1] != netip.MustParseAddr("::1") {
		t.Fatalf("proxies: %v", got)
	}
}
func TestBrowserHostIsComparedInBrowserSpelling(t *testing.T) {
	doc := func(origin, host string) string {
		return "server:\n  public_origin: '" + origin + "'\n  data_dir: /data\nbrowser:\n  host: '" + host + "'\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"
	}
	// browser.host may be written in any spelling of the same authority; it
	// is compared after serialization, so the IPv6 and trailing-dot origins
	// accepted above can actually start.
	for _, c := range [][2]string{
		{"http://[::1]:8690", "[::1]:8690"},
		{"http://[::1]:8690", "[0:0::1]:8690"},
		{"https://ilekun.example.", "ilekun.example."},
		{"https://ilekun.example", "ilekun.example:443"},
		{"https://ilekun.example", "ILEKUN.example"},
	} {
		if _, err := Parse([]byte(doc(c[0], c[1]))); err != nil {
			t.Errorf("%s with host %s refused: %v", c[0], c[1], err)
		}
	}
	for _, c := range [][3]string{
		{"https://ilekun.example.", "ilekun.example", "ilekun.example."},
		{"https://ilekun.example", "ilekun.example.", "ilekun.example"},
		{"http://[::1]:8690", "[::1]", "[::1]:8690"},
		{"https://ilekun.example", "other.example", "ilekun.example"},
	} {
		_, err := Parse([]byte(doc(c[0], c[1])))
		if err == nil || !strings.Contains(err.Error(), "browser.host must be server.public_origin's host \""+c[2]+"\"") {
			t.Errorf("%s with host %s: %v", c[0], c[1], err)
		}
	}
	for _, host := range []string{"https://ilekun.example", "ilekun.example/x", "u@ilekun.example", "ilekun.example:0", "ex.09"} {
		if _, err := Parse([]byte(doc("https://ilekun.example", host))); err == nil {
			t.Errorf("host %s accepted", host)
		}
	}
}
func TestNumericFinalLabelTooLargeIsStillIPv4(t *testing.T) {
	// "Ends in a number" is syntax, not range: a part no integer holds
	// still makes the host IPv4, which then fails, as in a browser.
	// browser.host matches, so only the origin check can refuse.
	for _, host := range []string{"site.0xfffffffffffffffffffff", "site.0xfffffffffffffffffffff.", "site.99999999999999999999999"} {
		doc := strings.Replace(withOrigin("https://"+host, "[10.0.0.1]"), "host: ilekun.example", "host: '"+host+"'", 1)
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "server.public_origin: no browser can send an Origin for it (not a valid IPv4 address)") {
			t.Errorf("%s: %v", host, err)
		}
	}
}
func TestForbiddenDomainCodePointsAreRefusedThroughParse(t *testing.T) {
	// Go's URL parser accepts these in a host; the WHATWG parser does not.
	// browser.host matches public_origin's authority, so only the origin
	// check can refuse.
	doc := func(host string) string {
		return "server:\n  public_origin: \"https://" + host + "\"\n  data_dir: /data\nbrowser:\n  host: \"" + host + "\"\n  issuer: https://id.example\n  trusted_proxy_ips: [10.0.0.1]\n"
	}
	// The rest of the set (^, |, controls, DEL) Go's parser already refuses;
	// TestForbiddenDomainCodePointSet pins the whole table.
	for _, c := range []string{"<", ">"} {
		host := "ile" + c + "kun.example"
		_, err := Parse([]byte(doc(host)))
		if err == nil || !strings.Contains(err.Error(), "server.public_origin: no browser can send an Origin for it (the host contains a character a browser refuses in a domain)") {
			t.Errorf("host %q: %v", host, err)
		}
	}
	// The IPv6 and trailing-dot successes still start.
	for _, host := range []string{"[::1]:8690", "ilekun.example."} {
		if _, err := Parse([]byte(doc(host))); err != nil {
			t.Errorf("host %q refused: %v", host, err)
		}
	}
}

func TestForbiddenDomainCodePointSet(t *testing.T) {
	for c := 0; c < 0x80; c++ {
		want := c <= 0x20 || c == 0x7f || strings.ContainsRune("#%/:<>?@[\\]^|", rune(c))
		if got := forbiddenDomainCodePoint("a" + string(rune(c)) + "b"); got != want {
			t.Errorf("U+%04X: forbidden=%v, want %v", c, got, want)
		}
	}
}
