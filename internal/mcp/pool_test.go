package mcp

import (
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// TestConnKeyFor checks which upstream connection a request uses: shared servers have one, per_principal and Nebartva-kind servers
// one per principal, and per_profile servers one per (principal, profile).
// The main /mcp session, whose profile is empty, keys exactly as it did
// before per_profile existed.
func TestConnKeyFor(t *testing.T) {
	const alias, principal = "skills", "auden"
	neb := core.Server{Alias: alias, Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://skills.example.test/mcp", NebartvaService: "skills"}
	open := core.Server{Alias: alias, Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://open.example.test/mcp"}
	granted := core.Server{Alias: alias, Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://granted.example.test/mcp"}
	cases := []struct {
		name      string
		server    core.Server
		principal string
		profile   string
		want      connKey
	}{
		{"shared open", open, principal, "", connKey{alias, "", ""}},
		{"shared open from a profile", open, principal, "pr-checks", connKey{alias, "", ""}},
		{"shared token without a principal", open, "", "", connKey{alias, "", ""}},
		{"shared nebartva keys on the principal", neb, principal, "", connKey{alias, principal, ""}},
		{"shared nebartva from a profile", neb, principal, "pr-checks", connKey{alias, principal, ""}},
		{"per_principal open", func() core.Server { s := open; s.Isolation = "per_principal"; return s }(), principal, "", connKey{alias, principal, ""}},
		{"per_principal open from a profile", func() core.Server { s := open; s.Isolation = "per_principal"; return s }(), principal, "pr-checks", connKey{alias, principal, ""}},
		{"per_principal nebartva", func() core.Server { s := neb; s.Isolation = "per_principal"; return s }(), principal, "pr-checks", connKey{alias, principal, ""}},
		{"per_profile main path", func() core.Server { s := neb; s.Isolation = "per_profile"; return s }(), principal, "", connKey{alias, principal, ""}},
		{"per_profile profile path", func() core.Server { s := neb; s.Isolation = "per_profile"; return s }(), principal, "pr-checks", connKey{alias, principal, "pr-checks"}},
		{"per_profile another profile", func() core.Server { s := neb; s.Isolation = "per_profile"; return s }(), principal, "personal", connKey{alias, principal, "personal"}},
		{"per_profile another principal", func() core.Server { s := neb; s.Isolation = "per_profile"; return s }(), "agent-a", "pr-checks", connKey{alias, "agent-a", "pr-checks"}},
		// The store is what restricts per_profile to Nebartva http servers;
		// the key function only follows the isolation the definition carries.
		{"per_profile keys on the profile whatever the kind", func() core.Server { s := granted; s.Isolation = "per_profile"; return s }(), principal, "pr-checks", connKey{alias, principal, "pr-checks"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := connKeyFor(c.server, c.principal, c.profile); got != c.want {
				t.Errorf("connKeyFor(%s, %q, %q) = %+v, want %+v", c.server.Alias, c.principal, c.profile, got, c.want)
			}
		})
	}
	// Two profiles of one principal must not collide, and must not collide
	// with that principal's main connection either.
	per := neb
	per.Isolation = "per_profile"
	a, b, m := connKeyFor(per, principal, "one"), connKeyFor(per, principal, "two"), connKeyFor(per, principal, "")
	if a == b || a == m || b == m {
		t.Errorf("per_profile keys collided: %+v %+v %+v", a, b, m)
	}
}

// TestUpstreamURL checks the URL a connection dials:
// only a per_profile connection with a profile gets the "/p/<profile>"
// segment, appended whether or not the configured URL has a trailing slash.
func TestUpstreamURL(t *testing.T) {
	per := core.Server{Alias: "skills", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://skills.example.test/mcp", NebartvaService: "skills", Isolation: "per_profile"}
	open := core.Server{Alias: "skills", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://skills.example.test/mcp"}
	cases := []struct {
		name   string
		server core.Server
		key    connKey
		want   string
	}{
		{"plain server ignores a profile", open, connKey{"skills", "auden", "pr-checks"}, "https://skills.example.test/mcp"},
		{"per_profile main path", per, connKey{"skills", "auden", ""}, "https://skills.example.test/mcp"},
		{"per_profile profile path", per, connKey{"skills", "auden", "pr-checks"}, "https://skills.example.test/mcp/p/pr-checks"},
		{"per_profile trailing slash", func() core.Server { s := per; s.URL = "https://skills.example.test/mcp/"; return s }(), connKey{"skills", "auden", "pr-checks"}, "https://skills.example.test/mcp/p/pr-checks"},
		{"per_profile bare origin", func() core.Server { s := per; s.URL = "https://skills.example.test"; return s }(), connKey{"skills", "auden", "pr-checks"}, "https://skills.example.test/p/pr-checks"},
		{"per_profile keeps a query", func() core.Server { s := per; s.URL = "https://skills.example.test/mcp?x=1"; return s }(), connKey{"skills", "auden", "pr-checks"}, "https://skills.example.test/mcp/p/pr-checks?x=1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := upstreamURL(c.server, c.key); got != c.want {
				t.Errorf("upstreamURL(%+v) = %q, want %q", c.key, got, c.want)
			}
		})
	}
}
