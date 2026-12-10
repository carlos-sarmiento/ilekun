//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// temporaryAccess uses real binaries and authority grants for existing fixture
// identities. It deliberately adds no persistent application principal.
func (s *suite) temporaryAccess(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	u := e.ui(t)
	u.addServer(serverSpec{Alias: "temporary", Kind: "open", Transport: "http", URL: e.fx.modern.http.URL})
	u.addServer(serverSpec{Alias: "tempvault", Kind: "nebartva", Transport: "http", URL: e.fx.vault.http.URL, NebartvaService: vaultServiceID})
	defer u.post("/servers/temporary/delete", url.Values{}, false)
	defer u.post("/servers/tempvault/delete", url.Values{}, false)
	for _, tc := range []struct {
		name, principal string
		transport       http.RoundTripper
	}{
		{"token", mainPrincipal, bearerTransport{token: s.token, base: http.DefaultTransport}},
		{"agent", agentID, &agentTransport{e: e, base: http.DefaultTransport}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := e.ui(t)
			u.assign(tc.principal, "access", true)
			defer u.assign(tc.principal, "access", false)
			c := e.connect(t, "temporary-"+tc.name, v20251125, tc.transport)
			if contains(c.toolNames(), "temporary__echo") {
				t.Fatal("unactivated server exposed")
			}
			text := c.mustCall("access__list_available_servers", map[string]any{})
			var catalog struct {
				Servers []map[string]any `json:"servers"`
			}
			if json.Unmarshal([]byte(text), &catalog) != nil {
				t.Fatal(text)
			}
			found := false
			for _, server := range catalog.Servers {
				if len(server) != 2 || server["name"] == nil || server["description"] == nil {
					t.Fatalf("non-public catalog data: %s", text)
				}
				if server["name"] == "temporary" {
					found = true
				}
				if server["name"] == "legacy" {
					t.Fatal("assigned server listed")
				}
			}
			if !found {
				t.Fatal("unassigned server missing")
			}
			if text, isError := c.call("access__activate_server", map[string]any{"server": "temporary"}); !isError || !strings.Contains(text, "ilekun.mcp.access") {
				t.Fatalf("activation before grant: %v %s", isError, text)
			}
			s.requestGrant(t, c, nebartvaOperator{t: t, e: e}, "ilekun.mcp.access", map[string]any{"server": "temporary"})
			if contains(c.toolNames(), "temporary__echo") {
				t.Fatal("approval activated without explicit call")
			}
			c.mustCall("access__activate_server", map[string]any{"server": "temporary"})
			if !contains(c.toolNames(), "temporary__echo") {
				t.Fatal("activation did not update catalog")
			}
			if text := c.mustCall("temporary__echo", map[string]any{"message": "temporary"}); text != "modern:temporary" {
				t.Fatal(text)
			}
			// Another independently authenticated session sees the same activation.
			other := e.connect(t, "temporary-other-"+tc.name, v20251125, tc.transport)
			if !contains(other.toolNames(), "temporary__echo") {
				t.Fatal("activation was session-bound")
			}

			n := nebartvaOperator{t: t, e: e}
			snapshot := n.snapshot()
			grantID := ""
			for _, g := range snapshot.Snapshot.ActiveGrants {
				if g["agent_id"] == tc.principal && g["canonical_type"] == "ilekun.mcp.access" {
					grantID, _ = g["id"].(string)
				}
			}
			if grantID == "" {
				t.Fatal("temporary grant not found")
			}
			status, raw := n.request(http.MethodPost, "/operator/api/revocations", map[string]any{"grant_id": grantID, "reason": "temporary-access test"}, snapshot.CSRF)
			if status != http.StatusOK {
				t.Fatalf("revoke: %d %s", status, raw)
			}
			calls := e.fx.modern.callCount("echo")
			if text, isError := c.call("temporary__echo", map[string]any{"message": "denied"}); !isError || !strings.Contains(text, "Temporary MCP access denied") {
				t.Fatalf("revoked grant: %v %s", isError, text)
			}
			if e.fx.modern.callCount("echo") != calls {
				t.Fatal("revoked call reached upstream")
			}
			// The downstream still authenticates the caller and requires its own grant.
			s.requestGrant(t, c, nebartvaOperator{t: t, e: e}, "ilekun.mcp.access", map[string]any{"server": "tempvault"})
			c.mustCall("access__activate_server", map[string]any{"server": "tempvault"})
			if text := c.mustCall("tempvault__whoami", map[string]any{}); text != "vault:caller="+tc.principal {
				t.Fatal(text)
			}
			if text, isError := c.call("tempvault__read_secret", map[string]any{"name": "temporary-ungranted"}); !isError || !strings.Contains(text, "no_matching_grant") {
				t.Fatalf("downstream grant bypass: %v %s", isError, text)
			}
		})
	}
}
