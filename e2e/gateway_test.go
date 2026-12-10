//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva"
	"github.com/carlos-sarmiento/ilekun/internal/secrets"
)

// gatewayID is Ilekun's discovery identity under the e2e agent ID prefix.
const gatewayID = "ilekun.gateway"

var healthLine = regexp.MustCompile(`(?s)<p class="health-line"><span class="pill [a-z]+ h-([a-z_]+)">[^<]*</span> <span>([^<]*)</span>`)

// serverHealth reads the health state and detail from a server's page.
func (u *ui) serverHealth(alias string) (state, detail, page string) {
	_, page = u.get("/servers/" + alias)
	m := healthLine.FindStringSubmatch(page)
	if m == nil {
		u.t.Fatalf("no health line on /servers/%s:\n%s", alias, uiHealth(page))
	}
	return m[1], html.UnescapeString(m[2]), page
}

// waitHealth polls a server's page until its health is want.
func (u *ui) waitHealth(alias, want string) (detail, page string) {
	u.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		state, detail, page := u.serverHealth(alias)
		if state == want {
			return detail, page
		}
		if time.Now().After(deadline) {
			u.t.Fatalf("%s is %s (%s), want %s:\n%s", alias, state, detail, want, uiHealth(page))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// checkOnlyDiscovered fails when a fixture received anything but discovery
// from ilekun.gateway.
func checkOnlyDiscovered(t *testing.T, name string, v *vaultFixture) []string {
	t.Helper()
	methods := v.methodsOf(gatewayID)
	for _, m := range methods {
		if !core.DiscoveryMethods[m] {
			t.Errorf("%s received %s from %s", name, m, gatewayID)
		}
	}
	return methods
}

// gatewayDiscovery: Ilekun lists every Nebartva-kind server as
// ilekun.gateway, verified by the real Nebartva. A server that lists to
// any verified caller is healthy with its tools; one whose listing needs a
// grant shows "needs grant" with its reason; and a call under the identity
// is refused in Ilekun before it reaches the server.
func (s *suite) gatewayDiscovery(t *testing.T) {
	e := s.e
	u := e.ui(t)
	u.addServer(serverSpec{Alias: "locker", Kind: "nebartva", Transport: "http", URL: e.fx.locker.http.URL, NebartvaService: lockerServiceID})
	s.aliases = append(s.aliases, "locker")

	detail, page := u.waitHealth("vault", "healthy")
	if !strings.Contains(detail, "Listed 2 tools as "+gatewayID) {
		t.Errorf("vault health detail %q", detail)
	}
	for _, want := range []string{"read_secret", "whoami", `by Ilekun as <span class="mono">` + gatewayID + `</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("vault page lacks %q:\n%s", want, uiHealth(page))
		}
	}
	methods := checkOnlyDiscovered(t, "vault", e.fx.vault)
	if !strings.Contains(strings.Join(methods, " "), "tools/list") {
		t.Errorf("vault saw %v from %s, no tools/list", methods, gatewayID)
	}
	if _, rejected := e.fx.vault.seen(); len(rejected) > 0 {
		t.Errorf("vault rejected attestations: %v", rejected)
	}
	t.Logf("vault: %s (methods from %s: %v)", detail, gatewayID, methods)

	detail, page = u.waitHealth("locker", "needs_grant")
	if !strings.Contains(detail, "needs a grant to list") || !strings.Contains(detail, "Nebartva grant required: "+lockerListCapability) {
		t.Errorf("locker health detail %q", detail)
	}
	if !strings.Contains(page, "the server wants a grant to list") || strings.Contains(page, "whoami") {
		t.Errorf("locker page:\n%s", uiHealth(page))
	}
	_, servers := u.get("/servers")
	if !strings.Contains(servers, `h-needs_grant">needs grant</span>`) {
		t.Errorf("/servers does not show the needs-grant pill")
	}
	locked := checkOnlyDiscovered(t, "locker", e.fx.locker)
	t.Logf("locker: %s (methods from %s: %v)", detail, gatewayID, locked)

	// The engine's own gateway signer and the real attester, with the
	// running Ilekun's key, against the real vault: discovery passes
	// Nebartva, a tools/call is refused in Ilekun and never sent.
	keys, err := secrets.LoadOrCreate(e.ilekunData)
	if err != nil {
		t.Fatal(err)
	}
	client, err := nebartva.New(nebartva.Config{URL: e.nbFront.URL, ServiceToken: e.tokens["ilekun"], ValidationToken: e.tokens["ilekun-callback"], Transport: e.nbFront.Client().Transport}, keys.SigningKey())
	if err != nil {
		t.Fatal(err)
	}
	c := upstream.New(upstream.Config{Name: "vault", Transport: "http", URL: e.fx.vault.http.URL, Generation: "auto", Discovery: true,
		Sign: mcp.GatewaySigner(client, client.GatewayPrincipal(), vaultServiceID, nil)})
	defer c.Close()
	ctx := ctxTimeout(t, 30*time.Second)
	listed, err := c.Call(ctx, "tools/list", nil, nil)
	if err != nil || !strings.Contains(string(listed), "whoami") {
		t.Fatalf("tools/list as %s: %v %s", gatewayID, err, listed)
	}
	before := len(e.fx.vault.methodsOf(gatewayID))
	agents, _ := e.fx.vault.seen()
	for _, call := range []struct{ method, params string }{
		{"tools/call", `{"name":"whoami","arguments":{}}`},
		{"tools/call", `{"name":"read_secret","arguments":{"name":"alpha"}}`},
		{"resources/read", `{"uri":"vault://x"}`},
		{"prompts/get", `{"name":"x"}`},
	} {
		_, err := c.Call(ctx, call.method, json.RawMessage(call.params), nil)
		if !errors.Is(err, core.ErrDiscoveryOnly) {
			t.Errorf("%s as %s: %v, want core.ErrDiscoveryOnly", call.method, gatewayID, err)
		}
	}
	// Each refusal drops the connection, so the client may have connected
	// again (discovery); nothing else arrived.
	after := e.fx.vault.methodsOf(gatewayID)
	for _, m := range after[before:] {
		if m != "server/discover" && m != "initialize" && m != "notifications/initialized" {
			t.Errorf("vault received %s from %s after the refused calls", m, gatewayID)
		}
	}
	if agentsAfter, _ := e.fx.vault.seen(); len(agentsAfter)-len(agents) != len(after)-before {
		t.Errorf("vault verified %d requests for %d recorded methods", len(agentsAfter)-len(agents), len(after)-before)
	}
	checkOnlyDiscovered(t, "vault", e.fx.vault)
	t.Logf("tools/call, resources/read and prompts/get as %s were refused in Ilekun; the vault saw only %v", gatewayID, after)
}

// gatewayDisabled runs last: the operator disables ilekun.gateway in
// Nebartva as one issuer principal (operations.md). The vault then refuses
// it and Ilekun falls back to the reachability request; enabling it again
// restores the listing. Over the whole run, neither Nebartva-aware fixture
// received anything but discovery from it.
func (s *suite) gatewayDisabled(t *testing.T) {
	e := s.e
	u := e.ui(t)
	n := nebartvaOperator{t: t, e: e}
	setGateway := func(enabled bool) {
		status, raw := n.request(http.MethodPost, "/operator/api/agent-state", map[string]any{"agent_id": gatewayID, "enabled": enabled}, n.snapshot().CSRF)
		if status != http.StatusOK {
			t.Fatalf("agent-state %s enabled=%v: %d %s", gatewayID, enabled, status, raw)
		}
	}
	setGateway(false)
	u.post("/servers/vault/check", url.Values{}, false)
	// Principals still hold a live connection, which keeps the vault
	// healthy; the refusal is the last error. The locker has none, so it
	// falls back to reachable.
	state, detail, page := u.serverHealth("vault")
	refusal := regexp.MustCompile(`<span class="error-text">` + regexp.QuoteMeta(gatewayID) + ` refused: request attestation rejected: [a-z_]+</span>`)
	if (state != "healthy" && state != "reachable") || !refusal.MatchString(page) {
		t.Errorf("vault with %s disabled: %s %q\n%s", gatewayID, state, detail, uiHealth(page))
	}
	u.post("/servers/locker/check", url.Values{}, false)
	state, detail, page = u.serverHealth("locker")
	if state != "reachable" || !strings.Contains(detail, "refused "+gatewayID) || !refusal.MatchString(page) {
		t.Errorf("locker with %s disabled: %s %q\n%s", gatewayID, state, detail, uiHealth(page))
	}
	t.Logf("disabled in Nebartva: vault %s; locker: %s", refusal.FindString(page), detail)

	setGateway(true)
	u.post("/servers/vault/check", url.Values{}, false)
	if state, detail, _ := u.serverHealth("vault"); state != "healthy" || !strings.Contains(detail, "as "+gatewayID) {
		t.Errorf("vault after enabling %s again: %s %q", gatewayID, state, detail)
	}
	u.post("/servers/locker/check", url.Values{}, false)
	if state, detail, _ := u.serverHealth("locker"); state != "needs_grant" {
		t.Errorf("locker after enabling %s again: %s %q", gatewayID, state, detail)
	}
	checkOnlyDiscovered(t, "vault", e.fx.vault)
	checkOnlyDiscovered(t, "locker", e.fx.locker)
}
