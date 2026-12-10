package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fakes"
)

// serviceIdentityAuth refuses every request the way the Nebartva adapter does
// once it has verified a service identity (an agent ID beginning "service.")
// on an MCP path: the same refusal whether the route asked only for identity
// or also checked a capability, and whether the authority allowed or denied
// the grant.
type serviceIdentityAuth struct{ calls int }

func (a *serviceIdentityAuth) Authenticate(context.Context, *http.Request, []byte, *core.Capability) (core.Inbound, core.Decision, error) {
	a.calls++
	return core.Inbound{}, core.Decision{}, core.ErrServiceIdentityHTTPOnly
}

// countingCatalog counts the lookups that only happen for a caller who got
// past authentication. Server is deliberately not counted: capabilityFor
// resolves the tool's server before authenticating, to decide what to ask
// Nebartva about, so it runs for every caller including one about to be
// refused.
type countingCatalog struct {
	core.Catalog
	profiles *int
	servers  *int
}

func (c countingCatalog) ServersFor(ctx context.Context, p core.Principal) ([]core.Server, error) {
	*c.servers++
	return c.Catalog.ServersFor(ctx, p)
}

func (c countingCatalog) HasProfile(ctx context.Context, principalID, profile string) (bool, error) {
	*c.profiles++
	return c.Catalog.HasProfile(ctx, principalID, profile)
}

// TestServiceIdentityIsRefusedBeforeTheEngine is the engine-level regression
// for a verified Nebartva service identity on MCP. Every route answers 403
// naming the HTTP API with no bearer challenge, because no credential the
// caller could send next would make MCP right. Nothing behind authentication
// runs: no session is created, the profile is never looked up, the principal's
// catalog is never read, nothing is attested upstream and nothing is recorded
// as activity. The profile route is exercised against a real profile target,
// not just /mcp.
func TestServiceIdentityIsRefusedBeforeTheEngine(t *testing.T) {
	e := newEnv(t)
	_, p := e.principal("alice")
	e.cat.AddProfile(p.ID, "hooks")
	profiles, servers := 0, 0
	auth := &serviceIdentityAuth{}
	att := fakes.NewAttester()
	act := fakes.NewActivity()
	eng, err := newEngine(core.EngineOptions{
		Catalog:        countingCatalog{Catalog: e.cat, profiles: &profiles, servers: &servers},
		Auth:           auth,
		Attester:       att,
		Sessions:       e.sessions,
		Tasks:          e.tasks,
		Activity:       act,
		StateKey:       e.key,
		DataDir:        t.TempDir(),
		HealthInterval: -1,
		Name:           "ilekun-test",
		Version:        "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(eng.Handler())
	t.Cleanup(func() { srv.Close(); _ = eng.Close() })

	send := func(method, path string, header map[string]string, msg any) (int, http.Header, []byte) {
		t.Helper()
		var body io.Reader = http.NoBody
		if msg != nil {
			encoded, _ := json.Marshal(msg)
			body = bytes.NewReader(encoded)
		}
		req, _ := http.NewRequest(method, srv.URL+path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Nebartva-Request", "attested-as-a-service")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, b
	}

	initialize := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "raw", "version": "1"}}}
	callHeader, callMsg := modern(2, "tools/call", map[string]any{"name": "files__read", "arguments": map[string]any{}}, nil)
	listHeader, listMsg := modern(3, "tools/list", nil, nil)
	type route struct {
		name   string
		method string
		header map[string]string
		msg    any
	}
	routes := []route{
		{"initialize", http.MethodPost, nil, initialize},
		{"tools/call", http.MethodPost, callHeader, callMsg},
		{"tools/list", http.MethodPost, listHeader, listMsg},
		{"stream", http.MethodGet, map[string]string{"Mcp-Session-Id": "service-session"}, nil},
		{"delete", http.MethodDelete, map[string]string{"Mcp-Session-Id": "service-session"}, nil},
	}
	for _, path := range []string{"/mcp", "/mcp/p/hooks"} {
		for _, r := range routes {
			status, headers, body := send(r.method, path, r.header, r.msg)
			if status != http.StatusForbidden || !strings.Contains(string(body), "not MCP") {
				t.Errorf("%s %s: %d %s, want 403 naming the HTTP API", path, r.name, status, body)
			}
			if headers.Get("WWW-Authenticate") != "" {
				t.Errorf("%s %s: a service identity was challenged for a credential it cannot satisfy", path, r.name)
			}
		}
	}
	if want := 2 * len(routes); auth.calls != want {
		t.Errorf("authenticator consulted %d times, want %d", auth.calls, want)
	}
	if profiles != 0 || servers != 0 {
		t.Errorf("a refused service identity reached profile (%d) or catalog (%d) handling", profiles, servers)
	}
	if sessions := e.sessions.All(); len(sessions) != 0 {
		t.Errorf("a refused service identity created %d sessions: %+v", len(sessions), sessions)
	}
	if calls := att.Calls(); len(calls) != 0 {
		t.Errorf("a refused service identity attested upstream %d times", len(calls))
	}
	if entries := act.Entries(); len(entries) != 0 {
		t.Errorf("a refused service identity recorded %d activity entries", len(entries))
	}
	// The control: the same stores with an ordinary authenticated caller still
	// serve the profile route, so the refusal above is about the caller's kind.
	e.start()
	if status, _, _ := e.do(http.MethodPost, "/mcp/p/hooks", "ilk_alice", listHeader, listMsg); status == http.StatusForbidden {
		t.Fatalf("an ordinary caller was refused too: %d", status)
	}
}
