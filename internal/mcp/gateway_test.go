package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

var gatewayPrincipal = core.Principal{Kind: core.PrincipalGateway, ID: "ilekun.gateway", RuntimeID: "ilekun", TokenID: "gateway"}

// gatewayEnv is an engine that lists Nebartva-kind servers as
// ilekun.gateway.
func gatewayEnv(t *testing.T) *env {
	e := newEnv(t)
	e.gateway = gatewayPrincipal
	e.restart()
	return e
}

// checkOnlyDiscoveryLeft checks that everything f received was a POST of a
// discovery method carrying the gateway's attestation, and that the
// attester signed exactly those requests and the intercepted ones that a
// wrapper answered instead of f.
func checkOnlyDiscoveryLeft(t *testing.T, e *env, f *fixture.Server, service string, intercepted int) {
	t.Helper()
	reqs := f.Requests()
	calls := e.att.Calls()
	if len(calls) != len(reqs)+intercepted {
		t.Errorf("%d attestations for %d requests", len(calls), len(reqs)+intercepted)
	}
	for _, c := range calls {
		if c.PrincipalID != gatewayPrincipal.ID || c.ServiceID != service || c.HTTPMethod != http.MethodPost {
			t.Errorf("attestation %+v", c)
		}
	}
	for _, r := range reqs {
		if r.HTTPMethod != http.MethodPost || !core.DiscoveryMethods[r.Method] {
			t.Errorf("upstream received %s %q under the gateway identity", r.HTTPMethod, r.Method)
		}
		if v := r.Header.Get("Nebartva-Request"); !strings.HasPrefix(v, "attested:"+gatewayPrincipal.ID+":"+service+":") {
			t.Errorf("%s without the gateway's attestation: %q", r.Method, v)
		}
	}
}

// TestGatewayListsNebartvaServers checks the health check of a
// Nebartva-kind server: listed as ilekun.gateway with discovery requests
// only, healthy with its tools, the listing kept and persisted as Ilekun's
// own, and the next check 30 minutes away.
func TestGatewayListsNebartvaServers(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		t.Run(era, func(t *testing.T) {
			e := gatewayEnv(t)
			store := &memListings{}
			e.listings = store
			e.restart()
			f := e.httpFixture("nb", era, core.KindNebartva)
			eng := e.engine()
			h, err := eng.CheckHealth(ctxT(t), "nb")
			if err != nil {
				t.Fatal(err)
			}
			if h.State != core.HealthHealthy || !h.ToolsKnown || h.ToolCount == 0 || h.ListedFor != "" || !strings.Contains(h.Detail, "as ilekun.gateway") || h.LastError != "" || h.Generation == "" {
				t.Fatalf("health %+v", h)
			}
			l, ok := eng.ToolListing("nb")
			if !ok || l.PrincipalID != "" || len(l.Tools) != h.ToolCount {
				t.Fatalf("listing %v %+v", ok, l)
			}
			if saved := store.get(); len(saved) != 1 || saved[0].PrincipalID != "" || len(saved[0].Tools) != h.ToolCount {
				t.Fatalf("stored %+v", saved)
			}
			if len(f.Requests()) == 0 {
				t.Fatal("no upstream requests")
			}
			checkOnlyDiscoveryLeft(t, e, f, "svc-nb", 0)
			// No live connection is left behind for principals to share.
			if h.Connected || eng.connected("nb") {
				t.Fatal("the gateway's connection is in the pool")
			}
			eng.mu.Lock()
			next := eng.health["nb"].next
			eng.mu.Unlock()
			if until := time.Until(next); until < 29*time.Minute || until > 31*time.Minute {
				t.Fatalf("next check in %v, want 30m", until)
			}
		})
	}
}

// TestGatewayRefusesEverythingButDiscovery sends every non-discovery
// request through a gateway client. Each is refused in Ilekun with
// core.ErrDiscoveryOnly before it is attested or sent.
func TestGatewayRefusesEverythingButDiscovery(t *testing.T) {
	refused := []string{
		"tools/call", "prompts/get", "resources/read", "resources/subscribe", "resources/unsubscribe",
		"completion/complete", "logging/setLevel", "tasks/get", "tasks/list", "tasks/result", "tasks/update",
		"tasks/cancel", "subscriptions/listen", "skills/get", "roots/list", "sampling/createMessage",
		"elicitation/create", "tools/lists",
	}
	for _, era := range []string{"legacy", "modern"} {
		t.Run(era, func(t *testing.T) {
			e := gatewayEnv(t)
			f := e.httpFixture("nb", era, core.KindNebartva)
			srv, _, _ := e.cat.Server(ctxT(t), "nb")
			c := e.engine().gatewayClient(srv)
			defer c.Close()
			if err := c.Connect(ctxT(t), nil); err != nil {
				t.Fatal(err)
			}
			for _, method := range refused {
				params := `{"name":"echo","uri":"fixture://x","taskId":"t1","arguments":{"text":"hi"}}`
				_, err := c.Call(ctxT(t), method, json.RawMessage(params), &upstream.CallOptions{})
				if !errors.Is(err, core.ErrDiscoveryOnly) || !strings.Contains(err.Error(), method) {
					t.Errorf("%s: %v", method, err)
				}
			}
			if err := c.Notify(ctxT(t), "notifications/cancelled", json.RawMessage(`{"requestId":1}`), nil); !errors.Is(err, core.ErrDiscoveryOnly) {
				t.Errorf("notifications/cancelled: %v", err)
			}
			if err := c.Subscribe(ctxT(t), "fixture://x", nil); err != nil && !errors.Is(err, core.ErrDiscoveryOnly) {
				t.Errorf("subscribe: %v", err)
			}
			if f.ToolCalls("echo") != 0 {
				t.Fatal("the upstream ran a tool for the gateway")
			}
			checkOnlyDiscoveryLeft(t, e, f, "svc-nb", 0)
		})
	}

	// The signer itself, for requests that aren't one JSON-RPC request.
	e := gatewayEnv(t)
	sign := e.engine().gatewaySigner("svc-nb")
	for name, test := range map[string]struct {
		method string
		body   string
	}{
		"GET stream":     {http.MethodGet, ""},
		"DELETE session": {http.MethodDelete, ""},
		"response":       {http.MethodPost, `{"jsonrpc":"2.0","id":1,"result":{}}`},
		"batch":          {http.MethodPost, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call"}]`},
	} {
		req := httptest.NewRequest(test.method, "http://upstream.test/mcp", strings.NewReader(test.body))
		if err := sign(ctxT(t), req, []byte(test.body)); !errors.Is(err, core.ErrDiscoveryOnly) || req.Header.Get("Nebartva-Request") != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(e.att.Calls()); n != 0 {
		t.Fatalf("attester called %d times for refused requests", n)
	}
}

// refusingUpstream wraps f: requests carrying an attestation whose
// JSON-RPC method is in refuse get answer instead.
func refusingUpstream(t *testing.T, f *fixture.Server, refuse map[string]bool, answer func(w http.ResponseWriter, id json.RawMessage)) *httptest.Server {
	t.Helper()
	inner := f.Handler()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		m, err := wire.Decode(body)
		if err == nil && refuse[m.Method] {
			answer(w, m.ID)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	return hs
}

// TestGatewayNeedsGrant checks the state of a server that verifies
// ilekun.gateway but lists only with a grant: "needs grant" with the
// server's reason, apart from down and reachable.
func TestGatewayNeedsGrant(t *testing.T) {
	listing := map[string]bool{"tools/list": true}
	for name, test := range map[string]struct {
		answer func(w http.ResponseWriter, id json.RawMessage)
		reason string
	}{
		"HTTP 403 detail": {func(w http.ResponseWriter, _ json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"detail":"Nebartva grant required: nb.list"}`)
		}, "Nebartva grant required: nb.list"},
		"HTTP 403 text": {func(w http.ResponseWriter, _ json.RawMessage) {
			http.Error(w, "Standing Nebartva grant required", http.StatusForbidden)
		}, "Standing Nebartva grant required"},
		"HTTP 403 JSON-RPC": {func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(wire.NewError(id, wire.Errorf(-32003, "no matching grant")).Encode())
		}, "no matching grant"},
		"JSON-RPC grant error": {func(w http.ResponseWriter, id json.RawMessage) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(wire.NewError(id, wire.Errorf(-32001, "Permission denied: grant nb.read required")).Encode())
		}, "Permission denied: grant nb.read required"},
	} {
		t.Run(name, func(t *testing.T) {
			e := gatewayEnv(t)
			f := fixture.New(fixture.Options{Era: "legacy", Name: "nb"})
			t.Cleanup(f.Close)
			hs := refusingUpstream(t, f, listing, test.answer)
			e.cat.SetServer(nebartvaServer("nb", hs.URL))
			h, err := e.engine().CheckHealth(ctxT(t), "nb")
			if err != nil {
				t.Fatal(err)
			}
			if h.State != core.HealthNeedsGrant || !strings.Contains(h.Detail, test.reason) || !strings.Contains(h.Detail, "ilekun.gateway") || !strings.Contains(h.LastError, test.reason) || h.ToolsKnown {
				t.Fatalf("health %+v", h)
			}
			checkOnlyDiscoveryLeft(t, e, f, "svc-nb", 1)
			e.engine().mu.Lock()
			next := e.engine().health["nb"].next
			e.engine().mu.Unlock()
			if time.Until(next) < 29*time.Minute {
				t.Fatalf("needs grant rechecked in %v", time.Until(next))
			}
		})
	}

	// A JSON-RPC error that isn't about grants is a failed listing.
	e := gatewayEnv(t)
	f := fixture.New(fixture.Options{Era: "legacy", Name: "nb"})
	t.Cleanup(f.Close)
	hs := refusingUpstream(t, f, listing, func(w http.ResponseWriter, id json.RawMessage) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(wire.NewError(id, wire.Errorf(-32603, "database is locked")).Encode())
	})
	e.cat.SetServer(nebartvaServer("nb", hs.URL))
	if h, _ := e.engine().CheckHealth(ctxT(t), "nb"); h.State != core.HealthDown || !strings.Contains(h.LastError, "database is locked") {
		t.Fatalf("internal error: %+v", h)
	}
}

// TestGatewayRefusedFallsBackToReachability checks a server that rejects
// ilekun.gateway itself (HTTP 401, as when Nebartva disabled the identity
// or the signer may not address the service): the unauthenticated
// reachability request decides between reachable and down, and the
// refusal is reported.
func TestGatewayRefusedFallsBackToReachability(t *testing.T) {
	e := gatewayEnv(t)
	var hits, attested atomic.Int32
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Nebartva-Request") != "" {
			attested.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"request attestation rejected: principal_disabled"}`)
	}))
	t.Cleanup(hs.Close)
	e.cat.SetServer(nebartvaServer("nb", hs.URL))
	h, err := e.engine().CheckHealth(ctxT(t), "nb")
	if err != nil {
		t.Fatal(err)
	}
	if h.State != core.HealthReachable || !strings.Contains(h.Detail, "refused ilekun.gateway") || !strings.Contains(h.Detail, "principal_disabled") || !strings.Contains(h.LastError, "principal_disabled") {
		t.Fatalf("health %+v", h)
	}
	if attested.Load() == 0 || hits.Load() != attested.Load()+1 {
		t.Fatalf("%d requests, %d attested; want the gateway's and one unauthenticated", hits.Load(), attested.Load())
	}

	// A server that is down is down, without a fallback request.
	e.cat.SetServer(nebartvaServer("gone", closedURL(t)))
	if h, _ := e.engine().CheckHealth(ctxT(t), "gone"); h.State != core.HealthDown || !strings.Contains(h.LastError, "connection refused") {
		t.Fatalf("gone: %+v", h)
	}
}

// TestGatewayFallsBackWithoutNebartva checks that without Nebartva (the
// attester can't sign) or without a gateway identity, the check is the
// unauthenticated reachability request, as before.
func TestGatewayFallsBackWithoutNebartva(t *testing.T) {
	e := gatewayEnv(t)
	e.att.Unavailable = true
	hs, hits := statusServer(t, http.StatusUnauthorized)
	e.cat.SetServer(nebartvaServer("nb", hs.URL))
	h, err := e.engine().CheckHealth(ctxT(t), "nb")
	if err != nil {
		t.Fatal(err)
	}
	if h.State != core.HealthReachable || !strings.Contains(h.Detail, "requires an agent identity") || *hits != 1 {
		t.Fatalf("health %+v after %d requests", h, *hits)
	}
	e.engine().mu.Lock()
	next := e.engine().health["nb"].next
	e.engine().mu.Unlock()
	if time.Until(next) > 10*time.Minute {
		t.Fatalf("fallback check rescheduled in %v", time.Until(next))
	}
}

// TestGatewayListingStaysOverPrincipals checks that while the gateway's
// listing is current, a principal's listing doesn't replace it, and that
// principals' own calls still go out under their own identity.
func TestGatewayListingStaysOverPrincipals(t *testing.T) {
	e := gatewayEnv(t)
	f := e.httpFixture("nb", "legacy", core.KindNebartva)
	if h, _ := e.engine().CheckHealth(ctxT(t), "nb"); h.State != core.HealthHealthy {
		t.Fatalf("health %+v", h)
	}
	f.ResetRequests()
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "nb")
	cs := e.connect(tok, "2025-11-25", nil)
	if _, err := cs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "nb__echo", Arguments: map[string]any{"text": "hi"}}); err != nil {
		t.Fatal(err)
	}
	if f.ToolCalls("echo") != 1 {
		t.Fatal("principal's call didn't arrive")
	}
	for _, r := range f.Requests() {
		if v := r.Header.Get("Nebartva-Request"); !strings.HasPrefix(v, "attested:"+p.ID+":") {
			t.Fatalf("principal's %s attested as %q", r.Method, v)
		}
	}
	if l, _ := e.engine().ToolListing("nb"); l.PrincipalID != "" {
		t.Fatalf("listing replaced by %q", l.PrincipalID)
	}
	if h := healthFor(t, e.engine(), "nb"); h.State != core.HealthHealthy || !strings.Contains(h.Detail, "ilekun.gateway") {
		t.Fatalf("health %+v", h)
	}
}

// logLines collects an engine's JSON log lines.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// matching returns the logged records whose msg is msg.
func (l *logLines) matching(t *testing.T, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(l.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] == msg {
			out = append(out, rec)
		}
	}
	return out
}

// TestCheckChangesAreLogged checks that a server whose checks start being
// refused is logged once as a warning, with the server's reason, and once
// more when a fixed definition passes again. A server that renames its
// Nebartva service ID refuses the old one with 401 request_denied; without
// the log line Ilekun would show that only in the UI.
func TestCheckChangesAreLogged(t *testing.T) {
	e := newEnv(t)
	e.gateway = gatewayPrincipal
	logs := &logLines{}
	e.logger = slog.New(slog.NewJSONHandler(logs, nil))
	e.restart()
	f := fixture.New(fixture.Options{Era: "modern", Name: "nb"})
	t.Cleanup(f.Close)
	var refuse atomic.Bool
	refuse.Store(true)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"request_denied"}`)
			return
		}
		f.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	srv := nebartvaServer("nb", hs.URL)
	e.cat.SetServer(srv)
	eng := e.engine()

	for range 2 {
		if h, err := eng.CheckHealth(ctxT(t), "nb"); err != nil || h.State != core.HealthReachable {
			t.Fatalf("refused check: %+v %v", h, err)
		}
	}
	warns := logs.matching(t, "server check failed")
	if len(warns) != 1 {
		t.Fatalf("%d warnings for two refused checks, want 1: %v", len(warns), warns)
	}
	if w := warns[0]; w["level"] != "WARN" || w["alias"] != "nb" || w["state"] != string(core.HealthReachable) ||
		!strings.Contains(fmt.Sprint(w["err"]), "request_denied") || !strings.Contains(fmt.Sprint(w["detail"]), "refused ilekun.gateway") {
		t.Fatalf("warning %v", w)
	}
	if n := len(logs.matching(t, "server check passed again")); n != 0 {
		t.Fatalf("%d recoveries before the fix", n)
	}

	// The operator fixes the service ID; the next checks pass, and only
	// the first of them is logged.
	refuse.Store(false)
	srv.NebartvaService, srv.Revision = "svc-nb-renamed", 2
	e.cat.SetServer(srv)
	for range 2 {
		if h, err := eng.CheckHealth(ctxT(t), "nb"); err != nil || h.State != core.HealthHealthy {
			t.Fatalf("fixed check: %+v %v", h, err)
		}
	}
	oks := logs.matching(t, "server check passed again")
	if len(oks) != 1 || oks[0]["level"] != "INFO" || oks[0]["alias"] != "nb" || oks[0]["state"] != string(core.HealthHealthy) {
		t.Fatalf("recoveries %v", oks)
	}
	if n := len(logs.matching(t, "server check failed")); n != 1 {
		t.Fatalf("%d warnings after the fix, want still 1", n)
	}

	// A server that passes from its first check logs nothing.
	e.httpFixture("quiet", "modern", core.KindNebartva)
	if h, err := eng.CheckHealth(ctxT(t), "quiet"); err != nil || h.State != core.HealthHealthy {
		t.Fatalf("quiet: %+v %v", h, err)
	}
	for _, msg := range []string{"server check failed", "server check passed again"} {
		for _, rec := range logs.matching(t, msg) {
			if rec["alias"] == "quiet" {
				t.Fatalf("logged %v", rec)
			}
		}
	}
}
