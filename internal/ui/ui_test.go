package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/config"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/secrets"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

const (
	subject = "0f4c2a9e-7d1b-4e8a-9c3f-5b6d7e8f9a01"
	session = "c2Vzc2lvbi1maW5nZXJwcmludA"
	issuer  = "https://id.example.test"
	origin  = "https://ilekun.example"
	proxyIP = "10.1.2.3:41000"
)

// operator is the admitted test operator; its CSRF token comes from
// h.ui.csrfToken(operator).
var operator = operatorIdentity{subject: subject, session: session}

// setIdentity adds the headers the auth gateway forwards for an allowed human.
func setIdentity(r *http.Request) {
	r.Header.Set("X-Auth-Kind", "human")
	r.Header.Set("X-Auth-Issuer", issuer)
	r.Header.Set("X-Auth-Subject", subject)
	r.Header.Set("X-Auth-Session", session)
	r.Header.Set("X-Auth-Groups", "admins,operators")
	r.Header.Set("X-Auth-Name", "Carlos%20Sarmiento")
}

const defaultBrowser = `
browser:
  host: ilekun.example
  issuer: https://id.example.test
  trusted_proxy_ips: [10.1.2.3, "fd00::5"]
  allowed_groups: [admins]
`

type fakeEngine struct {
	tools  []json.RawMessage
	err    error
	checks *int
}

func (fakeEngine) Handler() http.Handler { return http.NotFoundHandler() }
func (fakeEngine) Health() []core.ServerHealth {
	return []core.ServerHealth{
		{Alias: "web", State: core.HealthDown, Detail: "Unreachable: dial tcp: refused.", Generation: "2025-11-25", LastError: "dial tcp: refused",
			LastErrAt: time.Now(), CheckedAt: time.Now(), ToolsKnown: true, ToolCount: 2, StderrTail: "boot line\n",
			ExcludedTools: []string{"broken: inputSchema is missing"}},
		{Alias: "docs", State: core.HealthReachable, Detail: "Answers and requires an agent identity (HTTP 401), as expected.", CheckedAt: time.Now()},
	}
}
func (e fakeEngine) CheckHealth(_ context.Context, alias string) (core.ServerHealth, error) {
	if e.checks != nil {
		*e.checks++
	}
	return core.ServerHealth{Alias: alias}, e.err
}
func (e fakeEngine) ToolListing(alias string) (core.ToolListing, bool) {
	if e.tools == nil {
		return core.ToolListing{}, false
	}
	return core.ToolListing{Alias: alias, At: time.Now(), Tools: e.tools}, true
}
func (fakeEngine) Close() error { return nil }

type harness struct {
	ui     *UI
	store  *store.Store
	keys   *secrets.Keys
	logs   *syncBuffer
	agents *fakeAgents
}

// fakeAgents is Nebartva's agent registry as a UI test sees it.
// A non-nil err is returned instead of the list.
type fakeAgents struct {
	mu   sync.Mutex
	list []core.Agent
	err  error
}

func (f *fakeAgents) ListAgents(context.Context) ([]core.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return slices.Clone(f.list), nil
}

func (f *fakeAgents) set(err error, list ...core.Agent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err, f.list = err, list
}

// syncBuffer collects the UI's JSON log lines for audit assertions.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newHarness(t *testing.T, engine core.Engine) *harness {
	return newHarnessWith(t, engine, "")
}

// newHarnessWith adds extra to the configuration.
func newHarnessWith(t *testing.T, engine core.Engine, extra string) *harness {
	return newHarnessBrowser(t, engine, defaultBrowser, extra)
}

// newHarnessBrowser uses browser as the configuration's browser section.
func newHarnessBrowser(t *testing.T, engine core.Engine, browser, extra string) *harness {
	return newHarnessOrigin(t, engine, "https://ilekun.example", browser, extra)
}

// newHarnessOrigin serves the UI under origin; browser must name its host.
func newHarnessOrigin(t *testing.T, engine core.Engine, origin, browser, extra string) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Parse([]byte(`
server:
  public_origin: "` + origin + `"
  data_dir: ` + dir + `
` + browser + extra))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := secrets.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), filepath.Join(dir, "db"), store.Options{Sealer: keys.CredentialSealer()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	logs := &syncBuffer{}
	agents := &fakeAgents{list: []core.Agent{{ID: "auden", Enabled: true}, {ID: "agent-b", Enabled: true}, {ID: "zed", Enabled: true}}}
	u, err := New(Options{Store: st, Config: cfg, Engine: engine, CSRFKey: keys.CSRFKey(), SigningPublicKey: keys.SigningPublicKeyBase64URL(), Version: "2026.11.03",
		Agents: agents,
		Logger: slog.New(slog.NewJSONHandler(io.MultiWriter(testLog{t}, logs), nil))})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{ui: u, store: st, keys: keys, logs: logs, agents: agents}
}

func (h *harness) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://ilekun.example"+path, nil)
	r.RemoteAddr = proxyIP
	setIdentity(r)
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	return rec
}

func (h *harness) post(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		form.Set("csrf", h.ui.csrfToken(operator))
	}
	r := httptest.NewRequest(http.MethodPost, "https://ilekun.example"+path, strings.NewReader(form.Encode()))
	r.RemoteAddr = proxyIP
	setIdentity(r)
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	return rec
}

func expect(t *testing.T, rec *httptest.ResponseRecorder, status int, contains ...string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body)
	}
	for _, c := range contains {
		if !strings.Contains(rec.Body.String(), c) {
			t.Fatalf("body lacks %q: %s", c, rec.Body)
		}
	}
}

func TestOperatorTrustBoundary(t *testing.T) {
	h := newHarness(t, nil)
	cases := map[string]struct {
		remote, host string
		identity     bool
		want         int
	}{
		"trusted":                     {proxyIP, "ilekun.example", true, 200},
		"trusted ipv6":                {"[fd00::5]:443", "ilekun.example", true, 200},
		"ipv4-mapped proxy":           {"[::ffff:10.1.2.3]:443", "ilekun.example", true, 200},
		"host case":                   {proxyIP, "ILEKUN.example", true, 200},
		"other address in proxy /8":   {"10.1.2.4:41000", "ilekun.example", true, 401},
		"spoofed from untrusted peer": {"192.168.1.9:5000", "ilekun.example", true, 401},
		"loopback peer":               {"127.0.0.1:5000", "ilekun.example", true, 401},
		"no identity":                 {proxyIP, "ilekun.example", false, 401},
		// The request Host is not a trust check behind the proxy: the
		// exact socket peer is.
		"alias host with port": {proxyIP, "ilekun.example:443", true, 200},
		"alias host":           {proxyIP, "ilekun-alias.example", true, 200},
		"no host":              {proxyIP, "", true, 200},
		"garbage remote":       {"not-an-address", "ilekun.example", true, 401},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/servers", nil)
			r.RemoteAddr, r.Host = c.remote, c.host
			if c.identity {
				setIdentity(r)
			}
			// Forwarded headers naming the proxy never stand in for the
			// socket peer.
			r.Header.Set("X-Forwarded-For", "10.1.2.3")
			r.Header.Set("Forwarded", "for=10.1.2.3")
			r.Header.Set("X-Real-Ip", "10.1.2.3")
			rec := httptest.NewRecorder()
			h.ui.ServeHTTP(rec, r)
			if rec.Code != c.want {
				t.Fatalf("status %d, want %d", rec.Code, c.want)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("Cache-Control no-store missing")
			}
		})
	}
	// Static assets are behind the same boundary.
	r := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
	r.RemoteAddr = "192.168.1.9:5000"
	setIdentity(r)
	rec := httptest.NewRecorder()
	h.ui.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Fatalf("static from untrusted peer: %d", rec.Code)
	}
	// A forwarded user header alone identifies nobody.
	for _, user := range []string{"operator@example.test", "human:" + subject} {
		r := httptest.NewRequest(http.MethodGet, "/servers", nil)
		r.RemoteAddr = proxyIP
		r.Header.Set("X-Forwarded-User", user)
		rec := httptest.NewRecorder()
		h.ui.ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Fatalf("X-Forwarded-User %q: %d", user, rec.Code)
		}
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	h := newHarness(t, nil)
	// Disabling is idempotent, so every accepted request answers 303 and
	// every refused one leaves the principal enabled.
	if _, _, err := h.store.CreateTokenPrincipal(context.Background(), "csrf"); err != nil {
		t.Fatal(err)
	}
	good := h.ui.csrfToken(operator)
	otherSession := h.ui.csrfToken(operatorIdentity{subject: subject, session: "another-login-session"})
	otherSubject := h.ui.csrfToken(operatorIdentity{subject: "7a1d0c3b-0000-4000-8000-000000000002", session: session})
	wrong := "A" + good[1:]
	if good[0] == 'A' {
		wrong = "B" + good[1:]
	}
	cases := map[string]struct {
		origin, token, header, fetchSite string
		want                             int
	}{
		"valid":                 {origin, good, "", "", 303},
		"valid via header":      {origin, "", good, "", 303},
		"missing token":         {origin, "", "", "", 403},
		"wrong token":           {origin, wrong, "", "", 403},
		"other subject token":   {origin, otherSubject, "", "", 403},
		"other session token":   {origin, otherSession, "", "", 403},
		"missing origin":        {"", good, "", "", 403},
		"wrong origin":          {"https://evil.example", good, "", "", 403},
		"origin with path":      {origin + "/", good, "", "", 403},
		"origin scheme differs": {"http://ilekun.example", good, "", "", 403},
		"same-origin fetch":     {origin, good, "", "same-origin", 303},
		"cross-site fetch":      {origin, good, "", "cross-site", 403},
		"same-site fetch":       {origin, good, "", "same-site", 403},
		"user-initiated fetch":  {origin, good, "", "none", 403},
		// The auth gateway refuses cookie writes without the exact Origin, and
		// so does Ilekun, whatever the Fetch Metadata says.
		"null origin, same-origin fetch": {"null", good, "", "same-origin", 403},
		"no origin, same-origin fetch":   {"", good, "", "same-origin", 403},
		"wrong origin, same-origin":      {"https://evil.example", good, "", "same-origin", 403},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			form := url.Values{}
			if c.token != "" {
				form.Set("csrf", c.token)
			}
			r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/principals/csrf/disable", strings.NewReader(form.Encode()))
			r.RemoteAddr = proxyIP
			setIdentity(r)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if c.origin != "" {
				r.Header.Set("Origin", c.origin)
			}
			if c.header != "" {
				r.Header.Set(CSRFHeader, c.header)
			}
			if c.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", c.fetchSite)
			}
			rec := httptest.NewRecorder()
			h.ui.ServeHTTP(rec, r)
			if rec.Code != c.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, c.want, rec.Body)
			}
		})
	}
	// Only accepted requests changed anything: re-enable, then send a
	// refused one and check it did not disable.
	if err := h.store.SetPrincipalEnabled(context.Background(), "csrf", true); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/principals/csrf/disable", strings.NewReader(url.Values{"csrf": {wrong}}.Encode()))
	r.RemoteAddr = proxyIP
	setIdentity(r)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	h.ui.ServeHTTP(httptest.NewRecorder(), r)
	if p, _, _ := h.store.GetTokenPrincipal(context.Background(), "csrf"); !p.Enabled {
		t.Fatal("a refused request disabled the principal")
	}
	// Tokens are bound to the subject and to the gateway session.
	if good == otherSubject || good == otherSession {
		t.Fatal("CSRF token not bound to subject and session")
	}
}

func TestPagesRender(t *testing.T) {
	h := newHarness(t, fakeEngine{})
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://web.example/mcp", Enabled: true,
		CredentialHeaders: map[string]string{"token": "Authorization"}})
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "fs", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"npx", "-y", "srv"}})
	h.store.CreateTokenPrincipal(ctx, "workstation")
	h.store.Assign(ctx, "agent-b", "web")
	h.store.Record(core.Activity{PrincipalID: "agent-b", Alias: "web", Method: "tools/call", Name: "search", Outcome: "ok", Latency: 5 * time.Millisecond})

	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "docs", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://docs.example/mcp",
		NebartvaService: "docs", Enabled: true})

	expect(t, h.get(t, "/servers"), 200, "web", "fs", "Add server", `class="pill solid h-down"`,
		`class="pill solid h-reachable"`, `class="pill hollow h-disabled"`, "not checked", `aria-sort="ascending"`)
	expect(t, h.get(t, "/servers/_new"), 200, `name="alias"`, `value="nebartva"`, `data-kind="granted open"`)
	expect(t, h.get(t, "/servers/web"), 200, "https://web.example/mcp", "token=Authorization", "boot line", `id="grant-rule"`,
		`id="credentials"`, "/servers/web/credentials/set", "Check now",
		// The tools left out of the listing are a warning the operator sees.
		`class="flash warn"`, "Ilekun left 1 invalid tool out of this listing.", "broken: inputSchema is missing")
	expect(t, h.get(t, "/servers/fs"), 200, "npx\n-y\nsrv", "Not listed.")
	expect(t, h.get(t, "/servers/docs"), 200, "No tool list yet", "requires an agent identity")
	for _, alias := range []string{"fs", "docs"} {
		// Servers that declare no credentials have no credentials section.
		if body := h.get(t, "/servers/"+alias).Body.String(); strings.Contains(body, `id="credentials"`) {
			t.Fatalf("%s shows a credentials section", alias)
		}
	}
	if rec := h.get(t, "/credentials"); rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/servers" {
		t.Fatalf("/credentials: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	expect(t, h.get(t, "/principals"), 200, "ilekun.workstation", "agent-b", "pk-token", "pk-agent")
	expect(t, h.get(t, "/assignments"), 200, "ilekun.workstation", "agent-b", "Management tools", "Grant tools", "It can't be unassigned.")
	waitFor(t, func() bool { return strings.Contains(h.get(t, "/activity").Body.String(), "search") })
	expect(t, h.get(t, "/activity?principal=agent-b"), 200, "search", "5ms", "calls in the last 24 h")
	expect(t, h.get(t, "/activity?outcome=error"), 200, "No calls match these filters")
	expect(t, h.get(t, "/status"), 200, h.keys.SigningPublicKeyBase64URL(), "not configured", "2026.11.03")
	expect(t, h.get(t, "/servers/ghost"), 404)
	expect(t, h.get(t, "/static/app.css"), 200, "--page")
	expect(t, h.get(t, "/static/app.js"), 200, "api/assignments")
	if rec := h.get(t, "/"); rec.Code != 303 || rec.Header().Get("Location") != "/servers" {
		t.Fatalf("root: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec := h.get(t, "/servers")
	for header, want := range map[string]string{"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Content-Type": "text/html; charset=utf-8"} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q", header, got)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("CSP missing")
	}
}

func TestTemporaryAccessPolicyThroughUI(t *testing.T) {
	h := newHarness(t, fakeEngine{})
	expect(t, h.get(t, "/servers/_new"), 200, `name="allow_temporary_access" value="on" checked`)
	form := url.Values{"alias": {"private"}, "description": {"Private tools."}, "kind": {"open"}, "transport": {"http"}, "url": {"https://private.example/mcp"}, "enabled": {"on"}}
	expect(t, h.post(t, "/servers", form), 303)
	for _, allow := range []bool{false, true, false} {
		if allow {
			form.Set("allow_temporary_access", "on")
		} else {
			form.Del("allow_temporary_access")
		}
		expect(t, h.post(t, "/servers/private", form), 303)
		srv, _, err := h.store.Server(context.Background(), "private")
		if err != nil || srv.TemporaryAccessAllowed() != allow || !srv.Enabled {
			t.Fatalf("UI policy update: %+v %v", srv, err)
		}
	}
}

func TestNewServerRequiresDescription(t *testing.T) {
	h := newHarness(t, fakeEngine{})
	page := h.get(t, "/servers/_new")
	expect(t, page, 200, `<textarea id="f-description" name="description" required`)
	for _, description := range []string{"", " \t\u2003 "} {
		form := url.Values{"alias": {"docs"}, "kind": {"open"}, "transport": {"http"}, "url": {"https://docs.example/mcp"}, "description": {description}}
		expect(t, h.post(t, "/servers", form), 400, "description is required")
		if _, exists, _ := h.store.Server(context.Background(), "docs"); exists {
			t.Fatal("rejected registration was persisted")
		}
	}
}

// TestServerPerProfileForm checks the Connections control: the form
// offers per_profile, it stores for a Nebartva http server, and a kind that
// cannot use it falls back to per_principal rather than failing the save on a
// choice the form keeps hidden for that kind.
func TestServerPerProfileForm(t *testing.T) {
	h := newHarness(t, fakeEngine{})
	ctx := context.Background()
	expect(t, h.get(t, "/servers/_new"), 200, `value="per_profile"`, `data-kind="nebartva"`)

	neb := url.Values{"description": {"Serve each profile its own skills."}, "alias": {"skills"}, "display_name": {"Skills"}, "kind": {"nebartva"},
		"transport": {"http"}, "url": {"https://skills.example/mcp"}, "nebartva_service": {"skills"}, "generation": {"auto"}, "isolation": {"per_profile"}, "enabled": {"on"}}
	if rec := h.post(t, "/servers", neb); rec.Code != 303 {
		t.Fatalf("create nebartva per_profile: %d %s", rec.Code, rec.Body)
	}
	srv, ok, _ := h.store.Server(ctx, "skills")
	if !ok || srv.Isolation != store.IsolationPerProfile {
		t.Fatalf("stored: %+v", srv)
	}

	gh := url.Values{"description": {"Manage GitHub repositories."}, "alias": {"gh"}, "display_name": {"GitHub"}, "kind": {"granted"},
		"transport": {"http"}, "url": {"https://gh.example/mcp"}, "generation": {"auto"}, "isolation": {"per_profile"}, "enabled": {"on"}}
	if rec := h.post(t, "/servers", gh); rec.Code != 303 {
		t.Fatalf("create granted: %d %s", rec.Code, rec.Body)
	}
	if srv, _, _ := h.store.Server(ctx, "gh"); srv.Isolation != store.IsolationPerPrincipal {
		t.Fatalf("a granted server kept a Nebartva-only mode: %+v", srv)
	}

	// An edit that moves a per_profile server to another kind keeps working.
	edit := url.Values{"display_name": {"Skills"}, "kind": {"granted"}, "transport": {"http"}, "url": {"https://skills.example/mcp"}, "generation": {"auto"}, "isolation": {"per_profile"}}
	if rec := h.post(t, "/servers/skills", edit); rec.Code != 303 {
		t.Fatalf("edit to granted: %d %s", rec.Code, rec.Body)
	}
	if srv, _, _ := h.store.Server(ctx, "skills"); srv.Isolation != store.IsolationPerPrincipal {
		t.Fatalf("after the kind change: %+v", srv)
	}
}

func TestServerLifecycleThroughUI(t *testing.T) {
	checks := 0
	h := newHarness(t, fakeEngine{tools: []json.RawMessage{json.RawMessage(`{"name":"search","annotations":{"readOnlyHint":true}}`), json.RawMessage(`{"name":"delete"}`)}, checks: &checks})
	ctx := context.Background()
	form := url.Values{"description": {"Manage GitHub repositories."}, "alias": {"gh"}, "display_name": {"GitHub"}, "kind": {"granted"}, "transport": {"http"}, "url": {"https://gh.example/mcp"},
		"credentials": {"token=Authorization"}, "generation": {"auto"}, "isolation": {"shared"}, "enabled": {"on"}, "command": {"ignored"}}
	rec := h.post(t, "/servers", form)
	if rec.Code != 303 || rec.Header().Get("Location") != "/servers/gh?done=created" {
		t.Fatalf("create: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	srv, ok, _ := h.store.Server(ctx, "gh")
	if !ok || srv.DisplayName != "GitHub" || len(srv.Command) != 0 || srv.CredentialHeaders["token"] != "Authorization" || !srv.Enabled {
		t.Fatalf("created: %+v", srv)
	}

	bad := url.Values{"alias": {"Bad Alias"}, "kind": {"open"}, "transport": {"http"}, "url": {"http://remote.example"}}
	expect(t, h.post(t, "/servers", bad), 400, "alias must match", "must use https", `value="Bad Alias"`)
	expect(t, h.post(t, "/servers", form), 409, "already exists")
	expect(t, h.post(t, "/servers", url.Values{"alias": {"x"}, "kind": {"open"}, "transport": {"stdio"}, "command": {"run"}, "env": {"novalue"}}), 400, "is not NAME=VALUE")

	edit := url.Values{"display_name": {"GitHub MCP"}, "kind": {"granted"}, "transport": {"http"}, "url": {"https://gh.example/v2"}, "credentials": {"token=Authorization"}, "generation": {"legacy"}, "isolation": {"per_principal"}, "enabled": {"on"}}
	edit.Del("enabled") // Definition edits no longer submit an enabled control.
	if rec := h.post(t, "/servers/gh", edit); rec.Code != 303 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	srv, _, _ = h.store.Server(ctx, "gh")
	if srv.URL != "https://gh.example/v2" || srv.Isolation != "per_principal" || srv.Generation != "legacy" || !srv.Enabled {
		t.Fatalf("updated: %+v", srv)
	}

	if rec := h.post(t, "/servers/gh/check", nil); rec.Code != 303 || rec.Header().Get("Location") != "/servers/gh?done=checked#health" || checks != 1 {
		t.Fatalf("check: %d %s %d", rec.Code, rec.Header().Get("Location"), checks)
	}
	// A granted server's unassigned tools need the access their
	// readOnlyHint says; assignments live in the grants routes, and the old
	// tool-access override route stays gone.
	page := h.get(t, "/servers/gh")
	expect(t, page, 200, "search", "delete", "read-only", "Manage tool grants", "readOnlyHint")
	for _, gone := range []string{"tool-access", "Override", "override"} {
		if strings.Contains(page.Body.String(), gone) {
			t.Errorf("the server page still offers tool access overrides: %q", gone)
		}
	}
	if rec := h.post(t, "/servers/gh/tool-access", url.Values{"tool": {"delete"}, "access": {"read"}}); rec.Code == 303 {
		t.Fatal("the tool access route still answers")
	}

	h.post(t, "/servers/gh/disable", nil)
	if srv, _, _ = h.store.Server(ctx, "gh"); srv.Enabled {
		t.Fatal("not disabled")
	}
	// A stale form must not undo a disable performed in another tab.
	edit.Set("enabled", "on")
	expect(t, h.post(t, "/servers/gh", edit), 303)
	if srv, _, _ = h.store.Server(ctx, "gh"); srv.Enabled {
		t.Fatal("saving the definition re-enabled the server")
	}
	h.post(t, "/servers/gh/enable", url.Values{"back": {"server"}})
	if srv, _, _ = h.store.Server(ctx, "gh"); !srv.Enabled {
		t.Fatal("not enabled")
	}
	h.post(t, "/servers/gh/delete", nil)
	if _, ok, _ := h.store.Server(ctx, "gh"); ok {
		t.Fatal("not deleted")
	}
	expect(t, h.post(t, "/servers/gh/delete", nil), 404)
}

func TestCheckWithFailingEngine(t *testing.T) {
	h := newHarness(t, fakeEngine{err: errors.New("catalog unavailable")})
	h.store.CreateServer(context.Background(), core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example", Enabled: true})
	expect(t, h.post(t, "/servers/web/check", nil), 200, "The check could not run: catalog unavailable")
	h2 := newHarness(t, nil)
	h2.store.CreateServer(context.Background(), core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example", Enabled: true})
	expect(t, h2.post(t, "/servers/web/check", nil), 503, "not running")
	expect(t, h2.get(t, "/servers"), 200, "checking")
	expect(t, h2.get(t, "/servers/web"), 200, "First check in progress")
}

func TestServerListSorts(t *testing.T) {
	h := newHarness(t, fakeEngine{})
	ctx := context.Background()
	for _, s := range []core.Server{
		{Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example", Enabled: true},
		{Alias: "docs", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://docs.example", NebartvaService: "docs", Enabled: true},
		{Alias: "fs", Kind: core.KindGranted, Transport: core.TransportStdio, Command: []string{"srv"}},
	} {
		s.Description = "Test MCP server."
		if _, err := h.store.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	order := func(query string) string {
		body := h.get(t, "/servers"+query).Body.String()
		var got []string
		for _, m := range regexp.MustCompile(`<tr data-alias="([a-z0-9]+)"`).FindAllStringSubmatch(body, -1) {
			got = append(got, m[1])
		}
		return strings.Join(got, " ")
	}
	for query, want := range map[string]string{
		"":                            "docs fs web",
		"?sort=server&dir=desc":       "web fs docs",
		"?sort=kind":                  "fs docs web",
		"?sort=health":                "web docs fs",
		"?sort=health&dir=desc":       "fs docs web",
		"?sort=tools&dir=desc":        "web docs fs",
		"?sort=transport":             "docs web fs",
		"?sort=state&dir=desc":        "fs docs web",
		"?sort=nonsense&dir=sideways": "docs fs web",
	} {
		if got := order(query); got != want {
			t.Errorf("%q: %s, want %s", query, got, want)
		}
	}
	expect(t, h.get(t, "/servers?sort=health"), 200, `aria-sort="ascending"><a class="sort" href="/servers?sort=health&amp;dir=desc"`)
}

func TestCredentialsAreWriteOnly(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example", CredentialHeaders: map[string]string{"token": "Authorization"}})
	secret := "Bearer super-secret-upstream-token"
	if rec := h.post(t, "/servers/web/credentials/set", url.Values{"name": {"token"}, "value": {secret}}); rec.Code != 303 || rec.Header().Get("Location") != "/servers/web?done=set#credentials" {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if creds, _ := h.store.Credentials(ctx, "web"); creds["token"] != secret {
		t.Fatal("not stored")
	}
	for _, path := range []string{"/servers", "/servers/web", "/status", "/assignments", "/activity", "/principals"} {
		rec := h.get(t, path)
		if strings.Contains(rec.Body.String(), "super-secret") {
			t.Fatalf("%s shows the credential", path)
		}
	}
	expect(t, h.get(t, "/servers/web"), 200, `<span class="pill c-set">set</span>`, "Clear token")
	expect(t, h.post(t, "/servers/web/credentials/set", url.Values{"name": {"nope"}, "value": {"x"}}), 400, "declares no credential")
	expect(t, h.post(t, "/servers/web/credentials/set", url.Values{"name": {"token"}, "value": {""}}), 400)
	if rec := h.post(t, "/servers/web/credentials/clear", url.Values{"name": {"token"}}); rec.Code != 303 {
		t.Fatalf("clear: %d", rec.Code)
	}
	if creds, _ := h.store.Credentials(ctx, "web"); len(creds) != 0 {
		t.Fatal("not cleared")
	}
}

var tokenPattern = regexp.MustCompile(`ilk_[A-Za-z0-9_-]{43}`)

func TestTokenShownOnce(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	rec := h.post(t, "/principals", url.Values{"name": {"dev-laptop"}})
	expect(t, rec, 200, "shown only once", "ilekun.dev-laptop", "claude mcp add --transport http ilekun &#39;https://ilekun.example/mcp&#39;",
		"codex mcp add ilekun --url &#39;https://ilekun.example/mcp&#39; --bearer-token-env-var ILEKUN_TOKEN", "export ILEKUN_TOKEN=")
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token page cacheable")
	}
	token := tokenPattern.FindString(rec.Body.String())
	if token == "" {
		t.Fatal("token not shown")
	}
	if p, ok, _ := h.store.ResolveToken(ctx, token); !ok || p.ID != "ilekun.dev-laptop" {
		t.Fatal("shown token does not resolve")
	}
	for _, path := range []string{"/principals", "/assignments", "/status", "", "/servers"} {
		if strings.Contains(h.get(t, path).Body.String(), token) || tokenPattern.MatchString(h.get(t, path).Body.String()) {
			t.Fatalf("%s shows a token again", path)
		}
	}
	expect(t, h.post(t, "/principals", url.Values{"name": {"dev-laptop"}}), 409, "already exists")
	expect(t, h.post(t, "/principals", url.Values{"name": {"Bad_Name"}}), 400, "principal name must match")
	expect(t, h.post(t, "/principals", url.Values{"name": {"gateway"}}), 400, "reserved", "ilekun.gateway is Ilekun&#39;s own discovery identity")
	expect(t, h.get(t, "/principals"), 200, "<code>gateway</code> is reserved")

	rec = h.post(t, "/principals/dev-laptop/rotate", nil)
	expect(t, rec, 200, "New token")
	rotated := tokenPattern.FindString(rec.Body.String())
	if rotated == "" || rotated == token {
		t.Fatal("rotation did not show a new token")
	}
	if _, ok, _ := h.store.ResolveToken(ctx, token); ok {
		t.Fatal("old token valid after rotation")
	}
	if rec := h.post(t, "/principals/dev-laptop/revoke", nil); rec.Code != 303 {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if _, ok, _ := h.store.ResolveToken(ctx, rotated); ok {
		t.Fatal("revoked token valid")
	}
	h.post(t, "/principals/dev-laptop/disable", nil)
	if p, _, _ := h.store.GetTokenPrincipal(ctx, "dev-laptop"); p.Enabled {
		t.Fatal("not disabled")
	}
	h.post(t, "/principals/dev-laptop/enable", nil)
	if p, _, _ := h.store.GetTokenPrincipal(ctx, "dev-laptop"); !p.Enabled {
		t.Fatal("not enabled")
	}
	expect(t, h.post(t, "/principals/ghost/rotate", nil), 404)

	// Agents are not added in Ilekun: the route is gone.
	if rec := h.post(t, "/agents", url.Values{"id": {"agent-b"}}); rec.Code != 404 && rec.Code != 405 {
		t.Fatalf("POST /agents: %d", rec.Code)
	}
	h.store.AddProfile(ctx, "agent-b", "hooks", "")
	expect(t, h.post(t, "/agents/agent-b/delete", nil), 303)
	if ok, _ := h.store.HasProfile(ctx, "agent-b", "hooks"); ok {
		t.Fatal("the removed agent's profile survived")
	}
	// Nothing left in Ilekun for agent-b: a second removal finds nothing.
	expect(t, h.post(t, "/agents/agent-b/delete", nil), 404)

	expect(t, h.post(t, "/principals/dev-laptop/delete", nil), 303)
	if _, ok, _ := h.store.GetTokenPrincipal(ctx, "dev-laptop"); ok {
		t.Fatal("token principal not deleted")
	}
	expect(t, h.post(t, "/principals/dev-laptop/delete", nil), 404)
}

func TestAssignments(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example"})

	if rec := h.post(t, "/assignments", url.Values{"principal": {"agent-b"}, "server": {"web"}, "assign": {"1"}}); rec.Code != 303 {
		t.Fatalf("form assign: %d %s", rec.Code, rec.Body)
	}
	if ok, _ := h.store.IsAssigned(ctx, "agent-b", "web"); !ok {
		t.Fatal("not assigned")
	}
	expect(t, h.get(t, "/assignments"), 200, `aria-pressed="true"`)

	api := func(body, contentType string, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/api/assignments", strings.NewReader(body))
		r.RemoteAddr = proxyIP
		setIdentity(r)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", contentType)
		if csrf {
			r.Header.Set(CSRFHeader, h.ui.csrfToken(operator))
		}
		rec := httptest.NewRecorder()
		h.ui.ServeHTTP(rec, r)
		return rec
	}
	expect(t, api(`{"principal":"agent-b","server":"web","assigned":false}`, "application/json", true), 200, `"assigned":false`)
	if ok, _ := h.store.IsAssigned(ctx, "agent-b", "web"); ok {
		t.Fatal("api unassign failed")
	}
	expect(t, api(`{"principal":"agent-b","server":"ilekun","assigned":true}`, "application/json", true), 200, `"assigned":true`)
	expect(t, api(`{"principal":"agent-b","server":"nebartva","assigned":true}`, "application/json", true), 400, "always on")
	expect(t, api(`{"principal":"agent-b","server":"nebartva","assigned":false}`, "application/json", true), 400, "can't be assigned or unassigned")
	expect(t, h.post(t, "/assignments", url.Values{"principal": {"agent-b"}, "server": {"nebartva"}, "assign": {"0"}}), 400, "always on for every agent")
	expect(t, api(`{"principal":"agent-b","server":"ghost","assigned":true}`, "application/json", true), 404)
	expect(t, api(`{"principal":"agent-b","server":"web","assigned":true}`, "application/json", false), 403)
	expect(t, api(`{"principal":"agent-b","server":"web","assigned":true}`, "text/plain", true), 415)
	expect(t, api(`{"principal":"agent-b", "server":"web", "assigned":true, "", "x":1}`, "application/json", true), 400)

	// An agent Nebartva does not register is refused, by the form
	// and the API alike, and nothing is assigned.
	expect(t, h.post(t, "/assignments", url.Values{"principal": {"stranger"}, "server": {"web"}, "assign": {"1"}}), 400, "not registered in Nebartva")
	expect(t, api(`{"principal":"stranger","server":"web","assigned":true}`, "application/json", true), 400, "not registered in Nebartva")
	if ok, _ := h.store.IsAssigned(ctx, "stranger", "web"); ok {
		t.Fatal("assigned an unregistered agent")
	}
	// Nebartva unreachable: refused too, never accepted on a guess.
	h.agents.set(core.ErrNebartvaUnavailable)
	if rec := h.post(t, "/assignments", url.Values{"principal": {"agent-b"}, "server": {"web"}, "assign": {"1"}}); rec.Code < 400 {
		t.Fatalf("assigned while Nebartva is unreachable: %d", rec.Code)
	}
	expect(t, h.get(t, "/assignments"), 200, "agent list could not be read")
	h.agents.set(nil, core.Agent{ID: "agent-b", Enabled: true})

	// State left for an agent Nebartva no longer lists still gets a row,
	// marked as such.
	h.store.Assign(ctx, "stranger", "web")
	expect(t, h.get(t, "/assignments"), 200, "stranger", "not registered in Nebartva")
	// With the list unreadable, no agent is called unregistered: its column
	// stays, but says only that the list is unavailable.
	h.agents.set(core.ErrNebartvaUnavailable)
	body := h.get(t, "/assignments").Body.String()
	if !strings.Contains(body, "stranger") || !strings.Contains(body, "agent list unavailable") || strings.Contains(body, "not registered in Nebartva") {
		t.Fatalf("assignments with the agent list unreadable: %s", body)
	}
}

// TestPrincipalsNoStraysWhenListUnreadable checks that a failed agent-list
// read never offers to remove agents: with no list, no agent is known to be
// missing from it, so the "no longer lists" section stays away.
func TestPrincipalsNoStraysWhenListUnreadable(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example"})
	h.agents.set(nil, core.Agent{ID: "agent-b", Enabled: true})
	h.store.Assign(ctx, "agent-b", "web")
	h.store.Assign(ctx, "stranger", "web")
	// Readable: only the agent Nebartva lacks is a stray.
	body := h.get(t, "/principals").Body.String()
	if !strings.Contains(body, `id="s-stranger"`) || strings.Contains(body, `id="s-agent-b"`) {
		t.Fatalf("strays with the list readable: %s", body)
	}
	for _, err := range []error{core.ErrNebartvaUnavailable, core.ErrAgentListNotPermitted} {
		h.agents.set(err)
		body := h.get(t, "/principals").Body.String()
		if !strings.Contains(body, "agent list could not be read") {
			t.Fatalf("%v: no error notice: %s", err, body)
		}
		// No agent row at all, so no Remove either: neither listed agents
		// (there is no list) nor strays.
		if strings.Contains(body, "/agents/") || strings.Contains(body, "no longer lists") || strings.Contains(body, `id="s-`) {
			t.Fatalf("%v: agents offered for removal with the list unreadable: %s", err, body)
		}
	}
}

// TestLockedNebartvaRow checks the nebartva row: first, ticked for every
// column including profiles, and without a toggle anywhere.
func TestLockedNebartvaRow(t *testing.T) {
	h := newHarness(t, nil)
	h.agents.set(nil, core.Agent{ID: "agent-b", Enabled: true})
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example"})
	h.store.CreateTokenPrincipal(ctx, "workstation")
	if _, err := h.store.AddProfile(ctx, "agent-b", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	body := h.get(t, "/assignments").Body.String()
	rows := strings.Split(body, "<tr")
	var locked string
	for i, row := range rows {
		if strings.Contains(row, `data-locked`) {
			if i != 2 { // rows[0] precedes the table, rows[1] is the header
				t.Fatalf("nebartva is row %d", i-1)
			}
			locked = row
		}
	}
	if !strings.Contains(locked, `<span class="alias">Grant tools</span>`) || !strings.Contains(locked, `<span class="dname mono">nebartva</span>`) || strings.Contains(locked, "<form") || strings.Contains(locked, "<button") {
		t.Fatalf("locked row: %s", locked)
	}
	for _, id := range []string{"agent-b", "agent-b@hooks", "ilekun.workstation"} {
		if !strings.Contains(locked, `<td class="cell locked`) || !strings.Contains(locked, `aria-label="`+id+` × nebartva: always on"`) {
			t.Fatalf("no locked cell for %s: %s", id, locked)
		}
	}
	if strings.Count(locked, `class="lock on"`) != 3 {
		t.Fatalf("locked cells: %s", locked)
	}
	if strings.Contains(body, `name="server" value="nebartva"`) {
		t.Fatal("a nebartva toggle is rendered")
	}
	if !strings.Contains(body, `name="server" value="ilekun"`) || !strings.Contains(body, `name="server" value="web"`) {
		t.Fatal("other rows lost their toggles")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type testLog struct{ t *testing.T }

func (l testLog) Write(b []byte) (int, error) {
	l.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

// gatewayEngine reports Nebartva-kind servers as the gateway listing leaves
// them: one listed by ilekun.gateway, one that needs a grant to list.
type gatewayEngine struct{ fakeEngine }

func (gatewayEngine) Health() []core.ServerHealth {
	now := time.Now()
	return []core.ServerHealth{
		{Alias: "docs", State: core.HealthHealthy, Detail: "Listed 1 tool as ilekun.gateway.", CheckedAt: now, ToolsKnown: true, ToolCount: 1, ListedAt: now},
		{Alias: "vault", State: core.HealthNeedsGrant, Detail: "Answers ilekun.gateway but needs a grant to list its tools: Nebartva grant required: vault.list.",
			CheckedAt: now, LastError: "listing as ilekun.gateway refused: Nebartva grant required: vault.list", LastErrAt: now},
	}
}

func (gatewayEngine) ToolListing(alias string) (core.ToolListing, bool) {
	if alias != "docs" {
		return core.ToolListing{}, false
	}
	return core.ToolListing{Alias: alias, At: time.Now(), Tools: []json.RawMessage{json.RawMessage(`{"name":"search_knowledge"}`)}}, true
}

func TestGatewayListingOnServerPages(t *testing.T) {
	h := newHarnessWith(t, gatewayEngine{}, `nebartva:
  authority_url: https://nebartva.example
  service_token: test-service-token-0123456789abcdef
  validation_token: test-validation-token-0123456789abcdef
`)
	ctx := context.Background()
	for _, alias := range []string{"docs", "vault"} {
		if _, err := h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: alias, Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://" + alias + ".example/mcp",
			NebartvaService: alias, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, h.get(t, "/servers"), 200, `class="pill solid h-healthy"`, `class="pill solid h-needs_grant">needs grant</span>`, "need a grant to list")
	expect(t, h.get(t, "/servers/docs"), 200, "search_knowledge", "by Ilekun as <span class=\"mono\">ilekun.gateway</span>",
		"listing as <span class=\"mono\">ilekun.gateway</span>, Ilekun's discovery identity, every 30 minutes")
	expect(t, h.get(t, "/servers/vault"), 200, "needs grant", "Nebartva grant required: vault.list", "the server wants a grant to list")
	// The identity is no principal and can't be assigned.
	expect(t, h.get(t, "/principals"), 200)
	if strings.Contains(h.get(t, "/principals").Body.String(), "ilekun.gateway") || strings.Contains(h.get(t, "/assignments").Body.String(), `data-principal="ilekun.gateway"`) {
		t.Fatal("the gateway identity is listed as a principal")
	}
}

func TestToolGrantsThroughUI(t *testing.T) {
	h := newHarness(t, fakeEngine{tools: []json.RawMessage{
		json.RawMessage(`{"name":"delete_repo","description":"Delete a repository."}`),
		json.RawMessage(`{"name":"list_issues","annotations":{"readOnlyHint":true}}`),
	}})
	ctx := context.Background()
	if _, err := h.store.CreateServer(ctx, core.Server{Description: "GitHub.", Alias: "gh", Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://gh.example/mcp", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	expect(t, h.get(t, "/servers/gh"), 200, `id="grants"`, `href="/servers/gh/grants"`, "Manage tool grants")
	expect(t, h.get(t, "/servers/gh/grants"), 200, `id="grant-matrix"`, `data-tool="delete_repo"`, `data-tool="list_issues"`,
		`class="matrix" id="grant-matrix"`, `aria-label="delete_repo × write"`, "by hint", "default: needs write", "default: needs read")

	expect(t, h.post(t, "/servers/gh/grants/add", url.Values{"name": {"admin"}, "description": {"Deletes repositories."}}), http.StatusSeeOther)
	expect(t, h.post(t, "/servers/gh/grants/add", url.Values{"name": {"write"}, "description": {"x"}}), http.StatusBadRequest, "built in")
	expect(t, h.post(t, "/servers/gh/grants/tools", url.Values{"tool": {"delete_repo", "list_issues"}, "grant:delete_repo": {"admin"}, "grant:list_issues": {""}}), http.StatusSeeOther)
	srv, _, _ := h.store.Server(ctx, "gh")
	if srv.ToolGrants.Tools["delete_repo"] != "admin" || len(srv.ToolGrants.Tools) != 1 {
		t.Fatalf("policy %+v", srv.ToolGrants)
	}
	page := h.get(t, "/servers/gh/grants")
	expect(t, page, 200, "Deletes repositories.", `class="toggle on" data-grant="admin"`, "needs admin")

	// A matrix cell sets one tool's grant in place.
	set := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://ilekun.example/api/servers/gh/tool-grants", strings.NewReader(body))
		r.RemoteAddr = proxyIP
		setIdentity(r)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(CSRFHeader, h.ui.csrfToken(operator))
		rec := httptest.NewRecorder()
		h.ui.ServeHTTP(rec, r)
		return rec
	}
	expect(t, set(`{"tool":"list_issues","grant":"closed","read_only":true}`), 200, `"assigned":"closed"`, `"needs":"closed"`)
	expect(t, set(`{"tool":"list_issues","grant":"","read_only":true}`), 200, `"assigned":""`, `"needs":"read"`)
	expect(t, set(`{"tool":"list_issues","grant":"nope"}`), 400)
	expect(t, set(`{"grant":"read"}`), 400)

	// Saving the definition keeps the policy.
	expect(t, h.post(t, "/servers/gh", url.Values{"display_name": {"GitHub"}, "description": {"GitHub."}, "kind": {"granted"}, "transport": {"http"}, "url": {"https://gh.example/mcp"},
		"generation": {"auto"}, "isolation": {"shared"}, "allow_temporary_access": {"on"}}), http.StatusSeeOther)
	if srv, _, _ := h.store.Server(ctx, "gh"); srv.ToolGrants.Tools["delete_repo"] != "admin" {
		t.Fatalf("a definition save dropped the policy: %+v", srv.ToolGrants)
	}

	// Removing the grant sends its tools back to read or write.
	expect(t, h.post(t, "/servers/gh/grants/remove", url.Values{"name": {"admin"}}), http.StatusSeeOther)
	if srv, _, _ := h.store.Server(ctx, "gh"); !srv.ToolGrants.Empty() {
		t.Fatalf("after removal %+v", srv.ToolGrants)
	}

	// One catch-all grant for unassigned tools, then open one tool;
	// removing the catch-all closes the rest instead of opening them to
	// read or write.
	expect(t, h.post(t, "/servers/gh/grants/add", url.Values{"name": {"extra"}, "description": {"Everything else."}}), http.StatusSeeOther)
	expect(t, h.post(t, "/servers/gh/grants/unassigned", url.Values{"unassigned": {"extra"}}), http.StatusSeeOther)
	expect(t, h.get(t, "/servers/gh/grants"), 200, `aria-pressed="true" aria-label="Default × extra"`, "default: needs extra")
	rec := h.post(t, "/servers/gh/grants/tools", url.Values{"tool": {"list_issues"}, "grant:list_issues": {"read"}})
	expect(t, rec, http.StatusSeeOther)
	if loc := rec.Header().Get("Location"); !strings.HasSuffix(loc, "#tool-list_issues") {
		t.Fatalf("redirect %q", loc)
	}
	srv, _, _ = h.store.Server(ctx, "gh")
	if srv.ToolGrants.Unassigned != "extra" || srv.ToolGrants.Tools["list_issues"] != "read" || len(srv.ToolGrants.Tools) != 1 {
		t.Fatalf("catch-all policy %+v", srv.ToolGrants)
	}
	expect(t, h.post(t, "/servers/gh/grants/remove", url.Values{"name": {"extra"}}), http.StatusSeeOther)
	if srv, _, _ := h.store.Server(ctx, "gh"); srv.ToolGrants.Unassigned != "closed" {
		t.Fatalf("removing the catch-all didn't close: %+v", srv.ToolGrants)
	}
	expect(t, h.get(t, "/servers/gh/grants"), 200, `aria-pressed="true" aria-label="Default × closed"`)
	expect(t, h.get(t, "/servers/gh"), 200, "Tools on <em>Default</em> need closed")
	// A server of another kind has no tool grants page.
	if _, err := h.store.CreateServer(ctx, core.Server{Description: "Open.", Alias: "op", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://op.example/mcp", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	expect(t, h.get(t, "/servers/op/grants"), http.StatusSeeOther)
	expect(t, h.post(t, "/servers/gh/grants/unassigned", url.Values{"unassigned": {"nope"}}), http.StatusBadRequest)
}

// companionEngine reports one server advertising companion routes and one
// advertising none.
type companionEngine struct{ gatewayEngine }

func (companionEngine) CompanionRoutes(alias string) (core.CompanionRoutes, bool) {
	switch alias {
	case "docs":
		return core.CompanionRoutes{Origin: "https://docs.example", Routes: []string{"POST /v1/password/prepare", "POST /v1/password/acquire"}, SeenAt: time.Now()}, true
	case "vault":
		return core.CompanionRoutes{Origin: "https://vault.example", SeenAt: time.Now()}, true
	}
	return core.CompanionRoutes{}, false
}

func TestCompanionSigningOnServerPages(t *testing.T) {
	h := newHarnessWith(t, companionEngine{}, `nebartva:
  authority_url: https://nebartva.example
  service_token: test-service-token-0123456789abcdef
  validation_token: test-validation-token-0123456789abcdef
`)
	ctx := context.Background()
	for _, alias := range []string{"docs", "vault", "fresh"} {
		if _, err := h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: alias, Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://" + alias + ".example/mcp",
			NebartvaService: alias, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example"}); err != nil {
		t.Fatal(err)
	}
	expect(t, h.get(t, "/servers"), 200, ">Companion signing<", `data-label="Companion signing" data-v="2"`, ">2 routes</span>",
		`title="POST /v1/password/prepare, POST /v1/password/acquire"`, `data-label="Companion signing" data-v="0"`, "none advertised",
		`data-label="Companion signing" data-v="-1"`, "not seen yet", "Only Nebartva-authorized servers advertise companion routes")
	expect(t, h.get(t, "/servers?sort=companion&dir=desc"), 200, `aria-sort="descending"`)
	expect(t, h.get(t, "/servers/docs"), 200, `id="companion"`, "Always on.", "pw.oripoto/companion-http",
		`<span class="mono">https://docs.example</span>`, "<code>POST /v1/password/prepare</code>", "<code>POST /v1/password/acquire</code>")
	expect(t, h.get(t, "/servers/vault"), 200, "The server advertises no companion routes.")
	expect(t, h.get(t, "/servers/fresh"), 200, "Not seen yet.")
	if strings.Contains(h.get(t, "/servers/web").Body.String(), `id="companion"`) {
		t.Fatal("companion panel on a server that can't advertise")
	}
}

func TestConnectCommandsWithoutRotation(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	p, token, err := h.store.CreateTokenPrincipal(ctx, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	h.store.AddProfile(ctx, "ilekun.laptop", "ci", "")
	h.store.AddProfile(ctx, "auden", "hooks", "")

	// The principals page links both, but not the agent's profile: agents
	// sign their requests and hold no token.
	expect(t, h.get(t, "/principals"), 200, `href="/principals/laptop/connect"`, `href="/profiles/ilekun.laptop/ci/connect"`)
	if strings.Contains(h.get(t, "/principals").Body.String(), "/profiles/auden/hooks/connect") {
		t.Fatal("an agent's profile offers token commands")
	}

	rec := h.get(t, "/principals/laptop/connect")
	expect(t, rec, 200, "Connect ilekun.laptop", p.ActiveToken.ID,
		`claude mcp add --transport http ilekun &#39;https://ilekun.example/mcp&#39; --header "Authorization: Bearer $ILEKUN_TOKEN"`,
		"codex mcp add ilekun --url &#39;https://ilekun.example/mcp&#39; --bearer-token-env-var ILEKUN_TOKEN")
	if strings.Contains(rec.Body.String(), token) || tokenPattern.MatchString(rec.Body.String()) {
		t.Fatal("connect page shows a token")
	}
	// Viewing the commands leaves the token working.
	if _, ok, _ := h.store.ResolveToken(ctx, token); !ok {
		t.Fatal("viewing the commands changed the token")
	}

	rec = h.get(t, "/profiles/ilekun.laptop/ci/connect")
	expect(t, rec, 200, "Connect ilekun.laptop@ci",
		`claude mcp add --transport http ilekun-ci &#39;https://ilekun.example/mcp/p/ci&#39; --header "Authorization: Bearer $ILEKUN_TOKEN"`,
		"codex mcp add ilekun-ci --url &#39;https://ilekun.example/mcp/p/ci&#39; --bearer-token-env-var ILEKUN_TOKEN")
	if tokenPattern.MatchString(rec.Body.String()) {
		t.Fatal("profile connect page shows a token")
	}

	expect(t, h.get(t, "/principals/ghost/connect"), 404)
	expect(t, h.get(t, "/profiles/ilekun.laptop/nope/connect"), 404)
	expect(t, h.get(t, "/profiles/auden/hooks/connect"), 404)

	// Without a token the page says so instead of implying the commands work.
	h.store.RevokeToken(ctx, "laptop")
	expect(t, h.get(t, "/principals/laptop/connect"), 200, "ilekun.laptop has no token.")
}

// The copy buttons copy a snippet's decoded text, so the commands are
// checked as the clipboard gets them: the URL must be one shell argument
// for an IPv6 origin, whose brackets are glob characters, and for a host
// with an apostrophe, which the origin validators accept. The token page
// renders the same connect-commands template.
func TestConnectCommandsQuoteTheURL(t *testing.T) {
	for _, tc := range []struct{ origin, host, url string }{
		{"https://[fd00::1]:8443", "[fd00::1]:8443", "'https://[fd00::1]:8443/mcp'"},
		{"https://o'brien.example", "o'brien.example", `'https://o'\''brien.example/mcp'`},
	} {
		t.Run(tc.host, func(t *testing.T) {
			h := newHarnessOrigin(t, nil, tc.origin, strings.Replace(defaultBrowser, "host: ilekun.example", "host: \""+tc.host+"\"", 1), "")
			ctx := context.Background()
			if _, _, err := h.store.CreateTokenPrincipal(ctx, "laptop"); err != nil {
				t.Fatal(err)
			}
			h.store.AddProfile(ctx, "ilekun.laptop", "ci", "")

			body := h.get(t, "/principals/laptop/connect").Body.String()
			if got, want := snippet(t, body, "claude"), "claude mcp add --transport http ilekun "+tc.url+` --header "Authorization: Bearer $ILEKUN_TOKEN"`; got != want {
				t.Fatalf("Claude Code command\n got %s\nwant %s", got, want)
			}
			if got, want := snippet(t, body, "codex"), "codex mcp add ilekun --url "+tc.url+" --bearer-token-env-var ILEKUN_TOKEN"; got != want {
				t.Fatalf("Codex command\n got %s\nwant %s", got, want)
			}
			// A profile's URL is quoted the same way.
			profileURL := strings.TrimSuffix(tc.url, "'") + "/p/ci'"
			body = h.get(t, "/profiles/ilekun.laptop/ci/connect").Body.String()
			if got := snippet(t, body, "codex"); !strings.Contains(got, " --url "+profileURL+" ") {
				t.Fatalf("profile Codex command %s lacks %s", got, profileURL)
			}
		})
	}
}

// snippet returns the text of the snippet-<id> block as the browser
// decodes it, which is what its Copy button puts on the clipboard.
func snippet(t *testing.T, body, id string) string {
	t.Helper()
	m := regexp.MustCompile(`<pre class="log" id="snippet-` + id + `">([^<]*)</pre>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no snippet-%s in %s", id, body)
	}
	return strings.TrimSpace(html.UnescapeString(m[1]))
}

// A shell reads each quoted value back unchanged, as one argument.
func TestShellQuote(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, s := range []string{"https://ilekun.example/mcp", "https://[fd00::1]:8443/mcp", "https://o'brien.example/mcp", "''", "a b*c$HOME\\`x\"", ""} {
		out, err := exec.Command(sh, "-c", "printf '%s|' "+shellQuote(s)).Output()
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if string(out) != s+"|" {
			t.Fatalf("%q came back as %q", s, out)
		}
	}
}

func TestProfilesThroughUI(t *testing.T) {
	h := newHarness(t, nil)
	h.agents.set(nil, core.Agent{ID: "auden", Enabled: true}, core.Agent{ID: "zed", Enabled: true})
	ctx := context.Background()
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://web.example"})
	h.store.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "mail", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://mail.example"})
	if _, _, err := h.store.CreateTokenPrincipal(ctx, "workstation"); err != nil {
		t.Fatal(err)
	}

	expect(t, h.get(t, "/principals"), 200, `id="profiles"`, `action="/profiles"`, `<option value="auden">`, `<option value="ilekun.workstation">`, "No profiles.")
	rec := h.post(t, "/profiles", url.Values{"principal": {"auden"}, "name": {"nightly-jobs"}, "note": {"Nightly jobs"}})
	if rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "done=profile-added") {
		t.Fatalf("add profile: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := h.post(t, "/profiles", url.Values{"principal": {"ilekun.workstation"}, "name": {"ci"}}); rec.Code != 303 {
		t.Fatalf("add token principal profile: %d %s", rec.Code, rec.Body)
	}
	expect(t, h.post(t, "/profiles", url.Values{"principal": {"auden"}, "name": {"Bad Name"}}), 400, "profile name must match")
	expect(t, h.post(t, "/profiles", url.Values{"principal": {"ilekun.ghost"}, "name": {"x"}}), 404)
	expect(t, h.get(t, "/principals?done=profile-added"), 200, "Profile added.", "https://ilekun.example/mcp/p/nightly-jobs", "Nightly jobs",
		`action="/profiles/auden/nightly-jobs/delete"`, "https://ilekun.example/mcp/p/ci")

	// The matrix: each profile is a column right after its principal's,
	// and toggles assign to the profile's key.
	if rec := h.post(t, "/assignments", url.Values{"principal": {"auden@nightly-jobs"}, "server": {"web"}, "assign": {"1"}}); rec.Code != 303 {
		t.Fatalf("assign to a profile by form: %d %s", rec.Code, rec.Body)
	}
	if ok, _ := h.store.IsAssigned(ctx, "auden@nightly-jobs", "web"); !ok {
		t.Fatal("profile not assigned")
	}
	if ok, _ := h.store.IsAssigned(ctx, "auden", "web"); ok {
		t.Fatal("the profile's assignment went to the principal")
	}
	expect(t, h.post(t, "/assignments", url.Values{"principal": {"auden@nope"}, "server": {"web"}, "assign": {"1"}}), 404)
	body := h.get(t, "/assignments").Body.String()
	order := regexp.MustCompile(`<th scope="col" class="col[^"]*" data-principal="([^"]+)"`).FindAllStringSubmatch(body, -1)
	var got []string
	for _, m := range order {
		got = append(got, m[1])
	}
	if want := "auden,auden@nightly-jobs,zed,ilekun.workstation,ilekun.workstation@ci"; strings.Join(got, ",") != want {
		t.Fatalf("matrix columns %v, want %s", got, want)
	}
	expect(t, h.get(t, "/assignments"), 200, `class="col profile"`, `href="/principals#p-auden~nightly-jobs"`, `>auden@<wbr>nightly-<wbr>jobs</a>`, `aria-label="auden@nightly-jobs × web"`, `class="col group-start"`)

	// Removing the profile removes its column and assignments.
	rec = h.post(t, "/profiles/auden/nightly-jobs/delete", nil)
	if rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "profile-removed") {
		t.Fatalf("remove profile: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if ok, _ := h.store.IsAssigned(ctx, "auden@nightly-jobs", "web"); ok {
		t.Fatal("assignment survived its profile")
	}
	if strings.Contains(h.get(t, "/assignments").Body.String(), "nightly-jobs") {
		t.Fatal("removed profile still has a column")
	}
	expect(t, h.get(t, "/status"), 200, "https://ilekun.example/mcp", "https://ilekun.example/mcp/p/&lt;profile&gt;", "/mcp/p/*")

	h.store.Record(core.Activity{At: time.Now(), PrincipalID: "ilekun.workstation", Profile: "ci", Alias: "web", Method: "tools/call", Name: "x", Outcome: "ok"})
	waitFor(t, func() bool { return strings.Contains(h.get(t, "/activity").Body.String(), "profile-of") })
	expect(t, h.get(t, "/activity"), 200, `<span class="mono">ci</span>`)
}
