package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fakes"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

var stdioBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ilekun-fixture-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stdioBin = filepath.Join(dir, "fixture-stdio")
	cmd := exec.Command("go", "build", "-o", stdioBin, "./internal/fixture/cmd/fixture-stdio")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building stdio fixture: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// env is an engine over real HTTP with in-memory fakes.
type env struct {
	t        *testing.T
	cat      *fakes.Catalog
	auth     *fakes.Auth
	att      *fakes.Attester
	sessions *fakes.Sessions
	tasks    *fakes.Tasks
	act      *fakes.Activity
	key      []byte
	dataDir  string
	// healthEvery is EngineOptions.HealthInterval; -1 unless a test sets it
	// before restart.
	healthEvery time.Duration
	// listings is EngineOptions.Listings.
	listings    core.ListingStore
	grantStatus core.GrantStatusReader
	// gateway is EngineOptions.Gateway; zero unless a test sets it before
	// restart.
	gateway core.Principal
	// logger is EngineOptions.Logger; nil (discard) unless a test sets it
	// before restart.
	logger *slog.Logger

	mu  sync.Mutex
	eng *Engine
	srv *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{
		t:        t,
		cat:      fakes.NewCatalog(),
		auth:     fakes.NewAuth(),
		att:      fakes.NewAttester(),
		sessions: fakes.NewSessions(),
		tasks:    fakes.NewTasks(),
		act:      fakes.NewActivity(),
		key:      make([]byte, 32),
		dataDir:  t.TempDir(),

		healthEvery: -1,
	}
	_, _ = rand.Read(e.key)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		eng := e.eng
		e.mu.Unlock()
		eng.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(e.srv.Close)
	e.start()
	t.Cleanup(func() {
		e.mu.Lock()
		eng := e.eng
		e.mu.Unlock()
		_ = eng.Close()
	})
	return e
}

func (e *env) start() {
	eng, err := newEngine(core.EngineOptions{
		Catalog:      e.cat,
		GrantStatus:  e.grantStatus,
		Auth:         e.auth,
		Attester:     e.att,
		Gateway:      e.gateway,
		Sessions:     e.sessions,
		Tasks:        e.tasks,
		Activity:     e.act,
		Listings:     e.listings,
		StateKey:     e.key,
		DataDir:      e.dataDir,
		StdioBaseEnv: os.Environ(),
		// Background checks would add upstream traffic the tests count;
		// health tests turn them on.
		HealthInterval: e.healthEvery,
		Name:           "ilekun-test",
		Version:        "0",
		Logger:         e.logger,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.eng = eng
	e.mu.Unlock()
}

// restart replaces the engine, keeping stores and the URL.
func (e *env) restart() {
	e.mu.Lock()
	old := e.eng
	e.mu.Unlock()
	_ = old.Close()
	e.start()
}

func (e *env) engine() *Engine {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.eng
}

// principal registers a token principal and returns its bearer token.
func (e *env) principal(name string) (string, core.Principal) {
	p := core.Principal{Kind: core.PrincipalToken, ID: "ilekun." + name, RuntimeID: "ilekun", TokenID: "tid-" + name}
	tok := "ilk_" + name
	e.auth.AddToken(tok, p)
	return tok, p
}

func (e *env) httpFixture(alias, era string, kind core.ServerKind) *fixture.Server {
	e.t.Helper()
	f := fixture.New(fixture.Options{Era: era, Name: alias})
	hs := httptest.NewServer(f.Handler())
	e.t.Cleanup(hs.Close)
	e.t.Cleanup(f.Close)
	s := core.Server{Description: "Test MCP server.",
		Alias: alias, DisplayName: alias, Kind: kind, Transport: core.TransportHTTP,
		URL: hs.URL, Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1,
	}
	if kind == core.KindNebartva {
		s.NebartvaService = "svc-" + alias
	}
	e.cat.SetServer(s)
	return f
}

func (e *env) stdioFixture(alias, era string) {
	e.cat.SetServer(core.Server{Description: "Test MCP server.",
		Alias: alias, DisplayName: alias, Kind: core.KindOpen, Transport: core.TransportStdio,
		Command: []string{stdioBin, "-era", era, "-name", alias}, Generation: "auto",
		Isolation: "shared", Enabled: true, Revision: 1,
	})
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// connect opens an SDK client session as the token's principal. version ""
// is the modern protocol.
func (e *env) connect(token, version string, opts *sdk.ClientOptions) *sdk.ClientSession {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1"}, opts)
	var so *sdk.ClientSessionOptions
	if version != "" {
		so = &sdk.ClientSessionOptions{ProtocolVersion: version}
	}
	hc := &http.Client{Transport: bearer{token, http.DefaultTransport}}
	cs, err := c.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: e.srv.URL, HTTPClient: hc}, so)
	if err != nil {
		e.t.Fatalf("connect %q: %v", version, err)
	}
	e.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolText(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatalf("empty tool result: %+v", res)
	}
	tc, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("content is %T", res.Content[0])
	}
	return tc.Text
}

// rawResp is a raw HTTP exchange's outcome.
type rawResp struct {
	status int
	header http.Header
	msgs   []*wire.Message
	body   []byte
}

func (r rawResp) last() *wire.Message {
	if len(r.msgs) == 0 {
		return nil
	}
	return r.msgs[len(r.msgs)-1]
}

// post sends one raw JSON-RPC message and reads the whole answer.
func (e *env) post(token string, header map[string]string, msg any) rawResp {
	e.t.Helper()
	b, _ := json.Marshal(msg)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := rawResp{status: resp.StatusCode, header: resp.Header}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		r := wire.NewSSEReader(resp.Body, 1<<24)
		for {
			ev, err := r.Next()
			if err != nil {
				break
			}
			if m, err := wire.Decode(ev.Data); err == nil {
				out.msgs = append(out.msgs, m)
			}
		}
		return out
	}
	out.body, _ = io.ReadAll(resp.Body)
	if m, err := wire.Decode(out.body); err == nil {
		out.msgs = append(out.msgs, m)
	}
	return out
}

var modernCaps = map[string]any{"extensions": map[string]any{wire.ExtTasks: map[string]any{}}}

// modern builds a modern request with its headers.
func modern(id any, method string, params map[string]any, caps map[string]any) (map[string]string, map[string]any) {
	if params == nil {
		params = map[string]any{}
	}
	if caps == nil {
		caps = map[string]any{}
	}
	params["_meta"] = map[string]any{
		wire.MetaProtocolVersion:    wire.VersionModern,
		wire.MetaClientCapabilities: caps,
		wire.MetaClientInfo:         map[string]any{"name": "raw", "version": "1"},
	}
	h := map[string]string{"MCP-Protocol-Version": wire.VersionModern, "Mcp-Method": method}
	switch method {
	case "tools/call", "prompts/get":
		h["Mcp-Name"] = wire.EncodeHeaderValue(params["name"].(string))
	case "resources/read":
		h["Mcp-Name"] = wire.EncodeHeaderValue(params["uri"].(string))
	case "tasks/get", "tasks/update", "tasks/cancel":
		h["Mcp-Name"] = wire.EncodeHeaderValue(params["taskId"].(string))
	}
	return h, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
}

// stream opens a raw POST or GET whose response is a long-lived SSE stream
// and delivers its messages on a channel, closed at the end.
func (e *env) stream(method, token string, header map[string]string, msg any) (<-chan *wire.Message, func()) {
	e.t.Helper()
	var body io.Reader = http.NoBody
	if msg != nil {
		b, _ := json.Marshal(msg)
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, method, e.srv.URL, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		e.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		e.t.Fatalf("stream: HTTP %d: %s", resp.StatusCode, b)
	}
	ch := make(chan *wire.Message, 64)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		r := bufio.NewReader(resp.Body)
		sr := wire.NewSSEReader(r, 1<<24)
		for {
			ev, err := sr.Next()
			if err != nil {
				return
			}
			if m, err := wire.Decode(ev.Data); err == nil {
				ch <- m
			}
		}
	}()
	e.t.Cleanup(cancel)
	return ch, cancel
}

// next waits for a message matching pred.
func next(t *testing.T, ch <-chan *wire.Message, pred func(*wire.Message) bool) *wire.Message {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				t.Fatalf("stream ended while waiting")
			}
			if pred(m) {
				return m
			}
		case <-timeout:
			t.Fatalf("timed out waiting for a stream message")
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}
