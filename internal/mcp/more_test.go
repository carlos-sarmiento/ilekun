package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// TestCredentials checks that credentials reach HTTP upstreams as headers
// and stdio children as environment variables, next to the base env and
// the server's own env, and that a credential change rebuilds the
// connection.
func TestCredentials(t *testing.T) {
	e := newEnv(t)
	f := e.httpFixture("cr", "modern", core.KindOpen)
	srv, _, _ := e.cat.Server(context.Background(), "cr")
	srv.CredentialHeaders = map[string]string{"token": "X-Api-Key"}
	srv.Revision++
	e.cat.SetServer(srv)
	e.cat.SetCredential("cr", "token", "s3cret")

	script := filepath.Join(t.TempDir(), "wrap.sh")
	body := "#!/bin/sh\necho \"env:$OWN:$MY_TOKEN:$BASEVAR:$(pwd)\" >&2\nexec " + stdioBin + " -era legacy\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	e.cat.SetServer(core.Server{
		Alias: "env", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{script},
		Env: map[string]string{"OWN": "own"}, CredentialEnv: map[string]string{"tok": "MY_TOKEN"},
		Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1,
	})
	e.cat.SetCredential("env", "tok", "envsecret")
	t.Setenv("BASEVAR", "base")
	e.restart() // pick up the base environment

	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "cr")
	e.cat.Assign(p.ID, "env")
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	for _, name := range []string{"cr__echo", "env__echo"} {
		if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: map[string]any{"text": "x"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range f.Requests() {
		if r.Header.Get("X-Api-Key") != "s3cret" {
			t.Fatalf("%s %s without the credential header", r.HTTPMethod, r.Method)
		}
	}
	var tail string
	for _, h := range e.engine().Health() {
		if h.Alias == "env" {
			tail = h.StderrTail
		}
	}
	wantDir := filepath.Join(e.dataDir, "stdio", "env")
	if !strings.Contains(tail, "env:own:envsecret:base:"+wantDir) {
		t.Fatalf("stdio env/dir: %q", tail)
	}
	e.cat.SetCredential("cr", "token", "rotated")
	f.ResetRequests()
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "cr__echo", Arguments: map[string]any{"text": "x"}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Requests() {
		if r.Header.Get("X-Api-Key") != "rotated" {
			t.Fatalf("connection not rebuilt after a credential change")
		}
	}
}

// TestServerDisabled checks that disabling a server notifies and hides it.
func TestServerDisabled(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("dis", "modern", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "dis")
	changed := make(chan struct{}, 8)
	cs := e.connect(tok, "", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
		changed <- struct{}{}
	}})
	ctx := ctxT(t)
	if tools, err := cs.ListTools(ctx, nil); err != nil || len(tools.Tools) == 0 {
		t.Fatalf("tools: %v", err)
	}
	waitFor(t, "listen", func() bool {
		_, ls := e.engine().hub.snapshot(p.ID)
		return len(ls) == 1
	})
	srv, _, _ := e.cat.Server(ctx, "dis")
	srv.Enabled = false
	srv.Revision++
	e.cat.SetServer(srv)
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatalf("no list_changed after disabling")
	}
	if tools, err := cs.ListTools(ctx, nil); err != nil || len(tools.Tools) != 0 {
		t.Fatalf("disabled server still listed: %v %+v", err, tools)
	}
}

// TestSamplingLegacyOnly checks that sampling crosses only between legacy
// peers that declared it.
func TestSamplingLegacyOnly(t *testing.T) {
	e := newEnv(t)
	srv := sdk.NewServer(&sdk.Implementation{Name: "sampler", Version: "1"}, &sdk.ServerOptions{SupportedProtocolVersions: []string{"2025-11-25"}})
	srv.AddTool(&sdk.Tool{Name: "think", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			res, err := req.Session.CreateMessage(ctx, &sdk.CreateMessageParams{
				MaxTokens: 10, Messages: []*sdk.SamplingMessage{{Role: "user", Content: &sdk.TextContent{Text: "2+2?"}}},
			})
			if err != nil {
				return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: "no sampling: " + err.Error()}}}, nil
			}
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "model said " + res.Content.(*sdk.TextContent).Text}}}, nil
		})
	hs := httptest.NewServer(sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, nil))
	t.Cleanup(func() {
		hs.CloseClientConnections()
		hs.Close()
	})
	e.cat.SetServer(core.Server{Alias: "smp", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: hs.URL, Generation: "auto", Enabled: true, Revision: 1})
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "smp")
	sampler := func(context.Context, *sdk.CreateMessageRequest) (*sdk.CreateMessageResult, error) {
		return &sdk.CreateMessageResult{Role: "assistant", Model: "m", Content: &sdk.TextContent{Text: "4"}}, nil
	}
	ctx := ctxT(t)
	legacy := e.connect(tok, "2025-11-25", &sdk.ClientOptions{CreateMessageHandler: sampler})
	res, err := legacy.CallTool(ctx, &sdk.CallToolParams{Name: "smp__think"})
	if err != nil || toolText(t, res) != "model said 4" {
		t.Fatalf("legacy sampling: %v %+v", err, res)
	}
	modernCS := e.connect(tok, "", &sdk.ClientOptions{CreateMessageHandler: sampler})
	res, err = modernCS.CallTool(ctx, &sdk.CallToolParams{Name: "smp__think"})
	if err != nil || !res.IsError || !strings.HasPrefix(toolText(t, res), "no sampling") {
		t.Fatalf("modern client must not be asked to sample: %v %+v", err, res)
	}
}

// TestConcurrentListens checks that several listen streams of one
// principal each get their own tagged notifications.
func TestConcurrentListens(t *testing.T) {
	e := newEnv(t)
	tok, p := e.principal("alice")
	e.httpFixture("cl", "modern", core.KindOpen)
	h1, b1 := modern(11, "subscriptions/listen", map[string]any{"notifications": map[string]any{"toolsListChanged": true}}, nil)
	h2, b2 := modern("second", "subscriptions/listen", map[string]any{"notifications": map[string]any{"promptsListChanged": true, "toolsListChanged": true}}, nil)
	ch1, _ := e.stream(http.MethodPost, tok, h1, b1)
	ch2, _ := e.stream(http.MethodPost, tok, h2, b2)
	for _, ch := range []<-chan *wire.Message{ch1, ch2} {
		next(t, ch, func(m *wire.Message) bool { return m.Method == "notifications/subscriptions/acknowledged" })
	}
	waitFor(t, "listens", func() bool {
		_, ls := e.engine().hub.snapshot(p.ID)
		return len(ls) == 2
	})
	e.cat.Assign(p.ID, "cl")
	m1 := next(t, ch1, func(m *wire.Message) bool { return m.Method == "notifications/tools/list_changed" })
	if string(wire.MustObject(m1.Params).Obj("_meta")[wire.MetaSubscriptionID]) != "11" {
		t.Fatalf("first stream tag: %s", m1.Params)
	}
	var methods []string
	for len(methods) < 2 {
		m := next(t, ch2, func(m *wire.Message) bool { return strings.HasSuffix(m.Method, "list_changed") })
		if string(wire.MustObject(m.Params).Obj("_meta")[wire.MetaSubscriptionID]) != `"second"` {
			t.Fatalf("second stream tag: %s", m.Params)
		}
		methods = append(methods, m.Method)
	}
	slices.Sort(methods)
	if !slices.Equal(methods, []string{"notifications/prompts/list_changed", "notifications/tools/list_changed"}) {
		t.Fatalf("second stream got %v", methods)
	}
	// The first stream did not ask for prompts.
	select {
	case m := <-ch1:
		if m.Method == "notifications/prompts/list_changed" {
			t.Fatalf("unrequested notification on the first stream")
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// TestNebartvaUnavailable checks the contract for an authenticator that
// can't reach Nebartva: an identified caller's granted call is denied,
// never 401, while listing still works.
func TestNebartvaUnavailable(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("gu", "modern", core.KindGranted)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "gu")
	e.auth.Unavailable = true
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	if tools, err := cs.ListTools(ctx, nil); err != nil || len(tools.Tools) == 0 {
		t.Fatalf("listing: %v", err)
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gu__echo", Arguments: map[string]any{"text": "x"}})
	if err != nil || !res.IsError || !strings.Contains(toolText(t, res), "ilekun.server") {
		t.Fatalf("tool call: %v %+v", err, res)
	}
	if _, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: "gu__greet", Arguments: map[string]string{"name": "a"}}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("prompt: %v", err)
	}
}

type unreachableAuth struct{}

func (unreachableAuth) Authenticate(context.Context, *http.Request, []byte, *core.Capability) (core.Inbound, core.Decision, error) {
	return core.Inbound{}, core.Decision{}, core.ErrNebartvaUnavailable
}

// TestUnidentifiedCallerIs401 checks that Nebartva being unreachable for a
// caller who couldn't be identified is a 401 with a Bearer challenge.
func TestUnidentifiedCallerIs401(t *testing.T) {
	e := newEnv(t)
	eng, err := newEngine(core.EngineOptions{Catalog: e.cat, Auth: unreachableAuth{}, Sessions: e.sessions, Tasks: e.tasks})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	srv := httptest.NewServer(eng.Handler())
	t.Cleanup(srv.Close)
	h, body := modern(1, "tools/list", nil, nil)
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(string(b)))
	for k, v := range h {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("got %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}
