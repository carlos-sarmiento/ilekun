package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fixture"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

var clientVersions = []struct {
	name, version string
}{
	{"2025-06-18", "2025-06-18"},
	{"2025-11-25", "2025-11-25"},
	{"modern", ""},
}

var upstreams = []struct {
	name, transport, era string
}{
	{"httplegacy", "http", "legacy"},
	{"httpmodern", "http", "modern"},
	{"stdiolegacy", "stdio", "legacy"},
	{"stdiomodern", "stdio", "modern"},
}

// TestMatrix covers lists, calls, prompts, resources and completion for
// every client era against every upstream era and transport.
func TestMatrix(t *testing.T) {
	for _, up := range upstreams {
		for _, cv := range clientVersions {
			t.Run(up.name+"/"+cv.name, func(t *testing.T) {
				e := newEnv(t)
				alias := up.name
				if up.transport == "http" {
					e.httpFixture(alias, up.era, core.KindOpen)
				} else {
					e.stdioFixture(alias, up.era)
				}
				tok, p := e.principal("alice")
				e.cat.Assign(p.ID, alias)
				cs := e.connect(tok, cv.version, &sdk.ClientOptions{
					ElicitationHandler: func(ctx context.Context, r *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
						return &sdk.ElicitResult{Action: "accept", Content: map[string]any{"name": "ada"}}, nil
					},
				})
				ctx := ctxT(t)
				matrixChecks(t, ctx, cs, alias)
			})
		}
	}
}

func matrixChecks(t *testing.T, ctx context.Context, cs *sdk.ClientSession, alias string) {
	t.Helper()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	var long string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
		if len(tl.Name) > 128 {
			t.Errorf("tool name %q is longer than 128", tl.Name)
		}
		if strings.HasPrefix(tl.Name, alias+"__a_very_long") {
			long = tl.Name
		}
	}
	if !slices.Contains(names, alias+"__echo") || !slices.IsSorted(names) {
		t.Fatalf("tools not namespaced or not sorted: %v", names)
	}
	if long == "" || len(long) != 128 || !looksShortened(long) {
		t.Fatalf("long tool name not shortened: %q", long)
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: alias + "__echo", Arguments: map[string]any{"text": "hi"}})
	if err != nil || toolText(t, res) != "hi" {
		t.Fatalf("echo: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: long, Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("shortened tool call: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: alias + "__link"})
	if err != nil {
		t.Fatalf("link: %v", err)
	}
	if rl, ok := res.Content[0].(*sdk.ResourceLink); !ok || rl.URI != alias+"+fixture://docs/a" {
		t.Fatalf("resource link not rewritten: %#v", res.Content[0])
	}
	if er, ok := res.Content[1].(*sdk.EmbeddedResource); !ok || er.Resource.URI != alias+"+fixture://docs/b" {
		t.Fatalf("embedded resource not rewritten: %#v", res.Content[1])
	}
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: alias + "__ask"})
	if err != nil || toolText(t, res) != "hello ada" {
		t.Fatalf("elicitation: %v %+v", err, res)
	}
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "nosuch__echo"}); err == nil {
		t.Fatalf("unassigned server call succeeded")
	}

	prompts, err := cs.ListPrompts(ctx, nil)
	if err != nil || len(prompts.Prompts) != 1 || prompts.Prompts[0].Name != alias+"__greet" {
		t.Fatalf("prompts/list: %v %+v", err, prompts)
	}
	pr, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: alias + "__greet", Arguments: map[string]string{"name": "bo"}})
	if err != nil || pr.Messages[0].Content.(*sdk.TextContent).Text != "Hello bo" {
		t.Fatalf("prompts/get: %v %+v", err, pr)
	}
	rl, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("resources/list: %v", err)
	}
	var uris []string
	for _, r := range rl.Resources {
		uris = append(uris, r.URI)
	}
	if !slices.Contains(uris, alias+"+fixture://docs/a") || !slices.Contains(uris, "skill://"+alias+"/acme/hello/SKILL.md") {
		t.Fatalf("resources not namespaced: %v", uris)
	}
	rr, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: alias + "+fixture://docs/a"})
	if err != nil || rr.Contents[0].Text != "A" || rr.Contents[0].URI != alias+"+fixture://docs/a" {
		t.Fatalf("resources/read: %v %+v", err, rr)
	}
	tl, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil || len(tl.ResourceTemplates) != 1 || tl.ResourceTemplates[0].URITemplate != alias+"+fixture://items/{id}" {
		t.Fatalf("templates: %v %+v", err, tl)
	}
	rr, err = cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: alias + "+fixture://items/7"})
	if err != nil || rr.Contents[0].Text != "item 7" {
		t.Fatalf("template read: %v %+v", err, rr)
	}
	cr, err := cs.Complete(ctx, &sdk.CompleteParams{
		Ref:      &sdk.CompleteReference{Type: "ref/prompt", Name: alias + "__greet"},
		Argument: sdk.CompleteParamsArgument{Name: "name", Value: "a"},
	})
	if err != nil || len(cr.Completion.Values) != 2 {
		t.Fatalf("completion: %v %+v", err, cr)
	}
}

// TestAssignmentChange checks that an assignment change reaches a legacy
// GET stream and a modern listen stream, and that lists follow.
func TestAssignmentChange(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("one", "modern", core.KindOpen)
	e.httpFixture("two", "legacy", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "one")

	legacyChanged := make(chan struct{}, 8)
	modernChanged := make(chan struct{}, 8)
	lcs := e.connect(tok, "2025-11-25", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
		legacyChanged <- struct{}{}
	}})
	mcs := e.connect(tok, "", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
		modernChanged <- struct{}{}
	}})
	ctx := ctxT(t)
	if _, err := lcs.ListTools(ctx, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both streams", func() bool {
		ss, ls := e.engine().hub.snapshot(p.ID)
		return len(ss) == 1 && len(ls) == 1
	})
	e.cat.Assign(p.ID, "two")
	for name, ch := range map[string]chan struct{}{"legacy": legacyChanged, "modern": modernChanged} {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s client got no tools/list_changed", name)
		}
	}
	for _, cs := range []*sdk.ClientSession{lcs, mcs} {
		tools, err := cs.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(tools.Tools, func(t *sdk.Tool) bool { return t.Name == "two__echo" }) {
			t.Fatalf("new server's tools missing after assignment")
		}
	}
	e.cat.Unassign(p.ID, "two")
	<-legacyChanged
	tools, _ := lcs.ListTools(ctx, nil)
	if slices.ContainsFunc(tools.Tools, func(t *sdk.Tool) bool { return t.Name == "two__echo" }) {
		t.Fatalf("unassigned server's tools still listed")
	}
	if _, err := lcs.CallTool(ctx, &sdk.CallToolParams{Name: "two__echo", Arguments: map[string]any{"text": "x"}}); err == nil {
		t.Fatalf("call to unassigned server succeeded")
	}
}

// TestUpstreamListChanged checks that an upstream's list_changed is relayed
// to clients of both eras, for upstreams of both eras and transports.
func TestUpstreamListChanged(t *testing.T) {
	for _, up := range upstreams {
		t.Run(up.name, func(t *testing.T) {
			e := newEnv(t)
			var f *fixture.Server
			if up.transport == "http" {
				f = e.httpFixture(up.name, up.era, core.KindOpen)
			} else {
				e.stdioFixture(up.name, up.era)
			}
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, up.name)
			legacyChanged := make(chan struct{}, 8)
			modernChanged := make(chan struct{}, 8)
			lcs := e.connect(tok, "2025-11-25", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
				legacyChanged <- struct{}{}
			}})
			mcs := e.connect(tok, "", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
				modernChanged <- struct{}{}
			}})
			ctx := ctxT(t)
			if _, err := lcs.ListTools(ctx, nil); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "client streams", func() bool {
				ss, ls := e.engine().hub.snapshot(p.ID)
				return len(ss) == 1 && len(ls) == 1
			})
			if f != nil {
				waitFor(t, "upstream stream", func() bool { return f.ListenCount()+f.StreamCount() > 0 })
				f.AddTool("extra")
			} else {
				// Give the upstream listen stream a moment, then add a tool
				// through the stdio fixture itself.
				time.Sleep(300 * time.Millisecond)
				if _, err := lcs.CallTool(ctx, &sdk.CallToolParams{Name: up.name + "__addtool", Arguments: map[string]any{"name": "extra"}}); err != nil {
					t.Fatal(err)
				}
			}
			for name, ch := range map[string]chan struct{}{"legacy": legacyChanged, "modern": modernChanged} {
				select {
				case <-ch:
				case <-time.After(10 * time.Second):
					t.Fatalf("%s client got no tools/list_changed", name)
				}
			}
			tools, err := mcs.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(tools.Tools, func(tl *sdk.Tool) bool { return tl.Name == up.name+"__extra" }) {
				t.Fatalf("new upstream tool missing from list")
			}
		})
	}
}

// TestSessionSurvivesRestart checks durable legacy sessions.
func TestSessionSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("one", "legacy", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "one")
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "one__echo", Arguments: map[string]any{"text": "a"}}); err != nil {
		t.Fatal(err)
	}
	e.restart()
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "one__echo", Arguments: map[string]any{"text": "b"}})
	if err != nil || toolText(t, res) != "b" {
		t.Fatalf("call after restart: %v %+v", err, res)
	}
	if len(e.sessions.All()) != 1 {
		t.Fatalf("expected the one session, got %d", len(e.sessions.All()))
	}
}

func legacyInit(t *testing.T, e *env, tok string, caps map[string]any) string {
	t.Helper()
	if caps == nil {
		caps = map[string]any{}
	}
	r := e.post(tok, nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": caps, "clientInfo": map[string]any{"name": "raw", "version": "1"},
	}})
	sid := r.header.Get("Mcp-Session-Id")
	if r.status != 200 || sid == "" {
		t.Fatalf("initialize: %d %s", r.status, r.body)
	}
	return sid
}

// TestSessionPrincipalMismatch checks that a session can't be used by
// another principal, and that unknown sessions are 404.
func TestSessionPrincipalMismatch(t *testing.T) {
	e := newEnv(t)
	tokA, _ := e.principal("alice")
	tokB, _ := e.principal("bob")
	sid := legacyInit(t, e, tokA, nil)
	ping := map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}
	if r := e.post(tokA, map[string]string{"Mcp-Session-Id": sid}, ping); r.status != 200 || r.last().Error != nil {
		t.Fatalf("own session ping: %d %s", r.status, r.body)
	}
	if r := e.post(tokB, map[string]string{"Mcp-Session-Id": sid}, ping); r.status != http.StatusForbidden {
		t.Fatalf("foreign session: got %d, want 403", r.status)
	}
	if r := e.post(tokA, map[string]string{"Mcp-Session-Id": "nope"}, ping); r.status != http.StatusNotFound {
		t.Fatalf("unknown session: got %d, want 404", r.status)
	}
	if r := e.post(tokA, map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2099-01-01"}, ping); r.status != http.StatusBadRequest {
		t.Fatalf("unsupported legacy version header: got %d, want 400", r.status)
	}
	if r := e.post("bad", map[string]string{"Mcp-Session-Id": sid}, ping); r.status != http.StatusUnauthorized {
		t.Fatalf("bad token: got %d, want 401", r.status)
	}
}

// TestRevocationEndsStreams checks that revoking a token ends its legacy
// stream and session, and ends modern listen streams gracefully.
func TestRevocationEndsStreams(t *testing.T) {
	e := newEnv(t)
	tok, p := e.principal("alice")
	sid := legacyInit(t, e, tok, nil)
	getCh, _ := e.stream(http.MethodGet, tok, map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}, nil)
	h, body := modern(7, "subscriptions/listen", map[string]any{"notifications": map[string]any{"toolsListChanged": true}}, nil)
	listenCh, _ := e.stream(http.MethodPost, tok, h, body)
	ack := next(t, listenCh, func(m *wire.Message) bool { return m.Method == "notifications/subscriptions/acknowledged" })
	if wire.MustObject(ack.Params).Obj("_meta").String(wire.MetaSubscriptionID) != "" {
		var id int
		_ = json.Unmarshal(wire.MustObject(ack.Params).Obj("_meta")[wire.MetaSubscriptionID], &id)
		if id != 7 {
			t.Fatalf("ack not tagged with the listen id")
		}
	}
	waitFor(t, "streams", func() bool {
		ss, ls := e.engine().hub.snapshot(p.ID)
		return len(ss) == 1 && len(ls) == 1
	})
	e.auth.Revoke(tok)
	e.cat.DisablePrincipal(p.ID, p.TokenID)
	end := next(t, listenCh, func(m *wire.Message) bool { return m.IsResponse() })
	if wire.MustObject(end.Result).String("resultType") != "complete" {
		t.Fatalf("listen did not end with a completion result: %s", end.Result)
	}
	select {
	case _, ok := <-getCh:
		for ok {
			_, ok = <-getCh
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("legacy stream still open")
	}
	waitFor(t, "session deletion", func() bool { return len(e.sessions.All()) == 0 })
}

// TestModernValidation covers the modern request checks.
func TestModernValidation(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.principal("alice")
	h, body := modern(1, "tools/list", nil, nil)
	if r := e.post(tok, h, body); r.status != 200 || r.last().Error != nil {
		t.Fatalf("valid request: %d %s", r.status, r.body)
	}
	// Missing clientCapabilities.
	h, body = modern(1, "tools/list", nil, nil)
	delete(body["params"].(map[string]any)["_meta"].(map[string]any), wire.MetaClientCapabilities)
	if r := e.post(tok, h, body); r.status != 400 || r.last().Error.Code != wire.CodeInvalidParams {
		t.Fatalf("missing caps: %d %s", r.status, r.body)
	}
	// Mcp-Method mismatch.
	h, body = modern(1, "tools/list", nil, nil)
	h["Mcp-Method"] = "prompts/list"
	if r := e.post(tok, h, body); r.status != 400 || r.last().Error.Code != wire.CodeHeaderMismatch {
		t.Fatalf("method mismatch: %d %s", r.status, r.body)
	}
	// Mcp-Name with the sentinel encoding must decode and match.
	h, body = modern(1, "tools/call", map[string]any{"name": "x__ünï", "arguments": map[string]any{}}, nil)
	if !strings.HasPrefix(h["Mcp-Name"], "=?base64?") {
		t.Fatalf("expected a sentinel-encoded name, got %q", h["Mcp-Name"])
	}
	if r := e.post(tok, h, body); r.status != 200 || r.last().Error == nil || r.last().Error.Code != wire.CodeInvalidParams {
		t.Fatalf("encoded name: %d %s", r.status, r.body)
	}
	h["Mcp-Name"] = "other"
	if r := e.post(tok, h, body); r.status != 400 || r.last().Error.Code != wire.CodeHeaderMismatch {
		t.Fatalf("name mismatch: %d %s", r.status, r.body)
	}
	// _meta protocolVersion differs from the header.
	h, body = modern(1, "tools/list", nil, nil)
	body["params"].(map[string]any)["_meta"].(map[string]any)[wire.MetaProtocolVersion] = "2025-11-25"
	if r := e.post(tok, h, body); r.status != 400 || r.last().Error.Code != wire.CodeHeaderMismatch {
		t.Fatalf("version mismatch: %d %s", r.status, r.body)
	}
	// Unsupported version.
	h, body = modern(1, "tools/list", nil, nil)
	h["MCP-Protocol-Version"] = "2099-01-01"
	r := e.post(tok, h, body)
	if r.status != 400 || r.last().Error.Code != wire.CodeUnsupportedVersion || !strings.Contains(string(r.last().Error.Data), wire.VersionModern) {
		t.Fatalf("unsupported version: %d %s", r.status, r.body)
	}
	// Unknown method.
	h, body = modern(1, "nosuch/method", nil, nil)
	if r := e.post(tok, h, body); r.status != 404 || r.last().Error.Code != wire.CodeMethodNotFound {
		t.Fatalf("unknown method: %d %s", r.status, r.body)
	}
	// Session id on a modern request.
	h, body = modern(1, "tools/list", nil, nil)
	h["Mcp-Session-Id"] = "abc"
	if r := e.post(tok, h, body); r.status != 400 {
		t.Fatalf("modern with session: %d %s", r.status, r.body)
	}
	// server/discover.
	h, body = modern(1, "server/discover", nil, nil)
	r = e.post(tok, h, body)
	res := wire.MustObject(r.last().Result)
	if r.status != 200 || res.String("resultType") != "complete" || !res.Obj("capabilities").Obj("extensions").Has(wire.ExtSkills) {
		t.Fatalf("discover: %d %s", r.status, r.body)
	}
	if !res.Obj("_meta").Has(wire.MetaServerInfo) {
		t.Fatalf("discover lacks serverInfo")
	}
	// ping is legacy only.
	h, body = modern(1, "ping", nil, nil)
	if r := e.post(tok, h, body); r.status != 404 {
		t.Fatalf("modern ping: %d", r.status)
	}
}
