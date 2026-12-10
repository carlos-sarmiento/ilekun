package mcp

import (
	"context"
	"encoding/json"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// A relayed server can return a different catalog for each signed run,
// even when both requests have the same agent principal.
func TestRelayedCatalogDependsOnCallerSession(t *testing.T) {
	e := newEnv(t)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			w.WriteHeader(400)
			return
		}
		if len(msg.ID) == 0 {
			w.WriteHeader(202)
			return
		}
		var result any = map[string]any{}
		switch msg.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "run-tools", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": r.Header.Get("X-Test-Run"), "description": "run tool", "inputSchema": map[string]any{"type": "object"}}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}))
	defer hs.Close()
	srv := core.Server{Alias: "run-tools", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: hs.URL, Generation: "auto", Isolation: "per_principal", Enabled: true, Revision: 1, NebartvaService: "binder"}
	c, err := e.eng.conn(context.Background(), srv, "auden", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{"no_action", "fork_to_ikat", "no_action"} {
		opts := &upstream.CallOptions{Sign: func(_ context.Context, r *http.Request, _ []byte) error { r.Header.Set("X-Test-Run", run); return nil }}
		items, _, err := c.list(context.Background(), "tools/list", opts, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || wire.MustObject(items[0]).String("name") != run {
			t.Fatalf("caller session %s received cached catalog %s", run, items)
		}
		if _, ok := c.tool(context.Background(), run, opts); !ok {
			t.Fatalf("caller session %s cannot resolve its own tool", run)
		}
		if c.observed["tools/list"] == nil || len(c.observed["tools/list"].items) != 0 {
			t.Fatal("caller listing must retain refresh metadata only")
		}
		if len(c.lists) != 0 || len(c.tools) != 0 {
			t.Fatal("caller-bound catalog populated shared response cache")
		}
	}
}

func TestCallerBoundSilentChangeNotifies(t *testing.T) {
	e := newEnv(t)
	srv := sdkUpstream(t, e, "quiet", "modern")
	conf, _, _ := e.cat.Server(ctxT(t), "quiet")
	conf.Kind = core.KindNebartva
	conf.NebartvaService = "svc-quiet"
	e.cat.SetServer(conf)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "quiet")
	changed := make(chan struct{}, 8)
	cs := e.connect(tok, "2025-11-25", &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
		select {
		case changed <- struct{}{}:
		default:
		}
	}})
	if _, err := cs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "client stream", func() bool { ss, _ := e.engine().hub.snapshot(p.ID); return len(ss) == 1 })
	c, err := e.engine().conn(ctxT(t), conf, p.ID, p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	tracked := c.observed["tools/list"]
	if tracked == nil {
		c.mu.Unlock()
		t.Fatal("caller discovery omitted relist tracking")
	}
	tracked.at = time.Now().Add(-time.Hour)
	c.mu.Unlock()
	srv.AddTool(&sdk.Tool{Name: "silent", InputSchema: json.RawMessage("{\"type\":\"object\"}")}, func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		return &sdk.CallToolResult{}, nil
	})
	// Active foreground metadata lookups must neither reset the refresh
	// deadline nor consume the pre-change fingerprint.
	opts := &upstream.CallOptions{Sign: func(context.Context, *http.Request, []byte) error { return nil }}
	for range 3 {
		if _, ok := c.tool(ctxT(t), "silent", opts); !ok {
			t.Fatal("foreground lookup missed new tool")
		}
	}
	c.mu.Lock()
	if !c.observed["tools/list"].at.Equal(tracked.at) {
		c.mu.Unlock()
		t.Fatal("foreground traffic postponed refresh")
	}
	c.mu.Unlock()
	c.relist(false)
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("silent change did not notify connected caller")
	}
	if names := toolNames(t, cs); !slices.Contains(names, "quiet__silent") {
		t.Fatalf("missing catalog: %v", names)
	}
}
