package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// sdkUpstream runs a Go SDK server as an upstream: stateful and legacy-only,
// or stateless and modern-only.
func sdkUpstream(t *testing.T, e *env, alias, era string) *sdk.Server {
	t.Helper()
	opts := &sdk.ServerOptions{}
	if era == "legacy" {
		opts.SupportedProtocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}
	} else {
		opts.SupportedProtocolVersions = []string{"2026-07-28"}
	}
	srv := sdk.NewServer(&sdk.Implementation{Name: "sdk-" + era, Version: "1"}, opts)
	srv.AddTool(&sdk.Tool{
		Name:        "where",
		Description: "Says the region, which modern clients mirror into Mcp-Param-Region",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}},"required":["region"]}`),
	}, func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		var args struct{ Region string }
		_ = json.Unmarshal(req.Params.Arguments, &args)
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "in " + args.Region}}}, nil
	})
	srv.AddTool(&sdk.Tool{Name: "ask", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			schema := json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}}}`)
			if era == "legacy" {
				res, err := req.Session.Elicit(ctx, &sdk.ElicitParams{Message: "name?", RequestedSchema: schema})
				if err != nil {
					return nil, err
				}
				return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "hello " + res.Content["name"].(string)}}}, nil
			}
			if r, ok := req.Params.InputResponses["who"].(*sdk.ElicitResult); ok && req.Params.RequestState == "sdk-state" {
				return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "hello " + r.Content["name"].(string)}}}, nil
			}
			return &sdk.CallToolResult{
				InputRequests: sdk.InputRequestMap{"who": &sdk.ElicitParams{Message: "name?", RequestedSchema: schema}},
				RequestState:  "sdk-state",
			}, nil
		})
	srv.AddPrompt(&sdk.Prompt{Name: "hi"}, func(ctx context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		return &sdk.GetPromptResult{Messages: []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: "hi"}}}}, nil
	})
	srv.AddResource(&sdk.Resource{URI: "sdk://doc", Name: "doc", MIMEType: "text/plain"}, func(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: "sdk://doc", Text: "doc"}}}, nil
	})
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, &sdk.StreamableHTTPOptions{Stateless: era == "modern"})
	hs := httptest.NewServer(h)
	t.Cleanup(func() {
		// Ilekun's upstream streams are still open when this runs.
		hs.CloseClientConnections()
		hs.Close()
	})
	e.cat.SetServer(core.Server{
		Alias: alias, Kind: core.KindOpen, Transport: core.TransportHTTP, URL: hs.URL,
		Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1,
	})
	return srv
}

// TestSDKUpstreams runs Go SDK servers of both eras behind Ilekun, with
// SDK clients of every era in front.
func TestSDKUpstreams(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		for _, cv := range clientVersions {
			t.Run(era+"/"+cv.name, func(t *testing.T) {
				e := newEnv(t)
				alias := "sdk" + era[:3]
				srv := sdkUpstream(t, e, alias, era)
				tok, p := e.principal("alice")
				e.cat.Assign(p.ID, alias)
				changed := make(chan struct{}, 8)
				cs := e.connect(tok, cv.version, &sdk.ClientOptions{
					ElicitationHandler: func(ctx context.Context, r *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
						return &sdk.ElicitResult{Action: "accept", Content: map[string]any{"name": "ada"}}, nil
					},
					ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
						select {
						case changed <- struct{}{}:
						default:
						}
					},
				})
				ctx := ctxT(t)
				tools, err := cs.ListTools(ctx, nil)
				if err != nil || len(tools.Tools) != 2 {
					t.Fatalf("tools: %v %+v", err, tools)
				}
				res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: alias + "__where", Arguments: map[string]any{"region": "Ünïcode west"}})
				if err != nil || toolText(t, res) != "in Ünïcode west" {
					t.Fatalf("where: %v %+v", err, res)
				}
				res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: alias + "__ask"})
				if err != nil || toolText(t, res) != "hello ada" {
					t.Fatalf("ask: %v %+v", err, res)
				}
				pr, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: alias + "__hi"})
				if err != nil || len(pr.Messages) != 1 {
					t.Fatalf("prompt: %v %+v", err, pr)
				}
				rr, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: alias + "+sdk://doc"})
				if err != nil || rr.Contents[0].Text != "doc" || rr.Contents[0].URI != alias+"+sdk://doc" {
					t.Fatalf("read: %v %+v", err, rr)
				}
				h := e.engine().Health()
				wantGen := "2025-11-25"
				if era == "modern" {
					wantGen = "2026-07-28"
				}
				if len(h) != 1 || h[0].Generation != wantGen || h[0].ToolCount != 2 {
					t.Fatalf("health: %+v", h)
				}

				// A tool added upstream reaches the client.
				waitFor(t, "client stream", func() bool {
					ss, ls := e.engine().hub.snapshot(p.ID)
					return len(ss)+len(ls) == 1
				})
				time.Sleep(200 * time.Millisecond) // let the upstream stream settle
				srv.AddTool(&sdk.Tool{Name: "late", InputSchema: json.RawMessage(`{"type":"object"}`)},
					func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
						return &sdk.CallToolResult{}, nil
					})
				select {
				case <-changed:
				case <-time.After(10 * time.Second):
					t.Fatalf("no tools/list_changed from the SDK upstream")
				}
				tools, _ = cs.ListTools(ctx, nil)
				if !slices.ContainsFunc(tools.Tools, func(tl *sdk.Tool) bool { return tl.Name == alias+"__late" }) {
					t.Fatalf("late tool missing")
				}
			})
		}
	}
}

// TestListToolsAndRelist checks the UI listing and that a periodic relist
// notices an upstream that changed without notifying.
func TestListToolsAndRelist(t *testing.T) {
	e := newEnv(t)
	srv := sdkUpstream(t, e, "quiet", "legacy")
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "quiet")
	h, err := e.engine().CheckHealth(ctxT(t), "quiet")
	if err != nil || h.State != core.HealthHealthy || h.ToolCount != 2 {
		t.Fatalf("CheckHealth: %v %+v", err, h)
	}
	listing, ok := e.engine().ToolListing("quiet")
	if !ok || len(listing.Tools) != 2 || listing.PrincipalID != "" || bytes.Contains(listing.Tools[0], []byte("quiet__")) {
		t.Fatalf("ToolListing: %v %+v", ok, listing)
	}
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
	waitFor(t, "client stream", func() bool {
		ss, _ := e.engine().hub.snapshot(p.ID)
		return len(ss) == 1
	})
	// Change the upstream behind Ilekun's back: its notification goes to
	// no session Ilekun listens on, so only a relist can notice.
	e.engine().mu.Lock()
	var c *upConn
	for _, cc := range e.engine().conns {
		c = cc
	}
	e.engine().mu.Unlock()
	c.client.Close()
	e.engine().mu.Lock()
	e.engine().conns = map[connKey]*upConn{}
	e.engine().mu.Unlock()
	srv.AddTool(&sdk.Tool{Name: "silent", InputSchema: json.RawMessage(`{"type":"object"}`)},
		func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
			return &sdk.CallToolResult{}, nil
		})
	if _, err := e.engine().CheckHealth(ctxT(t), "quiet"); err != nil {
		t.Fatal(err)
	}
	// The new connection's cache matches the old answer the client saw?
	// No: it was built fresh. Make the stored list stale and relist.
	e.engine().mu.Lock()
	for _, cc := range e.engine().conns {
		c = cc
	}
	e.engine().mu.Unlock()
	c.mu.Lock()
	l := c.lists["tools/list"]
	l.items = l.items[:1]
	l.sum = [32]byte{1}
	l.at = time.Now().Add(-time.Hour)
	c.mu.Unlock()
	c.relist(false)
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatalf("relist did not notify")
	}
}
