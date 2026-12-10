package fixture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

func connect(t *testing.T, url, version string, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, opts)
	var so *mcp.ClientSessionOptions
	if version != "" {
		so = &mcp.ClientSessionOptions{ProtocolVersion: version}
	}
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url}, so)
	if err != nil {
		t.Fatalf("connect %s: %v", version, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func text(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatalf("empty content: %+v", res)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content %T", res.Content[0])
	}
	return tc.Text
}

func TestSDKClients(t *testing.T) {
	cases := []struct {
		era, version string
	}{
		{"modern", ""},
		{"legacy", "2025-11-25"},
		{"legacy", "2025-06-18"},
		{"legacy", ""}, // modern-first SDK client must fall back
	}
	for _, tc := range cases {
		t.Run(tc.era+"/"+tc.version, func(t *testing.T) {
			s := New(Options{Era: tc.era})
			srv := httptest.NewServer(s.Handler())
			t.Cleanup(srv.Close)
			t.Cleanup(s.Close)
			changed := make(chan struct{}, 4)
			cs := connect(t, srv.URL, tc.version, &mcp.ClientOptions{
				ElicitationHandler: func(ctx context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "ada"}}, nil
				},
				ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
					select {
					case changed <- struct{}{}:
					default:
					}
				},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			tools, err := cs.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, tl := range tools.Tools {
				if tl.Name == LongToolName {
					found = true
				}
			}
			if !found || len(LongToolName) != 126 {
				t.Fatalf("long tool missing or wrong length")
			}
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi"}})
			if err != nil || text(t, res) != "hi" {
				t.Fatalf("echo: %v %+v", err, res)
			}
			res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "ask"})
			if err != nil || text(t, res) != "hello ada" {
				t.Fatalf("ask: %v %+v", err, res)
			}
			pr, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "greet", Arguments: map[string]string{"name": "bo"}})
			if err != nil || pr.Messages[0].Content.(*mcp.TextContent).Text != "Hello bo" {
				t.Fatalf("prompt: %v %+v", err, pr)
			}
			rr, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "fixture://items/7"})
			if err != nil || rr.Contents[0].Text != "item 7" {
				t.Fatalf("read: %v %+v", err, rr)
			}
			cr, err := cs.Complete(ctx, &mcp.CompleteParams{
				Ref:      &mcp.CompleteReference{Type: "ref/prompt", Name: "greet"},
				Argument: mcp.CompleteParamsArgument{Name: "name", Value: "a"},
			})
			if err != nil || len(cr.Completion.Values) != 2 {
				t.Fatalf("complete: %v %+v", err, cr)
			}
			// Wait for the notification stream before changing tools.
			deadline := time.Now().Add(5 * time.Second)
			for s.ListenCount()+s.StreamCount() == 0 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			s.AddTool("extra")
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal("no tools/list_changed")
			}
			res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "extra", Arguments: map[string]any{"text": "x"}})
			if err != nil || text(t, res) != "extra: x" {
				t.Fatalf("extra: %v %+v", err, res)
			}
		})
	}
}

// post sends one raw JSON-RPC message and returns the status and the final
// response (reading SSE when needed), plus any messages before it.
func post(t *testing.T, url string, hdr map[string]string, body string) (int, *wire.Message, []*wire.Message) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		r := wire.NewSSEReader(resp.Body, 1<<20)
		var before []*wire.Message
		for {
			ev, err := r.Next()
			if err != nil {
				t.Fatalf("sse: %v", err)
			}
			m, _ := wire.Decode(ev.Data)
			if m.IsResponse() {
				return resp.StatusCode, m, before
			}
			before = append(before, m)
		}
	}
	b, _ := io.ReadAll(resp.Body)
	m, _ := wire.Decode(b)
	return resp.StatusCode, m, nil
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}`

func modernHeaders(method, name string) map[string]string {
	h := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
	if name != "" {
		h["Mcp-Name"] = wire.EncodeHeaderValue(name)
	}
	return h
}

func TestModernValidationSkillsAndTasks(t *testing.T) {
	s := New(Options{Era: "modern"})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	defer s.Close()

	status, m, _ := post(t, srv.URL, map[string]string{"MCP-Protocol-Version": "1999-01-01", "Mcp-Method": "tools/list"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+modernMeta+`}}`)
	if status != 400 || m.Error == nil || m.Error.Code != wire.CodeUnsupportedVersion {
		t.Fatalf("version: %d %+v", status, m)
	}
	status, m, _ = post(t, srv.URL, modernHeaders("tools/call", "other"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo",`+modernMeta+`}}`)
	if status != 400 || m.Error == nil || m.Error.Code != wire.CodeHeaderMismatch {
		t.Fatalf("mismatch: %d %+v", status, m)
	}
	status, m, _ = post(t, srv.URL, modernHeaders("nope/x", ""),
		`{"jsonrpc":"2.0","id":3,"method":"nope/x","params":{`+modernMeta+`}}`)
	if status != 404 || m.Error.Code != wire.CodeMethodNotFound {
		t.Fatalf("unknown: %d %+v", status, m)
	}

	_, m, _ = post(t, srv.URL, modernHeaders("skills/list", ""),
		`{"jsonrpc":"2.0","id":4,"method":"skills/list","params":{`+modernMeta+`}}`)
	var sl struct {
		Skills []struct {
			URI       string `json:"uri"`
			Resources []struct {
				URI    string `json:"uri"`
				Digest string `json:"digest"`
				Size   int    `json:"size"`
			} `json:"resources"`
		} `json:"skills"`
	}
	if err := json.Unmarshal(m.Result, &sl); err != nil || len(sl.Skills) != 1 || len(sl.Skills[0].Resources) != 2 {
		t.Fatalf("skills: %v %s", err, m.Result)
	}
	for _, r := range sl.Skills[0].Resources {
		_, rm, _ := post(t, srv.URL, modernHeaders("resources/read", r.URI),
			`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"`+r.URI+`",`+modernMeta+`}}`)
		var rr struct {
			Contents []struct{ Text string } `json:"contents"`
		}
		_ = json.Unmarshal(rm.Result, &rr)
		if Digest(rr.Contents[0].Text) != r.Digest || len(rr.Contents[0].Text) != r.Size {
			t.Fatalf("digest mismatch for %s", r.URI)
		}
	}
	_, m, _ = post(t, srv.URL, modernHeaders("resources/directory/read", ""),
		`{"jsonrpc":"2.0","id":6,"method":"resources/directory/read","params":{"uri":"skill://acme/hello",`+modernMeta+`}}`)
	if !strings.Contains(string(m.Result), `"skill://acme/hello/ref"`) || !strings.Contains(string(m.Result), "inode/directory") {
		t.Fatalf("directory: %s", m.Result)
	}

	// Tasks: create, observe via listen, then poll.
	_, m, _ = post(t, srv.URL, modernHeaders("tools/call", "task"),
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"task","arguments":{"ms":200},`+modernMeta+`}}`)
	res := wire.MustObject(m.Result)
	if res.String("resultType") != "task" || res.String("taskId") == "" {
		t.Fatalf("task: %s", m.Result)
	}
	taskID := res.String("taskId")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(
		`{"jsonrpc":"2.0","id":"L1","method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true,"taskIds":["`+taskID+`"]},`+modernMeta+`}}`))
	for k, v := range modernHeaders("subscriptions/listen", "") {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	r := wire.NewSSEReader(resp.Body, 1<<20)
	next := func() *wire.Message {
		ev, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		m, _ := wire.Decode(ev.Data)
		return m
	}
	if a := next(); a.Method != "notifications/subscriptions/acknowledged" || !strings.Contains(string(a.Params), `"L1"`) {
		t.Fatalf("ack: %+v", a)
	}
	n := next()
	if n.Method != "notifications/tasks" || !strings.Contains(string(n.Params), "task done") || !strings.Contains(string(n.Params), `"L1"`) {
		t.Fatalf("task notification: %s %s", n.Method, n.Params)
	}
	_, m, _ = post(t, srv.URL, modernHeaders("tasks/get", taskID),
		`{"jsonrpc":"2.0","id":8,"method":"tasks/get","params":{"taskId":"`+taskID+`",`+modernMeta+`}}`)
	if wire.MustObject(m.Result).String("status") != "completed" {
		t.Fatalf("tasks/get: %s", m.Result)
	}
	_, m, _ = post(t, srv.URL, modernHeaders("tasks/get", "nope"),
		`{"jsonrpc":"2.0","id":9,"method":"tasks/get","params":{"taskId":"nope",`+modernMeta+`}}`)
	if m.Error == nil || m.Error.Code != wire.CodeInvalidParams {
		t.Fatalf("unknown task: %+v", m)
	}
	s.EndListens()
	if done := next(); !done.IsResponse() {
		t.Fatalf("graceful end: %+v", done)
	}
}

func TestLegacyProbeAndLogs(t *testing.T) {
	s := New(Options{Era: "legacy"})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	status, m, _ := post(t, srv.URL, modernHeaders("server/discover", ""),
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`)
	if status != 400 || m != nil {
		t.Fatalf("probe: %d %+v", status, m)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("no session id")
	}
	h := map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
	post(t, srv.URL, h, `{"jsonrpc":"2.0","id":3,"method":"logging/setLevel","params":{"level":"info"}}`)
	_, m, before := post(t, srv.URL, h, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"log"}}`)
	if m.Error != nil || len(before) != 2 {
		t.Fatalf("logs: %+v %d", m, len(before))
	}
	_, m, before = post(t, srv.URL, h, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"slow","arguments":{"ms":40},"_meta":{"progressToken":"p1"}}}`)
	if m.Error != nil || len(before) != 4 || !strings.Contains(string(before[0].Params), `"p1"`) {
		t.Fatalf("progress: %+v %d", m, len(before))
	}
	st, _, _ := post(t, srv.URL, map[string]string{"Mcp-Session-Id": "bogus"}, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`)
	if st != 404 {
		t.Fatalf("unknown session: %d", st)
	}
}

// stdioPeer drives ServeStdio over pipes.
type stdioPeer struct {
	in  io.WriteCloser
	out *bufio.Reader
}

func startStdio(t *testing.T, era string) (*Server, *stdioPeer) {
	s := New(Options{Era: era})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _ = s.ServeStdio(inR, outW); outW.Close() }()
	t.Cleanup(func() { inW.Close() })
	return s, &stdioPeer{in: inW, out: bufio.NewReader(outR)}
}

func (p *stdioPeer) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(p.in, line+"\n"); err != nil {
		t.Fatal(err)
	}
}

func (p *stdioPeer) recv(t *testing.T) *wire.Message {
	t.Helper()
	line, err := p.out.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.Decode(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStdioLegacy(t *testing.T) {
	_, p := startStdio(t, "legacy")
	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`)
	if m := p.recv(t); m.Error == nil || m.Error.Code != wire.CodeMethodNotFound {
		t.Fatalf("probe: %+v", m)
	}
	p.send(t, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},"clientInfo":{"name":"t","version":"1"}}}`)
	if m := p.recv(t); wire.MustObject(m.Result).String("protocolVersion") != "2025-11-25" {
		t.Fatalf("init: %s", m.Result)
	}
	p.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	p.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ask"}}`)
	req := p.recv(t)
	if req.Method != "elicitation/create" {
		t.Fatalf("expected elicitation, got %+v", req)
	}
	p.send(t, `{"jsonrpc":"2.0","id":`+string(req.ID)+`,"result":{"action":"accept","content":{"name":"cy"}}}`)
	if m := p.recv(t); !strings.Contains(string(m.Result), "hello cy") {
		t.Fatalf("ask: %s", m.Result)
	}
	p.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"addtool","arguments":{"name":"new"}}}`)
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		m := p.recv(t)
		got[m.Method] = true
	}
	if !got["notifications/tools/list_changed"] {
		t.Fatalf("no list_changed: %v", got)
	}
}

func TestStdioModern(t *testing.T) {
	_, p := startStdio(t, "modern")
	p.send(t, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{`+modernMeta+`}}`)
	if m := p.recv(t); wire.MustObject(m.Result).String("resultType") != "complete" {
		t.Fatalf("discover: %+v", m)
	}
	p.send(t, `{"jsonrpc":"2.0","id":2,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},`+modernMeta+`}}`)
	if m := p.recv(t); m.Method != "notifications/subscriptions/acknowledged" {
		t.Fatalf("ack: %+v", m)
	}
	p.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"addtool","arguments":{"name":"new"},`+modernMeta+`}}`)
	var notified bool
	for i := 0; i < 2; i++ {
		m := p.recv(t)
		if m.Method == "notifications/tools/list_changed" {
			notified = strings.Contains(string(m.Params), wire.MetaSubscriptionID)
		}
	}
	if !notified {
		t.Fatal("no tagged list_changed")
	}
	p.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"slow","arguments":{"ms":5000},`+modernMeta+`}}`)
	p.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}}`)
	p.send(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"text":"after"},`+modernMeta+`}}`)
	if m := p.recv(t); !strings.Contains(string(m.Result), "after") {
		t.Fatalf("echo after cancel: %+v", m)
	}
}
