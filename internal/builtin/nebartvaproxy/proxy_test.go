package nebartvaproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

var (
	tokenPrincipal   = core.Principal{Kind: core.PrincipalToken, ID: "ilekun.dev-laptop", RuntimeID: "ilekun", TokenID: "tok-01"}
	agentPrincipal   = core.Principal{Kind: core.PrincipalAgent, ID: "agent-b", RuntimeID: "agent-runtime"}
	gatewayPrincipal = core.Principal{Kind: core.PrincipalGateway, ID: "ilekun.gateway", RuntimeID: "ilekun", TokenID: "gateway"}
	agentInbound     = core.Inbound{Principal: agentPrincipal, Attestation: "inbound-attestation"}
)

type fakeProxy struct {
	url string
	err error

	// relayed records what AuthorityAttestation was asked to bind.
	relayed []relayedRequest
}

type relayedRequest struct {
	in          core.Inbound
	method, url string
	contentType string
	body        string
}

func (f *fakeProxy) AuthorityURL() string { return f.url }

func (f *fakeProxy) AuthorityAttestation(_ context.Context, in core.Inbound, r *http.Request, body []byte) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.relayed = append(f.relayed, relayedRequest{in: in, method: r.Method, url: r.URL.String(), contentType: r.Header.Get("Content-Type"), body: string(body)})
	return "relayed-for-" + in.Principal.ID, nil
}

func (f *fakeProxy) AuthorityHeaders(_ context.Context, p core.Principal) (http.Header, error) {
	if f.err != nil {
		return nil, f.err
	}
	header := http.Header{}
	header.Set("Agent-Session", "session-for-"+p.ID)
	header.Set("Agent-Approval-Assertion", "proof-for-"+p.ID)
	return header, nil
}

// fakeAuthority behaves like Nebartva's authority MCP handler: strict
// top-level JSON-RPC, no initialize required, one JSON object per answer.
type fakeAuthority struct {
	mu       sync.Mutex
	requests []map[string]json.RawMessage
	bodies   []string
	headers  []http.Header
	answer   func(method string, params json.RawMessage) (int, string)
}

func (f *fakeAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	var request map[string]json.RawMessage
	_ = json.Unmarshal(data, &request)
	f.mu.Lock()
	f.requests = append(f.requests, request)
	f.bodies = append(f.bodies, string(data))
	f.headers = append(f.headers, r.Header.Clone())
	f.mu.Unlock()
	var method string
	_ = json.Unmarshal(request["method"], &method)
	status, body := f.answer(method, request["params"])
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

const toolsResult = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_services","inputSchema":{"type":"object"}},{"name":"request_grant","inputSchema":{"type":"object"}}]}}`

func newAuthority(t *testing.T) (*fakeAuthority, *Builtin) {
	authority, b, _ := newAuthorityProxy(t)
	return authority, b
}

func newAuthorityProxy(t *testing.T) (*fakeAuthority, *Builtin, *fakeProxy) {
	authority := &fakeAuthority{answer: func(method string, params json.RawMessage) (int, string) {
		switch method {
		case "tools/list":
			return 200, toolsResult
		case "tools/call":
			return 200, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"state\":\"pending\"}"}],"isError":false}}`
		}
		return 200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`
	}}
	server := httptest.NewServer(authority)
	t.Cleanup(server.Close)
	proxy := &fakeProxy{url: server.URL + "/mcp"}
	return authority, New(proxy, nil), proxy
}

func TestVisibilityAndCapability(t *testing.T) {
	b := New(&fakeProxy{}, nil)
	if b.Alias() != "nebartva" {
		t.Fatal("alias")
	}
	// Every agent and token principal, on any profile; never the gateway.
	for _, p := range []core.Principal{tokenPrincipal, agentPrincipal, {Kind: core.PrincipalAgent, ID: "auden", Profile: "nightly-jobs"}, {Kind: core.PrincipalToken, ID: "ilekun.ci", TokenID: "t", Profile: "pr"}} {
		if !b.Visible(context.Background(), p) {
			t.Fatalf("not visible to %+v", p)
		}
	}
	if b.Visible(context.Background(), gatewayPrincipal) || b.Visible(context.Background(), core.Principal{ID: "x"}) {
		t.Fatal("visible to the gateway or an unknown kind")
	}
	if b.Capability("request_grant", json.RawMessage(`{}`)) != nil {
		t.Fatal("capability")
	}
	if b.http.Timeout != defaultTimeout || b.http.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("default client")
	}
}

func TestToolsAreFetchedAndCached(t *testing.T) {
	authority, b := newAuthority(t)
	now := time.Unix(1788100000, 0)
	b.now = func() time.Time { return now }
	tools, err := b.Tools(context.Background(), tokenPrincipal)
	if err != nil || len(tools) != 2 || !strings.Contains(string(tools[0]), "list_services") {
		t.Fatalf("tools=%s err=%v", tools, err)
	}
	if _, err := b.Tools(context.Background(), tokenPrincipal); err != nil || len(authority.requests) != 1 {
		t.Fatalf("not cached: %d requests", len(authority.requests))
	}
	request := authority.requests[0]
	if string(request["jsonrpc"]) != `"2.0"` || string(request["method"]) != `"tools/list"` || string(request["id"]) != "1" || len(request) != 4 {
		t.Fatalf("request=%v", request)
	}
	if authority.headers[0].Get("Agent-Session") != "" {
		t.Fatal("tools/list sent identity")
	}
	now = now.Add(toolsTTL)
	if _, err := b.Tools(context.Background(), tokenPrincipal); err != nil || len(authority.requests) != 2 {
		t.Fatalf("cache not refreshed: %d requests", len(authority.requests))
	}
	if tools, err := b.Tools(context.Background(), agentPrincipal); err != nil || len(tools) != 2 {
		t.Fatalf("agent tools=%s err=%v", tools, err)
	}
	if _, err := b.Tools(context.Background(), gatewayPrincipal); err == nil {
		t.Fatal("tools listed for the gateway identity")
	}
}

func TestToolsFailClosed(t *testing.T) {
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"status":        {503, `{}`},
		"rpc error":     {200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"Invalid Request"}}`},
		"no tools":      {200, `{"jsonrpc":"2.0","id":1,"result":{}}`},
		"nameless tool": {200, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"x"}]}}`},
		"wrong id":      {200, `{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`},
		"extra field":   {200, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]},"x":1}`},
		"not json":      {200, `tools`},
		"array result":  {200, `{"jsonrpc":"2.0","id":1,"result":[]}`},
	} {
		authority, b := newAuthority(t)
		authority.answer = func(string, json.RawMessage) (int, string) { return answer.status, answer.body }
		if _, err := b.Tools(context.Background(), tokenPrincipal); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(&fakeProxy{}, nil).Tools(context.Background(), tokenPrincipal); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("no URL: %v", err)
	}
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	if _, err := New(&fakeProxy{url: server.URL}, nil).Tools(context.Background(), tokenPrincipal); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("unreachable: %v", err)
	}
	text := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, toolsResult)
	}))
	defer text.Close()
	if _, err := New(&fakeProxy{url: text.URL}, nil).Tools(context.Background(), tokenPrincipal); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("HTML answer: %v", err)
	}
}

func TestCallForwardsWithSignedHeaders(t *testing.T) {
	authority, b := newAuthority(t)
	arguments := json.RawMessage(`{"purpose":"read files","service":"ilekun","type":"ilekun.server","payload":{"server":"files","access":"read"},"scope":"agent","standing":true}`)
	result, err := b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "request_grant", arguments)
	if err != nil || string(result) != `{"content":[{"type":"text","text":"{\"state\":\"pending\"}"}],"isError":false}` {
		t.Fatalf("result=%s err=%v", result, err)
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	_ = json.Unmarshal(authority.requests[0]["params"], &params)
	if params.Name != "request_grant" || string(params.Arguments) != string(arguments) {
		t.Fatalf("params=%+v", params)
	}
	header := authority.headers[0]
	if header.Get("Agent-Session") != "session-for-ilekun.dev-laptop" || header.Get("Agent-Approval-Assertion") != "proof-for-ilekun.dev-laptop" || header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers=%v", header)
	}

	// A tool error result passes through unchanged.
	authority.answer = func(string, json.RawMessage) (int, string) {
		return 200, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"error\":\"request_invalid\"}"}],"isError":true}}`
	}
	result, err = b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "grant_status", nil)
	if err != nil || !strings.Contains(string(result), `"isError":true`) {
		t.Fatalf("tool error: %s %v", result, err)
	}
	if strings.Contains(string(authority.requests[1]["params"]), "arguments") {
		t.Fatalf("empty arguments forwarded: %s", authority.requests[1]["params"])
	}

	authority.answer = func(string, json.RawMessage) (int, string) {
		return 200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`
	}
	_, err = b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "unknown", nil)
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Code != -32601 {
		t.Fatalf("unknown tool: %v", err)
	}
}

func TestAgentCallIsRelayed(t *testing.T) {
	authority, b, proxy := newAuthorityProxy(t)
	arguments := json.RawMessage(`{"purpose":"read mail","service":"inventory","type":"inventory.read","payload":{},"scope":"session"}`)
	result, err := b.Call(context.Background(), agentInbound, "request_grant", arguments)
	if err != nil || string(result) != `{"content":[{"type":"text","text":"{\"state\":\"pending\"}"}],"isError":false}` {
		t.Fatalf("result=%s err=%v", result, err)
	}
	if len(proxy.relayed) != 1 || len(authority.requests) != 1 {
		t.Fatalf("%d attestations, %d requests", len(proxy.relayed), len(authority.requests))
	}
	// The attestation binds exactly the request the authority received.
	relayed := proxy.relayed[0]
	if relayed.in.Attestation != "inbound-attestation" || relayed.in.Principal != agentPrincipal || relayed.method != http.MethodPost ||
		relayed.url != proxy.url || relayed.contentType != "application/json" || relayed.body != authority.bodies[0] {
		t.Fatalf("relayed=%+v body=%s", relayed, authority.bodies[0])
	}
	header := authority.headers[0]
	if header.Get("Nebartva-Request") != "relayed-for-agent-b" || header.Get("Agent-Session") != "" || header.Get("Agent-Approval-Assertion") != "" || header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers=%v", header)
	}
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	_ = json.Unmarshal(authority.requests[0]["params"], &params)
	if params.Name != "request_grant" || string(params.Arguments) != string(arguments) {
		t.Fatalf("params=%+v", params)
	}

	// Any other tool error passes through unchanged.
	unconsumed := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"error\":\"relay_inbound_unconsumed\"}"}],"isError":true}}`
	authority.answer = func(string, json.RawMessage) (int, string) { return 200, unconsumed }
	result, err = b.Call(context.Background(), agentInbound, "grant_status", nil)
	if err != nil || string(result) != `{"content":[{"type":"text","text":"{\"error\":\"relay_inbound_unconsumed\"}"}],"isError":true}` {
		t.Fatalf("tool error: %s %v", result, err)
	}
}

func TestAgentWithoutApprovalChannel(t *testing.T) {
	authority, b := newAuthority(t)
	refused := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"error\":\"approval_channel_required\"}"}],"isError":true}}`
	authority.answer = func(string, json.RawMessage) (int, string) { return 200, refused }
	result, err := b.Call(context.Background(), agentInbound, "request_grant", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(result, &answer); err != nil || !answer.IsError || len(answer.Content) != 2 {
		t.Fatalf("result=%s", result)
	}
	if answer.Content[0].Text != `{"error":"approval_channel_required"}` || !strings.Contains(answer.Content[1].Text, "no approval channel") || !strings.Contains(answer.Content[1].Text, "headless") {
		t.Fatalf("content=%+v", answer.Content)
	}
	// A token principal always has the operator channel; its answers are
	// never rewritten.
	result, err = b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "request_grant", json.RawMessage(`{}`))
	if err != nil || strings.Contains(string(result), "headless") {
		t.Fatalf("token principal: %s %v", result, err)
	}
	for _, unchanged := range []string{`{"content":"x","isError":true}`, `{"content":[{"type":"text","text":"plain"}],"isError":true}`, `{"content":[{"type":"text","text":"{\"error\":\"approval_channel_required\"}"}]}`} {
		if got := explainChannel(json.RawMessage(unchanged)); string(got) != unchanged {
			t.Fatalf("rewrote %s to %s", unchanged, got)
		}
	}
}

func TestCallRejects(t *testing.T) {
	authority, b := newAuthority(t)
	if _, err := b.Call(context.Background(), core.Inbound{Principal: gatewayPrincipal}, "grant_status", nil); err == nil {
		t.Fatal("called for the gateway identity")
	}
	if _, err := b.Call(context.Background(), core.Inbound{Principal: agentPrincipal}, "grant_status", nil); err == nil {
		t.Fatal("called for an agent without an inbound attestation")
	}
	if _, err := b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "", nil); err == nil {
		t.Fatal("called without a name")
	}
	if _, err := b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "grant_status", json.RawMessage(`{`)); err == nil {
		t.Fatal("invalid arguments forwarded")
	}
	b.proxy = &fakeProxy{url: b.proxy.AuthorityURL(), err: core.ErrNebartvaUnavailable}
	if _, err := b.Call(context.Background(), core.Inbound{Principal: tokenPrincipal}, "grant_status", nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("header failure: %v", err)
	}
	// An attestation Ilekun can't mint (an unverified or expired inbound)
	// stops the call before it is sent.
	if _, err := b.Call(context.Background(), agentInbound, "grant_status", nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("relay failure: %v", err)
	}
	if len(authority.requests) != 0 {
		t.Fatalf("%d requests reached the authority", len(authority.requests))
	}
}
