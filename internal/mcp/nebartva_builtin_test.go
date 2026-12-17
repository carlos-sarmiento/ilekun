package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/nebartvaproxy"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fakes"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// authorityFake is Nebartva's authority MCP and the AuthorityProxy the
// nebartva built-in uses to reach it.
type authorityFake struct {
	auth *fakes.Auth
	url  string

	mu      sync.Mutex
	headers []http.Header
	// relayed records each agent attestation request with the number of
	// Authenticate calls made before it.
	relayed []relayRecord
}

type relayRecord struct {
	in         core.Inbound
	authBefore []fakes.AuthCall
}

func newAuthorityFake(t *testing.T, auth *fakes.Auth) *authorityFake {
	f := &authorityFake{auth: auth}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.headers = append(f.headers, r.Header.Clone())
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(data), `"tools/list"`) {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_services","inputSchema":{"type":"object"}},{"name":"request_grant","inputSchema":{"type":"object"}}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"state\":\"pending\"}"}]}}`)
	}))
	t.Cleanup(server.Close)
	f.url = server.URL + "/mcp"
	return f
}

func (f *authorityFake) AuthorityURL() string { return f.url }

func (f *authorityFake) AuthorityHeaders(_ context.Context, p core.Principal) (http.Header, error) {
	h := http.Header{}
	h.Set("Agent-Session", "session-for-"+p.ID)
	h.Set("Agent-Approval-Assertion", "proof-for-"+p.ID)
	return h, nil
}

func (f *authorityFake) AuthorityAttestation(_ context.Context, in core.Inbound, _ *http.Request, _ []byte) (string, error) {
	f.mu.Lock()
	f.relayed = append(f.relayed, relayRecord{in: in, authBefore: f.auth.Calls()})
	f.mu.Unlock()
	return "relayed-for-" + in.Principal.ID, nil
}

// TestNebartvaBuiltinForEveryone checks that the nebartva built-in is in
// every agent's and token principal's catalog, profiles included, without
// an assignment, and that an agent's call is relayed only after its
// inbound attestation was authenticated.
func TestNebartvaBuiltinForEveryone(t *testing.T) {
	e := newEnv(t)
	authority := newAuthorityFake(t, e.auth)
	e.mu.Lock()
	e.eng.builtins[nebartvaproxy.Alias] = nebartvaproxy.New(authority, nil)
	e.mu.Unlock()
	e.cat.AddProfile("agent-a", "hooks")
	tok, _ := e.principal("alice")

	agentList := func(path string) []string {
		h, req := modern(1, "tools/list", nil, nil)
		h["Nebartva-Request"] = "agent:agent-a"
		status, _, body := e.do(http.MethodPost, path, "", h, req)
		m, err := wire.Decode(body)
		if status != http.StatusOK || err != nil || m.Error != nil {
			t.Fatalf("%s tools/list: %d %s", path, status, body)
		}
		var res struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		}
		_ = json.Unmarshal(m.Result, &res)
		var names []string
		for _, tl := range res.Tools {
			names = append(names, tl.Name)
		}
		return names
	}
	for _, path := range []string{"/mcp", "/mcp/p/hooks"} {
		if names := agentList(path); !slices.Contains(names, "nebartva__request_grant") || !slices.Contains(names, "nebartva__list_services") {
			t.Fatalf("agent catalog on %s: %v", path, names)
		}
	}
	if names := toolNames(t, e.connect(tok, "", nil)); !slices.Contains(names, "nebartva__request_grant") {
		t.Fatalf("token catalog: %v", names)
	}
	e.cat.AddProfile("ilekun.alice", "ci")
	if names := toolNames(t, e.connectAt("/mcp/p/ci", tok, "", nil)); !slices.Contains(names, "nebartva__request_grant") {
		t.Fatalf("token profile catalog: %v", names)
	}

	// The agent's call is relayed with its inbound attestation, which the
	// engine authenticated (without a capability) first.
	e.auth.ResetCalls()
	h, req := modern(2, "tools/call", map[string]any{"name": "nebartva__request_grant", "arguments": map[string]any{"purpose": "x"}}, nil)
	h["Nebartva-Request"] = "agent:agent-a"
	status, _, body := e.do(http.MethodPost, "/mcp/p/hooks", "", h, req)
	if status != http.StatusOK || !strings.Contains(string(body), "pending") {
		t.Fatalf("agent call: %d %s", status, body)
	}
	authority.mu.Lock()
	relayed := append([]relayRecord(nil), authority.relayed...)
	sent := authority.headers[len(authority.headers)-1]
	authority.mu.Unlock()
	if len(relayed) != 1 || relayed[0].in.Attestation != "agent:agent-a" || relayed[0].in.Principal.ID != "agent-a" || relayed[0].in.Principal.Profile != "hooks" {
		t.Fatalf("relayed=%+v", relayed)
	}
	before := relayed[0].authBefore
	if len(before) != 1 || before[0].PrincipalID != "agent-a" || before[0].Capability != nil || before[0].Err != nil {
		t.Fatalf("authentication before the relay: %+v", before)
	}
	if sent.Get("Nebartva-Request") != "relayed-for-agent-a" || sent.Get("Agent-Session") != "" || sent.Get("Agent-Approval-Assertion") != "" {
		t.Fatalf("authority headers: %v", sent)
	}

	// A token principal's call keeps the signed headers.
	cs := e.connect(tok, "", nil)
	if _, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "nebartva__grant_status"}); err != nil {
		t.Fatal(err)
	}
	authority.mu.Lock()
	sent = authority.headers[len(authority.headers)-1]
	n := len(authority.relayed)
	authority.mu.Unlock()
	if sent.Get("Agent-Session") != "session-for-ilekun.alice" || sent.Get("Nebartva-Request") != "" || n != 1 {
		t.Fatalf("token principal headers: %v (relays %d)", sent, n)
	}
}

// TestStaleSessionRelists checks that a legacy session from before a
// restart is told to list again on its first stream, and only then.
func TestStaleSessionRelists(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.principal("alice")
	sid := legacyInit(t, e, tok, nil)
	fresh := legacyInit(t, e, tok, nil)
	get := map[string]string{"Mcp-Session-Id": sid}

	// A session of this process gets nothing on its stream.
	msgs, stop := e.stream(http.MethodGet, tok, map[string]string{"Mcp-Session-Id": fresh}, nil)
	if m := firstWithin(msgs, 300*time.Millisecond); m != nil {
		t.Fatalf("fresh session got %s", m.Method)
	}
	stop()

	time.Sleep(2 * time.Millisecond) // the restart's start time is after the sessions'
	e.restart()
	msgs, stop = e.stream(http.MethodGet, tok, get, nil)
	var got []string
	for len(got) < 3 {
		m := firstWithin(msgs, 5*time.Second)
		if m == nil {
			t.Fatalf("list changes after restart: %v", got)
		}
		got = append(got, m.Method)
	}
	slices.Sort(got)
	if strings.Join(got, ",") != "notifications/prompts/list_changed,notifications/resources/list_changed,notifications/tools/list_changed" {
		t.Fatalf("notifications: %v", got)
	}
	stop()
	msgs, stop = e.stream(http.MethodGet, tok, get, nil)
	defer stop()
	if m := firstWithin(msgs, 300*time.Millisecond); m != nil {
		t.Fatalf("second stream got %s", m.Method)
	}
}

func firstWithin(msgs <-chan *wire.Message, d time.Duration) *wire.Message {
	select {
	case m, ok := <-msgs:
		if !ok {
			return nil
		}
		return m
	case <-time.After(d):
		return nil
	}
}
