//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

// Protocol revisions the callers speak.
const (
	v20251125 = "2025-11-25" // agent runtimes, Claude Code
	v20250618 = "2025-06-18" // Codex
	v20260728 = "2026-07-28" // Claude Code (modern)
)

// bearerTransport adds a token principal's bearer token.
type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// signedRequest is one request agent-a's signer attested.
type signedRequest struct {
	Method      string
	Path        string // the request target the attestation binds
	Header      http.Header
	Body        []byte
	Attestation string
}

// agentTransport signs every request the way an agent runtime's local
// request signer does for agent-a: a fresh v1 request attestation (aud
// ilekun) over the exact method, path, content type, idempotency key and body.
type agentTransport struct {
	e    *Env
	base http.RoundTripper
	// headless signs a session assertion without an approval channel, as
	// for a webhook run.
	headless bool

	mu   sync.Mutex
	sent []signedRequest
}

func (a *agentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
		_ = r.Body.Close()
	}
	r = r.Clone(r.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	channel := a.e.agentChannel
	if a.headless {
		channel = nil
	}
	token := a.e.agentAttestationWith(channel, r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"), r.Header.Get("Idempotency-Key"), body)
	r.Header.Set(mint.RequestHeader, token)
	a.mu.Lock()
	a.sent = append(a.sent, signedRequest{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body, Attestation: token})
	a.mu.Unlock()
	return a.base.RoundTrip(r)
}

// lastPOST returns the most recent signed POST whose body contains marker.
func (a *agentTransport) lastPOST(marker string) (signedRequest, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.sent) - 1; i >= 0; i-- {
		if a.sent[i].Method == http.MethodPost && bytes.Contains(a.sent[i].Body, []byte(marker)) {
			return a.sent[i], true
		}
	}
	return signedRequest{}, false
}

func (e *Env) agentAttestation(method, pathQuery, contentType, idempotencyKey string, body []byte) string {
	e.t.Helper()
	return e.agentAttestationWith(e.agentChannel, method, pathQuery, contentType, idempotencyKey, body)
}

// agentAttestationWith signs with a session assertion naming channel, or
// none when it is nil.
func (e *Env) agentAttestationWith(channel *mint.Channel, method, pathQuery, contentType, idempotencyKey string, body []byte) string {
	e.t.Helper()
	now := time.Now().Unix()
	local, err := mint.LocalSession(e.agentKey, mint.LocalSessionClaims{AgentID: agentID, SessionID: "agent-a-session", RuntimeID: agentRuntime, IssuedAt: now, ExpiresAt: now + 300,
		ApprovalChannel: channel})
	if err != nil {
		e.t.Fatal(err)
	}
	jti, err := mint.NewJTI()
	if err != nil {
		e.t.Fatal(err)
	}
	token, err := mint.RequestAttestation(e.arkKey, mint.RequestAttestationClaims{SignerID: agentSignerID, Assertion: local, ServiceID: "ilekun",
		Request: mint.NewBinding(method, pathQuery, contentType, idempotencyKey, body), JTI: jti, IssuedAt: now, ExpiresAt: now + 30})
	if err != nil {
		e.t.Fatal(err)
	}
	return token
}

// client is an SDK client session plus what it observed.
type client struct {
	t       *testing.T
	name    string
	session *sdk.ClientSession

	mu          sync.Mutex
	toolChanges int
	changed     chan struct{}
}

// connect opens an SDK client session against Ilekun's /mcp. version is
// the protocol revision the client asks for.
func (e *Env) connect(t *testing.T, name, version string, rt http.RoundTripper) *client {
	t.Helper()
	return e.connectPath(t, name, "/mcp", version, rt)
}

// connectPath is connect against another MCP path, such as a profile's
// /mcp/p/<profile>.
func (e *Env) connectPath(t *testing.T, name, path, version string, rt http.RoundTripper) *client {
	t.Helper()
	c := &client{t: t, name: name, changed: make(chan struct{}, 16)}
	sc := sdk.NewClient(&sdk.Implementation{Name: "e2e-" + name, Version: "1"}, &sdk.ClientOptions{
		ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
			c.mu.Lock()
			c.toolChanges++
			c.mu.Unlock()
			select {
			case c.changed <- struct{}{}:
			default:
			}
		},
	})
	transport := &sdk.StreamableClientTransport{Endpoint: e.ilekunURL + path, HTTPClient: &http.Client{Transport: rt}}
	session, err := sc.Connect(ctxTimeout(t, 30*time.Second), transport, &sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("%s: connect with %s: %v", name, version, err)
	}
	c.session = session
	t.Cleanup(func() { _ = session.Close() })
	return c
}

func (c *client) protocol() string {
	if r := c.session.InitializeResult(); r != nil {
		return r.ProtocolVersion
	}
	return ""
}

// toolNames lists every tool name, sorted.
func (c *client) toolNames() []string {
	c.t.Helper()
	result, err := c.session.ListTools(ctxTimeout(c.t, 30*time.Second), &sdk.ListToolsParams{})
	if err != nil {
		c.t.Fatalf("%s: tools/list: %v", c.name, err)
	}
	names := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

// call runs a tool and returns its text and whether it is an error. A
// JSON-RPC error is reported as an error result with the error text.
func (c *client) call(name string, args map[string]any) (string, bool) {
	c.t.Helper()
	result, err := c.session.CallTool(ctxTimeout(c.t, 60*time.Second), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return "jsonrpc error: " + err.Error(), true
	}
	return resultText(result), result.IsError
}

func resultText(result *sdk.CallToolResult) string {
	var parts []string
	for _, content := range result.Content {
		if text, ok := content.(*sdk.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// mustCall requires a successful tool result.
func (c *client) mustCall(name string, args map[string]any) string {
	c.t.Helper()
	text, isError := c.call(name, args)
	if isError {
		c.t.Fatalf("%s: %s failed: %s", c.name, name, text)
	}
	return text
}

// waitToolsChanged waits for a tools/list_changed notification.
func (c *client) waitToolsChanged(d time.Duration) bool {
	select {
	case <-c.changed:
		return true
	case <-time.After(d):
		return false
	}
}

// raw is a hand-driven MCP connection for checks the SDK hides: session
// IDs across restarts, replayed requests and stream ends.
type raw struct {
	t       *testing.T
	e       *Env
	header  http.Header
	session string
	version string
}

func (e *Env) raw(t *testing.T, credential http.Header) *raw {
	return &raw{t: t, e: e, header: credential}
}

func (r *raw) newRequest(method string, body []byte) *http.Request {
	request, _ := http.NewRequest(method, r.e.ilekunURL+"/mcp", bytes.NewReader(body))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json, text/event-stream")
	for name, values := range r.header {
		request.Header[name] = values
	}
	if r.session != "" {
		request.Header.Set("Mcp-Session-Id", r.session)
		request.Header.Set("MCP-Protocol-Version", r.version)
	}
	return request
}

// post sends one JSON-RPC message and returns the status and the JSON-RPC
// response (from JSON or the first SSE data event that carries an id).
func (r *raw) post(message map[string]any) (int, http.Header, map[string]any) {
	r.t.Helper()
	response, err := http.DefaultClient.Do(r.newRequest(http.MethodPost, mustJSON(message)))
	if err != nil {
		r.t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode, response.Header, readRPC(response)
}

func readRPC(response *http.Response) map[string]any {
	var out map[string]any
	if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		scanner := bufio.NewScanner(response.Body)
		scanner.Buffer(make([]byte, 1<<20), 16<<20)
		for scanner.Scan() {
			data, ok := strings.CutPrefix(scanner.Text(), "data:")
			if !ok {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(data)), &m) == nil && m["id"] != nil {
				return m
			}
		}
		return nil
	}
	raw, _ := io.ReadAll(response.Body)
	_ = json.Unmarshal(raw, &out)
	if out == nil && len(raw) > 0 {
		out = map[string]any{"_raw": string(raw)}
	}
	return out
}

// initialize opens a legacy session.
func (r *raw) initialize(version string) {
	r.t.Helper()
	status, header, answer := r.post(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e-raw", "version": "1"}}})
	if status != http.StatusOK || header.Get("Mcp-Session-Id") == "" || answer["result"] == nil {
		r.t.Fatalf("raw initialize: %d session=%q %v", status, header.Get("Mcp-Session-Id"), answer)
	}
	r.session, r.version = header.Get("Mcp-Session-Id"), version
	status, _, _ = r.post(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if status != http.StatusAccepted && status != http.StatusOK {
		r.t.Fatalf("raw notifications/initialized: %d", status)
	}
}

// toolNames lists tools on the raw session.
func (r *raw) toolNames() (int, []string) {
	r.t.Helper()
	status, _, answer := r.post(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}})
	result, _ := answer["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	var names []string
	for _, tool := range tools {
		if m, ok := tool.(map[string]any); ok {
			name, _ := m["name"].(string)
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return status, names
}

// stream opens the legacy GET stream and reports, on the returned channel,
// when it ends.
func (r *raw) stream() (status int, ended <-chan error, cancel func()) {
	r.t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	request := r.newRequest(http.MethodGet, nil).WithContext(ctx)
	request.Header.Set("Accept", "text/event-stream")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		stop()
		r.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, response.Body)
		response.Body.Close()
		done <- err
	}()
	return response.StatusCode, done, stop
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// listen opens a modern subscriptions/listen stream for tool list changes.
// The channel carries every SSE message and is closed when the stream ends.
func (e *Env) listen(t *testing.T, credential http.Header) (int, <-chan map[string]any, func()) {
	t.Helper()
	body := mustJSON(map[string]any{"jsonrpc": "2.0", "id": "listen-1", "method": "subscriptions/listen", "params": map[string]any{
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    v20260728,
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
		"notifications": map[string]any{"toolsListChanged": true},
	}})
	ctx, stop := context.WithCancel(context.Background())
	request, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.ilekunURL+"/mcp", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Protocol-Version", v20260728)
	request.Header.Set("Mcp-Method", "subscriptions/listen")
	for name, values := range credential {
		request.Header[name] = values
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	messages := make(chan map[string]any, 16)
	go func() {
		defer close(messages)
		defer response.Body.Close()
		scanner := bufio.NewScanner(response.Body)
		scanner.Buffer(make([]byte, 1<<20), 16<<20)
		for scanner.Scan() {
			data, ok := strings.CutPrefix(scanner.Text(), "data:")
			if !ok {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(data)), &m) == nil {
				messages <- m
			}
		}
	}()
	return response.StatusCode, messages, stop
}
