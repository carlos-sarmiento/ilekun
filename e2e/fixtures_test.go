//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

const (
	eraLegacy = "legacy" // 2025-11-25 and older, stateful sessions
	eraModern = "modern" // 2026-07-28, stateless
)

// fixtures are the upstream MCP servers Ilekun is given.
type fixtures struct {
	legacy *fixture // open, http, legacy era
	modern *fixture // open, http, modern era
	creds  *fixture // open, http, requires a bearer credential
	ledger *fixture // granted, http
	vault  *vaultFixture
	locker *vaultFixture // Nebartva-aware; listing needs a grant
}

func startFixtures(t *testing.T, e *Env) *fixtures {
	return &fixtures{
		legacy: newFixture(t, "legacy", eraLegacy),
		modern: newFixture(t, "modern", eraModern),
		creds:  newFixture(t, "creds", eraLegacy),
		ledger: newFixture(t, "ledger", eraModern),
		vault:  newVaultFixture(t, e, vaultServiceID, ""),
		locker: newVaultFixture(t, e, lockerServiceID, lockerListCapability),
	}
}

type echoIn struct {
	Message string `json:"message"`
}

type noteIn struct {
	Note string `json:"note"`
}

// fixture is an SDK MCP server over Streamable HTTP with a read-only tool
// (echo) and a write tool (write_note).
type fixture struct {
	name   string
	era    string
	server *sdk.Server
	http   *httptest.Server

	// wantAuth, when set, is the exact Authorization value required on
	// every request; anything else gets 401.
	wantAuth atomic.Pointer[string]

	mu       sync.Mutex
	calls    map[string]int
	lastAuth string
	requests int
}

func newFixture(t *testing.T, name, era string) *fixture {
	f := &fixture{name: name, era: era, calls: map[string]int{}}
	opts := &sdk.ServerOptions{}
	if era == eraModern {
		opts.SupportedProtocolVersions = []string{"2026-07-28"}
	} else {
		opts.SupportedProtocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}
	}
	f.server = sdk.NewServer(&sdk.Implementation{Name: "fixture-" + name, Version: "1"}, opts)
	addFixtureTools(f.server, name, f.count)
	handler := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return f.server },
		&sdk.StreamableHTTPOptions{Stateless: era == eraModern, JSONResponse: era == eraModern})
	f.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		f.mu.Lock()
		f.requests++
		if auth != "" {
			f.lastAuth = auth
		}
		f.mu.Unlock()
		if want := f.wantAuth.Load(); want != nil && auth != *want {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"missing or wrong credential"}`)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.http.Close)
	return f
}

func (f *fixture) count(tool string) {
	f.mu.Lock()
	f.calls[tool]++
	f.mu.Unlock()
}

func (f *fixture) callCount(tool string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[tool]
}

func (f *fixture) seenAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastAuth
}

func (f *fixture) requireAuth(value string) { f.wantAuth.Store(&value) }

// addFixtureTools adds echo (readOnlyHint) and write_note (destructive).
// echo answers "<name>:<message>" so callers can tell which upstream ran.
func addFixtureTools(server *sdk.Server, name string, count func(string)) {
	sdk.AddTool(server, &sdk.Tool{Name: "echo", Description: "Echo a message.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, _ *sdk.CallToolRequest, in echoIn) (*sdk.CallToolResult, any, error) {
			count("echo")
			return textResult(name + ":" + in.Message), nil, nil
		})
	destructive := true
	sdk.AddTool(server, &sdk.Tool{Name: "write_note", Description: "Store a note.", Annotations: &sdk.ToolAnnotations{DestructiveHint: &destructive}},
		func(_ context.Context, _ *sdk.CallToolRequest, in noteIn) (*sdk.CallToolResult, any, error) {
			count("write_note")
			return textResult(name + ":noted:" + in.Note), nil, nil
		})
}

func textResult(text string) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}}
}

// vaultFixture is a Nebartva-aware upstream: it verifies the
// Nebartva-Request header of every request with its own service token,
// passing the header through unchanged. tools/call of read_secret needs a
// vault.read grant (request-authorize); everything else needs only a valid
// attestation (request-authenticate). With listCapability set (the locker
// fixture) the list methods need a grant of that type too, and a denied
// listing answers 403 the way parcels does.
type vaultFixture struct {
	t              *testing.T
	env            *Env
	serviceID      string
	listCapability string
	server         *sdk.Server
	http           *httptest.Server
	validate       *httptest.Server

	mu       sync.Mutex
	agents   []string // agent IDs Nebartva verified, in order
	rejected []string // reasons for rejected attestations
	methods  []string // "<agent> <method>" of every request Nebartva verified
}

const (
	vaultCapability      = "vault.read"
	lockerServiceID      = "locker"
	lockerListCapability = "locker.list"
)

var listMethods = map[string]bool{"tools/list": true, "prompts/list": true, "resources/list": true, "resources/templates/list": true}

func newVaultFixture(t *testing.T, e *Env, serviceID, listCapability string) *vaultFixture {
	v := &vaultFixture{t: t, env: e, serviceID: serviceID, listCapability: listCapability}
	v.server = sdk.NewServer(&sdk.Implementation{Name: "fixture-" + serviceID, Version: "1"}, &sdk.ServerOptions{SupportedProtocolVersions: []string{"2026-07-28"}})
	sdk.AddTool(v.server, &sdk.Tool{Name: "whoami", Description: "Report the verified caller.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, any, error) {
			return textResult("vault:caller=" + v.lastAgent()), nil, nil
		})
	sdk.AddTool(v.server, &sdk.Tool{Name: "read_secret", Description: "Read a secret; needs a vault.read grant.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}},
		func(_ context.Context, _ *sdk.CallToolRequest, in struct {
			Name string `json:"name"`
		}) (*sdk.CallToolResult, any, error) {
			// The principal comes from request-authorize's include_principal.
			return textResult("vault:secret:" + in.Name + "=granted:" + v.lastAgent()), nil, nil
		})
	mcp := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return v.server }, &sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	v.http = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { v.serve(w, r, mcp) }))
	t.Cleanup(v.http.Close)
	vm := http.NewServeMux()
	vm.HandleFunc("POST /.well-known/nebartva/validate", v.serveValidate)
	vm.HandleFunc("POST /.well-known/nebartva/revocations", v.serveRevocation)
	v.validate = httptest.NewTLSServer(vm)
	t.Cleanup(v.validate.Close)
	return v
}

// callbackOrigin is the origin Nebartva derives the vault's callbacks from.
func (v *vaultFixture) callbackOrigin() string { return v.validate.URL }

func (v *vaultFixture) lastAgent() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.agents) == 0 {
		return ""
	}
	return v.agents[len(v.agents)-1]
}

func (v *vaultFixture) seen() (agents, rejected []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.agents...), append([]string(nil), v.rejected...)
}

func (v *vaultFixture) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	attestations := r.Header.Values(mint.RequestHeader)
	if len(attestations) != 1 {
		v.reject(w, "missing Nebartva-Request")
		return
	}
	observed := mint.NewBinding(r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"), r.Header.Get("Idempotency-Key"), body)
	var rpc struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Name string `json:"name"`
			} `json:"arguments"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &rpc)
	if v.listCapability != "" && listMethods[rpc.Method] {
		answer := v.authority("/v1/request-authorize", map[string]any{
			"version": "nebartva.request-authorization.v1", "request_attestation": attestations[0], "observed_request": observed,
			"capability": map[string]any{"type": v.listCapability, "payload": map[string]string{}, "scope": "session"},
			"operation":  map[string]any{}, "include_principal": true,
		})
		reason, _ := answer["reason"].(string)
		if answer["allowed"] != true && identityReason(reason) {
			v.reject(w, reason)
			return
		}
		v.noteMethod(attestedAgent(attestations[0]), rpc.Method)
		if answer["allowed"] != true {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(mustJSON(map[string]string{"detail": "Nebartva grant required: " + v.listCapability}))
			return
		}
	} else if rpc.Method == "tools/call" && rpc.Params.Name == "read_secret" {
		answer := v.authority("/v1/request-authorize", map[string]any{
			"version": "nebartva.request-authorization.v1", "request_attestation": attestations[0], "observed_request": observed,
			"capability":        map[string]any{"type": vaultCapability, "payload": map[string]string{"secret": rpc.Params.Arguments.Name}, "scope": "session"},
			"operation":         map[string]any{"operation_id": r.Header.Get("Idempotency-Key")},
			"include_principal": true,
		})
		if answer["allowed"] != true {
			reason, _ := answer["reason"].(string)
			if identityReason(reason) {
				v.reject(w, reason)
				return
			}
			v.record(answer)
			v.noteMethod(attestedAgent(attestations[0]), rpc.Method)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mustJSON(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{
				"content": []map[string]string{{"type": "text", "text": "vault denied: " + reason}}, "isError": true}}))
			return
		}
		v.record(answer)
	} else {
		answer := v.authority("/v1/request-authenticate", map[string]any{
			"version": "nebartva.request-authentication.v1", "request_attestation": attestations[0], "observed_request": observed,
		})
		if answer["authenticated"] != true {
			reason, _ := answer["reason"].(string)
			v.reject(w, reason)
			return
		}
		v.record(answer)
	}
	if v.listCapability == "" || !listMethods[rpc.Method] {
		v.noteMethod(attestedAgent(attestations[0]), rpc.Method)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	next.ServeHTTP(w, r)
}

func identityReason(reason string) bool {
	switch reason {
	case "request_attestation_invalid", "request_binding_mismatch", "replay_conflict", "replay_detected":
		return true
	}
	return false
}

// record notes who Nebartva verified: the agent ID of an authentication,
// or, for an allowed authorization, the include_principal answer as
// "<agent_id> relay=<relay_id>".
func (v *vaultFixture) record(answer map[string]any) {
	id, _ := answer["agent_id"].(string)
	if principal, ok := answer["principal"].(map[string]any); ok {
		agent, _ := principal["agent_id"].(string)
		relay, _ := principal["relay_id"].(string)
		id = agent + " relay=" + relay
	} else if _, ok := answer["grant_id"]; ok {
		id = "no-principal"
	}
	v.mu.Lock()
	v.agents = append(v.agents, id)
	v.mu.Unlock()
}

func (v *vaultFixture) noteMethod(agent, method string) {
	v.mu.Lock()
	v.methods = append(v.methods, agent+" "+method)
	v.mu.Unlock()
}

// methodsOf returns the JSON-RPC methods that agent sent and Nebartva
// verified, in order.
func (v *vaultFixture) methodsOf(agent string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for _, m := range v.methods {
		if a, method, _ := strings.Cut(m, " "); a == agent {
			out = append(out, method)
		}
	}
	return out
}

// attestedAgent reads the agent ID from a request attestation's nested
// session assertion, or a relayed attestation's inbound one, without
// verifying it. Only for recording what Nebartva already verified.
func attestedAgent(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		AgentID   string `json:"agent_id"`
		Assertion string `json:"assertion"`
		Inbound   string `json:"inbound"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	switch {
	case claims.AgentID != "":
		return claims.AgentID
	case claims.Inbound != "":
		return attestedAgent(claims.Inbound)
	}
	return attestedAgent(claims.Assertion)
}

func (v *vaultFixture) reject(w http.ResponseWriter, reason string) {
	v.mu.Lock()
	v.rejected = append(v.rejected, reason)
	v.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write(mustJSON(map[string]string{"error": "request attestation rejected: " + reason}))
}

// authority calls Nebartva's service API as the fixture's service.
func (v *vaultFixture) authority(path string, input any) map[string]any {
	request, _ := http.NewRequest(http.MethodPost, v.env.nbService+path, bytes.NewReader(mustJSON(input)))
	request.Header.Set("Authorization", "Bearer "+v.env.tokens[v.serviceID])
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return map[string]any{"reason": "authority_unreachable"}
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	var answer map[string]any
	if json.Unmarshal(raw, &answer) != nil || response.StatusCode != http.StatusOK {
		return map[string]any{"reason": "authority_status_" + response.Status + ":" + strings.TrimSpace(string(raw))}
	}
	return answer
}

// serveRevocation accepts Nebartva's revocation push, which every service
// must answer. The fixture keeps no grant state, so it only authenticates the
// push and acknowledges it.
func (v *vaultFixture) serveRevocation(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+v.env.tokens[v.serviceID+"-callback"] {
		http.Error(w, `{"error":{"code":"callback_token_invalid"}}`, http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveValidate is the vault service's grant validation callback.
func (v *vaultFixture) serveValidate(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+v.env.tokens[v.serviceID+"-callback"] {
		http.Error(w, `{"error":{"code":"callback_token_invalid"}}`, http.StatusUnauthorized)
		return
	}
	var in struct {
		AgentID   string          `json:"agent_id"`
		Type      string          `json:"type"`
		Payload   json.RawMessage `json:"payload"`
		Requested json.RawMessage `json:"requested"`
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&in); err != nil {
		http.Error(w, `{"error":{"code":"validation_invalid"}}`, http.StatusBadRequest)
		return
	}
	var payload struct {
		Secret string `json:"secret"`
	}
	w.Header().Set("Content-Type", "application/json")
	if in.Type != vaultCapability || json.Unmarshal(in.Payload, &payload) != nil || payload.Secret == "" {
		_, _ = w.Write(mustJSON(map[string]any{"valid": false, "rejection_code": "capability_invalid"}))
		return
	}
	// Approval options must differ from the requested option.
	eightHours := 8 * 3600
	_, _ = w.Write(mustJSON(map[string]any{
		"valid": true, "canonical_type": vaultCapability, "canonical_payload": map[string]string{"secret": payload.Secret},
		"requested_option": in.Requested,
		"approval_options": []map[string]any{{"label": "8 hours", "scope": "agent", "standing": false, "ttl_seconds": eightHours}},
		"display":          map[string]string{"title": "Read vault secret " + payload.Secret, "summary": "E2E vault fixture"},
	}))
}
