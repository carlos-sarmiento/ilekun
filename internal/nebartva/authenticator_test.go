package nebartva

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

var (
	readCapability        = &core.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"files","access":"read"}`)}
	writeServerCapability = &core.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"files","access":"write"}`)}
)

var inboundBody = []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"files__read","arguments":{}}}`)

func inboundRequest(headers map[string][]string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp?x=1", bytes.NewReader(inboundBody))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "idem-1")
	for name, values := range headers {
		r.Header.Del(name)
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	return r
}

func inboundBinding() mint.RequestBinding {
	return mint.NewBinding("POST", "/mcp?x=1", "application/json", "idem-1", inboundBody)
}

func TestAuthenticateRequiresExactlyOneCredential(t *testing.T) {
	fake := newFakeNebartva(t, func(fakeCall) (int, string, any) { return authenticated("orbit") })
	tokens := &fakeTokens{principal: tokenPrincipal}
	auth := NewAuthenticator(newTestClient(t, fake.server.URL), tokens)
	attestation := agentAttestation(t, "orbit", "agent-host", "ilekun", inboundBinding(), testNow.Unix())
	cases := map[string]map[string][]string{
		"neither":                {},
		"both":                   {"Authorization": {"Bearer " + testBearer}, "Nebartva-Request": {attestation}},
		"two bearer":             {"Authorization": {"Bearer " + testBearer, "Bearer " + testBearer}},
		"two attestations":       {"Nebartva-Request": {attestation, attestation}},
		"basic auth":             {"Authorization": {"Basic dXNlcjpwYXNz"}},
		"lower-case bearer":      {"Authorization": {"bearer " + testBearer}},
		"wrong prefix":           {"Authorization": {"Bearer ilx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
		"short token":            {"Authorization": {"Bearer ilk_AAAA"}},
		"bad base64":             {"Authorization": {"Bearer ilk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+"}},
		"unknown token":          {"Authorization": {"Bearer ilk_BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
		"empty attestation":      {"Nebartva-Request": {""}},
		"padded attestation":     {"Nebartva-Request": {" " + attestation}},
		"duplicate content type": {"Nebartva-Request": {attestation}, "Content-Type": {"application/json", "application/json"}},
		"empty content type":     {"Nebartva-Request": {attestation}, "Content-Type": {""}},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := auth.Authenticate(context.Background(), inboundRequest(headers), inboundBody, nil)
			if !errors.Is(err, core.ErrUnauthenticated) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Fatalf("Nebartva called %d times for rejected requests", len(calls))
	}
}

// TestAuthenticateRefusesWhatNebartvaDoesNotVerify covers attestations
// Ilekun no longer inspects itself: Nebartva refuses a garbage or
// wrongly addressed one, and Ilekun refuses a verified principal under its
// own issuer prefix, on its own runtime, or relayed by another relay.
func TestAuthenticateRefusesWhatNebartvaDoesNotVerify(t *testing.T) {
	attestation := agentAttestation(t, "orbit", "agent-host", "ilekun", inboundBinding(), testNow.Unix())
	unauthenticated := func(fakeCall) (int, string, any) {
		return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": false, "reason": "request_attestation_invalid", "retry": false}
	}
	withPrincipal := func(principal map[string]string) func(fakeCall) (int, string, any) {
		return func(fakeCall) (int, string, any) {
			return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": true, "agent_id": principal["agent_id"], "expires_at": testNow.Unix() + 30, "retry": false, "principal": principal}
		}
	}
	for name, tc := range map[string]struct {
		attestation string
		respond     func(fakeCall) (int, string, any)
	}{
		"garbage attestation":   {"a.b.c", unauthenticated},
		"wrong audience":        {agentAttestation(t, "orbit", "agent-host", "gostore", inboundBinding(), testNow.Unix()), unauthenticated},
		"issuer-prefixed agent": {attestation, withPrincipal(testPrincipal("ilekun.clover-laptop"))},
		"ilekun runtime":        {attestation, withPrincipal(map[string]string{"agent_id": "orbit", "runtime_id": "ilekun", "session_fingerprint": "fp"})},
		"relayed":               {relayedFor(t, attestation), withPrincipal(map[string]string{"agent_id": "orbit", "runtime_id": "agent-host", "session_fingerprint": "fp", "relay_id": "other"})},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeNebartva(t, tc.respond)
			client := newTestClient(t, fake.server.URL)
			auth := NewAuthenticator(client, &fakeTokens{})
			_, _, err := auth.Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {tc.attestation}}), inboundBody, nil)
			if !errors.Is(err, core.ErrUnauthenticated) || len(fake.Calls()) != 1 {
				t.Fatalf("err=%v calls=%d", err, len(fake.Calls()))
			}
			if client.verified.has(tc.attestation, testNow) {
				t.Fatal("a refused attestation became relayable")
			}
		})
	}
}

func relayedFor(t *testing.T, inbound string) string {
	t.Helper()
	jti, _ := mint.NewJTI()
	token, err := mint.RelayedAttestation(testKey("relay"), mint.RelayedAttestationClaims{RelayID: "other", ServiceID: "ilekun", Inbound: inbound, Request: inboundBinding(), JTI: jti, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Unix() + 30})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestAuthenticateTokenPrincipal(t *testing.T) {
	fake := newFakeNebartva(t, func(fakeCall) (int, string, any) { return allow() })
	tokens := &fakeTokens{principal: tokenPrincipal}
	auth := NewAuthenticator(newTestClient(t, fake.server.URL), tokens)
	r := inboundRequest(map[string][]string{"Authorization": {"Bearer " + testBearer}})
	in, decision, err := auth.Authenticate(context.Background(), r, inboundBody, nil)
	if err != nil || in.Principal != tokenPrincipal || decision.Allowed || in.Attestation != "" {
		t.Fatalf("in=%+v decision=%+v err=%v", in, decision, err)
	}
	if in.Method != "POST" || in.PathQuery != "/mcp?x=1" || !bytes.Equal(in.Body, inboundBody) || in.Header.Get("Idempotency-Key") != "idem-1" {
		t.Fatalf("inbound=%+v", in)
	}
	r.Header.Set("Idempotency-Key", "changed")
	if in.Header.Get("Idempotency-Key") != "idem-1" {
		t.Fatal("inbound header is not a copy")
	}
	if len(fake.Calls()) != 0 {
		t.Fatal("token principal without capability called Nebartva")
	}
}

func TestAuthenticateTokenPrincipalDirectoryFailures(t *testing.T) {
	r := func() *http.Request {
		return inboundRequest(map[string][]string{"Authorization": {"Bearer " + testBearer}})
	}
	broken := &fakeTokens{err: errors.New("database closed")}
	if _, _, err := NewAuthenticator(newTestClient(t, ""), broken).Authenticate(context.Background(), r(), inboundBody, nil); err == nil || errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("directory error: %v", err)
	}
	for name, principal := range map[string]core.Principal{
		"agent kind":    {Kind: core.PrincipalAgent, ID: "ilekun.x", TokenID: "t"},
		"no prefix":     {Kind: core.PrincipalToken, ID: "claude", TokenID: "t"},
		"no token id":   {Kind: core.PrincipalToken, ID: "ilekun.x"},
		"wrong runtime": {Kind: core.PrincipalToken, ID: "ilekun.x", TokenID: "t", RuntimeID: "agent-host"},
	} {
		if _, _, err := NewAuthenticator(newTestClient(t, ""), &fakeTokens{principal: principal}).Authenticate(context.Background(), r(), inboundBody, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAuthenticateTokenPrincipalWithCapability(t *testing.T) {
	var client *Client
	var fake *fakeNebartva
	fake = newFakeNebartva(t, func(call fakeCall) (int, string, any) {
		if call.Path != "/v1/request-authorize" || call.Bearer != "Bearer "+testServiceToken {
			t.Errorf("call=%+v", call)
		}
		var observed mint.RequestBinding
		decodeInto(t, call.Body["observed_request"], &observed)
		if want := inboundBinding(); observed.BodySHA256 != want.BodySHA256 || observed.PathQuery != want.PathQuery || observed.Headers["content-type"] != "application/json" || observed.IdempotencyKey != "idem-1" {
			t.Errorf("observed=%+v", observed)
		}
		var capability struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
			Scope   string          `json:"scope"`
			Subset  bool            `json:"allow_target_subset"`
		}
		decodeInto(t, call.Body["capability"], &capability)
		// Token principals are asked by session; their agent-scoped grants
		// cover a session ask.
		if capability.Scope != "session" || !strings.HasPrefix(capability.Type, "ilekun.") || string(call.Body["include_principal"]) != "true" || call.Body["include_principal_on_denial"] != nil {
			t.Errorf("capability=%+v", capability)
		}
		var token string
		_ = json.Unmarshal(call.Body["request_attestation"], &token)
		var claims mint.RequestAttestationClaims
		decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
		if claims.SignerID != "ilekun" || claims.ServiceID != "ilekun" || claims.ExpiresAt-claims.IssuedAt != attestationLifetime || claims.Request.BodySHA256 != observed.BodySHA256 || claims.Request.IdempotencyKey != "idem-1" {
			t.Errorf("claims=%+v", claims)
		}
		var local mint.LocalSessionClaims
		decodeInto(t, verifyToken(t, claims.Assertion, client.PublicKey(), mint.LocalSessionType), &local)
		if local.AgentID != tokenPrincipal.ID || local.SessionID != tokenPrincipal.TokenID || local.RuntimeID != "ilekun" || local.Audience != mint.LocalSessionAudience {
			t.Errorf("local=%+v", local)
		}
		if strings.Contains(string(capability.Payload), "write") {
			return allow()
		}
		return deny("no_matching_grant")
	})
	client = newTestClient(t, fake.server.URL)
	auth := NewAuthenticator(client, &fakeTokens{principal: tokenPrincipal})
	r := func() *http.Request {
		return inboundRequest(map[string][]string{"Authorization": {"Bearer " + testBearer}})
	}

	// A write grant covers a read, so a denied read is asked again as write.
	in, decision, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability)
	if err != nil || !decision.Allowed || in.Principal != tokenPrincipal || len(fake.Calls()) != 2 {
		t.Fatalf("decision=%+v err=%v calls=%d", decision, err, len(fake.Calls()))
	}
	first, second := fake.Calls()[0], fake.Calls()[1]
	if string(first.Body["request_attestation"]) == string(second.Body["request_attestation"]) {
		t.Fatal("the write ask reused the read attestation")
	}

	fake.respond = func(fakeCall) (int, string, any) { return deny("no_matching_grant") }
	_, decision, err = auth.Authenticate(context.Background(), r(), inboundBody, readCapability)
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	calls := len(fake.Calls())
	_, decision, err = auth.Authenticate(context.Background(), r(), inboundBody, writeServerCapability)
	if err != nil || decision.Allowed || len(fake.Calls()) != calls+1 {
		t.Fatalf("write ask: decision=%+v err=%v calls=%d", decision, err, len(fake.Calls())-calls)
	}
	// A management ask is sent once, with its target-subset opt-in; no
	// write retry.
	_, decision, err = auth.Authenticate(context.Background(), r(), inboundBody, &core.Capability{Type: "ilekun.server.manage", Payload: json.RawMessage(`{"servers":["files"]}`), AllowTargetSubset: true})
	if err != nil || decision.Allowed || len(fake.Calls()) != calls+2 {
		t.Fatalf("manage ask: decision=%+v err=%v", decision, err)
	}
	var manage map[string]any
	decodeInto(t, fake.Calls()[calls+1].Body["capability"], &manage)
	if manage["allow_target_subset"] != true || manage["type"] != "ilekun.server.manage" {
		t.Fatalf("manage capability sent: %+v", manage)
	}
	var server map[string]any
	decodeInto(t, fake.Calls()[calls].Body["capability"], &server)
	if _, sent := server["allow_target_subset"]; sent {
		t.Fatalf("ilekun.server capability carried the opt-in: %+v", server)
	}

	fake.respond = func(fakeCall) (int, string, any) {
		return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": true, "grant_id": "g", "scope": "agent", "expires_at": nil, "retry": true, "principal": testPrincipal(tokenPrincipal.ID)}
	}
	// A repeated allow means the attestation was already used: the resource
	// package answers replay_detected, an unauthenticated refusal rather
	// than an outage.
	if in, decision, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrUnauthenticated) || !strings.Contains(err.Error(), "replay_detected") || decision.Allowed || in.Principal != tokenPrincipal {
		t.Fatalf("replayed attestation: decision=%+v err=%v", decision, err)
	}
	fake.respond = func(fakeCall) (int, string, any) { return allow("ilekun.someone-else") }
	if _, decision, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrNebartvaUnavailable) || decision.Allowed {
		t.Fatalf("allow for another principal: decision=%+v err=%v", decision, err)
	}

	fake.respond = func(fakeCall) (int, string, any) { return 503, "application/json", "{}" }
	in, decision, err = auth.Authenticate(context.Background(), r(), inboundBody, readCapability)
	if !errors.Is(err, core.ErrNebartvaUnavailable) || decision.Allowed || in.Principal != tokenPrincipal {
		t.Fatalf("unavailable: in=%+v decision=%+v err=%v", in, decision, err)
	}

	unconfigured := NewAuthenticator(newTestClient(t, ""), &fakeTokens{principal: tokenPrincipal})
	if _, decision, err := unconfigured.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrNebartvaUnavailable) || decision.Allowed {
		t.Fatalf("unconfigured: decision=%+v err=%v", decision, err)
	}

	duplicate := r()
	duplicate.Header.Add("Content-Type", "text/plain")
	calls = len(fake.Calls())
	if _, decision, err := auth.Authenticate(context.Background(), duplicate, inboundBody, readCapability); err != nil || decision.Allowed || len(fake.Calls()) != calls {
		t.Fatalf("unbindable request: decision=%+v err=%v", decision, err)
	}
}

func TestAuthenticateAgent(t *testing.T) {
	var fake *fakeNebartva
	fake = newFakeNebartva(t, func(call fakeCall) (int, string, any) { return authenticated("orbit") })
	auth := NewAuthenticator(newTestClient(t, fake.server.URL), &fakeTokens{})
	attestation := agentAttestation(t, "orbit", "agent-host", "ilekun", inboundBinding(), testNow.Unix())
	r := func() *http.Request {
		return inboundRequest(map[string][]string{"Nebartva-Request": {attestation}})
	}

	in, _, err := auth.Authenticate(context.Background(), r(), inboundBody, nil)
	want := core.Principal{Kind: core.PrincipalAgent, ID: "orbit", RuntimeID: "agent-host"}
	if err != nil || in.Principal != want || in.Attestation != attestation {
		t.Fatalf("in=%+v err=%v", in, err)
	}
	calls := fake.Calls()
	if len(calls) != 1 || calls[0].Path != "/v1/request-authenticate" {
		t.Fatalf("calls=%+v", calls)
	}
	var observed mint.RequestBinding
	decodeInto(t, calls[0].Body["observed_request"], &observed)
	if expected := inboundBinding(); observed.PathQuery != expected.PathQuery || observed.BodySHA256 != expected.BodySHA256 || observed.Headers["idempotency-key"] != "idem-1" || observed.IdempotencyKey != "idem-1" || observed.Method != "POST" {
		t.Fatalf("observed=%+v", observed)
	}
	if string(calls[0].Body["request_attestation"]) != `"`+attestation+`"` {
		t.Fatal("attestation not forwarded verbatim")
	}

	for name, respond := range map[string]func(fakeCall) (int, string, any){
		"denied": func(fakeCall) (int, string, any) {
			return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": false, "reason": "request_binding_mismatch", "retry": false}
		},
		"retry": func(fakeCall) (int, string, any) {
			return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": false, "reason": "replay_detected", "retry": true}
		},
	} {
		fake.respond = respond
		if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, nil); !errors.Is(err, core.ErrUnauthenticated) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	fake.respond = func(fakeCall) (int, string, any) { return 500, "application/json", "{}" }
	if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("server error: %v", err)
	}
	unconfigured := NewAuthenticator(newTestClient(t, ""), &fakeTokens{})
	if _, _, err := unconfigured.Authenticate(context.Background(), r(), inboundBody, nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("unconfigured: %v", err)
	}
}

func TestAuthenticateAgentWithCapability(t *testing.T) {
	var fake *fakeNebartva
	fake = newFakeNebartva(t, func(call fakeCall) (int, string, any) {
		var capability map[string]json.RawMessage
		decodeInto(t, call.Body["capability"], &capability)
		if call.Path != "/v1/request-authorize" || string(capability["scope"]) != `"session"` || string(capability["payload"]) != string(readCapability.Payload) || capability["allow_agent_fallback"] != nil {
			t.Errorf("call=%+v capability=%+v", call, capability)
		}
		return allow("orbit")
	})
	auth := NewAuthenticator(newTestClient(t, fake.server.URL), &fakeTokens{})
	attestation := agentAttestation(t, "orbit", "agent-host", "ilekun", inboundBinding(), testNow.Unix())
	r := func() *http.Request {
		return inboundRequest(map[string][]string{"Nebartva-Request": {attestation}})
	}
	in, decision, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability)
	if err != nil || !decision.Allowed || in.Principal.ID != "orbit" || in.Principal.RuntimeID != "agent-host" || len(fake.Calls()) != 1 {
		t.Fatalf("decision=%+v err=%v calls=%d", decision, err, len(fake.Calls()))
	}

	// A grant denial still identifies the agent through the principal Ilekun
	// asks for on denials, makes no second call, and leaves the attestation
	// relayable.
	fake.respond = func(fakeCall) (int, string, any) { return denyFor("no_matching_grant", "orbit") }
	denied := agentAttestation(t, "orbit", "agent-host", "ilekun", inboundBinding(), testNow.Unix())
	in, decision, err = auth.Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {denied}}), inboundBody, readCapability)
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" || in.Principal.ID != "orbit" || in.Principal.RuntimeID != "agent-host" || in.Attestation != denied || len(fake.Calls()) != 2 {
		t.Fatalf("in=%+v decision=%+v err=%v calls=%d", in, decision, err, len(fake.Calls()))
	}
	if !auth.client.verified.has(denied, testNow) {
		t.Fatal("a verified denied attestation is not relayable")
	}
	if string(fake.Calls()[1].Body["include_principal_on_denial"]) != "true" || string(fake.Calls()[1].Body["include_principal"]) != "true" {
		t.Fatalf("agent ask without include_principal_on_denial: %s", fake.Calls()[1].Raw)
	}

	// A denial without a principal, or naming a principal Ilekun refuses,
	// leaves the caller unidentified.
	for name, respond := range map[string]func(fakeCall) (int, string, any){
		"no principal":    func(fakeCall) (int, string, any) { return deny("no_matching_grant") },
		"issuer prefixed": func(fakeCall) (int, string, any) { return denyFor("no_matching_grant", "ilekun.clover-laptop") },
	} {
		fake.respond = respond
		if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrUnauthenticated) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	// Without the registration flag the authority refuses the ask: an outage.
	fake.respond = func(fakeCall) (int, string, any) {
		return 400, "application/json", map[string]any{"error": "principal_on_denial_not_permitted"}
	}
	if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("not permitted: %v", err)
	}

	for _, reason := range []string{"request_attestation_invalid", "request_binding_mismatch", "replay_conflict"} {
		fake.respond = func(fakeCall) (int, string, any) { return deny(reason) }
		if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrUnauthenticated) {
			t.Errorf("%s: err=%v", reason, err)
		}
	}
	fake.respond = func(fakeCall) (int, string, any) {
		return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": true, "grant_id": "g", "scope": "session", "expires_at": nil, "retry": true, "principal": testPrincipal("orbit")}
	}
	if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrUnauthenticated) || !strings.Contains(err.Error(), "replay_detected") {
		t.Fatalf("exact replay: %v", err)
	}
	fake.respond = func(fakeCall) (int, string, any) { return 503, "application/json", "{}" }
	if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, readCapability); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("unavailable: %v", err)
	}
	// A repeated successful authentication means the attestation was
	// already used: replay_detected, an unauthenticated refusal.
	fake.respond = func(fakeCall) (int, string, any) {
		return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": true, "agent_id": "orbit", "expires_at": testNow.Unix() + 30, "retry": true, "principal": testPrincipal("orbit")}
	}
	if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, nil); !errors.Is(err, core.ErrUnauthenticated) || !strings.Contains(err.Error(), "replay_detected") {
		t.Errorf("replayed authentication: err=%v", err)
	}
	// Malformed answers fail closed as an outage: a principal that differs
	// from the authenticated agent, no principal at all.
	for name, respond := range map[string]func(fakeCall) (int, string, any){
		"principal mismatch": func(fakeCall) (int, string, any) {
			return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": true, "agent_id": "orbit", "expires_at": testNow.Unix() + 30, "retry": false, "principal": testPrincipal("fossil")}
		},
		"no principal": func(fakeCall) (int, string, any) {
			return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": true, "agent_id": "orbit", "expires_at": testNow.Unix() + 30, "retry": false}
		},
		"status 500": func(fakeCall) (int, string, any) { return 500, "application/json", "{}" },
	} {
		fake.respond = respond
		if _, _, err := auth.Authenticate(context.Background(), r(), inboundBody, nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestRequestBinding(t *testing.T) {
	header := http.Header{}
	header.Set("Content-Type", " application/json ")
	binding, err := requestBinding("POST", "/mcp", header, []byte("{}"))
	if err != nil || binding.Headers["content-type"] != "application/json" || len(binding.Headers) != 1 || binding.IdempotencyKey != "" {
		t.Fatalf("binding=%+v err=%v", binding, err)
	}
	if binding.BodySHA256 != mint.BodySHA256([]byte("{}")) {
		t.Fatal("body digest")
	}
	for name, test := range map[string]struct {
		method, path string
		header       http.Header
	}{
		"lower-case method":      {"post", "/mcp", nil},
		"relative path":          {"POST", "mcp", nil},
		"fragment":               {"POST", "/mcp#x", nil},
		"unescaped path":         {"POST", "/m cp", nil},
		"non-canonical dup":      {"POST", "/mcp", http.Header{"Content-Type": {"a"}, "content-type": {"b"}}},
		"long idempotency key":   {"POST", "/mcp", http.Header{"Idempotency-Key": {strings.Repeat("k", 257)}}},
		"long content type":      {"POST", "/mcp", http.Header{"Content-Type": {strings.Repeat("c", 513)}}},
		"duplicate idempotency":  {"POST", "/mcp", http.Header{"Idempotency-Key": {"a", "b"}}},
		"whitespace-only header": {"POST", "/mcp", http.Header{"Idempotency-Key": {"  "}}},
	} {
		if _, err := requestBinding(test.method, test.path, test.header, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInboundPathQuery(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/mcp?a=%2F", nil)
	if got := inboundPathQuery(r); got != "/mcp?a=%2F" {
		t.Fatalf("got %q", got)
	}
	r.RequestURI = ""
	if got := inboundPathQuery(r); got != "/mcp?a=%2F" {
		t.Fatalf("got %q without RequestURI", got)
	}
}

// serviceRequest builds a request whose real target is path: inboundPathQuery
// prefers RequestURI, so a test that only rewrote URL.Path would still be
// observed by the authority as /mcp?x=1 and never exercise a profile route.
func serviceRequest(t *testing.T, path string, headers map[string][]string) *http.Request {
	t.Helper()
	if !strings.HasPrefix(path, "/") {
		t.Fatalf("test target %q is not a path", path)
	}
	r := httptest.NewRequest(http.MethodPost, "https://ilekun.example.test"+path, bytes.NewReader(inboundBody))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "idem-1")
	for name, values := range headers {
		r.Header.Del(name)
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	return r
}

// TestAuthenticateRefusesServiceIdentities covers the resource package's
// refusal of a Nebartva service identity (an agent ID beginning "service.") on
// Ilekun's MCP paths. Ilekun serves the endpoint at /mcp and one profile at
// /mcp/p/<profile>, and it chooses authenticate or authorize itself, so the
// request's own path has to reach the package: the plain Authorize and
// Authenticate calls only ever compare against the default /mcp, which left
// every profile endpoint open to a service identity. Each case is a real
// request to that target, and the authority asserts it observed that target.
//
// The refusal has two halves. On an allow the package itself refuses, because
// MCP is for agents. On a grant denial the package has already answered by
// then: a denial carries no service-identity check, so Ilekun turns the
// verified service principal away before it can reach profile, session and
// server handling as if it were an agent.
func TestAuthenticateRefusesServiceIdentities(t *testing.T) {
	// serviceCall answers as an authority that verifies whoever presents a
	// well-formed attestation and allows nothing: the allow branch and the
	// denial branch are both driven with the caller's real principal.
	serviceCall := func(agentID string, allow bool) func(fakeCall) (int, string, any) {
		return func(call fakeCall) (int, string, any) {
			if call.Path == "/v1/request-authenticate" {
				return authenticated(agentID)
			}
			if allow {
				return allowFor(agentID)
			}
			return denyFor("no_matching_grant", agentID)
		}
	}
	for _, path := range []string{"/mcp", "/mcp/p/work", "/mcp/p/work?x=1"} {
		for _, asked := range []struct {
			name       string
			capability *core.Capability
		}{{"identity only", nil}, {"with a capability", readCapability}} {
			// A grant denial must refuse the service identity too, not just an
			// allow: with WithPrincipalOnDenial the authority names the caller
			// on the 403, and MCP must still be closed to it.
			outcomes := []bool{true, false}
			if asked.capability == nil {
				outcomes = []bool{true} // identity only: no grant is consulted
			}
			for _, allowed := range outcomes {
				name := asked.name
				if asked.capability != nil {
					if allowed {
						name += ", allowed"
					} else {
						name += ", denied"
					}
				}
				t.Run(path+" "+name, func(t *testing.T) {
					fake := newFakeNebartva(t, serviceCall("service.binder", allowed))
					client := newTestClient(t, fake.server.URL)
					auth := NewAuthenticator(client, &fakeTokens{})
					binding := mint.NewBinding("POST", path, "application/json", "idem-1", inboundBody)
					attestation := agentAttestation(t, "service.binder", "agent-host", "ilekun", binding, testNow.Unix())
					r := serviceRequest(t, path, map[string][]string{"Nebartva-Request": {attestation}})
					_, _, err := auth.Authenticate(context.Background(), r, inboundBody, asked.capability)
					if !errors.Is(err, core.ErrUnauthenticated) || !strings.Contains(err.Error(), nebartvaresource.CategoryServiceIdentityHTTPOnly) {
						t.Fatalf("err=%v, want unauthenticated %s", err, nebartvaresource.CategoryServiceIdentityHTTPOnly)
					}
					if errors.Is(err, core.ErrNebartvaUnavailable) {
						t.Fatal("a refused service identity is not an authority outage")
					}
					calls := fake.Calls()
					if len(calls) != 1 || calls[0].Path != expectedCallPath(asked.capability) {
						t.Fatalf("calls=%+v", calls)
					}
					// The authority saw the request's own MCP target, which is
					// what makes the package's default-path refusal apply to a
					// profile endpoint as well as to /mcp.
					var observed mint.RequestBinding
					decodeInto(t, calls[0].Body["observed_request"], &observed)
					if observed.PathQuery != path {
						t.Fatalf("the authority observed %q, want the request's own target %q", observed.PathQuery, path)
					}
					// The same client that handled the request, not a fresh
					// one: only its cache holds what authentication recorded.
					if client.verified.has(attestation, testNow) {
						t.Fatal("a refused attestation became relayable")
					}
					// The same request signed by an ordinary agent still works,
					// so the refusal is about the caller's kind, not the path.
					plain := newFakeNebartva(t, serviceCall("orbit", allowed))
					auth = NewAuthenticator(newTestClient(t, plain.server.URL), &fakeTokens{})
					attestation = agentAttestation(t, "orbit", "agent-host", "ilekun", binding, testNow.Unix())
					_, decision, err := auth.Authenticate(context.Background(), serviceRequest(t, path, map[string][]string{"Nebartva-Request": {attestation}}), inboundBody, asked.capability)
					if err != nil || decision.Allowed != (asked.capability != nil && allowed) {
						t.Fatalf("agent on %s: decision=%+v err=%v", path, decision, err)
					}
				})
			}
		}
	}
	// Non-MCP paths are not MCP: the package's default paths would have
	// refused /mcp alone, and nothing under them is an MCP endpoint.
	for _, path := range []string{"/api/servers", "/.well-known/nebartva/validate"} {
		if got := mcpPathOf(path); got != "" {
			t.Errorf("mcpPathOf(%q) = %q, want \"\"", path, got)
		}
	}
	for _, target := range []string{"/mcp", "/mcp?x=1", "/mcp/p/work", "/mcp/p/work?x=1"} {
		want := pathOf(target)
		if got := mcpPathOf(target); got != want {
			t.Errorf("mcpPathOf(%q) = %q, want %q", target, got, want)
		}
	}
	for _, target := range []string{"/mcp/", "/mcp/p/", "/mcp/p", "/mcpx", "/mcp/p/work/extra"} {
		if got := mcpPathOf(target); got != "" {
			t.Errorf("mcpPathOf(%q) = %q, want \"\"", target, got)
		}
	}
}

func expectedCallPath(capability *core.Capability) string {
	if capability == nil {
		return "/v1/request-authenticate"
	}
	return "/v1/request-authorize"
}
