package nebartva

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/nebartvaproxy"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

var upstreamBody = []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read","arguments":{}}}`)

func upstreamRequest(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, "https://inventory.example.test/mcp/v2?tenant=a", bytes.NewReader(upstreamBody))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "idem-up")
	return r
}

// agentInbound is an agent inbound request client has verified.
func agentInbound(t *testing.T, client *Client) core.Inbound {
	in := core.Inbound{
		Principal:   core.Principal{Kind: core.PrincipalAgent, ID: "agent-b", RuntimeID: "agent-runtime"},
		Attestation: agentAttestation(t, "agent-b", "agent-runtime", "ilekun", inboundBinding(), testNow.Unix()),
	}
	client.verified.add(in.Attestation, testNow.Unix()+30, testNow)
	return in
}

func TestAttestUpstreamRelaysOnlyVerifiedInbound(t *testing.T) {
	fake := newFakeNebartva(t, func(fakeCall) (int, string, any) { return authenticated("agent-b") })
	client := newTestClient(t, fake.server.URL)
	auth := NewAuthenticator(client, &fakeTokens{})
	attestation := agentAttestation(t, "agent-b", "agent-runtime", "ilekun", inboundBinding(), testNow.Unix())
	forged := core.Inbound{Principal: core.Principal{Kind: core.PrincipalAgent, ID: "agent-b", RuntimeID: "agent-runtime"}, Attestation: attestation}
	if _, err := client.AttestUpstream(context.Background(), forged, "inventory", upstreamRequest(t), upstreamBody); !errors.Is(err, ErrInboundUnverified) {
		t.Fatalf("unverified inbound: %v", err)
	}

	// A rejected authentication registers nothing.
	fake.respond = func(fakeCall) (int, string, any) {
		return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": false, "reason": "request_attestation_invalid", "retry": false}
	}
	request := inboundRequest(map[string][]string{"Nebartva-Request": {attestation}})
	if _, _, err := auth.Authenticate(context.Background(), request, inboundBody, nil); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatal(err)
	}
	if _, err := client.AttestUpstream(context.Background(), forged, "inventory", upstreamRequest(t), upstreamBody); !errors.Is(err, ErrInboundUnverified) {
		t.Fatalf("after a rejected authentication: %v", err)
	}

	fake.respond = func(fakeCall) (int, string, any) { return authenticated("agent-b") }
	in, _, err := auth.Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {attestation}}), inboundBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); err != nil {
		t.Fatalf("verified inbound: %v", err)
	}

	// A grant denial still verified and consumed the attestation, and named
	// the caller.
	denied := agentAttestation(t, "agent-b", "agent-runtime", "ilekun", inboundBinding(), testNow.Unix())
	fake.respond = func(fakeCall) (int, string, any) { return denyFor("no_matching_grant", "agent-b") }
	in, _, err = auth.Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {denied}}), inboundBody, readCapability)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); err != nil {
		t.Fatalf("verified by authorize: %v", err)
	}
	// A different runtime than the verified one is refused.
	in.Principal.RuntimeID = "other"
	if _, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); err == nil {
		t.Fatal("runtime mismatch relayed")
	}
}

func TestVerifiedSetExpires(t *testing.T) {
	set := verifiedSet{entries: map[[32]byte]int64{}}
	set.add("a", testNow.Unix()+10, testNow)
	set.add("old", testNow.Unix(), testNow)
	if !set.has("a", testNow) || set.has("old", testNow) || set.has("b", testNow) {
		t.Fatal("membership")
	}
	if set.has("a", testNow.Add(10*time.Second)) {
		t.Fatal("expired entry still verified")
	}
	set.add("c", testNow.Unix()+100, testNow.Add(20*time.Second))
	if len(set.entries) != 1 {
		t.Fatalf("expired entries not pruned: %d", len(set.entries))
	}
}

func TestAttestUpstreamRelaysAgents(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	in := agentInbound(t, client)
	token, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) > mint.MaximumRelayedBytes {
		t.Fatal("relayed attestation too large")
	}
	var claims mint.RelayedAttestationClaims
	decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RelayedAttestationType), &claims)
	want := mint.NewBinding("POST", "/mcp/v2?tenant=a", "application/json", "idem-up", upstreamBody)
	if claims.Version != mint.RelayedAttestationVersion || claims.RelayID != "ilekun" || claims.ServiceID != "inventory" || claims.Inbound != in.Attestation {
		t.Fatalf("claims=%+v", claims)
	}
	if claims.Request.PathQuery != want.PathQuery || claims.Request.BodySHA256 != want.BodySHA256 || claims.Request.IdempotencyKey != "idem-up" || claims.Request.Headers["content-type"] != "application/json" {
		t.Fatalf("binding=%+v", claims.Request)
	}
	if claims.IssuedAt != testNow.Unix() || claims.ExpiresAt != testNow.Unix()+attestationLifetime || len(claims.JTI) < 22 {
		t.Fatalf("window=%d..%d jti=%q", claims.IssuedAt, claims.ExpiresAt, claims.JTI)
	}
	again, _ := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody)
	if again == token {
		t.Fatal("two relayed attestations share a jti")
	}

	// Inside the inbound attestation's 30 seconds, and not after.
	client.now = func() time.Time { return testNow.Add(29 * time.Second) }
	if _, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); err != nil {
		t.Fatalf("within the window: %v", err)
	}
	client.now = func() time.Time { return testNow.Add(30 * time.Second) }
	if _, err := client.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); !errors.Is(err, ErrInboundExpired) {
		t.Fatalf("expired inbound: %v", err)
	}
}

// TestAttestUpstreamBindsProfilePath checks the per_profile guarantee:
// the "/p/<profile>" path Ilekun dials is part of the
// signed request target, so the upstream sees which profile a call was made
// on and an agent cannot reuse another profile's binding. Both attestation
// kinds bind it: the relayed one for agents and the issuer-signed one for
// token principals.
func TestAttestUpstreamBindsProfilePath(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	reqAt := func(t *testing.T, path string) *http.Request {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, "https://skills.example.test"+path, bytes.NewReader(upstreamBody))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		return r
	}

	in := agentInbound(t, client)
	relayed, err := client.AttestUpstream(context.Background(), in, "skills", reqAt(t, "/mcp/p/pr-checks"), upstreamBody)
	if err != nil {
		t.Fatal(err)
	}
	var claims mint.RelayedAttestationClaims
	decodeInto(t, verifyToken(t, relayed, client.PublicKey(), mint.RelayedAttestationType), &claims)
	if claims.Request.PathQuery != "/mcp/p/pr-checks" {
		t.Fatalf("relayed binding = %q, want /mcp/p/pr-checks", claims.Request.PathQuery)
	}
	// The same call on the main path binds a different target: the two are
	// not interchangeable, which is what makes the profile unforgeable.
	main, err := client.AttestUpstream(context.Background(), in, "skills", reqAt(t, "/mcp"), upstreamBody)
	if err != nil {
		t.Fatal(err)
	}
	var mainClaims mint.RelayedAttestationClaims
	decodeInto(t, verifyToken(t, main, client.PublicKey(), mint.RelayedAttestationType), &mainClaims)
	if mainClaims.Request.PathQuery != "/mcp" || mainClaims.Request.PathQuery == claims.Request.PathQuery {
		t.Fatalf("main binding = %q, want /mcp and one distinct from the profile's", mainClaims.Request.PathQuery)
	}
	// The body, content type and other binding fields still cover the real
	// request, so only the path distinguishes the two.
	mainWant := mint.NewBinding("POST", "/mcp", "application/json", "", upstreamBody)
	if claims.Request.BodySHA256 != mainWant.BodySHA256 || claims.Request.Headers["content-type"] != "application/json" {
		t.Fatalf("the rest of the binding changed too: %+v", claims.Request)
	}

	// The issuer-signed attestation for a token principal binds it too.
	signed, err := client.AttestUpstream(context.Background(), core.Inbound{Principal: tokenPrincipal}, "skills", reqAt(t, "/mcp/p/pr-checks"), upstreamBody)
	if err != nil {
		t.Fatal(err)
	}
	var tokenClaims mint.RequestAttestationClaims
	decodeInto(t, verifyToken(t, signed, client.PublicKey(), mint.RequestAttestationType), &tokenClaims)
	if tokenClaims.Request.PathQuery != "/mcp/p/pr-checks" {
		t.Fatalf("issuer-signed binding = %q, want /mcp/p/pr-checks", tokenClaims.Request.PathQuery)
	}
}

func TestAttestUpstreamRejects(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	in := agentInbound(t, client)
	other := in
	other.Principal.ID = "agent-a"
	missing := in
	missing.Attestation = ""
	foreign := in
	foreign.Attestation = agentAttestation(t, "agent-b", "agent-runtime", "inventory", inboundBinding(), testNow.Unix())
	unknown := in
	unknown.Principal.Kind = "robot"
	badToken := core.Inbound{Principal: core.Principal{Kind: core.PrincipalToken, ID: "claude"}}
	duplicate := upstreamRequest(t)
	duplicate.Header.Add("Idempotency-Key", "second")
	cases := map[string]struct {
		in      core.Inbound
		service string
		req     *http.Request
	}{
		"principal mismatch":  {other, "inventory", upstreamRequest(t)},
		"no attestation":      {missing, "inventory", upstreamRequest(t)},
		"foreign audience":    {foreign, "inventory", upstreamRequest(t)},
		"unknown kind":        {unknown, "inventory", upstreamRequest(t)},
		"bad token principal": {badToken, "inventory", upstreamRequest(t)},
		"own service":         {in, "ilekun", upstreamRequest(t)},
		"invalid service":     {in, "Inventory", upstreamRequest(t)},
		"no request":          {in, "inventory", nil},
		"duplicate header":    {in, "inventory", duplicate},
	}
	for name, test := range cases {
		if _, err := client.AttestUpstream(context.Background(), test.in, test.service, test.req, upstreamBody); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	unconfigured := newTestClient(t, "")
	if _, err := unconfigured.AttestUpstream(context.Background(), in, "inventory", upstreamRequest(t), upstreamBody); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("unconfigured: %v", err)
	}
}

func TestAttestUpstreamSignsForTokenPrincipals(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	token, err := client.AttestUpstream(context.Background(), core.Inbound{Principal: tokenPrincipal}, "inventory", upstreamRequest(t), upstreamBody)
	if err != nil {
		t.Fatal(err)
	}
	var claims mint.RequestAttestationClaims
	decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
	if claims.SignerID != "ilekun" || claims.ServiceID != "inventory" || claims.Request.PathQuery != "/mcp/v2?tenant=a" || claims.Request.IdempotencyKey != "idem-up" || claims.ExpiresAt-claims.IssuedAt != attestationLifetime {
		t.Fatalf("claims=%+v", claims)
	}
	var local mint.LocalSessionClaims
	decodeInto(t, verifyToken(t, claims.Assertion, client.PublicKey(), mint.LocalSessionType), &local)
	if local.AgentID != tokenPrincipal.ID || local.SessionID != tokenPrincipal.TokenID || local.RuntimeID != "ilekun" || local.ExpiresAt-local.IssuedAt != assertionLifetime {
		t.Fatalf("local=%+v", local)
	}
}

func TestAuthorityHeaders(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	header, err := client.AuthorityHeaders(context.Background(), tokenPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	var session mint.AgentSessionClaims
	decodeInto(t, verifyToken(t, header.Get("Agent-Session"), client.PublicKey(), ""), &session)
	if session.AgentID != tokenPrincipal.ID || session.SessionID != tokenPrincipal.TokenID || session.IssuedAt != testNow.Unix() {
		t.Fatalf("session=%+v", session)
	}
	var proof mint.ApprovalSessionClaims
	decodeInto(t, verifyToken(t, header.Get("Agent-Approval-Assertion"), client.PublicKey(), mint.ApprovalSessionType), &proof)
	if proof.AgentID != tokenPrincipal.ID || proof.SessionID != tokenPrincipal.TokenID || proof.RuntimeID != "ilekun" || proof.Audience != mint.ApprovalSessionAudience || proof.ApprovalChannel == nil || *proof.ApprovalChannel != mint.OperatorChannel {
		t.Fatalf("proof=%+v", proof)
	}
	if len(header) != 2 {
		t.Fatalf("headers=%v", header)
	}
	if _, err := client.AuthorityHeaders(context.Background(), core.Principal{Kind: core.PrincipalAgent, ID: "agent-b"}); err == nil {
		t.Fatal("signed for an agent")
	}
	if _, err := newTestClient(t, "").AuthorityHeaders(context.Background(), tokenPrincipal); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("unconfigured: %v", err)
	}
	if newTestClient(t, "").AuthorityURL() != "" {
		t.Fatal("authority URL without a Nebartva URL")
	}
}

// TestAgentAuthorityCall runs an agent's grant-tool call through the
// Authenticator, the client and the built-in, against a fake Nebartva that
// serves both the service API and the authority MCP.
func TestAgentAuthorityCall(t *testing.T) {
	fake := newFakeNebartva(t, func(call fakeCall) (int, string, any) {
		if call.Path == "/mcp" {
			return 200, "application/json", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"state\":\"pending\"}"}]}}`
		}
		return authenticated("agent-b")
	})
	client := newTestClient(t, fake.server.URL)
	auth := NewAuthenticator(client, &fakeTokens{})
	grantTools := nebartvaproxy.New(client, fake.server.Client())
	attestation := agentAttestation(t, "agent-b", "agent-runtime", "ilekun", inboundBinding(), testNow.Unix())
	arguments := json.RawMessage(`{"purpose":"read mail","service":"inventory","type":"inventory.read","payload":{},"scope":"session"}`)

	// Ilekun never relays an inbound attestation Nebartva hasn't consumed
	// for it, so nothing reaches the authority.
	forged := core.Inbound{Principal: core.Principal{Kind: core.PrincipalAgent, ID: "agent-b", RuntimeID: "agent-runtime"}, Attestation: attestation}
	if _, err := grantTools.Call(context.Background(), forged, "request_grant", arguments); !errors.Is(err, ErrInboundUnverified) {
		t.Fatalf("unconsumed inbound: %v", err)
	}
	if len(fake.Calls()) != 0 {
		t.Fatalf("calls before authentication: %+v", fake.Calls())
	}

	in, _, err := auth.Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {attestation}}), inboundBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grantTools.Call(context.Background(), in, "request_grant", arguments); err != nil {
		t.Fatal(err)
	}
	calls := fake.Calls()
	if len(calls) != 2 || calls[0].Path != "/v1/request-authenticate" || calls[1].Path != "/mcp" {
		t.Fatalf("calls=%+v", calls)
	}
	sent := calls[1]
	if sent.Header.Get("Agent-Session") != "" || sent.Header.Get("Agent-Approval-Assertion") != "" || sent.Bearer != "" || len(sent.Header.Values("Nebartva-Request")) != 1 {
		t.Fatalf("authority headers=%v", sent.Header)
	}
	var claims mint.RelayedAttestationClaims
	decodeInto(t, verifyToken(t, sent.Header.Get("Nebartva-Request"), client.PublicKey(), mint.RelayedAttestationType), &claims)
	want := mint.NewBinding("POST", "/mcp", "application/json", "", sent.Raw)
	if claims.ServiceID != "nebartva" || claims.RelayID != "ilekun" || claims.Inbound != attestation {
		t.Fatalf("claims=%+v", claims)
	}
	if claims.Request.Method != "POST" || claims.Request.PathQuery != want.PathQuery || claims.Request.BodySHA256 != want.BodySHA256 ||
		claims.Request.Headers["content-type"] != "application/json" || len(claims.Request.Headers) != 1 || claims.Request.IdempotencyKey != "" {
		t.Fatalf("binding=%+v", claims.Request)
	}

	// Token principals keep the signed headers; agents are never given them.
	if _, err := client.AuthorityAttestation(context.Background(), core.Inbound{Principal: tokenPrincipal}, upstreamRequest(t), upstreamBody); err == nil {
		t.Fatal("relayed for a token principal")
	}
}

// TestInboundWithApprovalChannel checks that an agent session assertion
// naming its approval channel, which Nebartva reads on the authority relay,
// is accepted and relayed like any other.
func TestInboundWithApprovalChannel(t *testing.T) {
	local, err := mint.LocalSession(testKey("agent"), mint.LocalSessionClaims{AgentID: "agent-b", SessionID: "agent-session", RuntimeID: "agent-runtime",
		IssuedAt: testNow.Unix(), ExpiresAt: testNow.Unix() + 300, ApprovalChannel: &mint.Channel{Adapter: "ikat", Target: "session-1"}})
	if err != nil {
		t.Fatal(err)
	}
	jti, _ := mint.NewJTI()
	attestation, err := mint.RequestAttestation(testKey("signer"), mint.RequestAttestationClaims{SignerID: "host-signer", Assertion: local, ServiceID: "ilekun",
		Request: inboundBinding(), JTI: jti, IssuedAt: testNow.Unix(), ExpiresAt: testNow.Unix() + 30})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := parseInbound(attestation)
	if err != nil || claims.Local.ApprovalChannel == nil || claims.Local.ApprovalChannel.Adapter != "ikat" {
		t.Fatalf("claims=%+v err=%v", claims.Local, err)
	}
	fake := newFakeNebartva(t, func(fakeCall) (int, string, any) { return authenticated("agent-b") })
	client := newTestClient(t, fake.server.URL)
	in, _, err := NewAuthenticator(client, &fakeTokens{}).Authenticate(context.Background(), inboundRequest(map[string][]string{"Nebartva-Request": {attestation}}), inboundBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.AuthorityAttestation(context.Background(), in, upstreamRequest(t), upstreamBody); err != nil {
		t.Fatal(err)
	}
}
