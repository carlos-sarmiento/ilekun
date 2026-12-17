package nebartva_test

// This test runs the real Nebartva authority. It is skipped unless
// NEBARTVA_BIN names a nebartva binary built from Nebartva's main branch:
//
//	cd /path/to/nebartva && go build -o /tmp/ilekun-it/nebartva ./cmd/nebartva
//	NEBARTVA_BIN=/tmp/ilekun-it/nebartva go test ./internal/nebartva -run Integration -v
//
// The binary reads its configuration only from /run/nebartva/config.yaml, so
// the test starts it in an unprivileged user and mount namespace (unshare)
// with a private tmpfs on /run. Nebartva derives Ilekun's validation and
// revocation callbacks from its HTTPS callback origin; both run on an
// httptest TLS server whose certificate the binary trusts through
// SSL_CERT_FILE.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/nebartvaproxy"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
	"github.com/carlos-sarmiento/ilekun/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

const (
	itOperatorHost    = "nebartva.example.test"
	itOperatorOrigin  = "https://nebartva.example.test"
	itOperatorIssuer  = "https://id.example.test"
	itOperatorSubject = "5d0b8e1c-2f3a-4b6c-8d9e-0a1b2c3d4e5f"
	itOperatorSession = "aXQtb3BlcmF0b3Itc2Vzc2lvbg"
	itOperatorGroup   = "admins"
)

type integration struct {
	t            *testing.T
	public       string // authority public listener (authority MCP, operator API)
	service      string // authority service listener (/v1/)
	tokens       map[string]string
	ilekunKey    ed25519.PrivateKey
	agentKey     ed25519.PrivateKey
	signerKey    ed25519.PrivateKey
	client       *nebartva.Client
	auth         *nebartva.Authenticator
	proxy        *nebartvaproxy.Builtin
	bearer       string
	principal    core.Principal
	authorityLog *lockedBuffer
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newKey(t *testing.T) ed25519.PrivateKey {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func randomSecret(t *testing.T) string {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func freePort(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

type itTokens struct {
	bearer    string
	principal core.Principal
}

func (d itTokens) ResolveToken(_ context.Context, token string) (core.Principal, bool, error) {
	if token != d.bearer {
		return core.Principal{}, false, nil
	}
	return d.principal, true, nil
}

type itCatalog struct{}

func (itCatalog) ServersFor(context.Context, core.Principal) ([]core.Server, error) { return nil, nil }
func (itCatalog) HasProfile(context.Context, string, string) (bool, error)          { return false, nil }

func (itCatalog) ListServers(context.Context) ([]core.Server, error) { return nil, nil }

func (itCatalog) Server(_ context.Context, alias string) (core.Server, bool, error) {
	if alias != "files" {
		return core.Server{}, false, nil
	}
	return core.Server{Alias: "files", DisplayName: "Team files", Kind: core.KindGranted, Enabled: true}, true, nil
}

func (itCatalog) Credentials(context.Context, string) (map[string]string, error) { return nil, nil }

func (itCatalog) LookupIdentity(context.Context, string) (store.Identity, error) {
	return store.Identity{}, &store.ValidationError{Problems: []string{"no identities"}}
}

func (itCatalog) Subscribe(func(core.Change)) func() { return func() {} }

func startIntegration(t *testing.T) *integration {
	binary := os.Getenv("NEBARTVA_BIN")
	if binary == "" {
		t.Skip("NEBARTVA_BIN is not set")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare is not available")
	}
	it := &integration{t: t, tokens: map[string]string{}, ilekunKey: newKey(t), agentKey: newKey(t), signerKey: newKey(t), authorityLog: &lockedBuffer{}}
	for _, name := range []string{"ilekun", "ilekun-callback", "upstream", "upstream-callback"} {
		it.tokens[name] = randomSecret(t)
	}
	publicBind, serviceBind := freePort(t), freePort(t)
	it.public, it.service = "http://"+publicBind, "http://"+serviceBind

	// A deployment's reverse proxy routes /v1/ to the service listener and /mcp to
	// the public one under a single host; this front does the same.
	front := http.NewServeMux()
	servicePort, _ := url.Parse(it.service)
	publicPort, _ := url.Parse(it.public)
	front.Handle("/v1/", httputil.NewSingleHostReverseProxy(servicePort))
	front.Handle("/mcp", httputil.NewSingleHostReverseProxy(publicPort))
	frontServer := httptest.NewServer(front)
	t.Cleanup(frontServer.Close)

	it.client, err = nebartva.New(nebartva.Config{URL: frontServer.URL, ServiceToken: it.tokens["ilekun"], ValidationToken: it.tokens["ilekun-callback"]}, it.ilekunKey)
	if err != nil {
		t.Fatal(err)
	}
	callback := http.NewServeMux()
	callback.Handle("POST /.well-known/nebartva/validate", it.client.ValidationHandler(itCatalog{}))
	callback.Handle("POST /.well-known/nebartva/revocations", it.client.RevocationHandler())
	callbackServer := httptest.NewTLSServer(callback)
	t.Cleanup(callbackServer.Close)

	it.bearer = "ilk_" + randomSecret(t)
	it.principal = core.Principal{Kind: core.PrincipalToken, ID: "ilekun.dev-laptop", RuntimeID: "ilekun", TokenID: "tok-" + randomSecret(t)[:12]}
	it.auth = nebartva.NewAuthenticator(it.client, itTokens{bearer: it.bearer, principal: it.principal})
	it.proxy = nebartvaproxy.New(it.client, nil)

	dir := t.TempDir()
	certificate := filepath.Join(dir, "callback.pem")
	if err := os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: callbackServer.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`server:
  public_bind: %q
  service_bind: %q
  data_dir: %q
  public_origin: %q
identity:
  token_max_age_seconds: 3600
  future_clock_skew_seconds: 30
  session_fingerprint_key: %q
request_attestation:
  future_clock_skew_seconds: 5
  replay_fingerprint_key: %q
  signers:
    - id: host-signer
      enabled: true
      public_keys: [%q]
      allowed_agents: [agent-a]
      allowed_runtimes: [agent-runtime]
    # Ilekun signs for its token principals and relays agents' attestations
    # to upstream services.
    - id: ilekun
      enabled: true
      allow_relay: true
      public_keys: [%q]
      allowed_agents: []
      allowed_runtimes: [ilekun]
requests:
  lifetime_seconds: 86400
  maximum_purpose_bytes: 1000
  maximum_payload_bytes: 16384
  maximum_payload_depth: 16
  maximum_approval_options: 8
  validation_timeout_seconds: 10
audit:
  authorization_retention_days: 90
  prune_batch_size: 100
# The operator UI trusts the auth gateway's verified human headers.
browser:
  host: %q
  issuer: %q
  trusted_proxy_ips: [127.0.0.1]
  allowed_groups: [%s]
channels: {}
agents:
  - id: agent-a
    enabled: true
    public_keys: [%q]
principal_issuers:
  - id: ilekun
    enabled: true
    public_keys: [%q]
    agent_id_prefix: "ilekun."
    runtime_id: ilekun
services:
  - id: ilekun
    display_name: Ilekun MCP gateway
    enabled: true
    service_tokens: [%q]
    callback_origin: %q
    validation_callback_token: %q
  - id: upstream
    display_name: Nebartva-aware upstream
    enabled: true
    service_tokens: [%q]
    callback_origin: "https://upstream.example.test"
    validation_callback_token: %q
`, publicBind, serviceBind, filepath.Join(dir, "data"), itOperatorOrigin,
		randomSecret(t), randomSecret(t),
		publicKey(it.signerKey), publicKey(it.ilekunKey),
		itOperatorHost, itOperatorIssuer, itOperatorGroup, publicKey(it.agentKey), publicKey(it.ilekunKey),
		it.tokens["ilekun"], callbackServer.URL, it.tokens["ilekun-callback"],
		it.tokens["upstream"], it.tokens["upstream-callback"])
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	command := exec.Command(unshare, "--user", "--map-root-user", "--mount", "sh", "-c",
		`mount -t tmpfs tmpfs /run && mkdir -m 700 /run/nebartva && cp "$1" /run/nebartva/config.yaml && chmod 600 /run/nebartva/config.yaml && exec "$2"`,
		"sh", configPath, binary)
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+certificate)
	command.Stdout, command.Stderr = it.authorityLog, it.authorityLog
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		_ = command.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = command.Process.Kill()
		}
		if t.Failed() {
			t.Logf("authority log:\n%s", it.authorityLog.String())
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-exited:
			t.Fatalf("nebartva exited: %v\n%s", err, it.authorityLog.String())
		default:
		}
		response, err := http.Get(it.service + "/healthz")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("nebartva did not become healthy\n%s", it.authorityLog.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	return it
}

func (it *integration) do(request *http.Request) (int, []byte) {
	it.t.Helper()
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		it.t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, body
}

// mcpRequest is an inbound Ilekun request as a client sends it.
func mcpRequest(credential map[string]string, body []byte, idempotencyKey string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		r.Header.Set("Idempotency-Key", idempotencyKey)
	}
	for name, value := range credential {
		r.Header.Set(name, value)
	}
	return r
}

// agentAttestation mints what agent-a's local request signer would send to
// Ilekun for the given request.
func (it *integration) agentAttestation(body []byte, idempotencyKey string) string {
	it.t.Helper()
	now := time.Now().Unix()
	local, err := mint.LocalSession(it.agentKey, mint.LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300})
	if err != nil {
		it.t.Fatal(err)
	}
	jti, _ := mint.NewJTI()
	token, err := mint.RequestAttestation(it.signerKey, mint.RequestAttestationClaims{SignerID: "host-signer", Assertion: local, ServiceID: "ilekun", Request: mint.NewBinding("POST", "/mcp", "application/json", idempotencyKey, body), JTI: jti, IssuedAt: now, ExpiresAt: now + 30})
	if err != nil {
		it.t.Fatal(err)
	}
	return token
}

func toolText(t *testing.T, result json.RawMessage) (map[string]any, bool) {
	t.Helper()
	var call struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(result, &call); err != nil || len(call.Content) != 1 {
		t.Fatalf("CallToolResult %s", result)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(call.Content[0].Text), &value); err != nil {
		t.Fatalf("tool text %s", result)
	}
	return value, call.IsError
}

func (it *integration) operator(method, path string, body any, csrf string) (int, []byte) {
	it.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, _ := json.Marshal(body)
		reader = bytes.NewReader(encoded)
	}
	request, _ := http.NewRequest(method, it.public+path, reader)
	request.Host = itOperatorHost
	// the auth gateway's verified human identity, as the reverse proxy forwards it.
	request.Header.Set("X-Auth-Kind", "human")
	request.Header.Set("X-Auth-Issuer", itOperatorIssuer)
	request.Header.Set("X-Auth-Subject", itOperatorSubject)
	request.Header.Set("X-Auth-Session", itOperatorSession)
	request.Header.Set("X-Auth-Groups", itOperatorGroup)
	if csrf != "" {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", itOperatorOrigin)
		request.Header.Set("X-Nebartva-CSRF", csrf)
	}
	return it.do(request)
}

func TestIntegrationTokenPrincipalGrantFlow(t *testing.T) {
	it := startIntegration(t)
	ctx := context.Background()
	bearer := map[string]string{"Authorization": "Bearer " + it.bearer}
	body := []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"files__read","arguments":{}}}`)
	read := &core.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"files","access":"read"}`)}
	write := &core.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"files","access":"write"}`)}

	in, _, err := it.auth.Authenticate(ctx, mcpRequest(bearer, body, ""), body, nil)
	if err != nil || in.Principal != it.principal {
		t.Fatalf("authenticate: %+v %v", in.Principal, err)
	}
	_, decision, err := it.auth.Authenticate(ctx, mcpRequest(bearer, body, "idem-1"), body, read)
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" {
		t.Fatalf("authorize before the grant: %+v %v", decision, err)
	}
	t.Logf("token principal authorize before approval: allowed=%v reason=%s", decision.Allowed, decision.Reason)

	tools, err := it.proxy.Tools(ctx, it.principal)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, tool := range tools {
		var named struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(tool, &named)
		names = append(names, named.Name)
	}
	if strings.Join(names, ",") != "list_services,request_grant,grant_status,release_grant" {
		t.Fatalf("authority tools %v", names)
	}

	// A session-scoped request is refused by Ilekun's callback.
	sessionAsk := json.RawMessage(`{"purpose":"Read the team files","service":"ilekun","type":"ilekun.server","payload":{"server":"files","access":"read"},"scope":"session","standing":false,"ttl_seconds":3600}`)
	result, err := it.proxy.Call(ctx, core.Inbound{Principal: it.principal}, "request_grant", sessionAsk)
	if err != nil {
		t.Fatal(err)
	}
	if value, isError := toolText(t, result); !isError || value["error"] != "validation_rejected" {
		t.Fatalf("session-scoped request_grant: %s", result)
	}

	ask := json.RawMessage(`{"purpose":"Read the team files","service":"ilekun","type":"ilekun.server","payload":{"server":"files","access":"read"},"scope":"agent","standing":false,"ttl_seconds":3600}`)
	result, err = it.proxy.Call(ctx, core.Inbound{Principal: it.principal}, "request_grant", ask)
	if err != nil {
		t.Fatal(err)
	}
	grant, isError := toolText(t, result)
	if isError || grant["state"] != "pending" || grant["notification_state"] != "delivered" {
		t.Fatalf("request_grant: %s", result)
	}
	t.Logf("request_grant through the proxy: state=%v notification_state=%v", grant["state"], grant["notification_state"])

	status, snapshotBody := it.operator(http.MethodGet, "/operator/api/snapshot", nil, "")
	var snapshot struct {
		CSRF     string `json:"csrf"`
		Snapshot struct {
			PendingRequests []map[string]any `json:"pending_requests"`
		} `json:"snapshot"`
	}
	if status != http.StatusOK || json.Unmarshal(snapshotBody, &snapshot) != nil {
		t.Fatalf("snapshot %d: %s", status, snapshotBody)
	}
	var pending map[string]any
	for _, item := range snapshot.Snapshot.PendingRequests {
		if item["id"] == grant["request_id"] {
			pending = item
		}
	}
	if pending == nil || pending["agent_id"] != it.principal.ID || pending["service_id"] != "ilekun" {
		t.Fatalf("pending request missing: %s", snapshotBody)
	}
	display, _ := pending["display"].(map[string]any)
	if title, _ := display["title"].(string); title != "Read Team files through Ilekun" {
		t.Fatalf("display %v", pending["display"])
	}
	options, _ := pending["options"].([]any)
	for _, raw := range options {
		if option, _ := raw.(map[string]any); option["scope"] != "agent" {
			t.Fatalf("non-agent option offered to a token principal: %v", options)
		}
	}
	t.Logf("operator sees %q with %d agent-scoped options", display["title"], len(options))
	status, decided := it.operator(http.MethodPost, "/operator/api/decisions", map[string]any{"request_id": pending["id"], "decision_nonce": pending["decision_nonce"], "option_index": 0, "approve": true}, snapshot.CSRF)
	if status != http.StatusOK {
		t.Fatalf("decision %d: %s", status, decided)
	}

	_, decision, err = it.auth.Authenticate(ctx, mcpRequest(bearer, body, "idem-2"), body, read)
	if err != nil || !decision.Allowed {
		t.Fatalf("authorize after approval: %+v %v", decision, err)
	}
	t.Logf("token principal authorize after approval: allowed=%v", decision.Allowed)
	_, decision, err = it.auth.Authenticate(ctx, mcpRequest(bearer, body, "idem-3"), body, write)
	if err != nil || decision.Allowed {
		t.Fatalf("a read grant allowed a write: %+v %v", decision, err)
	}

	result, err = it.proxy.Call(ctx, core.Inbound{Principal: it.principal}, "grant_status", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if value, isError := toolText(t, result); isError || len(value["grants"].([]any)) != 1 {
		t.Fatalf("grant_status: %s", result)
	}
	result, err = it.proxy.Call(ctx, core.Inbound{Principal: it.principal}, "list_services", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, isError := toolText(t, result); isError {
		t.Fatalf("list_services: %s", result)
	}
}

func TestIntegrationAgentAndRelay(t *testing.T) {
	it := startIntegration(t)
	ctx := context.Background()
	body := []byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"upstream__echo","arguments":{"message":"hello"}}}`)

	attestation := it.agentAttestation(body, "idem-agent")
	agentRequest := func() *http.Request {
		return mcpRequest(map[string]string{"Nebartva-Request": attestation}, body, "idem-agent")
	}
	in, _, err := it.auth.Authenticate(ctx, agentRequest(), body, nil)
	want := core.Principal{Kind: core.PrincipalAgent, ID: "agent-a", RuntimeID: "agent-runtime"}
	if err != nil || in.Principal != want {
		t.Fatalf("agent authenticate: %+v %v", in.Principal, err)
	}
	t.Logf("agent authenticated as %s (runtime %s)", in.Principal.ID, in.Principal.RuntimeID)
	if _, _, err := it.auth.Authenticate(ctx, agentRequest(), body, nil); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("replayed agent request: %v", err)
	}
	changed := []byte(strings.Replace(string(body), "hello", "other", 1))
	if _, _, err := it.auth.Authenticate(ctx, mcpRequest(map[string]string{"Nebartva-Request": it.agentAttestation(body, "idem-agent")}, changed, "idem-agent"), changed, nil); !errors.Is(err, core.ErrUnauthenticated) {
		t.Fatalf("changed body: %v", err)
	}
	other := it.agentAttestation(body, "idem-cap")
	read := &core.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"files","access":"read"}`)}
	capIn, decision, err := it.auth.Authenticate(ctx, mcpRequest(map[string]string{"Nebartva-Request": other}, body, "idem-cap"), body, read)
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" || capIn.Principal.ID != "agent-a" {
		t.Fatalf("agent authorize: %+v %+v %v", capIn.Principal, decision, err)
	}

	// Ilekun relays the rewritten request; the upstream asks Nebartva with
	// its own service token, exactly as an unchanged upstream service does.
	rewritten := []byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello"}}}`)
	upstream := func() *http.Request {
		r, _ := http.NewRequest(http.MethodPost, "https://upstream.example.test/mcp?v=1", bytes.NewReader(rewritten))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "idem-relay")
		return r
	}
	observed := mint.NewBinding("POST", "/mcp?v=1", "application/json", "idem-relay", rewritten)
	// An inbound attestation Ilekun has not had verified is never relayed.
	unverified := core.Inbound{Principal: want, Attestation: it.agentAttestation(body, "idem-unverified")}
	if _, err := it.client.AttestUpstream(ctx, unverified, "upstream", upstream(), rewritten); !errors.Is(err, nebartva.ErrInboundUnverified) {
		t.Fatalf("unverified inbound relayed: %v", err)
	}
	relayed, err := it.client.AttestUpstream(ctx, in, "upstream", upstream(), rewritten)
	if err != nil {
		t.Fatal(err)
	}
	if answer := it.upstreamAuthenticate(relayed, observed); answer["authenticated"] != true || answer["agent_id"] != "agent-a" {
		t.Fatalf("relayed attestation: %v", answer)
	}
	t.Logf("upstream accepted the relayed attestation for agent-a")
	tampered, _ := it.client.AttestUpstream(ctx, in, "upstream", upstream(), rewritten)
	if answer := it.upstreamAuthenticate(tampered, mint.NewBinding("POST", "/mcp?v=1", "application/json", "idem-relay", body)); answer["authenticated"] != false || answer["reason"] != "request_binding_mismatch" {
		t.Fatalf("tampered relayed request: %v", answer)
	}
	// The agent's own attestation is not valid at the upstream.
	if answer := it.upstreamAuthenticate(attestation, observed); answer["authenticated"] != false {
		t.Fatalf("inbound attestation accepted upstream: %v", answer)
	}

	// A token principal's upstream request is signed by Ilekun's signer.
	signed, err := it.client.AttestUpstream(ctx, core.Inbound{Principal: it.principal}, "upstream", upstream(), rewritten)
	if err != nil {
		t.Fatal(err)
	}
	if answer := it.upstreamAuthenticate(signed, observed); answer["authenticated"] != true || answer["agent_id"] != it.principal.ID {
		t.Fatalf("token principal upstream attestation: %v", answer)
	}
	t.Logf("upstream accepted Ilekun's attestation for %s", it.principal.ID)
}

// upstreamAuthenticate calls request-authenticate as the upstream service.
func (it *integration) upstreamAuthenticate(attestation string, observed mint.RequestBinding) map[string]any {
	it.t.Helper()
	encoded, _ := json.Marshal(map[string]any{"version": nebartva.AuthenticationVersion, "request_attestation": attestation, "observed_request": observed})
	request, _ := http.NewRequest(http.MethodPost, it.service+"/v1/request-authenticate", bytes.NewReader(encoded))
	request.Header.Set("Authorization", "Bearer "+it.tokens["upstream"])
	request.Header.Set("Content-Type", "application/json")
	status, body := it.do(request)
	var answer map[string]any
	if status != http.StatusOK || json.Unmarshal(body, &answer) != nil {
		it.t.Fatalf("upstream authenticate %d: %s", status, body)
	}
	return answer
}

// This exercises the real authority verifier with synthetic signing principals;
// it is component validation, not a production transfer-system test.
func TestIntegrationTransferDigestSigning(t *testing.T) {
	it := startIntegration(t)
	ctx := context.Background()
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ilekun__sign_http_request","arguments":{}}}`)
	in, _, err := it.auth.Authenticate(ctx, mcpRequest(map[string]string{"Authorization": "Bearer " + it.bearer}, body, ""), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/mcp/transfers/12345678-1234-1234-1234-123456789abc/content"
	digest := filetransfers.Digest([]byte{0, 255, 1, 2, 3})
	token, expiry, err := it.client.SignHTTPTransfer(ctx, in, "upstream", "PUT", path, "application/octet-stream", digest, "")
	if err != nil {
		t.Fatal(err)
	}
	observed := mint.RequestBinding{Method: "PUT", PathQuery: path, Headers: map[string]string{"content-type": "application/octet-stream"}, BodySHA256: digest}
	answer := it.upstreamAuthenticate(token, observed)
	if answer["authenticated"] != true || answer["agent_id"] != it.principal.ID || expiry-time.Now().Unix() > 30 {
		t.Fatal("real authority refused digest-bound transfer identity")
	}
	observed.BodySHA256 = filetransfers.Digest([]byte("tampered"))
	answer = it.upstreamAuthenticate(token, observed)
	if answer["authenticated"] != false {
		t.Fatal("real authority accepted changed transfer digest")
	}
}
