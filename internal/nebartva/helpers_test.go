package nebartva

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

const (
	testServiceToken  = "ilekun-service-token-at-least-32-bytes"
	testCallbackToken = "ilekun-callback-token-at-least-32-bytes"
	testBearer        = "ilk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

var testNow = time.Unix(1788100000, 0)

// Wire versions of Nebartva's service API answers.
const (
	AuthenticationVersion = "nebartva.request-authentication.v1"
	AuthorizationVersion  = "nebartva.request-authorization.v1"
)

// callbackAuthority configures a client whose callbacks are served but whose
// authority is never called.
const callbackAuthority = "https://nebartva.example.test"

// fakeTransports maps each fake authority's URL to the TLS transport that
// trusts its certificate.
var fakeTransports sync.Map

// testPrincipal is the principal a fake authority verifies for agentID.
func testPrincipal(agentID string) map[string]string {
	runtime := "agent-host"
	if strings.HasPrefix(agentID, "ilekun.") {
		runtime = "ilekun"
	}
	return map[string]string{"agent_id": agentID, "runtime_id": runtime, "session_fingerprint": "fp-" + agentID}
}

func testKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ilekun nebartva test " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

// fakeNebartva records service API calls and answers them with respond.
type fakeNebartva struct {
	t       *testing.T
	server  *httptest.Server
	mu      sync.Mutex
	calls   []fakeCall
	respond func(call fakeCall) (int, string, any)
}

type fakeCall struct {
	Path   string
	Bearer string
	Header http.Header
	Raw    []byte
	Body   map[string]json.RawMessage
}

func newFakeNebartva(t *testing.T, respond func(call fakeCall) (int, string, any)) *fakeNebartva {
	f := &fakeNebartva{t: t, respond: respond}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		call := fakeCall{Path: r.URL.Path, Bearer: r.Header.Get("Authorization"), Header: r.Header.Clone(), Raw: data}
		if err := json.Unmarshal(data, &call.Body); err != nil {
			t.Errorf("request body is not a JSON object: %s", data)
		}
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		status, contentType, body := f.respond(call)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		if text, ok := body.(string); ok {
			_, _ = io.WriteString(w, text)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	fakeTransports.Store(f.server.URL, f.server.Client().Transport)
	t.Cleanup(func() { fakeTransports.Delete(f.server.URL); f.server.Close() })
	return f
}

func (f *fakeNebartva) Calls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

// allow answers an allow for agentID (the token principal by default).
func allow(agentID ...string) (int, string, any) {
	agent := tokenPrincipal.ID
	if len(agentID) > 0 {
		agent = agentID[0]
	}
	return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": true, "grant_id": "grant-1", "scope": "agent", "expires_at": nil, "retry": false, "principal": testPrincipal(agent)}
}

func deny(reason string) (int, string, any) {
	return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": false, "expires_at": nil, "reason": reason, "retry": false}
}

// denyFor answers a denial carrying agentID's verified principal, as the
// authority does for include_principal_on_denial.
// allowFor answers an allow carrying agentID's verified principal.
func allowFor(agentID string) (int, string, any) {
	return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": true, "grant_id": "grant-1", "scope": "agent", "expires_at": nil, "retry": false, "principal": testPrincipal(agentID)}
}

func denyFor(reason, agentID string) (int, string, any) {
	return 200, "application/json", map[string]any{"version": AuthorizationVersion, "allowed": false, "expires_at": nil, "reason": reason, "retry": false, "principal": testPrincipal(agentID)}
}

func authenticated(agentID string) (int, string, any) {
	return 200, "application/json", map[string]any{"version": AuthenticationVersion, "authenticated": true, "agent_id": agentID, "expires_at": testNow.Unix() + 30, "retry": false, "principal": testPrincipal(agentID)}
}

func newTestClient(t *testing.T, url string) *Client {
	t.Helper()
	cfg := Config{URL: url, ServiceToken: testServiceToken, ValidationToken: testCallbackToken}
	if transport, ok := fakeTransports.Load(url); ok {
		cfg.Transport = transport.(http.RoundTripper)
	}
	client, err := New(cfg, testKey("ilekun"))
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return testNow }
	return client
}

// verifyToken checks a compact JWS signature and header and returns its
// payload.
func verifyToken(t *testing.T, token string, key ed25519.PublicKey, tokenType string) []byte {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", token)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), signature) {
		t.Fatalf("%s signature does not verify", tokenType)
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	want := `{"alg":"EdDSA"}`
	if tokenType != "" {
		want = `{"alg":"EdDSA","kid":"` + mint.KeyID(key) + `","typ":"` + tokenType + `"}`
	}
	if string(header) != want {
		t.Fatalf("header %s, want %s", header, want)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	return payload
}

func decodeInto(t *testing.T, data []byte, value any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		t.Fatalf("decoding %s: %v", data, err)
	}
}

// agentAttestation mints what a agent-harness agent's local signer sends.
func agentAttestation(t *testing.T, agentID, runtimeID, audience string, binding mint.RequestBinding, now int64) string {
	t.Helper()
	local, err := mint.LocalSession(testKey("agent"), mint.LocalSessionClaims{AgentID: agentID, SessionID: "agent-session", RuntimeID: runtimeID, IssuedAt: now, ExpiresAt: now + 300})
	if err != nil {
		t.Fatal(err)
	}
	jti, _ := mint.NewJTI()
	token, err := mint.RequestAttestation(testKey("signer"), mint.RequestAttestationClaims{SignerID: "host-signer", Assertion: local, ServiceID: audience, Request: binding, JTI: jti, IssuedAt: now, ExpiresAt: now + 30})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

type fakeTokens struct {
	principal core.Principal
	err       error
	calls     int
}

func (f *fakeTokens) ResolveToken(_ context.Context, token string) (core.Principal, bool, error) {
	f.calls++
	if f.err != nil {
		return core.Principal{}, false, f.err
	}
	if token != testBearer {
		return core.Principal{}, false, nil
	}
	return f.principal, true, nil
}

var tokenPrincipal = core.Principal{Kind: core.PrincipalToken, ID: "ilekun.clover-laptop", RuntimeID: "ilekun", TokenID: "tok-01"}

type fakeCatalog struct {
	servers map[string]core.Server
	// identities answers LookupIdentity; any other ID is malformed.
	identities map[string]store.Identity
	err        error
}

func (f *fakeCatalog) LookupIdentity(_ context.Context, id string) (store.Identity, error) {
	if f.err != nil {
		return store.Identity{}, f.err
	}
	ident, ok := f.identities[id]
	if !ok {
		return store.Identity{}, &store.ValidationError{Problems: []string{"not an identity"}}
	}
	ident.ID = id
	return ident, nil
}

func (f *fakeCatalog) ServersFor(context.Context, core.Principal) ([]core.Server, error) {
	return nil, errors.New("not used")
}

func (f *fakeCatalog) HasProfile(context.Context, string, string) (bool, error) {
	return false, nil
}

func (f *fakeCatalog) Server(_ context.Context, alias string) (core.Server, bool, error) {
	if f.err != nil {
		return core.Server{}, false, f.err
	}
	server, ok := f.servers[alias]
	return server, ok, nil
}

func (f *fakeCatalog) ListServers(context.Context) ([]core.Server, error) {
	return nil, errors.New("not used")
}

func (f *fakeCatalog) Credentials(context.Context, string) (map[string]string, error) {
	return nil, errors.New("not used")
}

func (f *fakeCatalog) Subscribe(func(core.Change)) func() { return func() {} }
