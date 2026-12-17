// Copied verbatim from Nebartva (github.com/carlos-sarmiento/nebartva), pkg/nebartvamint/vectors_test.go.
// Only the package clause differs. Do not edit; copy again from Nebartva.

package mint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// VectorTime is the iat of every vector. Nebartva's tests verify the vectors
// a few seconds later.
const VectorTime = 1788100000

type vectorFile struct {
	Comment    string            `json:"comment"`
	Seeds      map[string]string `json:"seeds"`
	PublicKeys map[string]string `json:"public_keys"`
	KeyIDs     map[string]string `json:"key_ids"`
	Vectors    []vector          `json:"vectors"`
}

type vector struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Key    string          `json:"key"`
	Claims json.RawMessage `json:"claims"`
	Token  string          `json:"token"`
}

// pinnedSeeds holds keys whose seed is fixed rather than derived from the
// label, so a label can be renamed without changing the key or its tokens.
// Seeds are unpadded base64url.
var pinnedSeeds = map[string]string{
	"agent-a-key": "H6M6YpsR2Zcc8Vu2qnHJfaa1HW70PifnAI4uv-nRVfc",
}

// vectorKey derives a fixed test key. Never use these keys outside tests.
func vectorKey(name string) ed25519.PrivateKey {
	if pinned, ok := pinnedSeeds[name]; ok {
		seed, err := base64.RawURLEncoding.DecodeString(pinned)
		if err != nil || len(seed) != ed25519.SeedSize {
			panic("bad pinned seed for " + name)
		}
		return ed25519.NewKeyFromSeed(seed)
	}
	seed := sha256.Sum256([]byte("nebartvamint test vector key " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	keys := []string{"ilekun-issuer", "ilekun-signer", "ilekun-relay", "agent-a-key", "host-key"}
	file := vectorFile{
		Comment:    "Synthetic test vectors for pkg/nebartvamint. Seeds are unpadded base64url Ed25519 seeds. Never use these keys outside tests.",
		Seeds:      map[string]string{},
		PublicKeys: map[string]string{},
		KeyIDs:     map[string]string{},
	}
	for _, name := range keys {
		key := vectorKey(name)
		file.Seeds[name] = base64.RawURLEncoding.EncodeToString(key.Seed())
		file.PublicKeys[name] = base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		file.KeyIDs[name] = KeyID(key.Public().(ed25519.PublicKey))
	}
	add := func(name, kind, key string, claims any) string {
		token, err := mintVector(kind, vectorKey(key), claims)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The recorded claims are the exact signed payload, with defaults
		// such as version and aud filled in.
		encoded, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		file.Vectors = append(file.Vectors, vector{Name: name, Kind: kind, Key: key, Claims: encoded, Token: token})
		return token
	}

	issuerLocal := add("issuer-local-session", "local-session", "ilekun-issuer", LocalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 300})
	add("issuer-approval-session-operator", "approval-session", "ilekun-issuer", ApprovalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 300, ApprovalChannel: &OperatorChannel})
	add("issuer-agent-session", "agent-session", "ilekun-issuer", AgentSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", IssuedAt: VectorTime})
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"a<b&c"}}}`)
	add("issuer-request-attestation", "request-attestation", "ilekun-signer", RequestAttestationClaims{SignerID: "ilekun", Assertion: issuerLocal, ServiceID: "inventory", Request: NewBinding("POST", "/mcp", "application/json", "idem-0001", body), JTI: "issuer-request-attestation-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	agentLocal := add("agent-local-session", "local-session", "agent-a-key", LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session-0001&<>", RuntimeID: "agent-runtime", IssuedAt: VectorTime - 10, ExpiresAt: VectorTime + 290})
	inboundBody := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"inventory__search","arguments":{"q":"a<b&c"}}}`)
	inbound := add("agent-inbound-attestation", "request-attestation", "host-key", RequestAttestationClaims{SignerID: "host-signer", Assertion: agentLocal, ServiceID: "ilekun", Request: NewBinding("POST", "/mcp", "application/json", "", inboundBody), JTI: "agent-inbound-attestation-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	add("relayed-attestation", "relayed-attestation", "ilekun-relay", RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "inventory", Inbound: inbound, Request: NewBinding("POST", "/mcp/", "application/json", "idem-0002", body), JTI: "relayed-attestation-0001", IssuedAt: VectorTime + 1, ExpiresAt: VectorTime + 31})
	// An agent's request_grant call relayed by Ilekun to the authority's own
	// MCP endpoint. The local session carries the approval channel.
	channelLocal := add("agent-local-session-channel", "local-session", "agent-a-key", LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session-0001&<>", RuntimeID: "agent-runtime", IssuedAt: VectorTime - 10, ExpiresAt: VectorTime + 290, ApprovalChannel: &Channel{Adapter: "ikat", Target: "room-0001"}})
	grantBody := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nebartva__request_grant","arguments":{"purpose":"read","service":"inventory","type":"inventory.read","payload":{},"scope":"session","ttl_seconds":600}}}`)
	authorityInbound := add("agent-authority-inbound-attestation", "request-attestation", "host-key", RequestAttestationClaims{SignerID: "host-signer", Assertion: channelLocal, ServiceID: "ilekun", Request: NewBinding("POST", "/mcp", "application/json", "", grantBody), JTI: "agent-authority-inbound-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	authorityBody := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"request_grant","arguments":{"purpose":"read","service":"inventory","type":"inventory.read","payload":{},"scope":"session","ttl_seconds":600}}}`)
	add("relayed-authority-attestation", "relayed-attestation", "ilekun-relay", RelayedAttestationClaims{RelayID: "ilekun", ServiceID: AuthorityServiceID, Inbound: authorityInbound, Request: NewBinding("POST", "/mcp", "application/json", "", authorityBody), JTI: "relayed-authority-attestation-0001", IssuedAt: VectorTime + 1, ExpiresAt: VectorTime + 31})
	return file
}

func mintVector(kind string, key ed25519.PrivateKey, claims any) (string, error) {
	switch kind {
	case "local-session":
		return LocalSession(key, claims.(LocalSessionClaims))
	case "approval-session":
		return ApprovalSession(key, claims.(ApprovalSessionClaims))
	case "agent-session":
		return AgentSession(key, claims.(AgentSessionClaims))
	case "request-attestation":
		return RequestAttestation(key, claims.(RequestAttestationClaims))
	case "relayed-attestation":
		return RelayedAttestation(key, claims.(RelayedAttestationClaims))
	}
	return "", ErrInvalid
}

// TestVectorsAreCurrent rebuilds every vector and requires the committed file
// to match byte for byte. Run with -update to rewrite it.
func TestVectorsAreCurrent(t *testing.T) {
	built := buildVectors(t)
	encoded, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	path := filepath.Join("testdata", "vectors.json")
	if *update {
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, encoded) {
		t.Fatal("testdata/vectors.json is stale; run go test ./pkg/nebartvamint -run TestVectorsAreCurrent -update")
	}
}

// TestVectorsMintFromFile mints every vector from the committed seeds and
// claims alone, as a consumer that copies the file would.
func TestVectorsMintFromFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 10 {
		t.Fatalf("vectors=%d", len(file.Vectors))
	}
	for _, item := range file.Vectors {
		t.Run(item.Name, func(t *testing.T) {
			seed, err := base64.RawURLEncoding.DecodeString(file.Seeds[item.Key])
			if err != nil || len(seed) != ed25519.SeedSize {
				t.Fatal("bad seed")
			}
			key := ed25519.NewKeyFromSeed(seed)
			var claims any
			switch item.Kind {
			case "local-session":
				claims = decodeVectorClaims[LocalSessionClaims](t, item.Claims)
			case "approval-session":
				claims = decodeVectorClaims[ApprovalSessionClaims](t, item.Claims)
			case "agent-session":
				claims = decodeVectorClaims[AgentSessionClaims](t, item.Claims)
			case "request-attestation":
				claims = decodeVectorClaims[RequestAttestationClaims](t, item.Claims)
			case "relayed-attestation":
				claims = decodeVectorClaims[RelayedAttestationClaims](t, item.Claims)
			}
			token, err := mintVector(item.Kind, key, claims)
			if err != nil || token != item.Token {
				t.Fatalf("minted token differs: %v", err)
			}
			parts := strings.Split(token, ".")
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			var recorded bytes.Buffer
			if err != nil || json.Compact(&recorded, item.Claims) != nil || !bytes.Equal(payload, recorded.Bytes()) {
				t.Fatalf("payload differs from claims: %s", payload)
			}
		})
	}
}

func decodeVectorClaims[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var claims T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestMintRejectsInvalidClaims(t *testing.T) {
	key := vectorKey("ilekun-issuer")
	good := LocalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "session", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 60}
	if _, err := LocalSession(key, good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*LocalSessionClaims){
		"agent uppercase":   func(c *LocalSessionClaims) { c.AgentID = "Agent-A" },
		"issued suffix":     func(c *LocalSessionClaims) { c.AgentID = "ilekun.Claude" },
		"two dots":          func(c *LocalSessionClaims) { c.AgentID = "ilekun.a.b" },
		"empty session":     func(c *LocalSessionClaims) { c.SessionID = "" },
		"runtime":           func(c *LocalSessionClaims) { c.RuntimeID = "" },
		"too long":          func(c *LocalSessionClaims) { c.ExpiresAt = c.IssuedAt + 601 },
		"expiry before iat": func(c *LocalSessionClaims) { c.ExpiresAt = c.IssuedAt },
		"wrong audience":    func(c *LocalSessionClaims) { c.Audience = ApprovalSessionAudience },
	} {
		claims := good
		mutate(&claims)
		if _, err := LocalSession(key, claims); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	approval := ApprovalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "session", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 60}
	for _, channel := range []Channel{{Adapter: "operator", Target: "chat"}, {Adapter: "slack", Target: "x"}, {Adapter: "ikat"}} {
		approval.ApprovalChannel = &channel
		if _, err := ApprovalSession(key, approval); err == nil {
			t.Fatalf("channel %+v accepted", channel)
		}
		local := good
		local.ApprovalChannel = &channel
		if _, err := LocalSession(key, local); err == nil {
			t.Fatalf("local session channel %+v accepted", channel)
		}
	}
	for _, channel := range []Channel{OperatorChannel, {Adapter: "ikat", Target: "room"}} {
		local := good
		local.ApprovalChannel = &channel
		if _, err := LocalSession(key, local); err != nil {
			t.Fatalf("local session channel %+v rejected", channel)
		}
	}
	binding := NewBinding("POST", "/mcp", "application/json", "", []byte("{}"))
	attestation := RequestAttestationClaims{SignerID: "ilekun", Assertion: "a.b.c", ServiceID: "inventory", Request: binding, JTI: "jti-with-at-least-22-chars", IssuedAt: VectorTime, ExpiresAt: VectorTime + 61}
	if _, err := RequestAttestation(key, attestation); err == nil {
		t.Fatal("61 second attestation accepted")
	}
	attestation.ExpiresAt = VectorTime + 60
	attestation.Request.IdempotencyKey = "mismatch"
	if _, err := RequestAttestation(key, attestation); err == nil {
		t.Fatal("idempotency key without header accepted")
	}
	relayed := RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "inventory", Inbound: strings.Repeat("a", MaximumCompactBytes+1), Request: binding, JTI: "jti-with-at-least-22-chars", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30}
	if _, err := RelayedAttestation(key, relayed); err == nil {
		t.Fatal("oversized inbound accepted")
	}
	if _, err := AgentSession(ed25519.PrivateKey{1}, AgentSessionClaims{AgentID: "agent-a", SessionID: "s", IssuedAt: 1}); err == nil {
		t.Fatal("short key accepted")
	}
}
