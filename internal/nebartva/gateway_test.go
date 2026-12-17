package nebartva

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

func gatewayRequest(t *testing.T, body string) (*http.Request, []byte) {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, "https://inventory.example.test/mcp", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	return r, []byte(body)
}

func TestGatewayPrincipal(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	want := core.Principal{Kind: core.PrincipalGateway, ID: "ilekun.gateway", RuntimeID: "ilekun", TokenID: "gateway"}
	if got := client.GatewayPrincipal(); got != want {
		t.Fatalf("gateway principal %+v, want %+v", got, want)
	}
	other, err := New(Config{AgentIDPrefix: "mcp."}, testKey("ilekun"))
	if err != nil {
		t.Fatal(err)
	}
	if got := other.GatewayPrincipal().ID; got != "mcp.gateway" {
		t.Fatalf("gateway ID with prefix mcp.: %q", got)
	}
}

// TestAttestUpstreamSignsDiscoveryForGateway checks the attestation Ilekun
// mints for ilekun.gateway: its signer, the upstream's audience, and an
// issuer-signed session assertion for the gateway's fixed session.
func TestAttestUpstreamSignsDiscoveryForGateway(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	gateway := core.Inbound{Principal: client.GatewayPrincipal()}
	for method := range core.DiscoveryMethods {
		req, body := gatewayRequest(t, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{}}`)
		token, err := client.AttestUpstream(context.Background(), gateway, "inventory", req, body)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		var claims mint.RequestAttestationClaims
		decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
		if claims.SignerID != "ilekun" || claims.ServiceID != "inventory" || claims.Request.BodySHA256 != mint.BodySHA256(body) || claims.Request.Method != http.MethodPost {
			t.Fatalf("%s: claims=%+v", method, claims)
		}
		var local mint.LocalSessionClaims
		decodeInto(t, verifyToken(t, claims.Assertion, client.PublicKey(), mint.LocalSessionType), &local)
		if local.AgentID != "ilekun.gateway" || local.SessionID != "gateway" || local.RuntimeID != "ilekun" || local.Audience != mint.LocalSessionAudience {
			t.Fatalf("%s: local=%+v", method, local)
		}
	}
}

// TestAttestUpstreamRefusesGatewayBeyondDiscovery checks that the attester
// itself never signs anything but discovery for ilekun.gateway, whoever
// asks.
func TestAttestUpstreamRefusesGatewayBeyondDiscovery(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	gateway := core.Inbound{Principal: client.GatewayPrincipal()}
	for _, method := range []string{"tools/call", "prompts/get", "resources/read", "resources/subscribe", "completion/complete",
		"tasks/get", "tasks/result", "tasks/cancel", "subscriptions/listen", "skills/get", "logging/setLevel", "notifications/cancelled"} {
		req, body := gatewayRequest(t, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{}}`)
		if _, err := client.AttestUpstream(context.Background(), gateway, "inventory", req, body); !errors.Is(err, core.ErrDiscoveryOnly) {
			t.Errorf("%s: %v", method, err)
		}
	}
	get, _ := http.NewRequest(http.MethodGet, "https://inventory.example.test/mcp", http.NoBody)
	if _, err := client.AttestUpstream(context.Background(), gateway, "inventory", get, nil); !errors.Is(err, core.ErrDiscoveryOnly) {
		t.Errorf("GET stream: %v", err)
	}

	// Only Ilekun's own gateway principal, exactly.
	req, body := gatewayRequest(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	for name, p := range map[string]core.Principal{
		"other ID":      {Kind: core.PrincipalGateway, ID: "ilekun.claude", RuntimeID: "ilekun", TokenID: "gateway"},
		"other session": {Kind: core.PrincipalGateway, ID: "ilekun.gateway", RuntimeID: "ilekun", TokenID: "tok"},
		"other runtime": {Kind: core.PrincipalGateway, ID: "ilekun.gateway", RuntimeID: "agent-runtime", TokenID: "gateway"},
	} {
		if _, err := client.AttestUpstream(context.Background(), core.Inbound{Principal: p}, "inventory", req, body); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	// A token principal can't take the gateway's ID.
	impostor := core.Principal{Kind: core.PrincipalToken, ID: "ilekun.gateway", RuntimeID: "ilekun", TokenID: "tok"}
	if _, err := client.AttestUpstream(context.Background(), core.Inbound{Principal: impostor}, "inventory", req, body); err == nil {
		t.Error("signed for a token principal named gateway")
	}
	if _, err := client.AuthorityHeaders(context.Background(), impostor); err == nil {
		t.Error("authority headers for a token principal named gateway")
	}
	if _, err := newTestClient(t, "").AttestUpstream(context.Background(), gateway, "inventory", req, body); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Errorf("unconfigured: %v", err)
	}
}

func TestValidationRefusesGateway(t *testing.T) {
	handler := newTestClient(t, callbackAuthority).ValidationHandler(testCatalog())
	got := callValidation(t, handler, testCallbackToken, validationBody("ilekun.gateway", "ilekun.server", `{"server":"files","access":"read"}`, agentHour))
	if got.status != http.StatusOK || got.response.Valid || got.response.RejectionCode != "request_invalid" {
		t.Fatalf("gateway grant request: %d %s", got.status, got.raw)
	}
}
