package nebartva

import (
	"context"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

// These validations verify minted signatures with real Ed25519 primitives.
// They use synthetic principals and do not exercise the deployed authority.
func TestTransferSignerPreservesTokenPrincipalAndDigestBinding(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	in := core.Inbound{Principal: tokenPrincipal}
	path := "/mcp/transfers/12345678-1234-1234-1234-123456789abc/chunks/0"
	digest := filetransfers.Digest([]byte{0, 255, 1})
	token, expiry, err := client.SignHTTPTransfer(context.Background(), in, "inventory", "PUT", path, "application/octet-stream", digest, "chunk-0")
	if err != nil {
		t.Fatal(err)
	}
	var claims mint.RequestAttestationClaims
	decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
	if claims.ServiceID != "inventory" || claims.Request.BodySHA256 != digest || claims.Request.PathQuery != path || claims.Request.Method != "PUT" || claims.Request.Headers["content-type"] != "application/octet-stream" || claims.Request.Headers["idempotency-key"] != "chunk-0" || claims.Request.IdempotencyKey != "chunk-0" || claims.ExpiresAt != expiry || claims.ExpiresAt-claims.IssuedAt != 30 {
		t.Fatal("signed binding or lifetime changed")
	}
	var local mint.LocalSessionClaims
	decodeInto(t, verifyToken(t, claims.Assertion, client.PublicKey(), mint.LocalSessionType), &local)
	if local.AgentID != tokenPrincipal.ID || local.SessionID != tokenPrincipal.TokenID || local.RuntimeID != tokenPrincipal.RuntimeID {
		t.Fatal("token principal/session changed")
	}
	next, _, err := client.SignHTTPTransfer(context.Background(), in, "inventory", "PUT", path, "application/octet-stream", digest, "chunk-0")
	if err != nil {
		t.Fatal(err)
	}
	var again mint.RequestAttestationClaims
	decodeInto(t, verifyToken(t, next, client.PublicKey(), mint.RequestAttestationType), &again)
	if again.JTI == claims.JTI {
		t.Fatal("reused transfer signing JTI")
	}
}

func TestTransferSignerBindsServiceDefinedContentType(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	path := "/mcp/transfers/12345678-1234-1234-1234-123456789abc/content"
	for _, contentType := range []string{"image/jpeg", "text/plain; charset=utf-8", "service-defined", ""} {
		token, _, err := client.SignHTTPTransfer(context.Background(), core.Inbound{Principal: tokenPrincipal}, "files", "PUT", path, contentType, filetransfers.Digest([]byte("photo")), "")
		if err != nil {
			t.Fatal(err)
		}
		var claims mint.RequestAttestationClaims
		decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
		value, present := claims.Request.Headers["content-type"]
		if value != contentType || present != (contentType != "") {
			t.Fatalf("signed content type changed: %#v", claims.Request.Headers)
		}
	}
}

func TestTransferSignerRejectsUnknownPrincipalsAndUnsafeBindings(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	path := "/mcp/transfers/12345678-1234-1234-1234-123456789abc/content"
	for _, bad := range []struct{ method, path, digest, key string }{
		{"PUT", "/mcp", filetransfers.Digest(nil), ""},
		{"GET", path, filetransfers.Digest([]byte("body")), ""},
		{"PUT", path, strings.Repeat("0", 64), ""},
		{"PUT", path, filetransfers.Digest(nil), strings.Repeat("x", 257)},
	} {
		if _, _, err := client.SignHTTPTransfer(context.Background(), core.Inbound{Principal: tokenPrincipal}, "inventory", bad.method, bad.path, "application/octet-stream", bad.digest, bad.key); err == nil {
			t.Fatal("unsafe binding signed")
		}
	}
	if _, _, err := client.SignHTTPTransfer(context.Background(), core.Inbound{Principal: client.GatewayPrincipal()}, "inventory", "GET", path, "application/octet-stream", filetransfers.Digest(nil), ""); err == nil {
		t.Fatal("gateway got file signature")
	}
	in := agentInbound(t, client)
	if _, _, err := client.SignHTTPTransfer(context.Background(), in, "inventory", "GET", path, "application/octet-stream", filetransfers.Digest(nil), ""); err != nil {
		t.Fatal(err)
	}
	in.Attestation = "unverified"
	if _, _, err := client.SignHTTPTransfer(context.Background(), in, "inventory", "GET", path, "application/octet-stream", filetransfers.Digest(nil), ""); err == nil {
		t.Fatal("unverified agent signed")
	}
}

func TestCompanionSignerBindsBodyAndExistingTokenSession(t *testing.T) {
	client := newTestClient(t, "https://nebartva.example.test")
	digest := filetransfers.Digest([]byte("recipient public key and scope"))
	for _, path := range []string{"/v1/password/prepare", "/v1/password/acquire"} {
		token, expiry, err := client.SignHTTPTransfer(context.Background(), core.Inbound{Principal: tokenPrincipal}, "passvault", "POST", path, "application/json", digest, "operation")
		if err != nil {
			t.Fatal(err)
		}
		var claims mint.RequestAttestationClaims
		decodeInto(t, verifyToken(t, token, client.PublicKey(), mint.RequestAttestationType), &claims)
		if claims.ServiceID != "passvault" || claims.Request.PathQuery != path || claims.Request.BodySHA256 != digest || claims.Request.Headers["content-type"] != "application/json" || claims.Request.IdempotencyKey != "operation" || claims.ExpiresAt != expiry {
			t.Fatal("companion binding changed")
		}
		var local mint.LocalSessionClaims
		decodeInto(t, verifyToken(t, claims.Assertion, client.PublicKey(), mint.LocalSessionType), &local)
		if local.AgentID != tokenPrincipal.ID || local.SessionID != tokenPrincipal.TokenID {
			t.Fatal("companion changed token identity/session")
		}
	}
}
