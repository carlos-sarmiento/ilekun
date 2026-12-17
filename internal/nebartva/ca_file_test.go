package nebartva

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// An authority behind a private CA is reachable only when ca_file names that
// CA: the resource client trusts pinned public roots, never SSL_CERT_FILE.
func TestCAFileTrustsPrivateAuthority(t *testing.T) {
	fake := newFakeNebartva(t, func(call fakeCall) (int, string, any) { return authenticated("agent-b") })
	attestation := agentAttestation(t, "agent-b", "agent-runtime", "ilekun", inboundBinding(), testNow.Unix())
	request := func() *http.Request { return inboundRequest(map[string][]string{"Nebartva-Request": {attestation}}) }

	build := func(caFile string) *Authenticator {
		t.Helper()
		client, err := New(Config{URL: fake.server.URL, ServiceToken: testServiceToken, ValidationToken: testCallbackToken, CAFile: caFile}, testKey("ilekun"))
		if err != nil {
			t.Fatal(err)
		}
		client.now = func() time.Time { return testNow }
		return NewAuthenticator(client, &fakeTokens{})
	}

	if _, _, err := build("").Authenticate(context.Background(), request(), inboundBody, nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("without ca_file: err=%v, want the authority to be unreachable", err)
	}

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fake.server.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	in, _, err := build(caFile).Authenticate(context.Background(), request(), inboundBody, nil)
	if err != nil || in.Principal.ID != "agent-b" {
		t.Fatalf("with ca_file: in=%+v err=%v", in, err)
	}
}

// The built-in nebartva tools call the authority's /mcp with
// AuthorityHTTPClient, which must trust exactly what the resource client
// trusts: the private CA only through ca_file, never the platform store.
func TestAuthorityHTTPClientTrustsCAFile(t *testing.T) {
	fake := newFakeNebartva(t, func(call fakeCall) (int, string, any) { return authenticated("agent-b") })
	reach := func(caFile string) error {
		t.Helper()
		client, err := New(Config{URL: fake.server.URL, ServiceToken: testServiceToken, ValidationToken: testCallbackToken, CAFile: caFile}, testKey("ilekun"))
		if err != nil {
			t.Fatal(err)
		}
		httpClient := client.AuthorityHTTPClient()
		if httpClient == nil {
			t.Fatal("no authority HTTP client for a configured Nebartva")
		}
		if httpClient.CheckRedirect == nil || httpClient.Timeout != authorityProxyTimeout {
			t.Fatalf("redirect policy or timeout changed: %+v", httpClient)
		}
		response, err := httpClient.Post(fake.server.URL+"/mcp", "application/json", strings.NewReader("{}"))
		if err == nil {
			response.Body.Close()
		}
		return err
	}

	if err := reach(""); err == nil {
		t.Fatal("without ca_file the private authority was trusted")
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fake.server.Certificate().Raw})
	if err := os.WriteFile(caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reach(caFile); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
}

func TestAuthorityHTTPClientIsNilWithoutNebartva(t *testing.T) {
	client, err := New(Config{}, testKey("ilekun"))
	if err != nil {
		t.Fatal(err)
	}
	if client.AuthorityHTTPClient() != nil {
		t.Fatal("an unconfigured Nebartva produced an authority HTTP client")
	}
}

func TestCAFileMustBeReadable(t *testing.T) {
	_, err := New(Config{URL: "https://nebartva.example.test", ServiceToken: testServiceToken, ValidationToken: testCallbackToken, CAFile: filepath.Join(t.TempDir(), "missing.pem")}, testKey("ilekun"))
	if err == nil {
		t.Fatal("a missing ca_file was accepted")
	}
}
