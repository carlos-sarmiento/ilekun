package bearer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

type directory map[string]core.Principal

func (d directory) ResolveToken(_ context.Context, token string) (core.Principal, bool, error) {
	p, ok := d[token]
	return p, ok, nil
}

const good = "ilk_goodgoodgoodgoodgoodgoodgoodgoodgoodgoodgoo"

var principal = core.Principal{Kind: core.PrincipalToken, ID: "ilekun.workstation", RuntimeID: "ilekun", TokenID: "tok_1"}

func request(headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp?x=1", strings.NewReader("{}"))
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func TestAuthenticate(t *testing.T) {
	a := New(directory{good: principal})
	body := []byte(`{"jsonrpc":"2.0"}`)
	in, _, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+good), body, nil)
	if err != nil || in.Principal != principal || in.PathQuery != "/mcp?x=1" || in.Method != "POST" || string(in.Body) != string(body) || in.Attestation != "" {
		t.Fatalf("authenticate: %+v %v", in, err)
	}
	if _, _, err := a.Authenticate(context.Background(), request("Authorization", "bearer "+good), nil, nil); err != nil {
		t.Fatalf("lowercase scheme: %v", err)
	}
	for name, r := range map[string]*http.Request{
		"none":        request(),
		"unknown":     request("Authorization", "Bearer ilk_nope"),
		"basic":       request("Authorization", "Basic "+good),
		"empty":       request("Authorization", "Bearer "),
		"two headers": request("Authorization", "Bearer "+good, "Authorization", "Bearer "+good),
		"attestation": request("Nebartva-Request", "v1.agent.attestation"),
	} {
		if _, _, err := a.Authenticate(context.Background(), r, nil, nil); !errors.Is(err, core.ErrUnauthenticated) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCapabilityChecksFailClosed(t *testing.T) {
	a := New(directory{good: principal})
	capability := &core.Capability{Type: "ilekun.server", Payload: []byte(`{"server":"x","access":"read"}`)}
	in, decision, err := a.Authenticate(context.Background(), request("Authorization", "Bearer "+good), nil, capability)
	if !errors.Is(err, core.ErrNebartvaUnavailable) || decision.Allowed || decision.Reason == "" || in.Principal != principal {
		t.Fatalf("capability: %+v %+v %v", in, decision, err)
	}
	if _, err := (Unavailable{}).AttestUpstream(context.Background(), in, "svc", nil, nil); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("attester: %v", err)
	}
}
