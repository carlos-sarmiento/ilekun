package nebartva

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// TestListAgents pins how Ilekun reads Nebartva's agent registry:
// every failure is an error, never an empty list, and a refused list names
// the list_agents capability so the operator knows what to change.
func TestListAgents(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		code       int
		want       []core.Agent
		wantErr    error
	}{
		{"listed", `{"agents":[{"id":"zed","enabled":false},{"id":"agent-b","enabled":true}]}`, 200,
			[]core.Agent{{ID: "agent-b", Enabled: true}, {ID: "zed", Enabled: false}}, nil},
		{"empty", `{"agents":[]}`, 200, []core.Agent{}, nil},
		{"not permitted", `{"error":{"code":"agent_list_not_permitted","message":"This service is not permitted to list agents."}}`, 403, nil, ErrAgentListNotPermitted},
		{"bad token", `{"error":{"code":"service_token_invalid","message":"m"}}`, 401, nil, core.ErrNebartvaUnavailable},
		{"outage", `{"error":{"code":"authority_unavailable","message":"m"}}`, 503, nil, core.ErrNebartvaUnavailable},
		{"unexpected status", ``, 500, nil, core.ErrNebartvaUnavailable},
		{"redirect", ``, 302, nil, core.ErrNebartvaUnavailable},
		{"unknown field", `{"agents":[{"id":"agent-b","enabled":true,"keys":1}]}`, 200, nil, core.ErrNebartvaUnavailable},
		{"missing list", `{}`, 200, nil, core.ErrNebartvaUnavailable},
		{"invalid id", `{"agents":[{"id":"Bad ID","enabled":true}]}`, 200, nil, core.ErrNebartvaUnavailable},
		{"issuer principal", `{"agents":[{"id":"ilekun.workstation","enabled":true}]}`, 200, nil, core.ErrNebartvaUnavailable},
		{"trailing", `{"agents":[]}{}`, 200, nil, core.ErrNebartvaUnavailable},
		{"oversize", strings.Repeat(" ", maxAgentListBytes+1), 200, nil, core.ErrNebartvaUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/agents" || r.Header.Get("Authorization") != "Bearer "+testServiceToken {
					t.Errorf("unexpected agent list request: %s %s", r.Method, r.URL.Path)
				}
				if tc.code == 302 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer hs.Close()
			fakeTransports.Store(hs.URL, hs.Client().Transport)
			defer fakeTransports.Delete(hs.URL)
			got, err := newTestClient(t, hs.URL).ListAgents(context.Background())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || got != nil {
					t.Fatalf("got %+v, %v; want %v", got, err, tc.wantErr)
				}
				if tc.wantErr == ErrAgentListNotPermitted && !strings.Contains(err.Error(), "list_agents") {
					t.Fatalf("refusal does not name list_agents: %v", err)
				}
				if tc.code == 401 || tc.code == 503 {
					if want := "refused with " + map[int]string{401: "service_token_invalid", 503: "authority_unavailable"}[tc.code]; !strings.Contains(err.Error(), want) {
						t.Fatalf("refusal does not carry Nebartva's code: %v", err)
					}
				}
				return
			}
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("got %+v, %v", got, err)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %+v, want %+v", got, tc.want)
				}
			}
		})
	}
}

func TestListAgentsUnconfigured(t *testing.T) {
	var c *Client
	if _, err := c.ListAgents(context.Background()); !errors.Is(err, core.ErrNebartvaUnavailable) {
		t.Fatalf("nil client: %v", err)
	}
}
