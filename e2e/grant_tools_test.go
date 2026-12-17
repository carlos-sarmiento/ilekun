//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

// agentGrantTools is scenario (c3): agent-a uses Nebartva's grant tools
// through Ilekun's nebartva built-in, which relays its calls to the
// authority MCP: list_services, request_grant, the operator's
// approval, grant_status, then the granted call. A headless session is
// refused for want of an approval channel.
func (s *suite) agentGrantTools(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	if !e.bin.authorityRelay {
		t.Skip("this Nebartva has no authority relay; build one that has with NEBARTVA_SRC")
	}
	c := e.connect(t, "agent-a-grants", v20251125, &agentTransport{e: e, base: http.DefaultTransport})
	if got := c.toolNames(); !sameSet(intersect(got, grantTools), grantTools) {
		t.Fatalf("agent-a tools = %v, want the grant tools %v", got, grantTools)
	}
	before := len(e.authority.all())

	if text := c.mustCall("nebartva__list_services", map[string]any{}); !strings.Contains(text, `"`+vaultServiceID+`"`) {
		t.Errorf("nebartva__list_services = %s", text)
	}
	if text, isError := c.call("vault__read_secret", map[string]any{"name": "gamma"}); !isError || !strings.Contains(text, "no_matching_grant") {
		t.Errorf("vault__read_secret before the grant: isError=%v %q", isError, text)
	}
	result := c.mustCall("nebartva__request_grant", map[string]any{"purpose": "Read vault secret gamma", "service": vaultServiceID, "type": vaultCapability,
		"payload": map[string]string{"secret": "gamma"}, "scope": "agent", "standing": false, "ttl_seconds": 3600})
	var pending map[string]any
	if json.Unmarshal([]byte(result), &pending) != nil || pending["state"] != "pending" {
		t.Fatalf("nebartva__request_grant through Ilekun: %s", result)
	}
	item := nebartvaOperator{t: t, e: e}.decide(pending["request_id"].(string), true)
	t.Logf("agent-a's request_grant through Ilekun reached Nebartva's operator channel (agent %v); approved", item["agent_id"])

	status := c.mustCall("nebartva__grant_status", map[string]any{})
	var grants struct {
		Grants []struct {
			AgentID          string          `json:"agent_id"`
			ServiceID        string          `json:"service_id"`
			CanonicalPayload json.RawMessage `json:"canonical_payload"`
		} `json:"grants"`
	}
	found := false
	if json.Unmarshal([]byte(status), &grants) == nil {
		for _, g := range grants.Grants {
			found = found || (g.AgentID == agentID && g.ServiceID == vaultServiceID && strings.Contains(string(g.CanonicalPayload), "gamma"))
		}
	}
	if !found {
		t.Fatalf("nebartva__grant_status has no vault gamma grant for %s: %s", agentID, status)
	}
	if text := c.mustCall("vault__read_secret", map[string]any{"name": "gamma"}); text != "vault:secret:gamma=granted:"+agentID+" relay=ilekun" {
		t.Errorf("vault__read_secret after approval = %q", text)
	}

	// Every identified authority call Ilekun made for agent-a carried only a
	// relayed attestation, never the token principals' headers.
	relayed := 0
	for _, h := range e.authority.all()[before:] {
		if h.Get(mint.AgentSessionHeader) != "" || h.Get(mint.ApprovalProofHeader) != "" {
			t.Errorf("authority call for agent-a carried %s/%s", mint.AgentSessionHeader, mint.ApprovalProofHeader)
		}
		if h.Get(mint.RequestHeader) != "" {
			relayed++
		}
	}
	if relayed < 3 {
		t.Errorf("%d relayed authority calls, want at least 3 (list_services, request_grant, grant_status)", relayed)
	}

	// A headless session (a webhook run) has no approval channel.
	headless := e.connect(t, "agent-a-headless", v20251125, &agentTransport{e: e, base: http.DefaultTransport, headless: true})
	text, isError := headless.call("nebartva__request_grant", map[string]any{"purpose": "Headless", "service": vaultServiceID, "type": vaultCapability,
		"payload": map[string]string{"secret": "delta"}, "scope": "agent", "standing": false, "ttl_seconds": 3600})
	if !isError || !strings.Contains(text, "approval_channel_required") || !strings.Contains(text, "no approval channel") {
		t.Errorf("headless request_grant: isError=%v %q", isError, text)
	}
	t.Logf("agent-a used list_services, request_grant and grant_status through Ilekun with %d relayed attestations; headless: %s", relayed, text)
}

func intersect(got, want []string) []string {
	var out []string
	for _, v := range got {
		if contains(want, v) {
			out = append(out, v)
		}
	}
	return out
}
