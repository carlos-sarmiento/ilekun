package nebartva

import (
	"fmt"
	"net/http"
	"testing"
)

func TestTemporaryAccessValidation(t *testing.T) {
	cat := testCatalog()
	disabled := cat.servers["open"]
	disabled.Enabled = false
	cat.servers["off"] = disabled
	assignmentOnly := cat.servers["files"]
	allow := false
	assignmentOnly.AllowTemporaryAccess = &allow
	cat.servers["private"] = assignmentOnly
	h := newTestClient(t, callbackAuthority).ValidationHandler(cat)
	for _, principal := range []string{"agent-b", "ilekun.laptop"} {
		for _, ttl := range []int{1, 3600, 86400} {
			req := fmt.Sprintf(`{"scope":"agent","standing":false,"ttl_seconds":%d}`, ttl)
			got := callValidation(t, h, testCallbackToken, validationBody(principal, capabilityMCPAccess, `{"server":"files"}`, req))
			checkAcceptable(t, got.response, req)
			if string(got.response.CanonicalPayload) != `{"server":"files"}` {
				t.Fatal(got.raw)
			}
			options := append(got.response.ApprovalOptions, *got.response.RequestedOption)
			for _, o := range options {
				if o.Scope != "agent" || o.Standing || o.TTLSeconds == nil || *o.TTLSeconds < 1 || *o.TTLSeconds > 86400 {
					t.Fatalf("unsafe option: %+v", o)
				}
			}
		}
	}
	standingResponse := callValidation(t, h, testCallbackToken, validationBody("agent-b", capabilityMCPAccess, `{"server":"files"}`, standing))
	if standingResponse.response.RejectionCode != "standing_unsupported" {
		t.Fatalf("standing rejection: %s", standingResponse.raw)
	}
	for _, tc := range []struct{ payload, option string }{
		{`{"server":"files"}`, sessionHour}, {`{"server":"files"}`, standing},
		{`{"server":"files"}`, `{"scope":"agent","standing":false,"ttl_seconds":86401}`},
		{`{"server":"files"}`, `{"scope":"agent","standing":false,"ttl_seconds":0}`},
		{`{"server":"files"}`, `{"scope":"agent","standing":false}`},
		{`{"server":"files","extra":true}`, agentHour}, {`{"server":"files","server":"inventory"}`, agentHour},
		{`{}`, agentHour}, {`{"server":"off"}`, agentHour}, {`{"server":"missing"}`, agentHour},
		{`{"server":"private"}`, agentHour},
		{`{"server":"ilekun"}`, agentHour}, {`{"server":"nebartva"}`, agentHour}, {`{"server":"access"}`, agentHour},
	} {
		got := callValidation(t, h, testCallbackToken, validationBody("agent-b", capabilityMCPAccess, tc.payload, tc.option))
		if got.status != http.StatusOK || got.response.Valid {
			t.Fatalf("accepted %s %s: %s", tc.payload, tc.option, got.raw)
		}
	}
}
