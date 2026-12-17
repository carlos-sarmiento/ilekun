//go:build e2e

package e2e

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

// e2eProfile is agent-a's profile for webhook sessions in this run.
const e2eProfile = "webhook-runs"

// signedPost sends one JSON-RPC message as agent-a to path, attested over
// signedPath (normally the same path), with an optional session.
func (e *Env) signedPost(t *testing.T, path, signedPath, session string, message map[string]any) (int, http.Header, map[string]any) {
	t.Helper()
	body := mustJSON(message)
	request, _ := http.NewRequest(http.MethodPost, e.ilekunURL+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		request.Header.Set("Mcp-Session-Id", session)
		request.Header.Set("MCP-Protocol-Version", v20251125)
	}
	request.Header.Set(mint.RequestHeader, e.agentAttestation(http.MethodPost, signedPath, "application/json", "", body))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode, response.Header, readRPC(response)
}

func initializeMessage() map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": v20251125, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e-raw", "version": "1"}}}
}

// profiles: agent-a gets a profile for webhook sessions. With an
// attestation over /mcp/p/<profile> it sees only the profile's servers,
// reaches the Nebartva-aware vault through the relay from there, and its
// sessions and list changes stay on their own path.
func (s *suite) profiles(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	u := e.ui(t)
	profilePath := "/mcp/p/" + e2eProfile
	key := agentID + "@" + e2eProfile
	u.post("/profiles", url.Values{"principal": {agentID}, "name": {e2eProfile}, "note": {"Webhook runs"}}, false)
	u.assign(key, "modern", true)
	u.assign(key, "vault", true)
	if _, page := u.get("/principals"); !strings.Contains(page, e.ilekunURL+profilePath) {
		t.Errorf("/principals does not show the profile URL %s", e.ilekunURL+profilePath)
	}
	if _, page := u.get("/assignments"); !strings.Contains(page, `data-principal="`+key+`"`) {
		t.Errorf("/assignments has no column for %s", key)
	}

	signer := &agentTransport{e: e, base: http.DefaultTransport}
	main := e.connect(t, "agent-a-main", v20251125, signer)
	hook := e.connectPath(t, "agent-a-webhook", profilePath, v20251125, signer)
	hookModern := e.connectPath(t, "agent-a-webhook-modern", profilePath, v20260728, signer)
	wantProfile := append(append(fixtureTools("modern"), "vault__read_secret", "vault__whoami"), baselineTools()...)
	for _, c := range []*client{hook, hookModern} {
		if got := c.toolNames(); !sameSet(got, wantProfile) {
			t.Fatalf("%s tools on %s = %v, want %v", c.name, profilePath, got, wantProfile)
		}
	}
	wantMain := append(append(fixtureTools("legacy", "ledger"), "vault__read_secret", "vault__whoami"), baselineTools()...)
	if got := main.toolNames(); !sameSet(got, wantMain) {
		t.Fatalf("agent-a's /mcp tools = %v, want %v", got, wantMain)
	}
	t.Logf("agent-a on %s lists %d tools (the profile's), on /mcp %d (its own)", profilePath, len(wantProfile), len(wantMain))

	// The profile reaches the vault through the relay, as agent-a itself.
	agentsBefore, _ := e.fx.vault.seen()
	if text := hook.mustCall("vault__whoami", map[string]any{}); text != "vault:caller="+agentID {
		t.Errorf("vault__whoami from the profile = %q", text)
	}
	if text := hookModern.mustCall("modern__echo", map[string]any{"message": "hook"}); text != "modern:hook" {
		t.Errorf("modern__echo from the profile = %q", text)
	}
	if sent, ok := signer.lastPOST(`"vault__whoami"`); !ok || sent.Path != profilePath {
		t.Errorf("agent-a signed vault__whoami for %q, want %s", sent.Path, profilePath)
	}
	if agents, rejected := e.fx.vault.seen(); len(agents) <= len(agentsBefore) || len(rejected) > 0 {
		t.Errorf("vault verified %v (before %v), rejected %v", agents, agentsBefore, rejected)
	}
	if text, isError := hook.call("legacy__echo", map[string]any{"message": "x"}); !isError {
		t.Errorf("the profile called legacy__echo, which only /mcp has: %q", text)
	}
	if _, activity := u.get("/activity?principal=" + agentID); !strings.Contains(activity, `<span class="mono">`+e2eProfile+`</span>`) {
		t.Errorf("/activity does not show the profile of agent-a's calls")
	}

	// Inbound authentication binds the path: an attestation over /mcp
	// doesn't open the profile, nor one over the profile /mcp.
	if code, _, _ := e.signedPost(t, profilePath, "/mcp", "", initializeMessage()); code != http.StatusUnauthorized {
		t.Errorf("attestation over /mcp sent to %s: %d, want 401", profilePath, code)
	}
	if code, _, _ := e.signedPost(t, "/mcp", profilePath, "", initializeMessage()); code != http.StatusUnauthorized {
		t.Errorf("attestation over %s sent to /mcp: %d, want 401", profilePath, code)
	}

	// A profile agent-a doesn't have is refused with a JSON-RPC error.
	code, _, rpc := e.signedPost(t, "/mcp/p/nope", "/mcp/p/nope", "", initializeMessage())
	if errObj, _ := rpc["error"].(map[string]any); code != http.StatusNotFound || errObj == nil || !strings.Contains(errObj["message"].(string), "nope") {
		t.Errorf("undefined profile: %d %v, want 404 with a JSON-RPC error", code, rpc)
	}
	t.Logf("undefined profile answered %d: %v", code, rpc["error"])

	// A session belongs to the path that created it.
	sessions := map[string]string{}
	for _, path := range []string{"/mcp", profilePath} {
		code, header, rpc := e.signedPost(t, path, path, "", initializeMessage())
		if code != http.StatusOK || header.Get("Mcp-Session-Id") == "" {
			t.Fatalf("initialize on %s: %d %v", path, code, rpc)
		}
		sessions[path] = header.Get("Mcp-Session-Id")
	}
	ping := map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}
	for _, c := range []struct {
		session, path string
		want          int
	}{
		{sessions[profilePath], profilePath, http.StatusOK},
		{sessions["/mcp"], "/mcp", http.StatusOK},
		{sessions[profilePath], "/mcp", http.StatusForbidden},
		{sessions["/mcp"], profilePath, http.StatusForbidden},
	} {
		if code, _, rpc := e.signedPost(t, c.path, c.path, c.session, ping); code != c.want {
			t.Errorf("ping with a session of another path on %s: %d %v, want %d", c.path, code, rpc, c.want)
		}
	}

	// An assignment change on the profile notifies only its sessions.
	for _, c := range []*client{main, hook, hookModern} {
		for c.waitToolsChanged(50 * time.Millisecond) {
		}
	}
	u.assign(key, "creds", true)
	for _, c := range []*client{hook, hookModern} {
		if !c.waitToolsChanged(20 * time.Second) {
			t.Errorf("%s got no tools/list_changed after the profile's assignment", c.name)
		} else if !contains(c.toolNames(), "creds__echo") {
			t.Errorf("%s does not see creds__echo after list_changed", c.name)
		}
	}
	if main.waitToolsChanged(2 * time.Second) {
		t.Errorf("agent-a's /mcp session got tools/list_changed for the profile's assignment")
	}
	if contains(main.toolNames(), "creds__echo") {
		t.Errorf("agent-a's /mcp catalog picked up the profile's assignment")
	}
	u.assign(agentID, "modern", true)
	if !main.waitToolsChanged(20 * time.Second) {
		t.Errorf("agent-a's /mcp session got no tools/list_changed for its own assignment")
	}
	if hook.waitToolsChanged(2*time.Second) || hookModern.waitToolsChanged(time.Second) {
		t.Errorf("a profile session got tools/list_changed for the main catalog's assignment")
	}
	u.assign(agentID, "modern", false)
	u.assign(key, "creds", false)
	t.Logf("list_changed for the profile reached its legacy and modern streams only, and the main catalog's only /mcp")
}
