//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Identities scenario (d3) creates over MCP.
const (
	madePrincipal = "ilekun.made"
	madeProfile   = madePrincipal + "@ci"
	// madeAgent is registered in Nebartva by the harness: Ilekun creates no
	// agents, it only gives the ones Nebartva lists state.
	madeAgent = "made-agent"
	// strangerAgent is registered nowhere, so Ilekun must refuse it.
	strangerAgent = "stranger-agent"
)

// identityManagement is scenario (d3): the token principal creates a token
// principal (its token returned once) and a profile of it under one
// ilekun.profile.create grant, and is refused when it asks to create an agent;
// assigns the principal, its profile and an agent Nebartva
// registers a server under one ilekun.profile.assign grant, and is refused for
// an agent Nebartva does not register; then, under one ilekun.profile.manage
// grant, rotates the new principal's token, which revokes the old one,
// deletes the profile, and deletes both principals' Ilekun state.
// Tokens never reach Ilekun's log or the UI.
func (s *suite) identityManagement(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	u := e.ui(t)
	u.assign(mainPrincipal, "ilekun", true)
	c := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	n := nebartvaOperator{t: t, e: e}

	create := map[string]any{"kind": "token", "principal": madePrincipal}
	text, isError := c.call("ilekun__create_principal", create)
	if !isError || !strings.Contains(text, `"type":"ilekun.profile.create"`) || !strings.Contains(text, `"identities":["`+madePrincipal+`"]`) {
		t.Fatalf("create_principal without a grant: isError=%v %q", isError, text)
	}
	item := s.requestGrant(t, c, n, "ilekun.profile.create", map[string]any{"identities": []string{madePrincipal, madeProfile, madeAgent}})
	if display := string(mustJSON(item["display"])); !strings.Contains(display, madePrincipal) || !strings.Contains(display, madeProfile) || !strings.Contains(display, madeAgent) {
		t.Errorf("the approver was not shown every identity: %s", display)
	}
	created := c.mustCall("ilekun__create_principal", create)
	var answer struct {
		Token   string `json:"token"`
		TokenID string `json:"token_id"`
	}
	if json.Unmarshal([]byte(created), &answer) != nil || !strings.HasPrefix(answer.Token, "ilk_") || answer.TokenID == "" {
		t.Fatalf("create_principal: %s", created)
	}
	firstToken := answer.Token
	c.mustCall("ilekun__create_profile", map[string]any{"profile": madeProfile, "note": "made over MCP"})
	if text, isError := c.call("ilekun__create_principal", map[string]any{"kind": "agent", "principal": madeAgent}); !isError || !strings.Contains(text, "no list of agents") {
		t.Fatalf("create_principal of an agent: isError=%v %q", isError, text)
	}
	if text, isError := c.call("ilekun__create_principal", map[string]any{"kind": "token", "principal": "ilekun.other"}); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("create_principal of an identity the grant doesn't list: isError=%v %q", isError, text)
	}
	if text, isError := c.call("ilekun__create_principal", create); !isError || !strings.Contains(text, "already exists") || strings.Contains(text, firstToken) {
		t.Fatalf("create_principal again: isError=%v %q", isError, text)
	}
	// madeAgent is listed because Nebartva registers it, not because
	// anything created it here.
	principals := c.mustCall("ilekun__list_principals", map[string]any{})
	if !strings.Contains(principals, madePrincipal) || !strings.Contains(principals, madeProfile) || !strings.Contains(principals, madeAgent) || strings.Contains(principals, firstToken) {
		t.Fatalf("list_principals after creating: %s", principals)
	}

	// The new token works.
	made := e.connect(t, "made", v20251125, bearerTransport{token: firstToken, base: http.DefaultTransport})
	if names := made.toolNames(); !sameSet(names, baselineTools()) {
		t.Fatalf("a new principal's catalog: %v", names)
	}

	// One assign grant covers the principal and its profile.
	assign := map[string]any{"principal": madePrincipal, "server": "modern"}
	if text, isError := c.call("ilekun__assign_server", assign); !isError || !strings.Contains(text, `"type":"ilekun.profile.assign"`) {
		t.Fatalf("assign_server without a grant: isError=%v %q", isError, text)
	}
	s.requestGrant(t, c, n, "ilekun.profile.assign", map[string]any{"identities": []string{madePrincipal, madeProfile, madeAgent, strangerAgent}, "servers": []string{"modern"}})
	drain(made)
	c.mustCall("ilekun__assign_server", assign)
	c.mustCall("ilekun__assign_server", map[string]any{"principal": madeProfile, "server": "modern"})
	c.mustCall("ilekun__assign_server", map[string]any{"principal": madeAgent, "server": "modern"})
	// Even under a grant that names it, an agent Nebartva does not register
	// gets nothing.
	if text, isError := c.call("ilekun__assign_server", map[string]any{"principal": strangerAgent, "server": "modern"}); !isError || !strings.Contains(text, "not registered in Nebartva") {
		t.Fatalf("assign_server to an unregistered agent: isError=%v %q", isError, text)
	}
	if !made.waitToolsChanged(10 * time.Second) {
		t.Error("no tools/list_changed for the new principal after assign_server")
	}
	if text := made.mustCall("modern__echo", map[string]any{"message": "made"}); text != "modern:made" {
		t.Fatalf("modern__echo as the new principal = %q", text)
	}
	profile := e.connectPath(t, "made-ci", "/mcp/p/ci", v20251125, bearerTransport{token: firstToken, base: http.DefaultTransport})
	if names := profile.toolNames(); !contains(names, "modern__echo") {
		t.Fatalf("the new profile's catalog: %v", names)
	}

	// One manage grant: rotate, then delete everything made.
	if text, isError := c.call("ilekun__rotate_token", map[string]any{"principal": madePrincipal}); !isError || !strings.Contains(text, `"type":"ilekun.profile.manage"`) {
		t.Fatalf("rotate_token without a grant: isError=%v %q", isError, text)
	}
	s.requestGrant(t, c, n, "ilekun.profile.manage", map[string]any{"identities": []string{madePrincipal, madeProfile, madeAgent}})
	rotated := c.mustCall("ilekun__rotate_token", map[string]any{"principal": madePrincipal})
	if json.Unmarshal([]byte(rotated), &answer) != nil || !strings.HasPrefix(answer.Token, "ilk_") || answer.Token == firstToken {
		t.Fatalf("rotate_token: %s", rotated)
	}
	secondToken := answer.Token
	if code := initializeStatus(t, e, firstToken); code != http.StatusUnauthorized {
		t.Errorf("initialize with the rotated-out token: %d, want 401", code)
	}
	if code := initializeStatus(t, e, secondToken); code != http.StatusOK {
		t.Errorf("initialize with the new token: %d, want 200", code)
	}
	if text, isError := c.call("ilekun__rotate_token", map[string]any{"principal": doomedPrincipal}); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("rotate_token of a principal the grant doesn't list: isError=%v %q", isError, text)
	}

	c.mustCall("ilekun__delete_profile", map[string]any{"profile": madeProfile})
	if code := initializeStatusPath(t, e, secondToken, "/mcp/p/ci"); code == http.StatusOK {
		t.Error("the deleted profile's path still serves")
	}
	c.mustCall("ilekun__delete_principal", map[string]any{"principal": madePrincipal})
	if code := initializeStatus(t, e, secondToken); code != http.StatusUnauthorized {
		t.Errorf("initialize as the deleted principal: %d, want 401", code)
	}
	c.mustCall("ilekun__delete_principal", map[string]any{"principal": madeAgent})
	listed := c.mustCall("ilekun__list_assignments", map[string]any{})
	principals = c.mustCall("ilekun__list_principals", map[string]any{})
	for _, id := range []string{madePrincipal, madeProfile, madeAgent} {
		if strings.Contains(listed, `"`+id+`"`) {
			t.Errorf("%s's assignments survived its deletion: %s", id, listed)
		}
	}
	for _, id := range []string{madePrincipal, madeProfile} {
		if strings.Contains(principals, `"`+id+`"`) {
			t.Errorf("%s survived its deletion: %s", id, principals)
		}
	}

	// The tokens were shown once, to the caller: never logged or on a page.
	for _, token := range []string{firstToken, secondToken} {
		if strings.Contains(e.ilekunLog.String(), token) {
			t.Error("the Ilekun log contains a token returned by an identity tool")
		}
		for path, body := range u.allPages(nil) {
			if strings.Contains(body, token) {
				t.Errorf("UI page %s shows a token returned by an identity tool", path)
			}
		}
	}
	_, activity := u.get("/activity?principal=" + mainPrincipal + "&server=ilekun")
	for _, tool := range []string{"create_principal", "create_profile", "rotate_token", "delete_profile", "delete_principal"} {
		if !strings.Contains(activity, tool) {
			t.Errorf("/activity does not show %s", tool)
		}
	}
	t.Logf("one create grant made a token principal, its profile and an agent; one assign grant assigned all three; one manage grant rotated the token (the old one stopped working) and deleted all three")
}

// initializeStatus is the status of an initialize with token on /mcp.
func initializeStatus(t *testing.T, e *Env, token string) int {
	t.Helper()
	return initializeStatusPath(t, e, token, "/mcp")
}

func initializeStatusPath(t *testing.T, e *Env, token, path string) int {
	t.Helper()
	body := mustJSON(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": v20251125, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "e2e", "version": "1"}}})
	request, _ := http.NewRequest(http.MethodPost, e.ilekunURL+path, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("Authorization", "Bearer "+token)
	status, _, _ := do(t, request)
	return status
}
