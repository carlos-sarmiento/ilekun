//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Servers scenario (d2) installs over MCP.
const (
	addedAlias  = "added"
	added2Alias = "addedtwo"
)

// serverManagement is scenario (d2): a token principal assigned "ilekun"
// installs two HTTP servers under one ilekun.server.install grant that names
// both with their URLs, then checks, reconfigures (URL, kind, credentials),
// turns off and on, and removes them under one ilekun.server.manage grant
// that lists both, which allows no change to a third server. Every
// grant is approved in Nebartva after Ilekun's callback validated it.
func (s *suite) serverManagement(t *testing.T) {
	e := s.e
	e.requireEngine(t)
	u := e.ui(t)
	u.assign(mainPrincipal, "ilekun", true)
	c := e.connect(t, "claude-code", v20251125, bearerTransport{token: s.token, base: http.DefaultTransport})
	n := nebartvaOperator{t: t, e: e}
	var outputs []string
	firstURL, secondURL := e.fx.modern.http.URL, e.fx.legacy.http.URL

	// Stdio is refused without asking for a grant.
	text, isError := c.call("ilekun__install_server", map[string]any{"server": addedAlias, "kind": "open", "transport": "stdio"})
	if !isError || !strings.Contains(text, "operator UI") || strings.Contains(text, "denied") {
		t.Fatalf("install_server with stdio: isError=%v %q", isError, text)
	}
	if text, isError := c.call("ilekun__remove_server", map[string]any{"server": "nebartva"}); !isError || !strings.Contains(text, "built-in") {
		t.Fatalf("remove_server nebartva: isError=%v %q", isError, text)
	}

	install := map[string]any{"server": addedAlias, "display_name": "Added over MCP", "description": "E2E MCP fixture.", "kind": "open", "url": firstURL,
		"credential_headers": map[string]string{"apikey": "Authorization"}}
	text, isError = c.call("ilekun__install_server", install)
	if !isError || !strings.Contains(text, `"type":"ilekun.server.install"`) || !strings.Contains(text, `"servers":[{"server":"`+addedAlias+`","url":"`+firstURL+`"}]`) {
		t.Fatalf("install_server without a grant: isError=%v %q", isError, text)
	}
	t.Logf("install_server denied: %s", text)
	// A grant for another URL does not allow this install.
	s.requestGrant(t, c, n, "ilekun.server.install", map[string]any{"servers": []map[string]string{{"server": addedAlias, "url": secondURL}}})
	if text, isError := c.call("ilekun__install_server", install); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("install_server with a grant for another URL: isError=%v %q", isError, text)
	}
	// One grant names both new servers with their URLs.
	item := s.requestGrant(t, c, n, "ilekun.server.install", map[string]any{"servers": []map[string]string{
		{"server": addedAlias, "url": firstURL}, {"server": added2Alias, "url": secondURL}}})
	if display := string(mustJSON(item["display"])); !strings.Contains(display, firstURL) || !strings.Contains(display, secondURL) {
		t.Errorf("the approver was not shown both URLs: %s", display)
	}
	outputs = append(outputs, c.mustCall("ilekun__install_server", install))
	outputs = append(outputs, c.mustCall("ilekun__install_server", map[string]any{"server": added2Alias, "description": "E2E MCP fixture.", "kind": "open", "url": secondURL}))

	// Assigned in the UI, the new server reaches the catalog live.
	drain(c)
	u.assign(mainPrincipal, addedAlias, true)
	if !c.waitToolsChanged(10 * time.Second) {
		t.Error("no tools/list_changed after the installed server was assigned")
	}
	if names := c.toolNames(); !contains(names, addedAlias+"__echo") {
		t.Fatalf("catalog after install: %v", names)
	}
	if text := c.mustCall(addedAlias+"__echo", map[string]any{"message": "hi"}); text != "modern:hi" {
		t.Fatalf("%s__echo = %q", addedAlias, text)
	}

	// Checks and reads need the ilekun.read grant of scenario (d).
	checked := c.mustCall("ilekun__check_server", map[string]any{"server": addedAlias})
	if !strings.Contains(checked, `"state": "healthy"`) {
		t.Errorf("check_server: %s", checked)
	}
	outputs = append(outputs, checked)

	value := "Bearer e2e-added-" + randomSecret(t)
	setCredential := map[string]any{"server": addedAlias, "credentials": map[string]any{"apikey": value}}
	text, isError = c.call("ilekun__update_server", setCredential)
	if !isError || !strings.Contains(text, `"type":"ilekun.server.manage"`) || !strings.Contains(text, `"servers":["`+addedAlias+`"]`) || strings.Contains(text, value) {
		t.Fatalf("update_server without a grant: isError=%v %q", isError, text)
	}
	// One grant lists both servers.
	item = s.requestGrant(t, c, n, "ilekun.server.manage", map[string]any{"servers": []string{addedAlias, added2Alias}})
	if display := string(mustJSON(item["display"])); !strings.Contains(display, "Added over MCP") || !strings.Contains(display, added2Alias) {
		t.Errorf("the approver was not shown both servers: %s", display)
	}
	outputs = append(outputs, c.mustCall("ilekun__update_server", setCredential))
	got := c.mustCall("ilekun__get_server", map[string]any{"server": addedAlias})
	outputs = append(outputs, got)
	if !strings.Contains(got, `"header": "Authorization"`) || !strings.Contains(got, `"set": true`) || !strings.Contains(got, `"name": "echo"`) {
		t.Errorf("get_server after setting the credential: %s", got)
	}

	// A new origin is a change like any other under the same grant, and
	// clears the credential.
	updated := c.mustCall("ilekun__update_server", map[string]any{"server": addedAlias, "url": secondURL, "kind": "granted"})
	outputs = append(outputs, updated)
	if !strings.Contains(updated, `"apikey"`) || !strings.Contains(updated, "were cleared") {
		t.Fatalf("update_server to a new origin: %s", updated)
	}
	got = c.mustCall("ilekun__get_server", map[string]any{"server": addedAlias})
	outputs = append(outputs, got)
	if !strings.Contains(got, `"set": false`) || !strings.Contains(got, secondURL) || !strings.Contains(got, `"kind": "granted"`) {
		t.Errorf("get_server after the origin change: %s", got)
	}
	// Moving back with the credential in the same call keeps it.
	moved := c.mustCall("ilekun__update_server", map[string]any{"server": addedAlias, "url": firstURL, "kind": "open", "display_name": "Renamed over MCP",
		"credentials": map[string]any{"apikey": value}})
	outputs = append(outputs, moved)
	if !strings.Contains(moved, "Renamed over MCP") || !strings.Contains(moved, `"credentials_cleared": []`) || !strings.Contains(moved, `"set": true`) {
		t.Errorf("update_server back with the credential: %s", moved)
	}

	// The same grant covers the second server, and no third.
	outputs = append(outputs, c.mustCall("ilekun__update_server", map[string]any{"server": added2Alias, "enabled": false}))
	// (Scenario (d) holds a manage grant for creds, so ledger is the third.)
	if text, isError := c.call("ilekun__update_server", map[string]any{"server": "ledger", "enabled": false}); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("update_server of a third server: isError=%v %q", isError, text)
	}
	if text, isError := c.call("ilekun__remove_server", map[string]any{"server": "ledger"}); !isError || !strings.Contains(text, "denied") {
		t.Fatalf("remove_server of a third server: isError=%v %q", isError, text)
	}

	// Off and on again with enabled.
	drain(c)
	c.mustCall("ilekun__update_server", map[string]any{"server": addedAlias, "enabled": false})
	if !c.waitToolsChanged(10 * time.Second) {
		t.Error("no tools/list_changed after update_server enabled false")
	}
	if names := c.toolNames(); contains(names, addedAlias+"__echo") {
		t.Fatalf("a disabled server is still listed: %v", names)
	}
	drain(c)
	c.mustCall("ilekun__update_server", map[string]any{"server": addedAlias, "enabled": true})
	if !c.waitToolsChanged(10 * time.Second) {
		t.Error("no tools/list_changed after update_server enabled true")
	}
	if names := c.toolNames(); !contains(names, addedAlias+"__echo") {
		t.Fatalf("the enabled server is not listed: %v", names)
	}
	if text := c.mustCall(addedAlias+"__echo", map[string]any{"message": "again"}); text != "modern:again" {
		t.Fatalf("%s__echo after enabling = %q", addedAlias, text)
	}

	drain(c)
	c.mustCall("ilekun__remove_server", map[string]any{"server": addedAlias})
	if !c.waitToolsChanged(10 * time.Second) {
		t.Error("no tools/list_changed after remove_server")
	}
	if names := c.toolNames(); contains(names, addedAlias+"__echo") {
		t.Fatalf("a removed server is still listed: %v", names)
	}
	c.mustCall("ilekun__remove_server", map[string]any{"server": added2Alias})
	for _, alias := range []string{addedAlias, added2Alias} {
		if status, _, _ := u.request(http.MethodGet, "/servers/"+alias, nil); status != http.StatusNotFound {
			t.Errorf("the removed server %s's page: %d", alias, status)
		}
	}

	// The calls are in the activity log like any other, denials included.
	_, activity := u.get("/activity?principal=" + mainPrincipal + "&server=ilekun")
	for _, tool := range []string{"install_server", "update_server", "remove_server", "check_server", "get_server"} {
		if !strings.Contains(activity, tool) {
			t.Errorf("/activity does not show %s", tool)
		}
	}
	if _, denied := u.get("/activity?principal=" + mainPrincipal + "&outcome=denied"); !strings.Contains(denied, "install_server") {
		t.Error("/activity does not show the denied install_server")
	}

	secrets := []string{value, strings.TrimPrefix(value, "Bearer ")}
	for _, out := range outputs {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("a management tool returned a credential value: %s", out)
			}
		}
	}
	if strings.Contains(e.ilekunLog.String(), secrets[1]) {
		t.Error("the Ilekun log contains the credential value")
	}
	t.Logf("one install grant installed both servers; one manage grant set credentials, moved the URL (clearing the credential), turned off, on and removed both, and allowed nothing on a third")
}

// drain forgets list-change notifications already received.
func drain(c *client) {
	for {
		select {
		case <-c.changed:
		default:
			return
		}
	}
}
