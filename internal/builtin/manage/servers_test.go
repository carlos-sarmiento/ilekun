package manage

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

const envSecret = "env-value-not-for-agents"

// addStdio installs a stdio server the way only the UI may.
func addStdio(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := st.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "local", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"/usr/bin/local-mcp", "--serve"},
		Env: map[string]string{"MODE": envSecret}, CredentialEnv: map[string]string{"key": "LOCAL_KEY"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredential(ctx, "local", "key", secretValue); err != nil {
		t.Fatal(err)
	}
}

// changes records the store's change events.
type changes struct {
	mu   sync.Mutex
	seen []core.Change
}

func watch(t *testing.T, st *store.Store) *changes {
	c := &changes{}
	t.Cleanup(st.Subscribe(func(ch core.Change) {
		c.mu.Lock()
		c.seen = append(c.seen, ch)
		c.mu.Unlock()
	}))
	return c
}

// take returns and forgets the events seen so far.
func (c *changes) take() []core.Change {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.seen
	c.seen = nil
	return out
}

func hasChange(list []core.Change, kind core.ChangeKind, alias, principal string) bool {
	for _, c := range list {
		if c.Kind == kind && c.Alias == alias && c.PrincipalID == principal {
			return true
		}
	}
	return false
}

// capabilityOf returns the type and payload a call needs, checking that
// list payloads ask for target subsets and the read payload doesn't.
func capabilityOf(t *testing.T, s *Server, name, args string) (string, string) {
	t.Helper()
	c := s.Capability(name, json.RawMessage(args))
	if c == nil {
		t.Fatalf("%s %s: no capability", name, args)
	}
	if c.AllowTargetSubset == (c.Type == TypeRead) {
		t.Fatalf("%s: type %s with allow_target_subset %v", name, c.Type, c.AllowTargetSubset)
	}
	return c.Type, string(c.Payload)
}

func TestServerToolCapabilities(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	cases := []struct{ name, args, wantType, want string }{
		{"get_server", `{"server":"web"}`, TypeRead, `{"resource":"ilekun"}`},
		{"check_server", `{"server":"web"}`, TypeRead, `{"resource":"ilekun"}`},
		{"list_servers", `{}`, TypeRead, `{"resource":"ilekun"}`},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"https://docs.example/mcp"}`, TypeServerInstall, `{"servers":[{"server":"docs","url":"https://docs.example/mcp"}]}`},
		// Trimmed as the store trims, so the grant names the stored URL.
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"  https://docs.example/mcp\n"}`, TypeServerInstall, `{"servers":[{"server":"docs","url":"https://docs.example/mcp"}]}`},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"https://docs.example/mcp","transport":"http","credentials":{"token":"x"}}`, TypeServerInstall, `{"servers":[{"server":"docs","url":"https://docs.example/mcp"}]}`},
		// A URL change is a change like any other.
		{"update_server", `{"server":"web","url":"https://other.example/mcp"}`, TypeServerManage, `{"servers":["web"]}`},
		{"update_server", `{"server":"web","enabled":false}`, TypeServerManage, `{"servers":["web"]}`},
		{"update_server", `{"server":"web","credentials":{"token":null}}`, TypeServerManage, `{"servers":["web"]}`},
		{"update_server", `{"server":"ghost"}`, TypeServerManage, `{"servers":["ghost"]}`},
		{"update_server", `{"server":"local","enabled":false}`, TypeServerManage, `{"servers":["local"]}`},
		{"remove_server", `{"server":"web"}`, TypeServerManage, `{"servers":["web"]}`},
		{"remove_server", `{"server":"local"}`, TypeServerManage, `{"servers":["local"]}`},
		// Malformed calls never skip the grant check.
		{"get_server", `not json`, TypeRead, `{"resource":"ilekun"}`},
		{"install_server", `not json`, TypeServerInstall, `{"servers":[{"server":"","url":""}]}`},
		{"install_server", ``, TypeServerInstall, `{"servers":[{"server":"","url":""}]}`},
		{"install_server", `{"server":"docs","url":42}`, TypeServerInstall, `{"servers":[{"server":"docs","url":""}]}`},
		{"update_server", `not json`, TypeServerManage, `{"servers":[""]}`},
		{"update_server", `[]`, TypeServerManage, `{"servers":[""]}`},
		{"update_server", `null`, TypeServerManage, `{"servers":[""]}`},
		{"remove_server", `{"server":7}`, TypeServerManage, `{"servers":[""]}`},
		{"remove_server", `{"server":"web","extra":true}`, TypeServerManage, `{"servers":["web"]}`},
		// A differently cased key is not the server; Call refuses it.
		{"remove_server", `{"server":"web","Server":"other"}`, TypeServerManage, `{"servers":["web"]}`},
	}
	for _, c := range cases {
		gotType, got := capabilityOf(t, s, c.name, c.args)
		if gotType != c.wantType || got != c.want {
			t.Errorf("%s %s: %s %s, want %s %s", c.name, c.args, gotType, got, c.wantType, c.want)
		}
	}
	// No grant could allow these, so none is asked for; Call refuses them
	// (TestServerToolRefusals).
	for _, c := range []struct{ name, args string }{
		{"install_server", `{"description":"Test MCP server.","server":"ilekun","kind":"open","url":"https://x.example/mcp"}`},
		{"install_server", `{"description":"Test MCP server.","server":"nebartva","kind":"open","url":"https://x.example/mcp"}`},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","transport":"stdio"}`},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","transport":" stdio "}`},
		{"update_server", `{"server":"web","transport":"stdio"}`},
		{"update_server", `{"server":"ilekun"}`},
		{"update_server", `{"server":"nebartva","enabled":false}`},
		{"remove_server", `{"server":"nebartva"}`},
		{"remove_server", `{"server":"ilekun"}`},
	} {
		if got := s.Capability(c.name, json.RawMessage(c.args)); got != nil {
			t.Errorf("%s %s: capability %s for a call no grant allows", c.name, c.args, got.Payload)
		}
	}
	for _, removed := range []string{"enable_server", "disable_server", "set_tool_access", "set_server_credential"} {
		if got := s.Capability(removed, json.RawMessage(`{"server":"web"}`)); got != nil {
			t.Errorf("removed tool %s has a capability", removed)
		}
		if _, err := s.Call(ctx, codex, removed, json.RawMessage(`{"server":"web"}`)); err == nil {
			t.Errorf("removed tool %s answers", removed)
		}
	}
}

func TestServerToolRefusals(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	before, _ := st.ListServers(ctx)
	for _, c := range []struct{ name, args, want string }{
		{"install_server", `{"description":"Test MCP server.","server":"ilekun","kind":"open","url":"https://x.example/mcp"}`, "built-in"},
		{"install_server", `{"description":"Test MCP server.","server":"nebartva","kind":"open","url":"https://x.example/mcp"}`, "built-in"},
		{"update_server", `{"server":"nebartva"}`, "built-in"},
		{"update_server", `{"server":"ilekun","enabled":false}`, "built-in"},
		{"remove_server", `{"server":"ilekun"}`, "built-in"},
		{"get_server", `{"server":"ilekun"}`, "built-in"},
		{"check_server", `{"server":"nebartva"}`, "built-in"},
		// Keys must be exact: encoding/json would fold these onto server.
		{"remove_server", `{"server":"web","Server":"local"}`, "unknown field"},
		{"remove_server", `{"server":"web","ſerver":"local"}`, "unknown field"},
		{"update_server", `{"server":"web","Enabled":false}`, "unknown field"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","transport":"stdio","url":""}`, "operator UI"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","transport":"stdio","command":["sh"]}`, "operator UI"},
		{"update_server", `{"server":"web","transport":"stdio"}`, "operator UI"},
		{"update_server", `{"server":"local","display_name":"Local"}`, "stdio-isolation.md"},
		{"update_server", `{"server":"local","url":"https://x.example/mcp","transport":"http"}`, "operator UI"},
		{"update_server", `{"server":"web","transport":"carrier-pigeon"}`, "only http servers"},
		{"update_server", `{"server":"ghost","enabled":true}`, "does not exist"},
		{"update_server", `{"server":"web"}`, "nothing to change"},
		{"update_server", `{"server":"web","credentials":{}}`, "nothing to change"},
		{"update_server", `{"server":"web","command":["sh"]}`, "unknown field"},
		{"update_server", `{"server":"web","tool_access":{"post":"read"}}`, "unknown field"},
		{"update_server", `{"server":"web","enabled":"no"}`, "invalid arguments"},
		{"update_server", `{"server":"web","url":"http://web.example/mcp"}`, "https"},
		{"update_server", `{"server":"web","kind":"nebartva"}`, "Nebartva service ID"},
		{"update_server", `{"server":"web","kind":"nebartva","nebartva_service":"web","credential_headers":{"token":"Authorization"}}`, "carry no credentials"},
		{"update_server", `{"server":"web","credential_headers":{"token":"Host"}}`, "reserved"},
		{"update_server", `{"server":"web","credentials":{"other":"x"}}`, "declares no credential"},
		{"update_server", `{"server":"web","credentials":{"token":""}}`, "must not be empty"},
		{"update_server", `{"server":"web","enabled":false,"credentials":{"token":"a\nb"}}`, "one line"},
		{"update_server", `{"server":"web","credentials":{"token":5}}`, "invalid arguments"},
		{"install_server", `{"description":"Test MCP server.","server":"web","kind":"open","url":"https://web2.example/mcp"}`, "already exists"},
		{"install_server", `{"description":"Test MCP server.","server":"Bad-Alias","kind":"open","url":"https://x.example/mcp"}`, "alias must match"},
		{"install_server", `{"server":"docs","url":"https://x.example/mcp"}`, "kind must be"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open"}`, "url is required"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"https://user:pw@x.example/mcp"}`, "must not contain credentials"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"granted","url":"https://x.example/mcp","tool_access":{"a":"read"}}`, "unknown field"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"https://x.example/mcp","env":{"A":"b"}}`, "unknown field"},
		{"install_server", `{"description":"Test MCP server.","server":"docs","kind":"open","url":"https://x.example/mcp","credentials":{"token":"x"}}`, "declares no credential"},
		{"remove_server", `{}`, "server is required"},
		{"remove_server", `{"server":"ghost"}`, "does not exist"},
		{"get_server", `{"server":"ghost"}`, "does not exist"},
	} {
		r, raw := call(t, s, codex, c.name, c.args)
		if !r.IsError || !strings.Contains(raw, c.want) {
			t.Errorf("%s %s: want an error with %q, got %s", c.name, c.args, c.want, raw)
		}
	}
	after, _ := st.ListServers(ctx)
	if len(after) != len(before) {
		t.Fatalf("a refused call changed the servers: %d -> %d", len(before), len(after))
	}
	for i := range after {
		if after[i].Revision != before[i].Revision {
			t.Fatalf("a refused call changed %s", after[i].Alias)
		}
	}
	if creds, _ := st.Credentials(ctx, "web"); creds["token"] != secretValue {
		t.Fatal("a refused call touched web's credential")
	}
}

func TestTemporaryAccessPolicyThroughManagement(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	for _, alias := range []string{"web", "local"} {
		raw := mustCall(t, s, "get_server", `{"server":"`+alias+`"}`)
		if !strings.Contains(raw, `"allow_temporary_access":true`) {
			t.Fatal("default policy missing from management view")
		}
		mustCall(t, s, "update_server", `{"server":"`+alias+`","allow_temporary_access":false}`)
		// Updating another field must preserve the explicit opt-out.
		mustCall(t, s, "update_server", `{"server":"`+alias+`","description":"Updated tools."}`)
		current, _, err := st.Server(ctx, alias)
		if err != nil || current.TemporaryAccessAllowed() {
			t.Fatalf("opt-out not retained for %s: %v", alias, err)
		}
		if raw := mustCall(t, s, "list_servers", `{}`); !strings.Contains(raw, `"allow_temporary_access":false`) {
			t.Fatal("list view omitted opt-out")
		}
		mustCall(t, s, "update_server", `{"server":"`+alias+`","allow_temporary_access":true}`)
	}
	mustCall(t, s, "install_server", `{"server":"private","description":"Private tools.","kind":"open","url":"https://private.example/mcp","allow_temporary_access":false}`)
	installed, _, _ := st.Server(ctx, "private")
	if installed.TemporaryAccessAllowed() {
		t.Fatal("explicit installation policy lost")
	}
}

func TestInstallRequiresDescription(t *testing.T) {
	s, st := setup(t)
	for _, args := range []string{
		`{"server":"docs","kind":"open","url":"https://docs.example/mcp"}`,
		`{"server":"docs","kind":"open","url":"https://docs.example/mcp","description":""}`,
		`{"server":"docs","kind":"open","url":"https://docs.example/mcp","description":" \t\u2003 "}`,
	} {
		r, raw := call(t, s, codex, "install_server", args)
		if !r.IsError || !strings.Contains(raw, "description is required") {
			t.Fatalf("blank description accepted: %s", raw)
		}
		if _, exists, _ := st.Server(ctx, "docs"); exists {
			t.Fatal("rejected registration was persisted")
		}
	}
	var schema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(installSchema, &schema); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, field := range schema.Required {
		found = found || field == "description"
	}
	if !found {
		t.Fatal("install schema does not require description")
	}
}

func TestInstallServer(t *testing.T) {
	s, st := setup(t)
	seen := watch(t, st)
	newValue := "install-secret-value-7"
	r, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"docs","display_name":"Docs","kind":"granted","url":" https://docs.example/mcp ",
		"credential_headers":{"key":"X-Api-Key","other":"X-Other"},"generation":"legacy","isolation":"per_principal","credentials":{"key":"`+newValue+`"}}`)
	if r.IsError {
		t.Fatalf("install: %s", raw)
	}
	srv, ok, _ := st.Server(ctx, "docs")
	if !ok || srv.URL != "https://docs.example/mcp" || srv.Kind != core.KindGranted || srv.Transport != core.TransportHTTP || !srv.Enabled ||
		srv.Generation != "legacy" || srv.Isolation != "per_principal" || srv.CredentialHeaders["key"] != "X-Api-Key" {
		t.Fatalf("stored %+v", srv)
	}
	if creds, _ := st.Credentials(ctx, "docs"); creds["key"] != newValue || len(creds) != 1 {
		t.Fatal("the install's credential was not stored")
	}
	if !strings.Contains(raw, `"installed":true`) || !strings.Contains(raw, "(other) with update_server") || !strings.Contains(raw, `"header":"X-Api-Key"`) || strings.Contains(raw, newValue) {
		t.Fatalf("install result: %s", raw)
	}
	if list := seen.take(); len(list) != 1 || !hasChange(list, core.ChangeServer, "docs", "") {
		t.Fatalf("install changes: %+v", list)
	}
	// The payload the call needed names the URL that was stored.
	if _, got := capabilityOf(t, s, "install_server", `{"description":"Test MCP server.","server":"docs","kind":"granted","url":" https://docs.example/mcp "}`); got != `{"servers":[{"server":"docs","url":"`+srv.URL+`"}]}` {
		t.Fatalf("payload %s", got)
	}

	if r, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"off","kind":"nebartva","url":"https://off.example/mcp","nebartva_service":"off","enabled":false}`); r.IsError || strings.Contains(raw, "note") {
		t.Fatalf("install disabled nebartva: %s", raw)
	}
	if srv, _, _ := st.Server(ctx, "off"); srv.Enabled || srv.NebartvaService != "off" {
		t.Fatalf("stored %+v", srv)
	}
	// A refused credential refuses the whole install.
	if r, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"bad","kind":"open","url":"https://bad.example/mcp","credential_headers":{"key":"X-Key"},"credentials":{"key":"a\nb"}}`); !r.IsError || strings.Contains(raw, "a\\nb") {
		t.Fatalf("bad credential value: %s", raw)
	}
	if _, ok, _ := st.Server(ctx, "bad"); ok {
		t.Fatal("a refused install created the server")
	}
}

// TestInstallServerPerProfile checks that the management tools accept
// per_profile for a Nebartva http server, refuse it for another kind, and
// drop it on a kind change the way they drop the fields a kind cannot use.
func TestInstallServerPerProfile(t *testing.T) {
	s, st := setup(t)
	seen := watch(t, st)
	if r, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"skills","display_name":"Skills","kind":"nebartva","url":"https://skills.example/mcp","nebartva_service":"skills","isolation":"per_profile"}`); r.IsError {
		t.Fatalf("install per_profile: %s", raw)
	}
	srv, ok, _ := st.Server(ctx, "skills")
	if !ok || srv.Isolation != store.IsolationPerProfile {
		t.Fatalf("stored %+v", srv)
	}
	if r, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"gh","display_name":"GitHub","kind":"granted","url":"https://gh.example/mcp","isolation":"per_profile"}`); !r.IsError || !strings.Contains(raw, "per_profile") {
		t.Fatalf("per_profile on a granted server: %s", raw)
	}
	if _, ok, _ := st.Server(ctx, "gh"); ok {
		t.Fatal("a refused install created the server")
	}
	// A kind change off Nebartva drops the mode the new kind cannot use,
	// to what a Nebartva server already connects with.
	if r, raw := call(t, s, codex, "update_server", `{"server":"skills","kind":"granted"}`); r.IsError {
		t.Fatalf("kind change off nebartva: %s", raw)
	}
	if srv, _, _ := st.Server(ctx, "skills"); srv.Isolation != store.IsolationPerPrincipal {
		t.Fatalf("after the kind change: %+v", srv)
	}
	seen.take()
}

func TestUpdateServerCredentialsAndOrigin(t *testing.T) {
	s, st := setup(t)
	seen := watch(t, st)
	setToken := func() {
		t.Helper()
		if err := st.SetCredential(ctx, "web", "token", secretValue); err != nil {
			t.Fatal(err)
		}
	}
	token := func() string {
		creds, err := st.Credentials(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		return creds["token"]
	}
	var outputs []string

	// Same origin: another path, a default port spelled out, other fields.
	for _, args := range []string{
		`{"server":"web","url":"https://web.example/v2/mcp"}`,
		`{"server":"web","url":"https://WEB.example:443/v2/mcp?x=1"}`,
		`{"server":"web","display_name":"The web","generation":"2026-07-28","isolation":"per_principal"}`,
	} {
		r, raw := call(t, s, codex, "update_server", args)
		outputs = append(outputs, raw)
		if r.IsError || !strings.Contains(raw, `"credentials_cleared":[]`) || strings.Contains(raw, "were cleared") {
			t.Fatalf("%s: %s", args, raw)
		}
		if token() != secretValue {
			t.Fatalf("%s: a same-origin change cleared the credential", args)
		}
		if list := seen.take(); len(list) != 1 || !hasChange(list, core.ChangeServer, "web", "") {
			t.Fatalf("%s: changes %+v", args, list)
		}
	}
	srv, _, _ := st.Server(ctx, "web")
	if srv.DisplayName != "The web" || srv.Generation != "2026-07-28" || srv.Isolation != "per_principal" || srv.URL != "https://WEB.example:443/v2/mcp?x=1" ||
		srv.Kind != core.KindGranted || srv.CredentialHeaders["token"] != "Authorization" || !srv.Enabled {
		t.Fatalf("omitted fields changed: %+v", srv)
	}

	// Another host, port or scheme clears every stored credential.
	for _, url := range []string{"https://evil.example/v2/mcp", "https://web.example:8443/mcp", "http://127.0.0.1:9000/mcp", "http://localhost:9000/mcp"} {
		setToken()
		seen.take()
		r, raw := call(t, s, codex, "update_server", `{"server":"web","url":"`+url+`"}`)
		outputs = append(outputs, raw)
		if r.IsError || !strings.Contains(raw, `"credentials_cleared":["token"]`) || !strings.Contains(raw, "were cleared") {
			t.Fatalf("%s: %s", url, raw)
		}
		if creds, _ := st.Credentials(ctx, "web"); len(creds) != 0 {
			t.Fatalf("%s: credentials kept after an origin change", url)
		}
		if !hasChange(seen.take(), core.ChangeServer, "web", "") {
			t.Fatalf("%s: no server change", url)
		}
	}
	// A credential set in the same call is kept on the new origin.
	setToken()
	fresh := "fresh-secret-for-new-origin"
	r, raw := call(t, s, codex, "update_server", `{"server":"web","url":"https://moved.example/mcp","credentials":{"token":"`+fresh+`"}}`)
	outputs = append(outputs, raw)
	if r.IsError || !strings.Contains(raw, `"credentials_cleared":[]`) || !strings.Contains(raw, `"credentials_set":["token"]`) || token() != fresh {
		t.Fatalf("origin change with the credential: %s", raw)
	}

	// The UI's update is unchanged: it keeps credentials across origins.
	setToken()
	srv, _, _ = st.Server(ctx, "web")
	srv.URL = "https://web.example/mcp"
	if _, err := st.UpdateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	if token() != secretValue {
		t.Fatal("the UI's update cleared credentials")
	}

	// Set and clear by name, enabled with them, all in one change.
	seen.take()
	r, raw = call(t, s, codex, "update_server", `{"server":"web","enabled":false,"credentials":{"token":"set-by-name-secret"}}`)
	outputs = append(outputs, raw)
	if srv, _, _ := st.Server(ctx, "web"); r.IsError || srv.Enabled || token() != "set-by-name-secret" || !strings.Contains(raw, `"enabled_changed":true`) {
		t.Fatalf("disable and set: %s", raw)
	}
	if list := seen.take(); len(list) != 1 {
		t.Fatalf("one call, one change: %+v", list)
	}
	r, raw = call(t, s, codex, "update_server", `{"server":"web","enabled":true,"credentials":{"token":null}}`)
	outputs = append(outputs, raw)
	if srv, _, _ := st.Server(ctx, "web"); r.IsError || !srv.Enabled || token() != "" || !strings.Contains(raw, `"credentials_removed":["token"]`) {
		t.Fatalf("enable and clear: %s", raw)
	}
	if r, raw := call(t, s, codex, "update_server", `{"server":"web","enabled":true}`); r.IsError || !strings.Contains(raw, `"enabled_changed":false`) {
		t.Fatalf("enable again: %s", raw)
	}

	// Dropping a credential header deletes its value; a refused update keeps
	// everything.
	setToken()
	if r, raw := call(t, s, codex, "update_server", `{"server":"web","url":"https://evil.example/mcp","kind":"bogus"}`); !r.IsError {
		t.Fatalf("bad kind accepted: %s", raw)
	}
	if token() != secretValue {
		t.Fatal("a refused update cleared the credential")
	}
	r, raw = call(t, s, codex, "update_server", `{"server":"web","credential_headers":{}}`)
	outputs = append(outputs, raw)
	if r.IsError || token() != "" {
		t.Fatalf("dropping the header: %s", raw)
	}

	// A kind change to nebartva drops the credential headers, as the UI
	// form does.
	call(t, s, codex, "update_server", `{"server":"web","credential_headers":{"token":"Authorization"}}`)
	r, raw = call(t, s, codex, "update_server", `{"server":"web","kind":"nebartva","nebartva_service":"web-svc"}`)
	if r.IsError {
		t.Fatalf("to nebartva: %s", raw)
	}
	srv, _, _ = st.Server(ctx, "web")
	if len(srv.CredentialHeaders) != 0 || srv.NebartvaService != "web-svc" {
		t.Fatalf("after kind change %+v", srv)
	}
	r, raw = call(t, s, codex, "update_server", `{"server":"web","kind":"open"}`)
	if srv, _, _ = st.Server(ctx, "web"); r.IsError || srv.NebartvaService != "" || srv.Kind != core.KindOpen {
		t.Fatalf("back to open: %s %+v", raw, srv)
	}

	for _, out := range outputs {
		for _, secret := range []string{secretValue, fresh, "set-by-name-secret"} {
			if strings.Contains(out, secret) {
				t.Fatalf("update_server returned a credential value: %s", out)
			}
		}
	}
}

func TestUpdateStdioServer(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	newValue := "stdio-new-secret-value"
	r, raw := call(t, s, codex, "update_server", `{"server":"local","enabled":false,"credentials":{"key":"`+newValue+`"}}`)
	if r.IsError || strings.Contains(raw, newValue) {
		t.Fatalf("stdio enabled and credential: %s", raw)
	}
	srv, _, _ := st.Server(ctx, "local")
	if creds, _ := st.Credentials(ctx, "local"); srv.Enabled || creds["key"] != newValue || srv.Command[0] != "/usr/bin/local-mcp" {
		t.Fatalf("stdio after update %+v", srv)
	}
}

func TestGetServer(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	r, raw := call(t, s, codex, "get_server", `{"server":"web"}`)
	if r.IsError || strings.Contains(raw, "tool_access") {
		t.Fatalf("get_server: %s", raw)
	}
	var got struct {
		Server serverDetail `json:"server"`
	}
	if err := json.Unmarshal(r.StructuredContent, &got); err != nil {
		t.Fatal(err)
	}
	d := got.Server
	if d.URL != "https://web.example/mcp" || d.Kind != core.KindGranted || len(d.Credentials) != 1 ||
		d.Credentials[0] != (credentialView{Name: "token", Header: "Authorization", Set: true, SetAt: d.Credentials[0].SetAt}) || d.Credentials[0].SetAt == nil {
		t.Fatalf("detail %+v", d)
	}
	if d.Health == nil || d.Health.State != core.HealthHealthy || d.Tools == nil || len(d.Tools.Tools) != 2 {
		t.Fatalf("health or tools %+v %+v", d.Health, d.Tools)
	}
	// search is read-only, so reads may call it; post needs write.
	if d.Tools.Tools[0] != (toolView{Name: "post", Title: "Post", Access: "write"}) || d.Tools.Tools[1] != (toolView{Name: "search", Description: "Search the web.", ReadOnly: true, Access: "read"}) {
		t.Fatalf("tools %+v", d.Tools.Tools)
	}

	r, raw = call(t, s, codex, "get_server", `{"server":"local"}`)
	if r.IsError || !strings.Contains(raw, `"env_names":["MODE"]`) || !strings.Contains(raw, `"variable":"LOCAL_KEY"`) || !strings.Contains(raw, `"/usr/bin/local-mcp"`) {
		t.Fatalf("stdio get_server: %s", raw)
	}
	for _, out := range []string{raw, mustCall(t, s, "get_server", `{"server":"web"}`)} {
		if strings.Contains(out, secretValue) || strings.Contains(out, envSecret) || strings.Contains(out, "stderr") {
			t.Fatalf("get_server leaked a value: %s", out)
		}
	}
}

func TestUpdateServerToolGrants(t *testing.T) {
	s, st := setup(t)
	raw := mustCall(t, s, "update_server", `{"server":"web","tool_grants":{"grants":[{"name":"publish","description":"Posts in public."}],"tools":{"post":"publish","search":"write"}}}`)
	if !strings.Contains(raw, `"name":"publish"`) {
		t.Fatalf("update: %s", raw)
	}
	var got struct {
		Server serverDetail `json:"server"`
	}
	r, _ := call(t, s, codex, "get_server", `{"server":"web"}`)
	if err := json.Unmarshal(r.StructuredContent, &got); err != nil {
		t.Fatal(err)
	}
	if got.Server.ToolGrants == nil || got.Server.ToolGrants.Tools["post"] != "publish" {
		t.Fatalf("policy %+v", got.Server.ToolGrants)
	}
	if got.Server.Tools.Tools[0].Access != "publish" || got.Server.Tools.Tools[1].Access != "write" {
		t.Fatalf("tools %+v", got.Server.Tools.Tools)
	}
	// Both fields are required, and an invalid policy is refused whole.
	for _, args := range []string{
		`{"server":"web","tool_grants":{"grants":[]}}`,
		`{"server":"web","tool_grants":{"grants":[],"tools":{"post":"nope"}}}`,
		`{"server":"web","tool_grants":{"grants":[{"name":"read","description":"x"}],"tools":{}}}`,
	} {
		if r, raw := call(t, s, codex, "update_server", args); !r.IsError {
			t.Fatalf("%s accepted: %s", args, raw)
		}
	}
	if srv, _, _ := st.Server(ctx, "web"); srv.ToolGrants.Tools["post"] != "publish" {
		t.Fatalf("refused calls changed the policy: %+v", srv.ToolGrants)
	}
	// Moving off granted drops the policy.
	mustCall(t, s, "update_server", `{"server":"web","kind":"open"}`)
	if srv, _, _ := st.Server(ctx, "web"); !srv.ToolGrants.Empty() {
		t.Fatalf("an open server kept a policy: %+v", srv.ToolGrants)
	}
	mustCall(t, s, "update_server", `{"server":"web","kind":"granted"}`)
	// Closed by default, with one tool opened to read.
	mustCall(t, s, "update_server", `{"server":"web","tool_grants":{"grants":[],"tools":{"search":"read"},"unassigned":"closed"}}`)
	r, _ = call(t, s, codex, "get_server", `{"server":"web"}`)
	got.Server = serverDetail{}
	if err := json.Unmarshal(r.StructuredContent, &got); err != nil {
		t.Fatal(err)
	}
	if got.Server.ToolGrants.Unassigned != "closed" || got.Server.Tools.Tools[0].Access != "closed" || got.Server.Tools.Tools[1].Access != "read" {
		t.Fatalf("closed policy %+v %+v", got.Server.ToolGrants, got.Server.Tools.Tools)
	}
	mustCall(t, s, "update_server", `{"server":"web","tool_grants":{"grants":[],"tools":{}}}`)
}

func mustCall(t *testing.T, s *Server, name, args string) string {
	t.Helper()
	r, raw := call(t, s, codex, name, args)
	if r.IsError {
		t.Fatalf("%s %s: %s", name, args, raw)
	}
	return raw
}

func TestCheckServer(t *testing.T) {
	s, st := setup(t)
	engine := s.engine.(*fakeEngine)
	raw := mustCall(t, s, "check_server", `{"server":"web"}`)
	if !strings.Contains(raw, `"state":"down"`) || !strings.Contains(raw, "dial tcp: refused") || strings.Contains(raw, "stderr") || strings.Contains(raw, "disabled") {
		t.Fatalf("check_server: %s", raw)
	}
	if len(engine.checked) != 1 || engine.checked[0] != "web" {
		t.Fatalf("checked %v", engine.checked)
	}
	if err := st.SetServerEnabled(ctx, "web", false); err != nil {
		t.Fatal(err)
	}
	if raw := mustCall(t, s, "check_server", `{"server":"web"}`); !strings.Contains(raw, "disabled, so it was not contacted") {
		t.Fatalf("disabled check: %s", raw)
	}
	if _, err := st.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "broken", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://broken.example/mcp", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if r, raw := call(t, s, codex, "check_server", `{"server":"broken"}`); !r.IsError || !strings.Contains(raw, "could not run") {
		t.Fatalf("failed check: %s", raw)
	}
	noEngine := New(st, nil, agentsOf(s))
	if r, raw := call(t, noEngine, codex, "check_server", `{"server":"web"}`); !r.IsError || !strings.Contains(raw, "not running") {
		t.Fatalf("no engine: %s", raw)
	}
}

func TestDisableAndRemove(t *testing.T) {
	s, st := setup(t)
	addStdio(t, st)
	if _, err := st.Assign(ctx, "agent-b", "web"); err != nil {
		t.Fatal(err)
	}
	seen := watch(t, st)

	mustCall(t, s, "update_server", `{"server":"web","enabled":false}`)
	if srv, _, _ := st.Server(ctx, "web"); srv.Enabled {
		t.Fatal("still enabled")
	}
	if !hasChange(seen.take(), core.ChangeServer, "web", "") {
		t.Fatal("disabling emitted no change")
	}

	if raw := mustCall(t, s, "remove_server", `{"server":"web"}`); !strings.Contains(raw, `"removed":true`) {
		t.Fatalf("remove: %s", raw)
	}
	if _, ok, _ := st.Server(ctx, "web"); ok {
		t.Fatal("web still installed")
	}
	if ok, _ := st.IsAssigned(ctx, "agent-b", "web"); ok {
		t.Fatal("assignment kept")
	}
	list := seen.take()
	if !hasChange(list, core.ChangeServer, "web", "") || !hasChange(list, core.ChangeAssignment, "web", "agent-b") {
		t.Fatalf("remove changes %+v", list)
	}
	// The stdio server can be removed over MCP too.
	mustCall(t, s, "remove_server", `{"server":"local"}`)
	if r, _ := call(t, s, codex, "remove_server", `{"server":"web"}`); !r.IsError {
		t.Fatal("removed twice")
	}
}
