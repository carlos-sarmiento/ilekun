package manage

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/secrets"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

const secretValue = "sk-very-secret-credential-value"

var ctx = context.Background()

func setup(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	keys, err := secrets.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "db"), store.Options{Sealer: keys.CredentialSealer()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: "web", Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://web.example/mcp",
		CredentialHeaders: map[string]string{"token": "Authorization"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredential(ctx, "web", "token", secretValue); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateTokenPrincipal(ctx, "workstation"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Assign(ctx, "ilekun.workstation", Alias); err != nil {
		t.Fatal(err)
	}
	// The agents Nebartva registers, as the tests see them. "agent-b" is listed
	// and enabled; "off" is registered but disabled; "nova" is not registered
	// at all, so anything naming it must be refused.
	agents := &fakeAgents{list: []core.Agent{{ID: "agent-b", Enabled: true}, {ID: "off", Enabled: false}}}
	return New(st, newFakeEngine(), agents), st
}

// fakeAgents is Nebartva's agent registry as a test sees it. err
// stands in for an unreachable authority or a refused list, which must deny
// rather than read as "no agents exist".
type fakeAgents struct {
	mu   sync.Mutex
	list []core.Agent
	err  error
}

func (f *fakeAgents) ListAgents(context.Context) ([]core.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return slices.Clone(f.list), nil
}

func (f *fakeAgents) set(err error, list ...core.Agent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err, f.list = err, list
}

// agentsOf is the registry setup installed in the server.
func agentsOf(s *Server) *fakeAgents {
	return s.agents.(*fakeAgents)
}

// fakeEngine stands in for the MCP engine: fixed health for "web", a tool
// listing, and a record of checks.
type fakeEngine struct {
	mu      sync.Mutex
	checked []string
	listing map[string]core.ToolListing
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{listing: map[string]core.ToolListing{"web": {Alias: "web", At: time.Now(), Tools: []json.RawMessage{
		json.RawMessage(`{"name":"search","description":"Search the web.","annotations":{"readOnlyHint":true}}`),
		json.RawMessage(`{"name":"post","title":"Post"}`),
	}}}}
}

func (f *fakeEngine) Health() []core.ServerHealth {
	return []core.ServerHealth{{Alias: "web", State: core.HealthHealthy, Detail: "Connected.", Connected: true, Generation: "2026-07-28", ToolsKnown: true, ToolCount: 3, StderrTail: "stderr " + secretValue, LastErrAt: time.Now()}}
}

func (f *fakeEngine) CheckHealth(_ context.Context, alias string) (core.ServerHealth, error) {
	f.mu.Lock()
	f.checked = append(f.checked, alias)
	f.mu.Unlock()
	if alias == "broken" {
		return core.ServerHealth{}, errors.New("engine closed")
	}
	return core.ServerHealth{Alias: alias, State: core.HealthDown, Detail: "Connection refused.", LastError: "dial tcp: refused", StderrTail: "stderr " + secretValue, CheckedAt: time.Now()}, nil
}

func (f *fakeEngine) ToolListing(alias string) (core.ToolListing, bool) {
	l, ok := f.listing[alias]
	return l, ok
}

var codex = core.Inbound{Principal: core.Principal{Kind: core.PrincipalToken, ID: "ilekun.workstation", RuntimeID: "ilekun", TokenID: "t"}}

type callResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	IsError           bool            `json:"isError"`
}

func call(t *testing.T, s *Server, in core.Inbound, name, args string) (callResult, string) {
	t.Helper()
	raw, err := s.Call(ctx, in, name, json.RawMessage(args))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var r callResult
	if err := json.Unmarshal(raw, &r); err != nil || len(r.Content) == 0 {
		t.Fatalf("%s: bad result %s", name, raw)
	}
	return r, string(raw)
}

func TestVisibility(t *testing.T) {
	s, st := setup(t)
	if !s.Visible(ctx, codex.Principal) {
		t.Fatal("assigned principal cannot see the built-in")
	}
	agentB := core.Principal{Kind: core.PrincipalAgent, ID: "agent-b"}
	if s.Visible(ctx, agentB) || s.Visible(ctx, core.Principal{}) {
		t.Fatal("unassigned principal sees the built-in")
	}
	if r, _ := call(t, s, core.Inbound{Principal: agentB}, "list_servers", `{}`); !r.IsError {
		t.Fatal("unassigned principal could call")
	}
	st.Assign(ctx, "agent-b", Alias)
	if !s.Visible(ctx, agentB) {
		t.Fatal("newly assigned agent cannot see the built-in")
	}
	if s.Alias() != "ilekun" {
		t.Fatal("alias")
	}
}

func TestToolsHaveSchemas(t *testing.T) {
	s, _ := setup(t)
	list, err := s.Tools(ctx, codex.Principal)
	if err != nil || len(list) != 15 {
		t.Fatalf("tools: %d %v", len(list), err)
	}
	names := map[string]bool{}
	for _, raw := range list {
		var tool struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations map[string]any `json:"annotations"`
		}
		if err := json.Unmarshal(raw, &tool); err != nil {
			t.Fatal(err)
		}
		if tool.InputSchema["type"] != "object" {
			t.Fatalf("%s: schema %v", tool.Name, tool.InputSchema)
		}
		readOnly := strings.HasPrefix(tool.Name, "list_") || tool.Name == "get_server" || tool.Name == "check_server"
		if tool.Annotations["readOnlyHint"] != readOnly {
			t.Fatalf("%s: readOnlyHint %v", tool.Name, tool.Annotations["readOnlyHint"])
		}
		for _, hint := range []string{"openWorldHint", "destructiveHint", "idempotentHint"} {
			if _, ok := tool.Annotations[hint]; !ok && (hint == "openWorldHint" || !readOnly) {
				t.Fatalf("%s: no %s", tool.Name, hint)
			}
		}
		if tool.Annotations["openWorldHint"] != (tool.Name == "check_server") {
			t.Fatalf("%s: openWorldHint %v", tool.Name, tool.Annotations["openWorldHint"])
		}
		names[tool.Name] = true
	}
	// The capability each management tool needs, exactly.
	for _, n := range []string{"list_servers", "get_server", "check_server", "list_principals", "list_assignments", "install_server", "update_server",
		"remove_server", "assign_server", "unassign_server", "create_principal", "create_profile", "rotate_token", "delete_profile", "delete_principal"} {
		if !names[n] {
			t.Fatalf("missing %s", n)
		}
	}
}

func TestCapabilities(t *testing.T) {
	s, _ := setup(t)
	for _, name := range []string{"list_servers", "list_principals", "list_assignments"} {
		for _, args := range []string{`{}`, ``, `not json`, `{"bogus":1}`} {
			if typ, payload := capabilityOf(t, s, name, args); typ != TypeRead || payload != `{"resource":"ilekun"}` {
				t.Fatalf("%s %s: %s %s", name, args, typ, payload)
			}
		}
	}
	cases := map[string]struct{ name, args, wantType, want string }{
		"assign":          {"assign_server", `{"principal":"agent-b","server":"web"}`, TypeProfileAssign, `{"identities":["agent-b"],"servers":["web"]}`},
		"unassign":        {"unassign_server", `{"principal":"agent-b","server":"web"}`, TypeProfileAssign, `{"identities":["agent-b"],"servers":["web"]}`},
		"assign ilekun":   {"assign_server", `{"principal":"ilekun.workstation","server":"ilekun"}`, TypeProfileAssign, `{"identities":["ilekun.workstation"],"servers":["ilekun"]}`},
		"assign profile":  {"assign_server", `{"principal":"agent-b@hooks","server":"web"}`, TypeProfileAssign, `{"identities":["agent-b@hooks"],"servers":["web"]}`},
		"bad json":        {"assign_server", `not json`, TypeProfileAssign, `{"identities":[""],"servers":[""]}`},
		"null args":       {"unassign_server", ``, TypeProfileAssign, `{"identities":[""],"servers":[""]}`},
		"create token":    {"create_principal", `{"kind":"token","principal":"ilekun.laptop"}`, TypeProfileCreate, `{"identities":["ilekun.laptop"]}`},
		"no kind":         {"create_principal", `{"principal":"ilekun.vega"}`, TypeProfileCreate, `{"identities":["ilekun.vega"]}`},
		"bad kind":        {"create_principal", `{"kind":"robot","principal":"ilekun.vega"}`, TypeProfileCreate, `{"identities":["ilekun.vega"]}`},
		"create profile":  {"create_profile", `{"profile":"vega@notes"}`, TypeProfileCreate, `{"identities":["vega@notes"]}`},
		"rotate":          {"rotate_token", `{"principal":"ilekun.workstation"}`, TypeProfileManage, `{"identities":["ilekun.workstation"]}`},
		"delete profile":  {"delete_profile", `{"profile":"agent-b@hooks"}`, TypeProfileManage, `{"identities":["agent-b@hooks"]}`},
		"delete agent":    {"delete_principal", `{"principal":"agent-b"}`, TypeProfileManage, `{"identities":["agent-b"]}`},
		"delete token":    {"delete_principal", `{"principal":"ilekun.workstation"}`, TypeProfileManage, `{"identities":["ilekun.workstation"]}`},
		"malformed id":    {"create_principal", `{"principal":"Not An ID"}`, TypeProfileCreate, `{"identities":["Not An ID"]}`},
		"create bad json": {"create_principal", `[`, TypeProfileCreate, `{"identities":[""]}`},
		"rotate number":   {"rotate_token", `{"principal":1}`, TypeProfileManage, `{"identities":[""]}`},
		"delete null":     {"delete_profile", `null`, TypeProfileManage, `{"identities":[""]}`},
	}
	for label, c := range cases {
		typ, payload := capabilityOf(t, s, c.name, c.args)
		if typ != c.wantType || payload != c.want {
			t.Fatalf("%s: %s %s", label, typ, payload)
		}
	}
	if s.Capability("unknown", nil) != nil {
		t.Fatal("unknown tool got a capability")
	}
	// No grant could allow these, so none is asked for; Call refuses them
	// (TestNebartvaIsLocked, TestIdentityRefusals).
	for _, c := range []struct{ name, args string }{
		{"assign_server", `{"principal":"agent-b","server":"nebartva"}`},
		{"unassign_server", `{"principal":"agent-b","server":"nebartva"}`},
		{"create_principal", `{"kind":"agent","principal":"agent-b@hooks"}`},
		{"create_principal", `{"kind":"agent","principal":"vega","note":"x"}`},
		{"create_principal", `{"kind":"token","principal":"vega"}`},
		{"create_principal", `{"kind":"agent","principal":"ilekun.laptop"}`},
		{"delete_principal", `{"principal":"agent-b@hooks"}`},
		{"rotate_token", `{"principal":"agent-b"}`},
		{"rotate_token", `{"principal":"agent-b@hooks"}`},
		{"create_profile", `{"profile":"agent-b"}`},
		{"delete_profile", `{"profile":"ilekun.workstation"}`},
	} {
		if got := s.Capability(c.name, json.RawMessage(c.args)); got != nil {
			t.Fatalf("%s %s: %+v", c.name, c.args, got)
		}
	}
}

func TestNebartvaIsLocked(t *testing.T) {
	s, st := setup(t)
	if _, err := st.AddProfile(ctx, "agent-b", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"assign_server", "unassign_server"} {
		for _, args := range []string{
			`{"principal":"agent-b","server":"nebartva"}`,
			`{"principal":"ilekun.workstation","server":"nebartva"}`,
			`{"principal":"agent-b@hooks","server":"nebartva"}`,
		} {
			r, raw := call(t, s, codex, name, args)
			if !r.IsError || !strings.Contains(raw, "always on") || !strings.Contains(raw, "can't be assigned or unassigned") {
				t.Fatalf("%s %s: %s", name, args, raw)
			}
		}
	}
	if ok, _ := st.IsAssigned(ctx, "agent-b", "web"); ok {
		t.Fatal("a refused call assigned web")
	}
	_, raw := call(t, s, codex, "list_servers", `{}`)
	if !strings.Contains(raw, "Always on for every agent, token principal and profile") {
		t.Fatalf("list_servers note: %s", raw)
	}
}

func TestReadTools(t *testing.T) {
	s, st := setup(t)
	st.Assign(ctx, "agent-b", "web")

	r, raw := call(t, s, codex, "list_servers", `{}`)
	if r.IsError || !strings.Contains(raw, `"alias":"web"`) || !strings.Contains(raw, `"set":true`) || !strings.Contains(raw, `"tool_count":3`) || !strings.Contains(raw, `"state":"healthy"`) || !strings.Contains(raw, `"nebartva"`) {
		t.Fatalf("list_servers: %s", raw)
	}
	if strings.Contains(raw, "stderr") {
		t.Fatalf("stderr tail exposed: %s", raw)
	}

	r, raw = call(t, s, codex, "list_principals", `{}`)
	if r.IsError || !strings.Contains(raw, `"id":"ilekun.workstation"`) || !strings.Contains(raw, `"has_token":true`) || !strings.Contains(raw, `"id":"agent-b"`) || strings.Contains(raw, "ilk_") {
		t.Fatalf("list_principals: %s", raw)
	}

	r, raw = call(t, s, codex, "list_assignments", `{"principal":"agent-b"}`)
	if r.IsError || !strings.Contains(raw, `"server":"web"`) || strings.Contains(raw, `"server":"ilekun"`) {
		t.Fatalf("list_assignments filtered: %s", raw)
	}
	_, raw = call(t, s, codex, "list_assignments", ``)
	if !strings.Contains(raw, `"server":"ilekun"`) {
		t.Fatalf("list_assignments all: %s", raw)
	}
	if r, _ := call(t, s, codex, "list_servers", `{"bogus":1}`); !r.IsError {
		t.Fatal("unknown argument accepted")
	}
	if _, err := s.Call(ctx, codex, "drop_tables", nil); !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("unknown tool: %v", err)
	}
}

func TestAssignTools(t *testing.T) {
	s, st := setup(t)
	r, _ := call(t, s, codex, "assign_server", `{"principal":"agent-b","server":"web"}`)
	if r.IsError {
		t.Fatal("assign failed")
	}
	if ok, _ := st.IsAssigned(ctx, "agent-b", "web"); !ok {
		t.Fatal("not assigned")
	}
	for _, args := range []string{`{"principal":"agent-b","server":"ghost"}`, `{"principal":"agent-b","server":"nebartva"}`, `{"principal":"Bad","server":"web"}`, `{"server":"web"}`} {
		if r, _ := call(t, s, codex, "assign_server", args); !r.IsError {
			t.Fatalf("accepted %s", args)
		}
	}
	r, raw := call(t, s, codex, "unassign_server", `{"principal":"agent-b","server":"web"}`)
	if r.IsError || !strings.Contains(raw, `"changed":true`) {
		t.Fatalf("unassign: %s", raw)
	}
	if ok, _ := st.IsAssigned(ctx, "agent-b", "web"); ok {
		t.Fatal("still assigned")
	}
}

func TestUpdateCredentialsNeverLeak(t *testing.T) {
	s, st := setup(t)
	newValue := "brand-new-secret-value-42"
	var outputs []string
	r, raw := call(t, s, codex, "update_server", `{"server":"web","credentials":{"token":"`+newValue+`"}}`)
	if r.IsError {
		t.Fatalf("set: %s", raw)
	}
	outputs = append(outputs, raw)
	if creds, _ := st.Credentials(ctx, "web"); creds["token"] != newValue {
		t.Fatal("credential not stored")
	}
	for _, args := range []string{
		`{"server":"web","credentials":{"undeclared":"` + newValue + `"}}`,
		`{"server":"web","credentials":{"token":"` + newValue + `"},"extra":"` + newValue + `"}`,
		`{"server":"web","credentials":{"token":["` + newValue + `"]}}`,
		`{"server":"web","credentials":["` + newValue + `"]}`,
		`{"server":"ghost","credentials":{"token":"` + newValue + `"}}`,
		`{"server":"web","credentials":{"token":"` + newValue + `\n"}}`,
		`{"server":"web","credentials":{"token":"` + newValue + `"}`,
	} {
		r, raw := call(t, s, codex, "update_server", args)
		if !r.IsError {
			t.Fatalf("accepted %s", args)
		}
		outputs = append(outputs, raw)
	}
	for _, tool := range []string{"list_servers", "list_principals", "list_assignments"} {
		_, raw := call(t, s, codex, tool, `{}`)
		outputs = append(outputs, raw)
	}
	outputs = append(outputs, mustCall(t, s, "get_server", `{"server":"web"}`))
	toolsList, _ := s.Tools(ctx, codex.Principal)
	for _, tdef := range toolsList {
		outputs = append(outputs, string(tdef))
	}
	for _, out := range outputs {
		if strings.Contains(out, newValue) || strings.Contains(out, secretValue) {
			t.Fatalf("credential value leaked: %s", out)
		}
	}
	// The capability names the server only, never a value.
	if _, payload := capabilityOf(t, s, "update_server", `{"server":"web","credentials":{"token":"`+newValue+`"}}`); strings.Contains(payload, newValue) {
		t.Fatalf("capability carries the value: %s", payload)
	}

	r, _ = call(t, s, codex, "update_server", `{"server":"web","credentials":{"token":null}}`)
	if r.IsError {
		t.Fatal("clear failed")
	}
	if creds, _ := st.Credentials(ctx, "web"); len(creds) != 0 {
		t.Fatal("credential not cleared")
	}
}

// TestProfileIDs checks that the management tools take "<id>@<profile>",
// that a profile sees the built-in only through its own assignment, and
// that the capability stays the server's alone.
func TestProfileIDs(t *testing.T) {
	s, st := setup(t)
	if _, err := st.AddProfile(ctx, "agent-b", "hooks", "webhooks"); err != nil {
		t.Fatal(err)
	}
	profile := core.Inbound{Principal: core.Principal{Kind: core.PrincipalAgent, ID: "agent-b", RuntimeID: "agent-runtime", Profile: "hooks"}}
	if s.Visible(ctx, profile.Principal) {
		t.Fatal("an unassigned profile sees the built-in")
	}
	codexProfile := codex
	codexProfile.Principal.Profile = "ci"
	if s.Visible(ctx, codexProfile.Principal) {
		t.Fatal("a token principal's profile inherited its main assignment")
	}

	r, raw := call(t, s, codex, "assign_server", `{"principal":"agent-b@hooks","server":"web"}`)
	if r.IsError || !strings.Contains(raw, `"changed":true`) {
		t.Fatalf("assign to a profile: %s", raw)
	}
	if r, raw := call(t, s, codex, "assign_server", `{"principal":"agent-b@nope","server":"web"}`); !r.IsError || !strings.Contains(raw, "not found") {
		t.Fatalf("assign to an undefined profile: %s", raw)
	}
	if r, raw := call(t, s, codex, "assign_server", `{"principal":"agent-b@Bad","server":"web"}`); !r.IsError || !strings.Contains(raw, "profile name") {
		t.Fatalf("assign to a malformed profile: %s", raw)
	}
	_, raw = call(t, s, codex, "list_assignments", `{"principal":"agent-b@hooks"}`)
	if !strings.Contains(raw, `"principal":"agent-b@hooks","server":"web"`) {
		t.Fatalf("list_assignments for the profile: %s", raw)
	}
	if _, raw := call(t, s, codex, "list_assignments", `{"principal":"agent-b"}`); strings.Contains(raw, `"server":"web"`) {
		t.Fatalf("the main catalog lists the profile's assignment: %s", raw)
	}
	_, raw = call(t, s, codex, "list_principals", `{}`)
	if !strings.Contains(raw, `"id":"agent-b@hooks","principal":"agent-b","name":"hooks","note":"webhooks"`) {
		t.Fatalf("list_principals without the profile: %s", raw)
	}
	if r, raw := call(t, s, codex, "unassign_server", `{"principal":"agent-b@hooks","server":"web"}`); r.IsError || !strings.Contains(raw, `"changed":true`) {
		t.Fatalf("unassign from a profile: %s", raw)
	}

	// The grant names the profile, not its principal.
	if _, payload := capabilityOf(t, s, "assign_server", `{"principal":"agent-b@hooks","server":"web"}`); payload != `{"identities":["agent-b@hooks"],"servers":["web"]}` {
		t.Fatalf("capability for a profile assignment: %s", payload)
	}

	// Assigned to the built-in, the profile sees and uses it.
	if _, err := st.Assign(ctx, "agent-b@hooks", Alias); err != nil {
		t.Fatal(err)
	}
	if !s.Visible(ctx, profile.Principal) {
		t.Fatal("an assigned profile doesn't see the built-in")
	}
	if r, raw := call(t, s, profile, "list_servers", `{}`); r.IsError {
		t.Fatalf("list_servers from the profile: %s", raw)
	}
	if r, _ := call(t, s, core.Inbound{Principal: core.Principal{Kind: core.PrincipalAgent, ID: "agent-b"}}, "list_servers", `{}`); !r.IsError {
		t.Fatal("agent-b's main catalog used the built-in only its profile has")
	}
}
