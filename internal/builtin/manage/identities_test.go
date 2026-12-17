package manage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

func TestCreatePrincipalReturnsTokenOnce(t *testing.T) {
	s, st := setup(t)
	seen := watch(t, st)
	r, raw := call(t, s, codex, "create_principal", `{"kind":"token","principal":"ilekun.laptop"}`)
	if r.IsError {
		t.Fatalf("create token principal: %s", raw)
	}
	var created struct {
		Principal string `json:"principal"`
		Kind      string `json:"kind"`
		Token     string `json:"token"`
		TokenID   string `json:"token_id"`
	}
	if err := json.Unmarshal(r.StructuredContent, &created); err != nil {
		t.Fatal(err)
	}
	if created.Principal != "ilekun.laptop" || created.Kind != "token" || !strings.HasPrefix(created.Token, store.TokenPrefix) || created.TokenID == "" {
		t.Fatalf("created %+v", created)
	}
	if p, ok, err := st.ResolveToken(ctx, created.Token); err != nil || !ok || p.ID != "ilekun.laptop" {
		t.Fatalf("the returned token doesn't resolve: %+v %v %v", p, ok, err)
	}
	if len(seen.take()) != 0 {
		t.Fatal("creating a principal changed a catalog")
	}
	// No later answer shows the token again.
	for _, tool := range []string{"list_principals", "list_assignments", "list_servers"} {
		if raw := mustCall(t, s, tool, `{}`); strings.Contains(raw, created.Token) {
			t.Fatalf("%s shows the token: %s", tool, raw)
		}
	}
	if r, raw := call(t, s, codex, "create_principal", `{"kind":"token","principal":"ilekun.laptop"}`); !r.IsError || !strings.Contains(raw, "already exists") || strings.Contains(raw, created.Token) {
		t.Fatalf("created twice: %s", raw)
	}

	for _, c := range []struct{ args, want string }{
		{`{"kind":"token","principal":"ilekun.laptop"}`, "already exists"},
		{`{"kind":"token","principal":"ilekun.desk","note":"x"}`, "unknown field"},
		{`{"kind":"token","principal":"ilekun.gateway"}`, "discovery identity"},
		{`{"kind":"token","principal":"ilekun.Bad"}`, "principal name must match"},
		{`{"kind":"token","principal":"Bad Agent"}`, "not an identity"},
		{`{"kind":"token","principal":""}`, "identity is required"},
		{`{"kind":"token","principal":"agent-b@hooks"}`, "is a profile"},
		{`{"kind":"token","principal":"ilekun.desk","Principal":"ilekun.other"}`, "unknown field"},
		// The kind must be given, and only token is a kind to create:
		// agents are registered in Nebartva.
		{`{"principal":"ilekun.desk"}`, "kind must be token"},
		{`{"kind":"agent","principal":"nova"}`, "Ilekun keeps no list of agents"},
		{`{"kind":"agent","principal":"agent-b"}`, "Ilekun keeps no list of agents"},
		{`{"kind":"profile","principal":"ilekun.desk"}`, "kind must be token"},
		{`{"kind":"token","principal":"nova"}`, "is not a token principal ID"},
	} {
		if r, raw := call(t, s, codex, "create_principal", c.args); !r.IsError || !strings.Contains(raw, c.want) {
			t.Errorf("create_principal %s: want %q, got %s", c.args, c.want, raw)
		}
	}
	if _, ok, _ := st.GetTokenPrincipal(ctx, "desk"); ok {
		t.Fatal("a refused call created ilekun.desk")
	}
}

func TestCreateAndDeleteProfile(t *testing.T) {
	s, st := setup(t)
	seen := watch(t, st)
	r, raw := call(t, s, codex, "create_profile", `{"profile":"agent-b@hooks","note":"webhooks"}`)
	if r.IsError || !strings.Contains(raw, `"path":"/mcp/p/hooks"`) {
		t.Fatalf("create profile: %s", raw)
	}
	if ok, _ := st.HasProfile(ctx, "agent-b", "hooks"); !ok {
		t.Fatal("profile not created")
	}
	// A disabled agent is still registered, so it may have profiles; an
	// agent Nebartva does not register may not.
	mustCall(t, s, "create_profile", `{"profile":"off@ci"}`)
	mustCall(t, s, "create_profile", `{"profile":"ilekun.workstation@ci"}`)
	for _, c := range []struct{ args, want string }{
		{`{"profile":"nova@ci"}`, "not registered in Nebartva"},
		{`{"profile":"agent-b@hooks"}`, "already exists"},
		{`{"profile":"ilekun.desk@ci"}`, "does not exist"},
		{`{"profile":"agent-b@Bad"}`, "profile name"},
		{`{"profile":"agent-b"}`, "not a profile"},
		{`{"profile":"agent-b@x","note":"` + strings.Repeat("n", 201) + `"}`, "at most 200"},
	} {
		if r, raw := call(t, s, codex, "create_profile", c.args); !r.IsError || !strings.Contains(raw, c.want) {
			t.Errorf("create_profile %s: want %q, got %s", c.args, c.want, raw)
		}
	}
	if profiles, _ := st.ListProfiles(ctx, ""); len(profiles) != 3 {
		t.Fatalf("profiles %+v", profiles)
	}

	if _, err := st.Assign(ctx, "agent-b@hooks", "web"); err != nil {
		t.Fatal(err)
	}
	seen.take()
	mustCall(t, s, "delete_profile", `{"profile":"agent-b@hooks"}`)
	if ok, _ := st.HasProfile(ctx, "agent-b", "hooks"); ok {
		t.Fatal("profile not deleted")
	}
	if list, _ := st.ListAssignments(ctx, "agent-b@hooks"); len(list) != 0 {
		t.Fatalf("the profile's assignments survived: %+v", list)
	}
	list := seen.take()
	if !hasChange(list, core.ChangeAssignment, "", "agent-b@hooks") || !hasChange(list, core.ChangePrincipal, "", "agent-b@hooks") {
		t.Fatalf("delete_profile changes %+v", list)
	}
	if r, raw := call(t, s, codex, "delete_profile", `{"profile":"agent-b@hooks"}`); !r.IsError || !strings.Contains(raw, "does not exist") {
		t.Fatalf("deleted twice: %s", raw)
	}
	if r, raw := call(t, s, codex, "delete_profile", `{"profile":"ilekun.workstation"}`); !r.IsError || !strings.Contains(raw, "not a profile") {
		t.Fatalf("delete_profile of a principal: %s", raw)
	}
}

func TestRotateToken(t *testing.T) {
	s, st := setup(t)
	before, _, _ := st.GetTokenPrincipal(ctx, "workstation")
	seen := watch(t, st)
	r, raw := call(t, s, codex, "rotate_token", `{"principal":"ilekun.workstation"}`)
	if r.IsError {
		t.Fatalf("rotate: %s", raw)
	}
	var rotated struct {
		Token   string `json:"token"`
		TokenID string `json:"token_id"`
	}
	json.Unmarshal(r.StructuredContent, &rotated)
	if p, ok, _ := st.ResolveToken(ctx, rotated.Token); !ok || p.TokenID != rotated.TokenID || rotated.TokenID == before.ActiveToken.ID {
		t.Fatalf("the new token: %+v", rotated)
	}
	// The old token's revocation ends its sessions.
	revoked := false
	for _, c := range seen.take() {
		revoked = revoked || (c.Kind == core.ChangePrincipal && c.PrincipalID == "ilekun.workstation" && c.TokenID == before.ActiveToken.ID)
	}
	if !revoked {
		t.Fatal("no revocation event for the old token")
	}
	if raw := mustCall(t, s, "list_principals", `{}`); strings.Contains(raw, rotated.Token) {
		t.Fatalf("list_principals shows the token: %s", raw)
	}
	for _, c := range []struct{ args, want string }{
		{`{"principal":"ilekun.desk"}`, "does not exist"},
		{`{"principal":"agent-b"}`, "only token principals"},
		{`{"principal":"ilekun.workstation@ci"}`, "is a profile"},
		{`{"principal":"ilekun.gateway"}`, "discovery identity"},
	} {
		if r, raw := call(t, s, codex, "rotate_token", c.args); !r.IsError || !strings.Contains(raw, c.want) {
			t.Errorf("rotate_token %s: want %q, got %s", c.args, c.want, raw)
		}
	}
}

func TestDeletePrincipal(t *testing.T) {
	s, st := setup(t)
	if _, _, err := st.CreateTokenPrincipal(ctx, "laptop"); err != nil {
		t.Fatal(err)
	}
	st.AddProfile(ctx, "ilekun.laptop", "ci", "")
	st.Assign(ctx, "ilekun.laptop@ci", "web")
	st.Assign(ctx, "agent-b", "web")
	seen := watch(t, st)

	if raw := mustCall(t, s, "delete_principal", `{"principal":"ilekun.laptop"}`); !strings.Contains(raw, `"kind":"token"`) {
		t.Fatalf("delete token principal: %s", raw)
	}
	if _, ok, _ := st.GetTokenPrincipal(ctx, "laptop"); ok {
		t.Fatal("token principal kept")
	}
	if ok, _ := st.HasProfile(ctx, "ilekun.laptop", "ci"); ok {
		t.Fatal("its profile kept")
	}
	if list := seen.take(); !hasChange(list, core.ChangeAssignment, "", "ilekun.laptop@ci") || !hasChange(list, core.ChangePrincipal, "", "ilekun.laptop") {
		t.Fatalf("delete changes %+v", list)
	}

	mustCall(t, s, "delete_principal", `{"principal":"agent-b"}`)
	if ok, _ := st.IsAssigned(ctx, "agent-b", "web"); ok {
		t.Fatal("the agent's assignment kept")
	}
	for _, c := range []struct{ args, want string }{
		{`{"principal":"agent-b"}`, "nothing to delete"},
		{`{"principal":"ilekun.laptop"}`, "does not exist"},
		{`{"principal":"agent-b@hooks"}`, "is a profile"},
		{`{"principal":"ilekun.gateway"}`, "discovery identity"},
	} {
		if r, raw := call(t, s, codex, "delete_principal", c.args); !r.IsError || !strings.Contains(raw, c.want) {
			t.Errorf("delete_principal %s: want %q, got %s", c.args, c.want, raw)
		}
	}
	// The caller may delete itself; its token stops working.
	mustCall(t, s, "delete_principal", `{"principal":"ilekun.workstation"}`)
	if _, ok, _ := st.GetTokenPrincipal(ctx, "workstation"); ok {
		t.Fatal("workstation kept")
	}
}

// TestIdentityToolsNeedGrants checks that every identity tool asks for the
// grant its change type names, with the identity as the only target.
func TestIdentityToolsNeedGrants(t *testing.T) {
	s, _ := setup(t)
	for _, c := range []struct{ name, args, wantType string }{
		{"create_principal", `{"kind":"token","principal":"ilekun.desk"}`, TypeProfileCreate},
		{"create_profile", `{"profile":"nova@ci"}`, TypeProfileCreate},
		{"rotate_token", `{"principal":"ilekun.workstation"}`, TypeProfileManage},
		{"delete_profile", `{"profile":"agent-b@hooks"}`, TypeProfileManage},
		{"delete_principal", `{"principal":"agent-b"}`, TypeProfileManage},
	} {
		typ, payload := capabilityOf(t, s, c.name, c.args)
		var p struct {
			Identities []string `json:"identities"`
		}
		json.Unmarshal([]byte(payload), &p)
		if typ != c.wantType || len(p.Identities) != 1 || !strings.Contains(c.args, `"`+p.Identities[0]+`"`) {
			t.Errorf("%s %s: %s %s", c.name, c.args, typ, payload)
		}
	}
}
