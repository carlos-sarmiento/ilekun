package store

import (
	"errors"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

func TestParseIdentity(t *testing.T) {
	f := newFixture(t)
	for id, want := range map[string]Identity{
		"agent-b":           {ID: "agent-b", Kind: IdentityAgent, Principal: "agent-b"},
		"ilekun.laptop":     {ID: "ilekun.laptop", Kind: IdentityToken, Principal: "ilekun.laptop", Name: "laptop"},
		"vega@notes":        {ID: "vega@notes", Kind: IdentityProfile, Principal: "vega", Profile: "notes"},
		"ilekun.laptop@ci":  {ID: "ilekun.laptop@ci", Kind: IdentityProfile, Principal: "ilekun.laptop", Name: "laptop", Profile: "ci"},
		"agent_with-dashes": {ID: "agent_with-dashes", Kind: IdentityAgent, Principal: "agent_with-dashes"},
		"vega@nightly-jobs": {ID: "vega@nightly-jobs", Kind: IdentityProfile, Principal: "vega", Profile: "nightly-jobs"},
	} {
		got, err := f.s.ParseIdentity(id)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", id, got, err)
		}
	}
	for _, id := range []string{"", "Agent-B", "agent-b.x", "ilekun.", "ilekun.Bad", "ilekun.gateway", "ilekun.gateway@ci", "agent-b@", "agent-b@Bad", "@hooks", "agent-b@a@b", "a b"} {
		var ve *ValidationError
		if _, err := f.s.ParseIdentity(id); !errors.As(err, &ve) {
			t.Errorf("%q accepted: %v", id, err)
		}
	}
}

func TestLookupIdentity(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	if _, _, err := f.s.CreateTokenPrincipal(ctx, "laptop"); err != nil {
		t.Fatal(err)
	}
	f.s.AddProfile(ctx, "ilekun.laptop", "ci", "")
	f.s.Assign(ctx, "vega@x_y", "web") // refused: no such profile
	f.s.AddProfile(ctx, "vega", "notes", "")
	f.s.Assign(ctx, "lone", "web")
	look := func(id string) Identity {
		t.Helper()
		got, err := f.s.LookupIdentity(ctx, id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return got
	}
	// An agent ID is never reported as existing: only Nebartva knows that,
	// so the store reads nothing for it but its footprint.
	for id, want := range map[string][3]bool{ // exists, owner exists, footprint
		"ilekun.laptop":    {true, false, false},
		"ilekun.desk":      {false, false, false},
		"agent-b":          {false, false, false},
		"vega":             {false, false, true},
		"lone":             {false, false, true},
		"lon":              {false, false, false},
		"ilekun.laptop@ci": {true, true, false},
		"ilekun.desk@ci":   {false, false, false},
		"vega@notes":       {true, true, false},
		"vega@other":       {false, true, false},
	} {
		got := look(id)
		if [3]bool{got.Exists, got.OwnerExists, got.Footprint} != want {
			t.Errorf("%s: %+v, want exists/owner/footprint %v", id, got, want)
		}
	}
	// LIKE wildcards in an agent ID match only themselves.
	if look("v_sta").Footprint {
		t.Error("v_sta matched vega's profile")
	}
}

func TestDeletePrincipal(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	p, _, err := f.s.CreateTokenPrincipal(ctx, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := f.s.RotateToken(ctx, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	f.s.AddProfile(ctx, "ilekun.laptop", "ci", "")
	f.s.Assign(ctx, "ilekun.laptop", "web")
	f.s.Assign(ctx, "ilekun.laptop@ci", "web")
	f.s.AddProfile(ctx, "agent-b", "hooks", "")
	f.s.Assign(ctx, "agent-b", "web")
	f.s.Assign(ctx, "agent-b@hooks", "web")
	f.s.Assign(ctx, "orion", "web")
	for id, key := range map[string]string{"t1": "agent-b", "t2": "agent-b@hooks", "t3": "ilekun.laptop@ci", "t4": "orion"} {
		if err := f.s.PutTask(ctx, core.Task{ID: id, PrincipalID: key, Alias: "web", UpstreamTaskID: "u-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	f.rec.take()

	if _, err := f.s.DeletePrincipal(ctx, "agent-b@hooks"); err == nil {
		t.Fatal("a profile deleted as a principal")
	}
	deleted, err := f.s.DeletePrincipal(ctx, "ilekun.laptop")
	if err != nil || !deleted {
		t.Fatalf("delete token principal: %v %v", deleted, err)
	}
	if got, ok, _ := f.s.ResolveToken(ctx, token); ok {
		t.Fatalf("the deleted principal's token resolves: %+v", got)
	}
	if ident, _ := f.s.LookupIdentity(ctx, "ilekun.laptop@ci"); ident.Exists {
		t.Fatal("the token principal's profile survived")
	}
	if list, _ := f.s.ListAssignments(ctx, "ilekun.laptop@ci"); len(list) != 0 {
		t.Fatalf("profile assignments survived: %+v", list)
	}
	changes := f.rec.take()
	for _, want := range []core.Change{
		{Kind: core.ChangePrincipal, PrincipalID: "ilekun.laptop"},
		{Kind: core.ChangeAssignment, PrincipalID: "ilekun.laptop"},
		{Kind: core.ChangeAssignment, PrincipalID: "ilekun.laptop@ci"},
		{Kind: core.ChangePrincipal, PrincipalID: "ilekun.laptop@ci"},
	} {
		found := false
		for _, c := range changes {
			found = found || c == want
		}
		if !found {
			t.Errorf("no change %+v in %+v", want, changes)
		}
	}
	revokedEvent := false
	for _, c := range changes {
		revokedEvent = revokedEvent || (c.Kind == core.ChangePrincipal && c.TokenID != "" && c.TokenID != p.ActiveToken.ID)
	}
	if !revokedEvent {
		t.Errorf("no revocation event for the active token: %+v", changes)
	}

	if deleted, err := f.s.DeletePrincipal(ctx, "agent-b"); err != nil || !deleted {
		t.Fatalf("delete agent: %v %v", deleted, err)
	}
	if found, _ := f.s.AgentFootprints(ctx); len(found) != 1 || found[0] != "orion" {
		t.Fatalf("agent footprints after deleting agent-b: %+v", found)
	}
	for _, key := range []string{"agent-b", "agent-b@hooks"} {
		if list, _ := f.s.ListAssignments(ctx, key); len(list) != 0 {
			t.Fatalf("%s assignments survived: %+v", key, list)
		}
	}
	if list, _ := f.s.ListAssignments(ctx, "orion"); len(list) != 1 {
		t.Fatal("deleting agent-b removed orion's assignment")
	}
	for id, want := range map[string]bool{"t1": false, "t2": false, "t3": false, "t4": true} {
		if _, ok, _ := f.s.GetTask(ctx, id); ok != want {
			t.Errorf("task %s present %v, want %v", id, ok, want)
		}
	}
	f.rec.take()
	if deleted, err := f.s.DeletePrincipal(ctx, "agent-b"); err != nil || deleted {
		t.Fatalf("second delete: %v %v", deleted, err)
	}
	if c := f.rec.take(); len(c) != 0 {
		t.Fatalf("a no-op delete emitted %+v", c)
	}
	// An agent with only assignments is deleted by them.
	if deleted, err := f.s.DeletePrincipal(ctx, "orion"); err != nil || !deleted {
		t.Fatalf("delete unlisted agent: %v %v", deleted, err)
	}
}

// TestToolAccessMigration upgrades a version-3 database whose servers have
// per-tool access overrides: the overrides go, the servers stay.
func TestToolAccessMigration(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:3]
	f := newFixture(t)
	if _, err := f.s.db.Exec(`INSERT INTO servers (id, alias, display_name, kind, transport, url, command, env, credential_headers, credential_env,
nebartva_service, generation, isolation, tool_access, enabled, revision, created_at, updated_at)
VALUES ('id1', 'gr', 'gr', 'granted', 'http', 'https://gr.example/mcp', '[]', '{}', '{}', '{}', '', 'auto', 'shared', '{"search":"read"}', 1, 1, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	migrations = saved
	s := f.open(t)
	if v, _ := s.SchemaVersion(ctx); v != len(migrations) {
		t.Fatalf("version %d", v)
	}
	srv, ok, err := s.Server(ctx, "gr")
	if err != nil || !ok || srv.Kind != core.KindGranted || srv.URL != "https://gr.example/mcp" {
		t.Fatalf("migrated server: %+v %v %v", srv, ok, err)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('servers') WHERE name = 'tool_access'`).Scan(&n)
	if n != 0 {
		t.Fatal("tool_access column survived")
	}
}
