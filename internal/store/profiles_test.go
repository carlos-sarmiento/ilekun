package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

func TestProfiles(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CreateServer(ctx, httpServer("web")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreateServer(ctx, httpServer("mail")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.CreateTokenPrincipal(ctx, "workstation"); err != nil {
		t.Fatal(err)
	}
	f.rec.take()

	// Validation: name shape, principal shape, note length, and the
	// principal must be a well-formed agent or an existing token principal.
	for _, c := range []struct{ principal, name, note string }{
		{"auden", "", ""},
		{"auden", "Notes", ""},
		{"auden", "-x", ""},
		{"auden", "a_b", ""},
		{"auden", strings.Repeat("a", 33), ""},
		{"auden", "ok", strings.Repeat("n", 201)},
		{"Auden", "ok", ""},
		{"auden@x", "ok", ""},
		{"ilekun.gateway", "ok", ""},
	} {
		var ve *ValidationError
		if _, err := f.s.AddProfile(ctx, c.principal, c.name, c.note); !errors.As(err, &ve) {
			t.Errorf("AddProfile(%q, %q): %v, want a validation error", c.principal, c.name, err)
		}
	}
	if _, err := f.s.AddProfile(ctx, "ilekun.nobody", "ok", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("profile of a missing token principal: %v", err)
	}

	added, err := f.s.AddProfile(ctx, "auden", "nightly-jobs", " Nightly jobs ")
	if err != nil || !added {
		t.Fatalf("AddProfile: %v %v", added, err)
	}
	if added, err := f.s.AddProfile(ctx, "auden", "nightly-jobs", "updated"); err != nil || added {
		t.Fatalf("AddProfile again: %v %v, want an update", added, err)
	}
	if _, err := f.s.AddProfile(ctx, "auden", "pr-checks", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AddProfile(ctx, "ilekun.workstation", "ci", "CI runs"); err != nil {
		t.Fatalf("token principal profile: %v", err)
	}
	all, err := f.s.ListProfiles(ctx, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("ListProfiles: %+v %v", all, err)
	}
	if all[0].PrincipalID != "auden" || all[0].Name != "nightly-jobs" || all[0].Note != "updated" || all[0].Key() != "auden@nightly-jobs" || !all[0].CreatedAt.Equal(f.clock.Now()) {
		t.Fatalf("first profile: %+v", all[0])
	}
	if mine, _ := f.s.ListProfiles(ctx, "auden"); len(mine) != 2 {
		t.Fatalf("auden's profiles: %+v", mine)
	}
	if ok, err := f.s.HasProfile(ctx, "auden", "pr-checks"); err != nil || !ok {
		t.Fatalf("HasProfile: %v %v", ok, err)
	}
	if ok, _ := f.s.HasProfile(ctx, "agent-a", "pr-checks"); ok {
		t.Fatal("HasProfile matched another principal's profile")
	}

	// Assignments key on the profile and don't inherit the principal's.
	key := "auden@nightly-jobs"
	if _, err := f.s.Assign(ctx, "auden", "mail"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, key, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, key, BuiltinManage); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "auden@nope", "web"); !errors.Is(err, ErrNotFound) {
		t.Errorf("assigning to an undefined profile: %v", err)
	}
	var ve *ValidationError
	for _, bad := range []string{"auden@", "auden@Bad", "auden@a@b", "@x", "ilekun.gateway@x"} {
		if _, err := f.s.Assign(ctx, bad, "web"); !errors.As(err, &ve) {
			t.Errorf("Assign(%q): %v, want a validation error", bad, err)
		}
	}
	changes := f.rec.take()
	if len(changes) != 3 || changes[1].PrincipalID != key || changes[1].Kind != core.ChangeAssignment {
		t.Fatalf("assignment changes: %+v", changes)
	}
	main, _ := f.s.ServersFor(ctx, core.Principal{ID: "auden"})
	prof, _ := f.s.ServersFor(ctx, core.Principal{ID: "auden", Profile: "nightly-jobs"})
	if len(main) != 1 || main[0].Alias != "mail" || len(prof) != 1 || prof[0].Alias != "web" {
		t.Fatalf("main %+v profile %+v", main, prof)
	}
	if ok, _ := f.s.IsAssigned(ctx, key, BuiltinManage); !ok {
		t.Fatal("management built-in not assigned to the profile")
	}
	if ok, _ := f.s.IsAssigned(ctx, "auden", BuiltinManage); ok {
		t.Fatal("profile assignment leaked into the main catalog")
	}
	if list, _ := f.s.ListAssignments(ctx, key); len(list) != 2 {
		t.Fatalf("ListAssignments(profile): %+v", list)
	}
	if list, _ := f.s.ListAssignments(ctx, "auden"); len(list) != 1 {
		t.Fatalf("ListAssignments(main): %+v", list)
	}
	if _, err := f.s.Unassign(ctx, key, BuiltinManage); err != nil {
		t.Fatal(err)
	}
	f.rec.take()

	// Removing a profile removes its assignments and sessions, and ends its
	// streams; the principal's own are untouched.
	now := f.clock.Now()
	for _, s := range []core.Session{
		{ID: "s-main", PrincipalID: "auden", Version: "2025-11-25", CreatedAt: now, LastUsedAt: now},
		{ID: "s-prof", PrincipalID: "auden", Profile: "nightly-jobs", Version: "2025-11-25", CreatedAt: now, LastUsedAt: now},
	} {
		if err := f.s.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if s, ok, _ := f.s.GetSession(ctx, "s-prof"); !ok || s.Profile != "nightly-jobs" {
		t.Fatalf("profile session: %+v %v", s, ok)
	}
	removed, err := f.s.RemoveProfile(ctx, "auden", "nightly-jobs")
	if err != nil || !removed {
		t.Fatalf("RemoveProfile: %v %v", removed, err)
	}
	changes = f.rec.take()
	if len(changes) != 2 || changes[0] != (core.Change{Kind: core.ChangeAssignment, PrincipalID: key}) || changes[1] != (core.Change{Kind: core.ChangePrincipal, PrincipalID: key}) {
		t.Fatalf("removal changes: %+v", changes)
	}
	if list, _ := f.s.ListAssignments(ctx, key); len(list) != 0 {
		t.Fatalf("assignments survived the profile: %+v", list)
	}
	if list, _ := f.s.ListAssignments(ctx, "auden"); len(list) != 1 {
		t.Fatalf("main assignments after removal: %+v", list)
	}
	if _, ok, _ := f.s.GetSession(ctx, "s-prof"); ok {
		t.Fatal("profile session survived the profile")
	}
	if _, ok, _ := f.s.GetSession(ctx, "s-main"); !ok {
		t.Fatal("main session removed with the profile")
	}
	if removed, _ := f.s.RemoveProfile(ctx, "auden", "nightly-jobs"); removed {
		t.Fatal("removed twice")
	}
	if len(f.rec.take()) != 0 {
		t.Fatal("a no-op removal emitted changes")
	}
	// A profile defined again starts empty.
	if _, err := f.s.AddProfile(ctx, "auden", "nightly-jobs", ""); err != nil {
		t.Fatal(err)
	}
	if prof, _ := f.s.ServersFor(ctx, core.Principal{ID: "auden", Profile: "nightly-jobs"}); len(prof) != 0 {
		t.Fatalf("re-created profile inherited %+v", prof)
	}
}

func TestActivityRecordsProfile(t *testing.T) {
	f := newFixture(t)
	f.s.Record(core.Activity{At: f.clock.Now(), PrincipalID: "auden", Profile: "pr-checks", Alias: "web", Method: "tools/call", Name: "x", Outcome: "ok"})
	f.s.Record(core.Activity{At: f.clock.Now().Add(time.Second), PrincipalID: "auden", Alias: "web", Method: "tools/call", Name: "x", Outcome: "ok"})
	waitFor(t, func() bool {
		all, _ := f.s.RecentActivity(ctx, ActivityFilter{PrincipalID: "auden"})
		return len(all) == 2
	})
	all, _ := f.s.RecentActivity(ctx, ActivityFilter{PrincipalID: "auden"})
	if all[0].Profile != "" || all[1].Profile != "pr-checks" {
		t.Fatalf("activity profiles: %+v", all)
	}
}

// TestProfileMigration upgrades a version-2 database with sessions and
// activity: existing rows get the main catalog's empty profile.
func TestProfileMigration(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:2]
	f := newFixture(t)
	if _, err := f.s.db.Exec(`INSERT INTO sessions (id, principal_id, token_id, version, client_info, capabilities, log_level, created_at, last_used_at)
VALUES ('old', 'agent-b', '', '2025-11-25', '', '{}', '', ?, ?)`, ms(f.clock.Now()), ms(f.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`INSERT INTO activity (at, principal_id, alias, method, name, outcome, latency_us) VALUES (?, 'agent-b', 'web', 'tools/call', 'x', 'ok', 1)`, ms(f.clock.Now())); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	migrations = saved
	s := f.open(t)
	if v, _ := s.SchemaVersion(ctx); v != len(migrations) {
		t.Fatalf("version %d", v)
	}
	if sess, ok, err := s.GetSession(ctx, "old"); err != nil || !ok || sess.Profile != "" || sess.PrincipalID != "agent-b" {
		t.Fatalf("migrated session: %+v %v %v", sess, ok, err)
	}
	if all, err := s.RecentActivity(ctx, ActivityFilter{}); err != nil || len(all) != 1 || all[0].Profile != "" {
		t.Fatalf("migrated activity: %+v %v", all, err)
	}
	if _, err := s.AddProfile(ctx, "agent-b", "hooks", ""); err != nil {
		t.Fatal(err)
	}
}
