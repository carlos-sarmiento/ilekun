package store

import "testing"

func TestTemporaryAccessPolicyPersists(t *testing.T) {
	f := newFixture(t)
	for _, server := range []string{"default", "off"} {
		srv := httpServer(server)
		if server == "off" {
			allow := false
			srv.AllowTemporaryAccess = &allow
		}
		created, err := f.s.CreateServer(ctx, srv)
		if err != nil || created.TemporaryAccessAllowed() != (server == "default") {
			t.Fatalf("create %s: %+v %v", server, created, err)
		}
	}
	f.s.Close()
	f.s = f.open(t)
	for _, alias := range []string{"default", "off"} {
		srv, found, err := f.s.Server(ctx, alias)
		if err != nil || !found || srv.TemporaryAccessAllowed() != (alias == "default") {
			t.Fatalf("reopened %s: %+v %v", alias, srv, err)
		}
	}
	before, _, _ := f.s.Server(ctx, "off")
	definition := before
	definition.DisplayName = "Updated name"
	definition.AllowTemporaryAccess = nil
	updated, _, err := f.s.ChangeServer(ctx, "off", ServerChange{Definition: &definition})
	if err != nil || updated.TemporaryAccessAllowed() {
		t.Fatalf("definition edit reset opt-out: %+v %v", updated, err)
	}
	allow := true
	updated, _, err = f.s.ChangeServer(ctx, "off", ServerChange{AllowTemporaryAccess: &allow})
	if err != nil || !updated.TemporaryAccessAllowed() || updated.Revision <= before.Revision {
		t.Fatalf("toggle: %+v %v", updated, err)
	}
	description := "Updated public description"
	updated, _, err = f.s.ChangeServer(ctx, "default", ServerChange{Description: &description})
	if err != nil || !updated.TemporaryAccessAllowed() {
		t.Fatalf("unrelated edit changed policy: %+v %v", updated, err)
	}
}

func TestTemporaryAccessMigrationDefaultsExistingServersOn(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CreateServer(ctx, httpServer("legacy")); err != nil {
		t.Fatal(err)
	}
	// Restore the preceding schema to exercise the real upgrade with data.
	if _, err := f.s.db.Exec(`ALTER TABLE servers DROP COLUMN allow_temporary_access`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`ALTER TABLE servers DROP COLUMN tool_grants`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`DELETE FROM schema_migrations WHERE version >= 7`); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	f.s = f.open(t)
	srv, found, err := f.s.Server(ctx, "legacy")
	if err != nil || !found || !srv.TemporaryAccessAllowed() {
		t.Fatalf("migration changed existing access: %+v %v", srv, err)
	}
}

func TestCompanionPolicyColumnIsDropped(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CreateServer(ctx, httpServer("legacy")); err != nil {
		t.Fatal(err)
	}
	// Restore schema 8, with an enabled operator policy, and upgrade it.
	if _, err := f.s.db.Exec(`ALTER TABLE servers ADD COLUMN http_requests TEXT NOT NULL DEFAULT '{"enabled":true,"origin":"https://x.example","routes":["POST /a"]}'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`ALTER TABLE servers DROP COLUMN tool_grants`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`DELETE FROM schema_migrations WHERE version >= 9`); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	f.s = f.open(t)
	if _, found, err := f.s.Server(ctx, "legacy"); err != nil || !found {
		t.Fatalf("server lost in migration: %v", err)
	}
	var n int
	if err := f.s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('servers') WHERE name = 'http_requests'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("http_requests column kept: %d %v", n, err)
	}
}
