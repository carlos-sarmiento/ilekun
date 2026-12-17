package store

import (
	"bytes"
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
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type recorder struct {
	mu      sync.Mutex
	changes []core.Change
}

func (r *recorder) add(c core.Change) { r.mu.Lock(); r.changes = append(r.changes, c); r.mu.Unlock() }
func (r *recorder) take() []core.Change {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.changes
	r.changes = nil
	return out
}

type fixture struct {
	s     *Store
	path  string
	keys  *secrets.Keys
	clock *clock
	rec   *recorder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	keys, err := secrets.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{path: filepath.Join(dir, "ilekun.db"), keys: keys, clock: &clock{t: time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)}, rec: &recorder{}}
	f.s = f.open(t)
	return f
}

func (f *fixture) open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), f.path, Options{Sealer: f.keys.CredentialSealer(), Now: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Subscribe(f.rec.add)
	return s
}

func httpServer(alias string) core.Server {
	return core.Server{Description: "Test MCP server.", Alias: alias, Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://mcp.example/" + alias, Enabled: true,
		CredentialHeaders: map[string]string{"token": "Authorization"}}
}

func stdioServer(alias string) core.Server {
	return core.Server{Description: "Test MCP server.", Alias: alias, Kind: core.KindGranted, Transport: core.TransportStdio, Command: []string{"npx", "-y", "@example/mcp"},
		Env: map[string]string{"LOG_LEVEL": "info"}, CredentialEnv: map[string]string{"apikey": "API_KEY"}, Enabled: true}
}

var ctx = context.Background()

func TestMigrationsIdempotentAndVersioned(t *testing.T) {
	f := newFixture(t)
	v, err := f.s.SchemaVersion(ctx)
	if err != nil || v != len(migrations) {
		t.Fatalf("version %d err %v", v, err)
	}
	if _, err := f.s.CreateServer(ctx, httpServer("one")); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	s2 := f.open(t)
	if v, _ := s2.SchemaVersion(ctx); v != len(migrations) {
		t.Fatalf("reopen version %d", v)
	}
	if _, ok, _ := s2.Server(ctx, "one"); !ok {
		t.Fatal("data lost across reopen")
	}
	var n int
	s2.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n)
	if n != len(migrations) {
		t.Fatalf("migration rows %d", n)
	}
	var fk, mode string
	s2.db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	s2.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	if fk != "1" || mode != "wal" {
		t.Fatalf("pragmas: foreign_keys=%s journal_mode=%s", fk, mode)
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	f := newFixture(t)
	f.s.db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (999, 0)`)
	f.s.Close()
	if _, err := Open(ctx, f.path, Options{Sealer: f.keys.CredentialSealer()}); err == nil {
		t.Fatal("newer schema accepted")
	}
}

func TestOpenRequiresSealer(t *testing.T) {
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"), Options{}); err == nil {
		t.Fatal("opened without sealer")
	}
}

func TestServerValidation(t *testing.T) {
	f := newFixture(t)
	bad := map[string]core.Server{
		"bad alias":           {Alias: "Bad", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"alias underscore":    {Alias: "a_b", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"alias too long":      {Alias: "abcdefghijklmnopq", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"alias digit first":   {Alias: "1abc", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"reserved ilekun":     {Alias: "ilekun", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"reserved nebartva":   {Alias: "nebartva", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
		"bad kind":            {Alias: "a", Kind: "weird", Transport: core.TransportHTTP, URL: "https://x.example"},
		"bad transport":       {Alias: "a", Kind: core.KindOpen, Transport: "ws", URL: "https://x.example"},
		"http no url":         {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP},
		"http plain":          {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "http://x.example"},
		"url userinfo":        {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://u:p@x.example"},
		"http with command":   {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", Command: []string{"x"}},
		"reserved header":     {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", CredentialHeaders: map[string]string{"t": "Host"}},
		"mcp param header":    {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", CredentialHeaders: map[string]string{"t": "Mcp-Param-X"}},
		"duplicate header":    {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", CredentialHeaders: map[string]string{"t": "X-A", "u": "x-a"}},
		"bad header":          {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", CredentialHeaders: map[string]string{"t": "X A"}},
		"bad cred name":       {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", CredentialHeaders: map[string]string{"-t": "X-A"}},
		"stdio empty argv":    {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio},
		"stdio blank argv0":   {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{" "}},
		"stdio nul arg":       {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"x", "a\x00b"}},
		"stdio url":           {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"x"}, URL: "https://x.example"},
		"stdio bad env":       {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"x"}, Env: map[string]string{"1X": "y"}},
		"stdio env clash":     {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"x"}, Env: map[string]string{"K": "y"}, CredentialEnv: map[string]string{"k": "K"}},
		"stdio header":        {Alias: "a", Kind: core.KindOpen, Transport: core.TransportStdio, Command: []string{"x"}, CredentialHeaders: map[string]string{"t": "X-A"}},
		"nebartva stdio":      {Alias: "a", Kind: core.KindNebartva, Transport: core.TransportStdio, Command: []string{"x"}, NebartvaService: "svc"},
		"nebartva creds":      {Alias: "a", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://x.example", NebartvaService: "svc", CredentialHeaders: map[string]string{"t": "X-A"}},
		"nebartva no service": {Alias: "a", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://x.example"},
		"service on open":     {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", NebartvaService: "svc"},
		"bad generation":      {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", Generation: "2024"},
		"bad isolation":       {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", Isolation: "none"},
		// per_profile needs the Nebartva attestation to carry the profile,
		// so it is a Nebartva http mode only.
		"per_profile on open":    {Alias: "a", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example", Isolation: "per_profile"},
		"per_profile on granted": {Alias: "a", Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://x.example", Isolation: "per_profile"},
		"per_profile on stdio":   {Alias: "a", Kind: core.KindNebartva, Transport: core.TransportStdio, Command: []string{"x"}, NebartvaService: "svc", Isolation: "per_profile"},
		"control in name":        {Alias: "a", DisplayName: "a\nb", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://x.example"},
	}
	for name, srv := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := f.s.CreateServer(ctx, srv)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected validation error, got %v", err)
			}
		})
	}
	good := []core.Server{
		{Alias: "loop", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "http://127.0.0.1:9000/mcp"},
		{Alias: "loop6", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "http://[::1]:9000/mcp"},
		{Alias: "neb", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://memory.example/mcp", NebartvaService: "host-signer"},
		{Alias: "nebprof", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://skills.example/mcp", NebartvaService: "skills", Isolation: IsolationPerProfile},
		{Alias: "g", Kind: core.KindGranted, Transport: core.TransportHTTP, URL: "https://x.example"},
		stdioServer("st"),
	}
	for _, srv := range good {
		srv.Description = "Test MCP server."
		if _, err := f.s.CreateServer(ctx, srv); err != nil {
			t.Fatalf("%s: %v", srv.Alias, err)
		}
	}
	if _, err := f.s.CreateServer(ctx, httpServer("loop")); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate alias: %v", err)
	}
}

func TestServerCRUDAndChanges(t *testing.T) {
	f := newFixture(t)
	created, err := f.s.CreateServer(ctx, httpServer("web"))
	if err != nil {
		t.Fatal(err)
	}
	if created.DisplayName != "web" || created.Generation != "auto" || created.Isolation != "shared" || created.Revision == 0 {
		t.Fatalf("defaults: %+v", created)
	}
	if got := f.rec.take(); len(got) != 1 || got[0] != (core.Change{Kind: core.ChangeServer, Alias: "web"}) {
		t.Fatalf("create changes: %+v", got)
	}

	got, ok, err := f.s.Server(ctx, "web")
	if err != nil || !ok || got.URL != created.URL || got.CredentialHeaders["token"] != "Authorization" {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	if _, ok, _ := f.s.Server(ctx, "nope"); ok {
		t.Fatal("missing server found")
	}

	upd := got
	upd.DisplayName = "Web Search"
	upd.Generation = "legacy"
	updated, err := f.s.UpdateServer(ctx, upd)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision <= created.Revision {
		t.Fatal("revision did not increase")
	}
	if got := f.rec.take(); len(got) != 1 || got[0].Kind != core.ChangeServer {
		t.Fatalf("update changes: %+v", got)
	}
	if _, err := f.s.UpdateServer(ctx, httpServer("ghost")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}

	before := updated.Revision
	if err := f.s.SetServerEnabled(ctx, "web", false); err != nil {
		t.Fatal(err)
	}
	got, _, _ = f.s.Server(ctx, "web")
	if got.Enabled || got.Revision <= before {
		t.Fatalf("disable: %+v", got)
	}
	if c := f.rec.take(); len(c) != 1 || c[0].Kind != core.ChangeServer {
		t.Fatalf("disable changes: %+v", c)
	}

	list, err := f.s.ListServers(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}

	// Revisions never repeat, even when an alias is removed and re-added.
	if err := f.s.DeleteServer(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	re, _ := f.s.CreateServer(ctx, httpServer("web"))
	if re.Revision <= got.Revision {
		t.Fatalf("revision reused: %d <= %d", re.Revision, got.Revision)
	}
	if err := f.s.DeleteServer(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestToolAccessFollowsReadOnlyHint(t *testing.T) {
	srv := core.Server{Kind: core.KindGranted}
	if ToolAccess(srv, "x", true) != AccessRead || ToolAccess(srv, "x", false) != AccessWrite {
		t.Fatal("an unassigned tool's access is read exactly when its readOnlyHint is true")
	}
}

func TestToolAccessFollowsAssignments(t *testing.T) {
	srv := core.Server{Kind: core.KindGranted, ToolGrants: core.ToolGrants{
		Grants: []core.NamedGrant{{Name: "admin", Description: "Delete repositories."}},
		Tools:  map[string]string{"delete_repo": "admin", "search": "write", "merge": "gone"},
	}}
	for _, c := range []struct {
		tool     string
		readOnly bool
		want     string
	}{
		{"delete_repo", false, "admin"},
		{"delete_repo", true, "admin"},
		{"search", true, "write"},
		{"other", true, "read"},
		{"other", false, "write"},
		// An assignment to a grant that doesn't exist fails closed.
		{"merge", true, "closed"},
	} {
		if got := ToolAccess(srv, c.tool, c.readOnly); got != c.want {
			t.Errorf("%s (readOnly %v): %q, want %q", c.tool, c.readOnly, got, c.want)
		}
	}
}

func TestToolAccessUnassignedModes(t *testing.T) {
	grants := []core.NamedGrant{{Name: "extra", Description: "The rest."}}
	tools := map[string]string{"open": "read", "shut": "closed"}
	for _, c := range []struct {
		unassigned, tool string
		readOnly         bool
		want             string
	}{
		{"", "x", true, "read"},
		{"hint", "x", false, "write"},
		{"closed", "x", true, "closed"},
		{"closed", "open", false, "read"},
		{"extra", "x", true, "extra"},
		{"extra", "x", false, "extra"},
		{"extra", "shut", false, "closed"},
		{"write", "x", true, "write"},
		// A catch-all that no longer exists fails closed.
		{"gone", "x", true, "closed"},
	} {
		srv := core.Server{Kind: core.KindGranted, ToolGrants: core.ToolGrants{Grants: grants, Tools: tools, Unassigned: c.unassigned}}
		if got := ToolAccess(srv, c.tool, c.readOnly); got != c.want {
			t.Errorf("unassigned %q, %s (readOnly %v): %q, want %q", c.unassigned, c.tool, c.readOnly, got, c.want)
		}
	}
}

func TestToolGrantsPersistAndValidate(t *testing.T) {
	f := newFixture(t)
	gr := httpServer("gh")
	gr.Kind = core.KindGranted
	gr.ToolGrants = core.ToolGrants{
		Grants: []core.NamedGrant{{Name: "admin", Description: " Delete repositories. "}},
		Tools:  map[string]string{"delete_repo": "admin", "list_issues": "read"},
	}
	if _, err := f.s.CreateServer(ctx, gr); err != nil {
		t.Fatal(err)
	}
	srv, _, _ := f.s.Server(ctx, "gh")
	if len(srv.ToolGrants.Grants) != 1 || srv.ToolGrants.Grants[0].Description != "Delete repositories." || srv.ToolGrants.Tools["delete_repo"] != "admin" {
		t.Fatalf("stored policy: %+v", srv.ToolGrants)
	}

	open := httpServer("op")
	if _, err := f.s.CreateServer(ctx, open); err != nil {
		t.Fatal(err)
	}
	if srv, _, _ := f.s.Server(ctx, "op"); !srv.ToolGrants.Empty() || srv.ToolGrants.Tools == nil {
		t.Fatalf("an existing server's policy is empty, not nil: %+v", srv.ToolGrants)
	}
	if _, err := f.s.SetToolGrants(ctx, "op", core.ToolGrants{Tools: map[string]string{"x": "read"}}); err == nil {
		t.Fatal("an open server took a grant policy")
	}

	bad := map[string]core.ToolGrants{
		"built-in name":     {Grants: []core.NamedGrant{{Name: "write", Description: "x"}}},
		"closed as a name":  {Grants: []core.NamedGrant{{Name: "closed", Description: "x"}}},
		"unknown catch-all": {Unassigned: "admin"},
		"bad name":          {Grants: []core.NamedGrant{{Name: "Admin!", Description: "x"}}},
		"twice":             {Grants: []core.NamedGrant{{Name: "a", Description: "x"}, {Name: "a", Description: "y"}}},
		"no description":    {Grants: []core.NamedGrant{{Name: "a"}}},
		"unknown grant":     {Tools: map[string]string{"x": "admin"}},
		"empty tool name":   {Tools: map[string]string{"": "read"}},
		"control character": {Tools: map[string]string{"a\nb": "read"}},
	}
	for name, g := range bad {
		if _, err := f.s.SetToolGrants(ctx, "gh", g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A refused change leaves the stored policy as it was.
	if srv, _, _ := f.s.Server(ctx, "gh"); srv.ToolGrants.Tools["delete_repo"] != "admin" {
		t.Fatalf("a refused change altered the policy: %+v", srv.ToolGrants)
	}

	// Closed works for unassigned tools and per tool, and "hint" is stored
	// as the default.
	closed, err := f.s.SetToolGrants(ctx, "gh", core.ToolGrants{Unassigned: "closed", Tools: map[string]string{"list_issues": "read", "delete_repo": "closed"}})
	if err != nil || closed.ToolGrants.Unassigned != "closed" || closed.ToolGrants.Tools["delete_repo"] != "closed" {
		t.Fatalf("closed policy: %+v %v", closed.ToolGrants, err)
	}
	if hint, err := f.s.SetToolGrants(ctx, "gh", core.ToolGrants{Unassigned: "hint"}); err != nil || !hint.ToolGrants.Empty() || hint.ToolGrants.Unassigned != "" {
		t.Fatalf("hint policy: %+v %v", hint.ToolGrants, err)
	}

	// A named grant may have no tools yet; clearing works.
	before := srv.Revision
	updated, err := f.s.SetToolGrants(ctx, "gh", core.ToolGrants{Grants: []core.NamedGrant{{Name: "danger", Description: "Later."}}, Tools: map[string]string{}})
	if err != nil || updated.Revision == before || len(updated.ToolGrants.Tools) != 0 {
		t.Fatalf("grant without tools: %+v %v", updated, err)
	}
	if _, err := f.s.SetToolGrants(ctx, "gh", core.ToolGrants{}); err != nil {
		t.Fatal(err)
	}
}

func TestCredentials(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	f.s.CreateServer(ctx, stdioServer("st"))
	f.rec.take()
	secret := "Bearer sk-live-0123456789abcdef"
	before, _, _ := f.s.Server(ctx, "web")
	if err := f.s.SetCredential(ctx, "web", "token", secret); err != nil {
		t.Fatal(err)
	}
	after, _, _ := f.s.Server(ctx, "web")
	if after.Revision <= before.Revision {
		t.Fatal("credential change did not bump revision")
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangeServer, Alias: "web"}) {
		t.Fatalf("changes: %+v", c)
	}

	// The ciphertext at rest is not the plaintext.
	var sealed []byte
	f.s.db.QueryRow(`SELECT ciphertext FROM credentials`).Scan(&sealed)
	if len(sealed) == 0 || bytes.Equal(sealed, []byte(secret)) || bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("ciphertext equals or contains plaintext")
	}

	creds, err := f.s.Credentials(ctx, "web")
	if err != nil || creds["token"] != secret {
		t.Fatalf("round trip: %v %v", creds, err)
	}
	statuses, err := f.s.CredentialStatuses(ctx, "web")
	if err != nil || len(statuses) != 1 || !statuses[0].Set || statuses[0].Target != "Authorization" || statuses[0].SetAt.IsZero() {
		t.Fatalf("status: %+v %v", statuses, err)
	}

	// Ciphertext moved to another server fails its associated data.
	var stID string
	f.s.db.QueryRow(`SELECT id FROM servers WHERE alias = 'st'`).Scan(&stID)
	f.s.db.Exec(`INSERT INTO credentials (server_id, name, ciphertext, set_at) VALUES (?, 'apikey', ?, 0)`, stID, sealed)
	if _, err := f.s.Credentials(ctx, "st"); err == nil {
		t.Fatal("ciphertext opened under another server's associated data")
	}
	f.s.db.Exec(`DELETE FROM credentials WHERE server_id = ?`, stID)

	var ve *ValidationError
	if err := f.s.SetCredential(ctx, "web", "undeclared", "x"); !errors.As(err, &ve) {
		t.Fatalf("undeclared name: %v", err)
	}
	if err := f.s.SetCredential(ctx, "web", "token", ""); !errors.As(err, &ve) {
		t.Fatalf("empty value: %v", err)
	}
	if err := f.s.SetCredential(ctx, "web", "token", "a\nb"); !errors.As(err, &ve) {
		t.Fatalf("newline value: %v", err)
	}
	if err := f.s.SetCredential(ctx, "ghost", "token", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing server: %v", err)
	}

	if err := f.s.ClearCredential(ctx, "web", "token"); err != nil {
		t.Fatal(err)
	}
	creds, _ = f.s.Credentials(ctx, "web")
	statuses, _ = f.s.CredentialStatuses(ctx, "web")
	if len(creds) != 0 || statuses[0].Set {
		t.Fatalf("not cleared: %v %+v", creds, statuses)
	}

	// Removing a credential from the definition deletes its value.
	f.s.SetCredential(ctx, "st", "apikey", "k1")
	st, _, _ := f.s.Server(ctx, "st")
	st.CredentialEnv = map[string]string{}
	if _, err := f.s.UpdateServer(ctx, st); err != nil {
		t.Fatal(err)
	}
	if creds, _ := f.s.Credentials(ctx, "st"); len(creds) != 0 {
		t.Fatalf("undeclared credential kept: %v", creds)
	}

	// Deleting the server cascades.
	f.s.SetCredential(ctx, "web", "token", "x")
	f.s.DeleteServer(ctx, "web")
	var n int
	f.s.db.QueryRow(`SELECT COUNT(*) FROM credentials`).Scan(&n)
	if n != 0 {
		t.Fatalf("credentials not cascaded: %d", n)
	}
}

func TestTokenPrincipals(t *testing.T) {
	f := newFixture(t)
	p, token, err := f.s.CreateTokenPrincipal(ctx, "dev-laptop")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "ilekun.dev-laptop" || !p.Enabled || p.ActiveToken == nil {
		t.Fatalf("principal: %+v", p)
	}
	if len(token) != 47 || !strings.HasPrefix(token, "ilk_") || !wellFormedToken(token) {
		t.Fatalf("token format: %q", token)
	}
	// Only the hash is stored.
	var stored []byte
	f.s.db.QueryRow(`SELECT hash FROM tokens`).Scan(&stored)
	if bytes.Contains(stored, []byte(token)) || len(stored) != 32 {
		t.Fatal("token stored in the clear")
	}

	got, ok, err := f.s.ResolveToken(ctx, token)
	want := core.Principal{Kind: core.PrincipalToken, ID: "ilekun.dev-laptop", RuntimeID: "ilekun", TokenID: p.ActiveToken.ID}
	if err != nil || !ok || got != want {
		t.Fatalf("resolve: %+v %v %v", got, ok, err)
	}
	for _, bad := range []string{"", "ilk_", token[:46], token + "A", "xyz_" + token[4:], strings.ToUpper(token)} {
		if _, ok, _ := f.s.ResolveToken(ctx, bad); ok {
			t.Fatalf("resolved bad token %q", bad)
		}
	}
	other, _, _, _ := newToken()
	if _, ok, _ := f.s.ResolveToken(ctx, other); ok {
		t.Fatal("resolved unknown token")
	}

	if _, _, err := f.s.CreateTokenPrincipal(ctx, "dev-laptop"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	var ve *ValidationError
	for _, name := range []string{"", "Bad", "a.b", "a_b", strings.Repeat("a", 58)} {
		if _, _, err := f.s.CreateTokenPrincipal(ctx, name); !errors.As(err, &ve) {
			t.Fatalf("name %q: %v", name, err)
		}
	}
	if _, _, err := f.s.CreateTokenPrincipal(ctx, strings.Repeat("a", 57)); err != nil {
		t.Fatalf("57-char name: %v", err)
	}

	// Rotation revokes the old token, ends its sessions and emits a change.
	f.s.CreateSession(ctx, core.Session{ID: "s1", PrincipalID: p.ID, TokenID: p.ActiveToken.ID})
	f.rec.take()
	newTok, info, err := f.s.RotateToken(ctx, "dev-laptop")
	if err != nil || newTok == token || info.ID == p.ActiveToken.ID {
		t.Fatalf("rotate: %v", err)
	}
	if _, ok, _ := f.s.ResolveToken(ctx, token); ok {
		t.Fatal("old token still valid after rotation")
	}
	if got, ok, _ := f.s.ResolveToken(ctx, newTok); !ok || got.TokenID != info.ID {
		t.Fatal("new token not valid")
	}
	if _, ok, _ := f.s.GetSession(ctx, "s1"); ok {
		t.Fatal("session of rotated token survived")
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangePrincipal, PrincipalID: p.ID, TokenID: p.ActiveToken.ID}) {
		t.Fatalf("rotate changes: %+v", c)
	}
	listed, _, _ := f.s.GetTokenPrincipal(ctx, "dev-laptop")
	if listed.ActiveToken == nil || listed.ActiveToken.ID != info.ID {
		t.Fatalf("listed active token: %+v", listed.ActiveToken)
	}

	// Revocation leaves no active token.
	revoked, err := f.s.RevokeToken(ctx, "dev-laptop")
	if err != nil || !revoked {
		t.Fatalf("revoke: %v %v", revoked, err)
	}
	if _, ok, _ := f.s.ResolveToken(ctx, newTok); ok {
		t.Fatal("revoked token valid")
	}
	if c := f.rec.take(); len(c) != 1 || c[0].TokenID != info.ID {
		t.Fatalf("revoke changes: %+v", c)
	}
	if again, _ := f.s.RevokeToken(ctx, "dev-laptop"); again {
		t.Fatal("second revoke reported a token")
	}
	listed, _, _ = f.s.GetTokenPrincipal(ctx, "dev-laptop")
	if listed.ActiveToken != nil {
		t.Fatal("revoked token still listed active")
	}
	if _, err := f.s.RevokeToken(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke missing: %v", err)
	}
	if _, _, err := f.s.RotateToken(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rotate missing: %v", err)
	}

	// Disabling ends access; enabling restores it.
	tok3, _, _ := f.s.RotateToken(ctx, "dev-laptop")
	f.s.CreateSession(ctx, core.Session{ID: "s2", PrincipalID: p.ID, TokenID: "x"})
	f.rec.take()
	if err := f.s.SetPrincipalEnabled(ctx, "dev-laptop", false); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := f.s.ResolveToken(ctx, tok3); ok {
		t.Fatal("disabled principal resolved")
	}
	if _, ok, _ := f.s.GetSession(ctx, "s2"); ok {
		t.Fatal("session of disabled principal survived")
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangePrincipal, PrincipalID: p.ID}) {
		t.Fatalf("disable changes: %+v", c)
	}
	if err := f.s.SetPrincipalEnabled(ctx, "dev-laptop", true); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := f.s.ResolveToken(ctx, tok3); !ok {
		t.Fatal("re-enabled principal not resolved")
	}
	if err := f.s.SetPrincipalEnabled(ctx, "ghost", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disable missing: %v", err)
	}
	all, _ := f.s.ListTokenPrincipals(ctx)
	if len(all) != 2 {
		t.Fatalf("list: %+v", all)
	}
}

// Ilekun keeps no agent list of its own: the store reports which
// agent IDs it holds state for, so the operator UI can offer to clean up the
// ones Nebartva no longer registers.
func TestAgentFootprints(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	if _, _, err := f.s.CreateTokenPrincipal(ctx, "laptop"); err != nil {
		t.Fatal(err)
	}
	if found, _ := f.s.AgentFootprints(ctx); len(found) != 0 {
		t.Fatalf("footprints of an empty store: %+v", found)
	}
	// A profile, an assignment of the agent itself, and an assignment of one
	// of its profiles each count, and only agent IDs appear.
	if _, err := f.s.AddProfile(ctx, "agent-b", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "auden", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AddProfile(ctx, "vega", "ci", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "vega@ci", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AddProfile(ctx, "ilekun.laptop", "ci", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "ilekun.laptop", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`INSERT INTO sessions (id, principal_id, token_id, version, client_info, capabilities, log_level, created_at, last_used_at)
VALUES ('s1', 'zed', '', '', '', '{}', '', ?, ?)`, ms(f.clock.Now()), ms(f.clock.Now())); err != nil {
		t.Fatal(err)
	}
	want := []string{"agent-b", "auden", "vega", "zed"}
	if found, _ := f.s.AgentFootprints(ctx); !slices.Equal(found, want) {
		t.Fatalf("footprints: %+v, want %+v", found, want)
	}
	// Deleting an agent clears its state, so its footprint goes.
	if ok, _ := f.s.DeletePrincipal(ctx, "agent-b"); !ok {
		t.Fatal("delete of an agent with state failed")
	}
	if found, _ := f.s.AgentFootprints(ctx); slices.Contains(found, "agent-b") {
		t.Fatalf("footprint survived the delete: %+v", found)
	}
	// An agent Nebartva registers but Ilekun holds nothing for has no state
	// to delete, which is reported rather than counted as a deletion.
	if ok, _ := f.s.DeletePrincipal(ctx, "nobody"); ok {
		t.Fatal("delete of an agent with no state reported a deletion")
	}
}

// TestKnownAgentsMigrationDropped upgrades a version-9 database that still
// has a known-agents table: the table goes, the agent's real state stays.
func TestKnownAgentsMigrationDropped(t *testing.T) {
	saved := migrations
	t.Cleanup(func() { migrations = saved })
	migrations = saved[:9]
	f := newFixture(t)
	if _, err := f.s.db.Exec(`INSERT INTO known_agents (id, note, added_at) VALUES ('agent-b', 'listed by hand', ?)`, ms(f.clock.Now())); err != nil {
		t.Fatal(err)
	}
	// A schema-9 server row, written directly: CreateServer writes today's
	// columns.
	if _, err := f.s.db.Exec(`INSERT INTO servers (id, alias, display_name, kind, transport, url, command, env, credential_headers, credential_env,
nebartva_service, generation, isolation, enabled, revision, created_at, updated_at)
VALUES ('id1', 'web', 'web', 'open', 'http', 'https://mcp.example/web', '[]', '{}', '{}', '{}', '', 'auto', 'shared', 1, 1, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AddProfile(ctx, "agent-b", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "agent-b@hooks", "web"); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	migrations = saved
	s := f.open(t)
	if v, _ := s.SchemaVersion(ctx); v != len(migrations) {
		t.Fatalf("version %d", v)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'known_agents'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("known_agents survived: %d %v", n, err)
	}
	// The agent's state survives, and is still found as a footprint.
	if list, err := s.ListAssignments(ctx, "agent-b@hooks"); err != nil || len(list) != 1 {
		t.Fatalf("assignment lost in the migration: %+v %v", list, err)
	}
	if found, _ := s.AgentFootprints(ctx); !slices.Equal(found, []string{"agent-b"}) {
		t.Fatalf("footprints after the migration: %+v", found)
	}
}

func TestAssignmentsAndCatalog(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	f.s.CreateServer(ctx, stdioServer("st"))
	f.s.CreateTokenPrincipal(ctx, "workstation")
	f.rec.take()

	added, err := f.s.Assign(ctx, "agent-b", "web")
	if err != nil || !added {
		t.Fatalf("assign: %v %v", added, err)
	}
	if again, _ := f.s.Assign(ctx, "agent-b", "web"); again {
		t.Fatal("duplicate assignment reported new")
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangeAssignment, PrincipalID: "agent-b", Alias: "web"}) {
		t.Fatalf("assign changes: %+v", c)
	}
	f.s.Assign(ctx, "agent-b", "st")
	f.s.Assign(ctx, "ilekun.workstation", "web")
	if _, err := f.s.Assign(ctx, "ilekun.workstation", BuiltinManage); err != nil {
		t.Fatalf("assign built-in: %v", err)
	}
	var ve *ValidationError
	if _, err := f.s.Assign(ctx, "ilekun.workstation", BuiltinNebartva); !errors.As(err, &ve) {
		t.Fatalf("assign nebartva: %v", err)
	}
	// The nebartva built-in is locked on for everyone.
	for _, key := range []string{"agent-b", "ilekun.workstation", "agent-b@notes"} {
		if _, err := f.s.Unassign(ctx, key, BuiltinNebartva); !errors.As(err, &ve) || !strings.Contains(err.Error(), "always on") {
			t.Fatalf("unassign nebartva from %s: %v", key, err)
		}
	}
	if _, err := f.s.Assign(ctx, "ilekun.ghost", "web"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token principal: %v", err)
	}
	if _, err := f.s.Assign(ctx, "Bad ID", "web"); !errors.As(err, &ve) {
		t.Fatalf("bad agent id: %v", err)
	}
	if _, err := f.s.Assign(ctx, "agent-b", "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown server: %v", err)
	}
	f.rec.take()

	agentB := core.Principal{Kind: core.PrincipalAgent, ID: "agent-b"}
	servers, err := f.s.ServersFor(ctx, agentB)
	if err != nil || len(servers) != 2 || servers[0].Alias != "st" || servers[1].Alias != "web" {
		t.Fatalf("servers for agent-b: %+v %v", servers, err)
	}
	codex := core.Principal{Kind: core.PrincipalToken, ID: "ilekun.workstation"}
	servers, _ = f.s.ServersFor(ctx, codex)
	if len(servers) != 1 || servers[0].Alias != "web" {
		t.Fatalf("built-ins must not appear in ServersFor: %+v", servers)
	}
	if ok, _ := f.s.IsAssigned(ctx, "ilekun.workstation", BuiltinManage); !ok {
		t.Fatal("built-in assignment missing")
	}

	f.s.SetServerEnabled(ctx, "st", false)
	servers, _ = f.s.ServersFor(ctx, agentB)
	if len(servers) != 1 || servers[0].Alias != "web" {
		t.Fatalf("disabled server listed: %+v", servers)
	}

	all, _ := f.s.ListAssignments(ctx, "")
	if len(all) != 4 {
		t.Fatalf("all assignments: %+v", all)
	}
	mine, _ := f.s.ListAssignments(ctx, "agent-b")
	if len(mine) != 2 {
		t.Fatalf("agent-b assignments: %+v", mine)
	}
	f.rec.take()

	// Deleting a server removes its assignments and tells each principal.
	if err := f.s.DeleteServer(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	c := f.rec.take()
	want := []core.Change{{Kind: core.ChangeServer, Alias: "web"}, {Kind: core.ChangeAssignment, PrincipalID: "agent-b", Alias: "web"}, {Kind: core.ChangeAssignment, PrincipalID: "ilekun.workstation", Alias: "web"}}
	if len(c) != len(want) {
		t.Fatalf("delete changes: %+v", c)
	}
	for i := range want {
		if c[i] != want[i] {
			t.Fatalf("delete change %d: %+v", i, c[i])
		}
	}
	if mine, _ := f.s.ListAssignments(ctx, "agent-b"); len(mine) != 1 {
		t.Fatalf("assignments after delete: %+v", mine)
	}

	removed, err := f.s.Unassign(ctx, "agent-b", "st")
	if err != nil || !removed {
		t.Fatalf("unassign: %v %v", removed, err)
	}
	if c := f.rec.take(); len(c) != 1 || c[0].Kind != core.ChangeAssignment {
		t.Fatalf("unassign changes: %+v", c)
	}
	if removed, _ := f.s.Unassign(ctx, "agent-b", "st"); removed {
		t.Fatal("second unassign reported removal")
	}
	if c := f.rec.take(); len(c) != 0 {
		t.Fatalf("no-op unassign emitted: %+v", c)
	}
}

func TestSubscribeUnsubscribe(t *testing.T) {
	f := newFixture(t)
	var got []core.Change
	unsub := f.s.Subscribe(func(c core.Change) { got = append(got, c) })
	f.s.CreateServer(ctx, httpServer("a"))
	unsub()
	unsub()
	f.s.CreateServer(ctx, httpServer("b"))
	if len(got) != 1 || got[0].Alias != "a" {
		t.Fatalf("got %+v", got)
	}
}

func TestSessions(t *testing.T) {
	f := newFixture(t)
	caps := json.RawMessage(`{"elicitation":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}`)
	sess := core.Session{ID: "sid", PrincipalID: "agent-b", TokenID: "", Version: "2025-11-25", ClientInfo: json.RawMessage(`{"name":"agent-client"}`), Capabilities: caps, LogLevel: "info"}
	if err := f.s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := f.s.CreateSession(ctx, sess); err == nil {
		t.Fatal("duplicate session ID accepted")
	}
	got, ok, err := f.s.GetSession(ctx, "sid")
	if err != nil || !ok || got.PrincipalID != "agent-b" || string(got.Capabilities) != string(caps) || got.Version != "2025-11-25" || got.CreatedAt.IsZero() {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	if err := f.s.SetSessionLogLevel(ctx, "sid", "debug"); err != nil {
		t.Fatal(err)
	}
	got, _, _ = f.s.GetSession(ctx, "sid")
	if got.LogLevel != "debug" {
		t.Fatal("log level not stored")
	}

	// Touch writes at most about once a minute.
	created := got.LastUsedAt
	f.s.TouchSession(ctx, "sid", created.Add(30*time.Second))
	got, _, _ = f.s.GetSession(ctx, "sid")
	if !got.LastUsedAt.Equal(created) {
		t.Fatal("touch within a minute wrote")
	}
	later := created.Add(2 * time.Minute)
	f.s.TouchSession(ctx, "sid", later)
	got, _, _ = f.s.GetSession(ctx, "sid")
	if !got.LastUsedAt.Equal(later) {
		t.Fatalf("touch did not write: %v", got.LastUsedAt)
	}

	// Sessions survive a reopen.
	f.s.Close()
	f.s = f.open(t)
	if _, ok, _ := f.s.GetSession(ctx, "sid"); !ok {
		t.Fatal("session lost across restart")
	}

	// Idle sessions expire.
	f.clock.Add(SessionIdleLimit + time.Hour)
	if _, ok, _ := f.s.GetSession(ctx, "sid"); ok {
		t.Fatal("idle session returned")
	}
	r, err := f.s.Prune(ctx)
	if err != nil || r.Sessions != 1 {
		t.Fatalf("prune: %+v %v", r, err)
	}

	f.s.CreateSession(ctx, core.Session{ID: "gone", PrincipalID: "agent-b"})
	if err := f.s.DeleteSession(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := f.s.GetSession(ctx, "gone"); ok {
		t.Fatal("deleted session found")
	}
	if err := f.s.CreateSession(ctx, core.Session{}); err == nil {
		t.Fatal("empty session accepted")
	}
}

func TestTasks(t *testing.T) {
	f := newFixture(t)
	now := f.clock.Now()
	if err := f.s.PutTask(ctx, core.Task{ID: "t1", PrincipalID: "agent-b", Alias: "web", UpstreamTaskID: "up1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.PutTask(ctx, core.Task{ID: "t2", PrincipalID: "agent-b", Alias: "web", UpstreamTaskID: "up2"}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := f.s.GetTask(ctx, "t1")
	if err != nil || !ok || got.UpstreamTaskID != "up1" || !got.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	t2, _, _ := f.s.GetTask(ctx, "t2")
	if !t2.ExpiresAt.Equal(now.Add(DefaultTaskTTL)) {
		t.Fatalf("default ttl: %v", t2.ExpiresAt)
	}
	byUp, ok, _ := f.s.TaskByUpstream(ctx, "web", "up2")
	if !ok || byUp.ID != "t2" {
		t.Fatalf("by upstream: %+v", byUp)
	}
	if _, ok, _ := f.s.TaskByUpstream(ctx, "other", "up2"); ok {
		t.Fatal("matched another alias")
	}
	f.clock.Add(2 * time.Hour)
	if _, ok, _ := f.s.GetTask(ctx, "t1"); ok {
		t.Fatal("expired task returned")
	}
	r, _ := f.s.Prune(ctx)
	if r.Tasks != 1 {
		t.Fatalf("prune tasks: %+v", r)
	}
	if err := f.s.PutTask(ctx, core.Task{ID: "x"}); err == nil {
		t.Fatal("incomplete task accepted")
	}
}

func TestActivity(t *testing.T) {
	f := newFixture(t)
	base := f.clock.Now()
	for i := 0; i < 5; i++ {
		f.s.Record(core.Activity{At: base.Add(time.Duration(i) * time.Second), PrincipalID: "agent-b", Alias: "web", Method: "tools/call", Name: "search", Outcome: "ok", Latency: 1500 * time.Microsecond})
	}
	f.s.Record(core.Activity{At: base.Add(-ActivityRetention - time.Hour), PrincipalID: "ilekun.workstation", Alias: "st", Method: "tools/call", Name: "x", Outcome: "denied"})
	waitFor(t, func() bool {
		all, _ := f.s.RecentActivity(ctx, ActivityFilter{Limit: 100})
		return len(all) == 6
	})
	recent, err := f.s.RecentActivity(ctx, ActivityFilter{PrincipalID: "agent-b", Limit: 3})
	if err != nil || len(recent) != 3 || !recent[0].At.Equal(base.Add(4*time.Second)) || recent[0].Latency != 1500*time.Microsecond {
		t.Fatalf("recent: %+v %v", recent, err)
	}
	if byAlias, _ := f.s.RecentActivity(ctx, ActivityFilter{Alias: "st"}); len(byAlias) != 1 {
		t.Fatalf("by alias: %+v", byAlias)
	}
	if denied, _ := f.s.RecentActivity(ctx, ActivityFilter{Outcome: "denied"}); len(denied) != 1 || denied[0].PrincipalID != "ilekun.workstation" {
		t.Fatalf("by outcome: %+v", denied)
	}
	if sum, err := f.s.SummarizeActivity(ctx, base.Add(-time.Hour)); err != nil || sum != (ActivitySummary{Total: 5, OK: 5}) {
		t.Fatalf("summary: %+v %v", sum, err)
	}
	if principals, aliases, err := f.s.ActivityFacets(ctx); err != nil || strings.Join(principals, ",") != "agent-b,ilekun.workstation" || strings.Join(aliases, ",") != "st,web" {
		t.Fatalf("facets: %v %v %v", principals, aliases, err)
	}
	r, _ := f.s.Prune(ctx)
	if r.Activity != 1 {
		t.Fatalf("prune activity: %+v", r)
	}

	// Close flushes the queue; Record after Close never blocks or panics.
	f.s.Record(core.Activity{PrincipalID: "late", Alias: "web", Method: "tools/call", Outcome: "ok"})
	f.s.Close()
	f.s.Record(core.Activity{PrincipalID: "after", Alias: "web"})
	if f.s.DroppedActivity() != 1 {
		t.Fatalf("dropped: %d", f.s.DroppedActivity())
	}
	s2 := f.open(t)
	if got, _ := s2.RecentActivity(ctx, ActivityFilter{PrincipalID: "late"}); len(got) != 1 {
		t.Fatal("queued activity not flushed on close")
	}
}

func TestToolListings(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CreateServer(ctx, httpServer("web")); err != nil {
		t.Fatal(err)
	}
	at := f.clock.Now()
	tools := []json.RawMessage{json.RawMessage(`{"name":"search"}`), json.RawMessage(`{"name":"fetch"}`)}
	if err := f.s.PutListing(ctx, core.ToolListing{Alias: "web", PrincipalID: "agent-b", At: at, Tools: tools}); err != nil {
		t.Fatal(err)
	}
	// Unknown servers are ignored.
	if err := f.s.PutListing(ctx, core.ToolListing{Alias: "ghost", At: at}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.PutListing(ctx, core.ToolListing{Alias: "web", PrincipalID: "ilekun.workstation", At: at.Add(time.Minute), Tools: tools[:1]}); err != nil {
		t.Fatal(err)
	}
	ls, err := f.s.Listings(ctx)
	if err != nil || len(ls) != 1 || ls[0].Alias != "web" || ls[0].PrincipalID != "ilekun.workstation" || !ls[0].At.Equal(at.Add(time.Minute)) ||
		len(ls[0].Tools) != 1 || string(ls[0].Tools[0]) != `{"name":"search"}` {
		t.Fatalf("listings: %+v %v", ls, err)
	}
	if err := f.s.DeleteServer(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if ls, _ := f.s.Listings(ctx); len(ls) != 0 {
		t.Fatalf("listing outlived its server: %+v", ls)
	}
}

func TestActivityNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	keys, _ := secrets.LoadOrCreate(dir)
	s, err := Open(ctx, filepath.Join(dir, "x.db"), Options{Sealer: keys.CredentialSealer(), ActivityBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10000; i++ {
			s.Record(core.Activity{PrincipalID: "p", Alias: "a"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Record blocked")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestGatewayNameReserved checks that no token principal can become
// ilekun.gateway, Ilekun's discovery identity, or be assigned under its ID.
func TestGatewayNameReserved(t *testing.T) {
	f := newFixture(t)
	var ve *ValidationError
	if err := f.s.ValidatePrincipalName(core.GatewayName); !errors.As(err, &ve) || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("validate: %v", err)
	}
	if _, _, err := f.s.CreateTokenPrincipal(ctx, "gateway"); !errors.As(err, &ve) {
		t.Fatalf("create: %v", err)
	}
	for _, name := range []string{"gateways", "my-gateway", "gate"} {
		if err := f.s.ValidatePrincipalName(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.s.CreateServer(ctx, httpServer("files")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Assign(ctx, "ilekun.gateway", "files"); !errors.As(err, &ve) {
		t.Fatalf("assign: %v", err)
	}
	// A principal named gateway in an older database never resolves.
	token, tokenID, hash, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`INSERT INTO principals (name, enabled, created_at, updated_at) VALUES ('gateway', 1, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.db.Exec(`INSERT INTO tokens (id, principal, hash, created_at) VALUES (?, 'gateway', ?, 0)`, tokenID, hash); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := f.s.ResolveToken(ctx, token); ok || err != nil {
		t.Fatalf("resolved %+v %v", p, err)
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"https://a.example/mcp", "https://a.example/other?q=1", true},
		{"https://a.example/mcp", "https://A.EXAMPLE:443/mcp", true},
		{"HTTP://127.0.0.1/mcp", "http://127.0.0.1:80/x", true},
		{"https://a.example/mcp", "https://b.example/mcp", false},
		{"https://a.example/mcp", "https://a.example:8443/mcp", false},
		{"https://a.example/mcp", "http://a.example/mcp", false},
		{"https://a.example/mcp", "https://sub.a.example/mcp", false},
		{"", "", false},
		{"not a url", "not a url", false},
	} {
		if got := SameOrigin(c.a, c.b); got != c.same {
			t.Errorf("SameOrigin(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestChangeServer(t *testing.T) {
	f := newFixture(t)
	f.s.CreateServer(ctx, httpServer("web"))
	f.s.CreateServer(ctx, stdioServer("st"))
	f.s.SetCredential(ctx, "web", "token", "secret-1")
	f.rec.take()
	value := func(v string) *string { return &v }

	srv, _, _ := f.s.Server(ctx, "web")
	def := srv
	def.URL = "https://mcp.example:443/elsewhere"
	if _, cleared, err := f.s.ChangeServer(ctx, "web", ServerChange{Definition: &def}); err != nil || len(cleared) != 0 {
		t.Fatalf("same origin: %v %v", cleared, err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); creds["token"] != "secret-1" {
		t.Fatal("same-origin update cleared the credential")
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangeServer, Alias: "web"}) {
		t.Fatalf("changes: %+v", c)
	}

	def.URL = "https://other.example/mcp"
	if _, cleared, err := f.s.ChangeServer(ctx, "web", ServerChange{Definition: &def}); err != nil || len(cleared) != 1 || cleared[0] != "token" {
		t.Fatalf("new origin: %v %v", cleared, err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); len(creds) != 0 {
		t.Fatal("credentials kept across origins")
	}
	if statuses, _ := f.s.CredentialStatuses(ctx, "web"); len(statuses) != 1 || statuses[0].Set {
		t.Fatalf("the declaration should stay, unset: %+v", statuses)
	}

	// A credential set in the same call survives the origin change.
	f.s.SetCredential(ctx, "web", "token", "secret-2")
	def.URL = "https://third.example/mcp"
	if _, cleared, err := f.s.ChangeServer(ctx, "web", ServerChange{Definition: &def, Credentials: map[string]*string{"token": value("secret-3")}}); err != nil || len(cleared) != 0 {
		t.Fatalf("origin change re-setting the credential: %v %v", cleared, err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); creds["token"] != "secret-3" {
		t.Fatalf("the re-set credential: %v", creds)
	}

	// Enabled alone keeps the definition and the credentials.
	off := false
	got, cleared, err := f.s.ChangeServer(ctx, "web", ServerChange{Enabled: &off})
	if err != nil || got.Enabled || len(cleared) != 0 || got.URL != "https://third.example/mcp" {
		t.Fatalf("disable: %+v %v %v", got, cleared, err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); creds["token"] != "secret-3" {
		t.Fatal("disabling cleared the credential")
	}
	// A definition change keeps the enabled state.
	def.DisplayName = "Renamed"
	def.Enabled = true
	if got, _, err := f.s.ChangeServer(ctx, "web", ServerChange{Definition: &def}); err != nil || got.Enabled || got.DisplayName != "Renamed" {
		t.Fatalf("definition change: %+v %v", got, err)
	}

	// Clearing by name; undeclared names and bad values are refused before
	// anything changes.
	if _, _, err := f.s.ChangeServer(ctx, "web", ServerChange{Credentials: map[string]*string{"token": nil}}); err != nil {
		t.Fatal(err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); len(creds) != 0 {
		t.Fatal("credential not cleared")
	}
	on := true
	for label, change := range map[string]ServerChange{
		"undeclared":  {Enabled: &on, Credentials: map[string]*string{"other": value("x")}},
		"empty value": {Enabled: &on, Credentials: map[string]*string{"token": value("")}},
		"newline":     {Enabled: &on, Credentials: map[string]*string{"token": value("a\nb")}},
		"bad name":    {Enabled: &on, Credentials: map[string]*string{"-x": value("x")}},
	} {
		var ve *ValidationError
		if _, _, err := f.s.ChangeServer(ctx, "web", change); !errors.As(err, &ve) {
			t.Fatalf("%s: %v", label, err)
		}
		if got, _, _ := f.s.Server(ctx, "web"); got.Enabled {
			t.Fatalf("%s: a refused change was applied", label)
		}
	}

	// A refused update clears nothing.
	f.s.SetCredential(ctx, "web", "token", "secret-4")
	def.URL = "http://not-loopback.example/mcp"
	if _, _, err := f.s.ChangeServer(ctx, "web", ServerChange{Definition: &def}); err == nil {
		t.Fatal("plain http accepted")
	}
	if creds, _ := f.s.Credentials(ctx, "web"); creds["token"] != "secret-4" {
		t.Fatal("a refused update cleared the credential")
	}

	st, _, _ := f.s.Server(ctx, "st")
	if _, _, err := f.s.ChangeServer(ctx, "st", ServerChange{Definition: &st}); err == nil {
		t.Fatal("a stdio definition accepted")
	}
	conv := httpServer("st")
	conv.Kind = core.KindGranted
	if _, _, err := f.s.ChangeServer(ctx, "st", ServerChange{Definition: &conv}); err == nil || !strings.Contains(err.Error(), "stdio server") {
		t.Fatalf("a stored stdio server converted: %v", err)
	}
	// A stdio server's enabled state and credentials can change.
	if got, _, err := f.s.ChangeServer(ctx, "st", ServerChange{Enabled: &off, Credentials: map[string]*string{"apikey": value("stdio-secret")}}); err != nil || got.Enabled || got.Transport != core.TransportStdio {
		t.Fatalf("stdio enabled and credential: %+v %v", got, err)
	}
	ghost := httpServer("ghost")
	if _, _, err := f.s.ChangeServer(ctx, "ghost", ServerChange{Definition: &ghost}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing server: %v", err)
	}
}

func TestCreateServerWithCredentials(t *testing.T) {
	f := newFixture(t)
	if _, err := f.s.CreateServerWithCredentials(ctx, httpServer("web"), map[string]string{"other": "x"}); err == nil {
		t.Fatal("undeclared credential accepted")
	}
	if _, ok, _ := f.s.Server(ctx, "web"); ok {
		t.Fatal("a refused install created the server")
	}
	if _, err := f.s.CreateServerWithCredentials(ctx, httpServer("web"), map[string]string{"token": "a\nb"}); err == nil {
		t.Fatal("bad credential value accepted")
	}
	f.rec.take()
	if _, err := f.s.CreateServerWithCredentials(ctx, httpServer("web"), map[string]string{"token": "secret"}); err != nil {
		t.Fatal(err)
	}
	if creds, _ := f.s.Credentials(ctx, "web"); creds["token"] != "secret" {
		t.Fatalf("credentials: %v", creds)
	}
	if c := f.rec.take(); len(c) != 1 || c[0] != (core.Change{Kind: core.ChangeServer, Alias: "web"}) {
		t.Fatalf("changes: %+v", c)
	}
}
