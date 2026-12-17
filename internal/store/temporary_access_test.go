package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

func TestNewRegistrationsRequireDescription(t *testing.T) {
	f := newFixture(t)
	for _, srv := range []core.Server{httpServer("http"), stdioServer("stdio")} {
		for _, description := range []string{"", " \t\n\u2003 "} {
			srv.Description = description
			_, err := f.s.CreateServer(ctx, srv)
			var validation *ValidationError
			if !errors.As(err, &validation) || !strings.Contains(err.Error(), "description is required") {
				t.Fatalf("%s with blank description: %v", srv.Alias, err)
			}
			if _, exists, _ := f.s.Server(ctx, srv.Alias); exists {
				t.Fatal("rejected registration was persisted")
			}
		}
		srv.Description = "  Public MCP tools.\r\nSecond line.  "
		created, err := f.s.CreateServer(ctx, srv)
		if err != nil || created.Description != "Public MCP tools.\nSecond line." {
			t.Fatalf("description not saved and trimmed: %+v %v", created, err)
		}
	}
	// Simulate a preexisting registration from before descriptions were required.
	if _, err := f.s.db.Exec(`UPDATE servers SET description = '' WHERE alias = 'http'`); err != nil {
		t.Fatal(err)
	}
	enabled := false
	if _, _, err := f.s.ChangeServer(ctx, "http", ServerChange{Enabled: &enabled}); err != nil {
		t.Fatalf("legacy registration cannot be edited: %v", err)
	}
}

func TestPublicDescriptionAndAccessAssignments(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	srv, err := f.s.CreateServer(ctx, core.Server{Alias: "public", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://example.test/mcp", Description: "Public tools", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	revision := srv.Revision
	for _, description := range []string{"Updated tools", "First line\nSecond line", ""} {
		changed, _, err := f.s.ChangeServer(ctx, "public", ServerChange{Description: &description})
		if err != nil || changed.Description != description || changed.Revision <= revision {
			t.Fatalf("description update: %+v %v", changed, err)
		}
		revision = changed.Revision
	}
	for _, description := range []string{strings.Repeat("x", 1001), "line\x00break", "line\tbreak", "line\rbreak", string([]byte{0xff})} {
		if _, _, err := f.s.ChangeServer(ctx, "public", ServerChange{Description: &description}); err == nil {
			t.Fatal("invalid description accepted")
		}
	}
	if _, err := f.s.AddProfile(ctx, "agent-a", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AddProfile(ctx, "agent-a-other", "hooks", ""); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"agent-a", "agent-a@hooks", "agent-ax", "agent-a-other@hooks"} {
		if _, err := f.s.Assign(ctx, key, BuiltinAccess); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := f.s.CatalogsAssigned(ctx, "agent-a", BuiltinAccess)
	if err != nil || len(keys) != 2 || keys[0] != "agent-a" || keys[1] != "agent-a@hooks" {
		t.Fatalf("imprecise principal match: %v %v", keys, err)
	}
	if _, err := f.s.CreateServer(ctx, core.Server{Description: "Test MCP server.", Alias: BuiltinAccess, Kind: core.KindOpen, Transport: core.TransportHTTP, URL: "https://example.test"}); err == nil {
		t.Fatal("reserved alias accepted")
	}
}
