package store

import (
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"testing"
)

func TestTransferPolicyDefaultsPersistsAndInvalidates(t *testing.T) {
	f := newFixture(t)
	srv := core.Server{Description: "Test MCP server.", Alias: "files", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://files.example.test/mcp", NebartvaService: "files", Enabled: true}
	created, err := f.s.CreateServer(ctx, srv)
	if err != nil {
		t.Fatal(err)
	}
	if created.HTTPTransfers.Enabled {
		t.Fatal("existing servers must default disabled")
	}
	created.HTTPTransfers = core.HTTPTransfers{Enabled: true, Origin: "https://files.example.test", Access: "read"}
	changed, err := f.s.UpdateServer(ctx, created)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Revision <= created.Revision {
		t.Fatal("policy change did not invalidate connection revision")
	}
	f.s.Close()
	reopened := f.open(t)
	actual, ok, err := reopened.Server(ctx, "files")
	if err != nil || !ok || actual.HTTPTransfers != changed.HTTPTransfers {
		t.Fatal("policy did not persist")
	}
}

func TestTransferPolicyRejectsUnsafeRegistration(t *testing.T) {
	valid := NormalizeServer(core.Server{Description: "Test MCP server.", Alias: "files", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://files.example.test/mcp", NebartvaService: "files", HTTPTransfers: core.HTTPTransfers{Enabled: true, Origin: "https://files.example.test", Access: "read"}})
	if err := ValidateServer(valid); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*core.Server){
		func(s *core.Server) { s.Kind = core.KindOpen; s.NebartvaService = "" },
		func(s *core.Server) { s.HTTPTransfers.Origin = "http://files.example.test" },
		func(s *core.Server) { s.HTTPTransfers.Origin = "https://files.example.test/mcp" },
		func(s *core.Server) { s.HTTPTransfers.Origin = "https://evil@files.example.test" },
		func(s *core.Server) { s.HTTPTransfers.Access = "write" },
		func(s *core.Server) { s.NebartvaService = "" },
	} {
		bad := valid
		change(&bad)
		if ValidateServer(bad) == nil {
			t.Fatal("unsafe transfer policy accepted")
		}
	}
}
