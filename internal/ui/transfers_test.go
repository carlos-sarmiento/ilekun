package ui

import (
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"testing"
)

func TestServerFormPreservesTransferPolicy(t *testing.T) {
	old := core.Server{Alias: "files", Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://files.example.test/mcp", NebartvaService: "files", HTTPTransfers: core.HTTPTransfers{Enabled: true, Origin: "https://files.example.test", Access: "read"}}
	form := formFromServer(old)
	form.DisplayName = "Renamed files"
	changed, err := form.toServer(old)
	if err != nil || changed.HTTPTransfers != old.HTTPTransfers {
		t.Fatal("ordinary form edit lost transfer policy")
	}
	form.Kind = "open"
	changed, err = form.toServer(old)
	if err != nil || changed.HTTPTransfers.Enabled {
		t.Fatal("non-Nebartva form kept signing policy")
	}
}
