package manage

import (
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

func TestTransferPolicyIsStrictAndKindChangeClearsIt(t *testing.T) {
	s, st := setup(t)
	for _, policy := range []string{
		`null`,
		`{"origin":"https://files.example","access":"read"}`,
		`{"Enabled":true,"origin":"https://files.example","access":"read"}`,
		`{"enabled":null,"origin":"https://files.example","access":"read"}`,
		`{"enabled":true,"origin":"https://files.example","access":"read","extra":true}`,
	} {
		result, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"files","kind":"nebartva","url":"https://files.example/mcp","nebartva_service":"files","http_transfers":`+policy+`}`)
		if !result.IsError {
			t.Fatalf("accepted invalid policy %s: %s", policy, raw)
		}
		if _, exists, _ := st.Server(ctx, "files"); exists {
			t.Fatal("invalid policy created a registration")
		}
	}
	result, raw := call(t, s, codex, "install_server", `{"description":"Test MCP server.","server":"files","kind":"nebartva","url":"https://files.example/mcp","nebartva_service":"files","http_transfers":{"enabled":true,"origin":"https://files.example","access":"read"}}`)
	if result.IsError {
		t.Fatal(raw)
	}
	result, raw = call(t, s, codex, "update_server", `{"server":"files","display_name":"Renamed"}`)
	if result.IsError {
		t.Fatal(raw)
	}
	saved, _, _ := st.Server(ctx, "files")
	if !saved.HTTPTransfers.Enabled || saved.HTTPTransfers.Access != "read" {
		t.Fatal("ordinary edit dropped explicit policy")
	}
	result, raw = call(t, s, codex, "update_server", `{"server":"files","kind":"open"}`)
	if result.IsError {
		t.Fatal(raw)
	}
	saved, _, _ = st.Server(ctx, "files")
	if saved.Kind != core.KindOpen || saved.HTTPTransfers != (core.HTTPTransfers{}) {
		t.Fatal("kind change retained unsupported signing policy")
	}
}

func TestCompanionPolicyIsNotAnOperatorSetting(t *testing.T) {
	s, _ := setup(t)
	// Companion routes come from the server's advertisement only.
	res, _ := call(t, s, codex, "install_server", `{"server":"passwords","description":"Password broker","kind":"nebartva","url":"https://passwords.example/mcp","nebartva_service":"passvault","http_requests":{"enabled":true,"origin":"https://passwords.example","routes":["POST /v1/password/acquire"]}}`)
	if !res.IsError {
		t.Fatal("http_requests accepted")
	}
	res, raw := call(t, s, codex, "install_server", `{"server":"passwords","description":"Password broker","kind":"nebartva","url":"https://passwords.example/mcp","nebartva_service":"passvault"}`)
	if res.IsError {
		t.Fatal(raw)
	}
	res, _ = call(t, s, codex, "update_server", `{"server":"passwords","http_requests":{"enabled":false,"origin":"","routes":[]}}`)
	if !res.IsError {
		t.Fatal("http_requests accepted on update")
	}
}
