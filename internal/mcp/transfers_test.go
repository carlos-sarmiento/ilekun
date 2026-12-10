package mcp

// Synthetic authority/registration validation over real local HTTP and TLS.
// This does not exercise a deployed reverse proxy, auth gateway or Nebartva grants.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/internal/fakes"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type transferSignCall struct {
	in                                         core.Inbound
	service, method, path, contentType, digest string
}
type transferAttester struct {
	*fakes.Attester
	mu    sync.Mutex
	calls []transferSignCall
}

func (a *transferAttester) SignHTTPTransfer(_ context.Context, in core.Inbound, service, method, path, contentType, digest, key string) (string, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, transferSignCall{in, service, method, path, contentType, digest})
	return "sensitive-synthetic-signature", time.Now().Unix() + 30, nil
}
func (a *transferAttester) count() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.calls) }
func enableTransferSigner(e *env) *transferAttester {
	a := &transferAttester{Attester: e.att}
	e.engine().opts.Attester = a
	return a
}
func transferRegistration(alias string) core.Server {
	return core.Server{Alias: alias, Kind: core.KindNebartva, Transport: core.TransportHTTP, URL: "https://files.example.test/mcp", NebartvaService: "files", Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1, HTTPTransfers: core.HTTPTransfers{Enabled: true, Origin: "https://files.example.test", Access: "read_write"}}
}
func signingArgs() map[string]any {
	return map[string]any{"server": "files", "method": "GET", "path_query": "/mcp/transfers/12345678-1234-1234-1234-123456789abc/content", "content_type": "application/octet-stream", "body_sha256": filetransfers.Digest(nil)}
}
func transferCall(t *testing.T, e *env, token, name string, args map[string]any) *wire.Message {
	t.Helper()
	header, msg := modern(2, "tools/call", map[string]any{"name": name, "arguments": args}, nil)
	response := e.post(token, header, msg)
	if response.last() == nil {
		t.Fatalf("no response: HTTP%d", response.status)
	}
	return response.last()
}
func transferSuccess(t *testing.T, msg *wire.Message) wire.Object {
	t.Helper()
	if msg.Error != nil {
		t.Fatalf("tool RPC error: %v", msg.Error)
	}
	obj := wire.MustObject(msg.Result)
	if obj.Bool("isError") {
		t.Fatalf("tool failed: %s", obj.Raw())
	}
	return obj.Obj("structuredContent")
}
func transferDenied(t *testing.T, msg *wire.Message) {
	t.Helper()
	if msg.Error == nil && !wire.MustObject(msg.Result).Bool("isError") {
		t.Fatal("signing unexpectedly allowed")
	}
}

func TestTransferToolsSelfScopedWithoutManagementAssignment(t *testing.T) {
	for _, version := range []string{"", "2025-11-25", "2025-06-18"} {
		t.Run(version, func(t *testing.T) {
			e := newEnv(t)
			enableTransferSigner(e)
			tok, _ := e.principal("alice")
			cs := e.connect(tok, version, nil)
			names := toolNames(t, cs)
			if !slices.Contains(names, fileServicesTool) || !slices.Contains(names, signHTTPTool) || slices.Contains(names, "ilekun__list_servers") {
				t.Fatal("self tools require or expose management")
			}
			res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: fileServicesTool, Arguments: map[string]any{}})
			if err != nil || res.IsError {
				t.Fatal("file_services needs a management grant")
			}
			for _, call := range e.auth.Calls() {
				if call.Capability != nil {
					t.Fatal("self discovery requested management capability")
				}
			}

		})
	}
}

func TestTransferSigningAssignmentPolicyAndExactBindings(t *testing.T) {
	e := newEnv(t)
	att := enableTransferSigner(e)
	token, p := e.principal("alice")
	srv := transferRegistration("files")
	e.cat.SetServer(srv)
	transferDenied(t, transferCall(t, e, token, signHTTPTool, signingArgs()))
	e.cat.Assign(p.ID, "files")
	result := transferSuccess(t, transferCall(t, e, token, signHTTPTool, signingArgs()))
	if result.String("url") != "https://files.example.test"+signingArgs()["path_query"].(string) || result.String("header_name") != "Nebartva-Request" {
		t.Fatal("wrong signing destination")
	}
	if att.count() != 1 || att.calls[0].in.Principal.TokenID != p.TokenID || att.calls[0].service != "files" || att.calls[0].digest != filetransfers.Digest(nil) {
		t.Fatal("principal/session/audience/digest changed")
	}
	for _, mutate := range []func(map[string]any){
		func(v map[string]any) { v["url"] = "https://evil.test" },
		func(v map[string]any) { v["path_query"] = "https://evil.test/mcp" },
		func(v map[string]any) { v["path_query"] = "/mcp" },
		func(v map[string]any) {
			v["path_query"] = "/mcp/transfers/12345678-1234-1234-1234-123456789abc/content?length=1&offset=0"
		},
		func(v map[string]any) { v["body_sha256"] = strings.Repeat("a", 64) },
		func(v map[string]any) { v["body_sha256"] = filetransfers.Digest([]byte("changed")) },
		func(v map[string]any) { v["method"] = "DELETE" },
		func(v map[string]any) { v["audience"] = "other" },
		func(v map[string]any) { v["idempotency_key"] = " secret\n" },
	} {
		args := signingArgs()
		mutate(args)
		transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	}
	if att.count() != 1 {
		t.Fatal("invalid request reached signer")
	}
	for _, mutate := range []func(*core.Server){
		func(s *core.Server) { s.HTTPTransfers.Enabled = false },
		func(s *core.Server) { s.Enabled = false },
		func(s *core.Server) { s.Kind = core.KindOpen },
		func(s *core.Server) { s.HTTPTransfers.Origin = "http://files.example.test" },
	} {
		bad := srv
		mutate(&bad)
		bad.Revision++
		e.cat.SetServer(bad)
		transferDenied(t, transferCall(t, e, token, signHTTPTool, signingArgs()))
	}
	e.cat.SetServer(srv)
	e.cat.Unassign(p.ID, "files")
	transferDenied(t, transferCall(t, e, token, signHTTPTool, signingArgs()))
	e.cat.Assign(p.ID, "files")
	e.auth.Revoke(token)
	header, msg := modern(2, "tools/call", map[string]any{"name": signHTTPTool, "arguments": signingArgs()}, nil)
	if response := e.post(token, header, msg); response.status != http.StatusUnauthorized {
		t.Fatal("revoked token authenticated")
	}
}

func TestTransferSigningLeavesContentTypePolicyToResource(t *testing.T) {
	e := newEnv(t)
	att := enableTransferSigner(e)
	token, principal := e.principal("alice")
	e.cat.SetServer(transferRegistration("files"))
	e.cat.Assign(principal.ID, "files")
	for _, contentType := range []string{"image/jpeg", "text/plain; charset=utf-8", "service-defined", ""} {
		args := signingArgs()
		args["method"] = "PUT"
		args["body_sha256"] = filetransfers.Digest([]byte("photo bytes"))
		args["content_type"] = contentType
		transferSuccess(t, transferCall(t, e, token, signHTTPTool, args))
		if got := att.calls[att.count()-1].contentType; got != contentType {
			t.Fatalf("content type changed: got %q, want %q", got, contentType)
		}
	}
}

func TestTransferReadOnlyAliasDoesNotInheritFullAlias(t *testing.T) {
	e := newEnv(t)
	att := enableTransferSigner(e)
	token, p := e.principal("alice")
	read := transferRegistration("files")
	read.HTTPTransfers.Access = "read"
	e.cat.SetServer(read)
	full := transferRegistration("full")
	e.cat.SetServer(full)
	e.cat.Assign(p.ID, "files")
	transferSuccess(t, transferCall(t, e, token, signHTTPTool, signingArgs()))
	for _, method := range []string{"PUT", "POST"} {
		args := signingArgs()
		args["method"] = method
		if method == "POST" {
			args["path_query"] = strings.Replace(args["path_query"].(string), "content", "complete", 1)
		}
		transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	}
	args := signingArgs()
	args["server"] = "full"
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	if att.count() != 1 {
		t.Fatal("readonly or unassigned full alias signed a mutation")
	}
}

func TestTransferProfileAssignmentIsRechecked(t *testing.T) {
	e := newEnv(t)
	att := enableTransferSigner(e)
	token, p := e.principal("alice")
	e.cat.SetServer(transferRegistration("files"))
	e.cat.Assign(p.ID, "files")
	e.cat.AddProfile(p.ID, "hooks")
	cs := e.connectAt("/mcp/p/hooks", token, "", nil)
	res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: signHTTPTool, Arguments: signingArgs()})
	if err == nil && !res.IsError {
		t.Fatal("main assignment leaked into profile")
	}
	e.cat.Assign(p.ID+"@hooks", "files")
	res, err = cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: signHTTPTool, Arguments: signingArgs()})
	if err != nil || res.IsError {
		t.Fatalf("profile sign failed: %v", err)
	}
	if att.calls[0].in.Principal.Profile != "hooks" || att.calls[0].in.Principal.TokenID != p.TokenID {
		t.Fatal("profile changed identity")
	}
	e.cat.Unassign(p.ID+"@hooks", "files")
	res, err = cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: signHTTPTool, Arguments: signingArgs()})
	if err == nil && !res.IsError {
		t.Fatal("removed assignment still signed")
	}
}

func fileCapability() filetransfers.Capability {
	return filetransfers.Capability{Role: "resource", Upload: true, Download: true, Auth: "nebartva-request", ChunkSizeBytes: filetransfers.ChunkSize, MaxFileBytes: 1024, Tools: filetransfers.Tools{PrepareUpload: "files_prepare_upload", Status: "files_transfer_status", Release: "files_release_transfer"}}
}
func transferDiscoveryFixture(t *testing.T, era string) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		var msg struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&msg) != nil {
			w.WriteHeader(400)
			return
		}
		if msg.Method == "notifications/initialized" {
			w.WriteHeader(204)
			return
		}
		caps := map[string]any{"tools": map[string]any{}, "extensions": map[string]any{filetransfers.ExtensionID: fileCapability()}}
		result := map[string]any{}
		switch msg.Method {
		case "server/discover":
			if era == "legacy" {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32601, "message": "legacy"}})
				return
			}
			result = map[string]any{"serverInfo": map[string]string{"name": "files", "version": "1"}, "supportedVersions": []string{"2026-07-28"}, "capabilities": caps}
		case "initialize":
			result = map[string]any{"serverInfo": map[string]string{"name": "files", "version": "1"}, "protocolVersion": "2025-11-25", "capabilities": caps}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "files_transfer_status", "inputSchema": map[string]any{"type": "object"}}}}
		default:
			result = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestTransferDiscoveryTLSBothErasFiltersAndRewrites(t *testing.T) {
	for _, era := range []string{"modern", "legacy"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			enableTransferSigner(e)
			token, p := e.principal("alice")
			upstream := transferDiscoveryFixture(t, era)
			e.engine().http = upstream.Client()
			server := transferRegistration("files")
			server.URL = upstream.URL
			server.HTTPTransfers.Origin = upstream.URL
			server.HTTPTransfers.Access = "read"
			e.cat.SetServer(server)
			e.cat.Assign(p.ID, "files")
			hidden := server
			hidden.Alias = "hidden"
			e.cat.SetServer(hidden)
			broken := server
			broken.Alias = "broken"
			broken.URL = "https://127.0.0.1:1/mcp"
			e.cat.SetServer(broken)
			e.cat.Assign(p.ID, "broken")
			disabled := server
			disabled.Alias = "disabled"
			disabled.HTTPTransfers.Enabled = false
			e.cat.SetServer(disabled)
			e.cat.Assign(p.ID, "disabled")
			result := transferSuccess(t, transferCall(t, e, token, fileServicesTool, map[string]any{}))
			services, err := filetransfers.ParseFileServices(result.Raw())
			if err != nil {
				t.Fatal(err)
			}
			if len(services.Services) != 1 || services.Services[0].Server != "files" || services.Services[0].Capabilities.Upload || services.Services[0].Capabilities.Tools.PrepareUpload != "" || services.Services[0].Capabilities.Tools.Status != "files__files_transfer_status" || len(services.Unavailable) != 1 || services.Unavailable[0] != "broken" {
				t.Fatal("discovery leaked or failed to rewrite an assigned service")
			}
			e.cat.Unassign(p.ID, "files")
			result = transferSuccess(t, transferCall(t, e, token, fileServicesTool, map[string]any{}))
			services, err = filetransfers.ParseFileServices(result.Raw())
			if err != nil || len(services.Services) != 0 {
				t.Fatal("discovery cache leaked removed assignment")
			}
		})
	}
}

// companionFixture is a TLS Nebartva-kind upstream whose initialize
// capabilities advertise *ad as the companion-http extension (none when
// nil). It counts initializations.
func companionFixture(t *testing.T, ad *atomic.Pointer[json.RawMessage], inits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&msg) != nil {
			w.WriteHeader(400)
			return
		}
		if msg.Method == "notifications/initialized" {
			w.WriteHeader(204)
			return
		}
		caps := map[string]any{"tools": map[string]any{}, "extensions": map[string]any{"io.modelcontextprotocol/skills": map[string]any{}}}
		if raw := ad.Load(); raw != nil {
			caps["extensions"].(map[string]any)[core.CompanionExtensionID] = *raw
		}
		var result any
		switch msg.Method {
		case "server/discover":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32601, "message": "Method not found"}})
			return
		case "initialize":
			inits.Add(1)
			result = map[string]any{"serverInfo": map[string]string{"name": "passwords", "version": "1"}, "protocolVersion": "2025-03-26", "capabilities": caps}
		case "tools/list":
			result = map[string]any{"tools": []any{}}
		default:
			result = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestCompanionSigningFollowsTheServersAdvertisement(t *testing.T) {
	e := newEnv(t)
	att := enableTransferSigner(e)
	token, principal := e.principal("alice")
	var ad atomic.Pointer[json.RawMessage]
	var inits atomic.Int32
	advertise := func(v string) {
		raw := json.RawMessage(v)
		ad.Store(&raw)
	}
	advertise(`{"routes":["POST /v1/password/prepare","POST /v1/password/acquire"]}`)
	upstream := companionFixture(t, &ad, &inits)
	e.engine().http = upstream.Client()
	srv := transferRegistration("passwords")
	srv.URL = upstream.URL + "/mcp"
	srv.NebartvaService = "passvault"
	srv.HTTPTransfers = core.HTTPTransfers{}
	e.cat.SetServer(srv)
	args := map[string]any{"server": "passwords", "method": "POST", "path_query": "/v1/password/prepare", "content_type": "application/json", "body_sha256": filetransfers.Digest([]byte("encrypted-recipient-request")), "idempotency_key": "12345678-1234-1234-1234-123456789abc"}
	// Unassigned: refused before Ilekun contacts the server.
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	if inits.Load() != 0 {
		t.Fatal("contacted the server for an unassigned caller")
	}
	e.cat.Assign(principal.ID, "passwords")
	for _, path := range []string{"/v1/password/prepare", "/v1/password/acquire"} {
		args["path_query"] = path
		result := transferSuccess(t, transferCall(t, e, token, signHTTPTool, args))
		if result.String("url") != upstream.URL+path {
			t.Fatalf("signed for %q, not the registration origin", result.String("url"))
		}
	}
	if att.count() != 2 || att.calls[0].service != "passvault" || att.calls[0].in.Principal.TokenID != principal.TokenID {
		t.Fatal("identity or audience changed")
	}
	if seen, ok := e.engine().CompanionRoutes("passwords"); !ok || len(seen.Routes) != 2 || seen.Origin != upstream.URL {
		t.Fatalf("advertisement not recorded: %+v", seen)
	}
	for _, target := range []string{"/v1/records/commit", "/v1/password/acquire?x=1", "/v1/password/%61cquire", "//v1/password/acquire", "/v1/password/../password/acquire"} {
		args["path_query"] = target
		transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	}
	args["path_query"] = "/v1/password/acquire"
	args["content_type"] = "text/plain"
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	args["content_type"] = "application/json"
	args["idempotency_key"] = ""
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	args["idempotency_key"] = "operation"
	if att.count() != 2 {
		t.Fatal("forbidden request reached signer")
	}

	// A new definition reconnects and reads the advertisement again: a
	// server that stops advertising, or advertises something malformed or
	// naming another origin, gets nothing signed.
	for i, v := range []string{`null`, `{"routes":["POST /v1/password/prepare"]}`, `{"routes":["POST /v1/*"]}`, `{"routes":["POST /v1/password/acquire"],"origin":"https://evil.example"}`} {
		advertise(v)
		srv.Revision = int64(10 + i)
		e.cat.SetServer(srv)
		transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	}
	if att.count() != 2 {
		t.Fatal("signed a route the server no longer advertises")
	}
	advertise(`{"routes":["POST /v1/password/acquire"]}`)
	srv.Revision = 20
	e.cat.SetServer(srv)
	transferSuccess(t, transferCall(t, e, token, signHTTPTool, args))

	// Only Nebartva-kind HTTPS registrations sign.
	plain := srv
	plain.Kind = core.KindOpen
	plain.NebartvaService = ""
	plain.Revision = 21
	e.cat.SetServer(plain)
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	e.cat.SetServer(srv)
	e.cat.Unassign(principal.ID, "passwords")
	transferDenied(t, transferCall(t, e, token, signHTTPTool, args))
	if att.count() != 3 {
		t.Fatal("signed after the registration or assignment changed")
	}
}
