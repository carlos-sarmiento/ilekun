// Package access exposes assigned-only MCP discovery and temporary activation.
package access

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

const Alias = store.BuiltinAccess
const Capability = "ilekun.mcp.access"

type Engine interface {
	ActivateTemporary(context.Context, core.Principal, core.Server, core.Decision) (string, error)
	TemporaryActive(core.Principal, core.Server) bool
}
type Server struct {
	dir    core.Catalog
	engine Engine
}

func New(dir core.Catalog, engine Engine) *Server { return &Server{dir, engine} }
func (*Server) Alias() string                     { return Alias }
func (s *Server) Visible(ctx context.Context, p core.Principal) bool {
	if p.Kind != core.PrincipalAgent && p.Kind != core.PrincipalToken {
		return false
	}
	yes, err := s.dir.IsAssigned(ctx, p.CatalogKey(), Alias)
	return err == nil && yes
}
func (*Server) Tools(context.Context, core.Principal) ([]json.RawMessage, error) {
	return []json.RawMessage{
		json.RawMessage(`{"name":"list_available_servers","description":"List available MCP servers by name and public description only. Excludes servers assigned or already activated in this catalog. No management grant is required.","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}`),
		json.RawMessage(`{"name":"activate_server","description":"Activate an existing approved temporary Nebartva grant for one MCP across this principal's eligible sessions. First request service ilekun, type ilekun.mcp.access, payload {server: ALIAS}, scope agent, standing false, ttl_seconds at most 86400 using nebartva__request_grant. Existing MCP operation grants are still required.","inputSchema":{"type":"object","properties":{"server":{"type":"string","pattern":"^[a-z][a-z0-9]{0,15}$"}},"required":["server"],"additionalProperties":false},"annotations":{"readOnlyHint":false}}`),
	}, nil
}
func (*Server) Capability(name string, raw json.RawMessage) *core.Capability {
	if name != "activate_server" {
		return nil
	}
	var args struct {
		Server string `json:"server"`
	}
	_ = filetransfers.DecodeStrict(raw, &args)
	payload, _ := json.Marshal(args)
	return &core.Capability{Type: Capability, Payload: payload}
}
func (*Server) Call(context.Context, core.Inbound, string, json.RawMessage) (json.RawMessage, error) {
	return failure("authorization_context_required")
}
func result(value any) (json.RawMessage, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"structuredContent": json.RawMessage(b), "content": []map[string]string{{"type": "text", "text": string(b)}}})
}
func failure(message string) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": message}}})
}
func (s *Server) CallAuthorized(ctx context.Context, in core.Inbound, dec core.Decision, name string, raw json.RawMessage) (json.RawMessage, error) {
	p := in.Principal
	if !s.Visible(ctx, p) {
		return failure("temporary_access_not_available")
	}
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	switch name {
	case "list_available_servers":
		if filetransfers.DecodeStrict(raw, &struct{}{}) != nil {
			return failure("invalid_arguments")
		}
		servers, err := s.dir.ListServers(ctx)
		if err != nil {
			return failure("catalog_unavailable")
		}
		type item struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		items := []item{}
		for _, srv := range servers {
			if !srv.Enabled || !srv.TemporaryAccessAllowed() || store.ReservedAlias(srv.Alias) {
				continue
			}
			assigned, err := s.dir.IsAssigned(ctx, p.CatalogKey(), srv.Alias)
			if err != nil {
				return failure("catalog_unavailable")
			}
			if !assigned && !s.engine.TemporaryActive(p, srv) {
				items = append(items, item{srv.Alias, srv.Description})
			}
		}
		if !s.Visible(ctx, p) {
			return failure("temporary_access_not_available")
		}
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		return result(map[string]any{"servers": items})
	case "activate_server":
		var args struct {
			Server string `json:"server"`
		}
		if filetransfers.DecodeStrict(raw, &args) != nil || !store.ValidAlias(args.Server) {
			return failure("invalid_arguments")
		}
		if !dec.Allowed || dec.GrantID == "" {
			return failure("temporary_access_grant_required")
		}
		srv, found, err := s.dir.Server(ctx, args.Server)
		if err != nil {
			return failure("catalog_unavailable")
		}
		if !found || !srv.Enabled || !srv.TemporaryAccessAllowed() || store.ReservedAlias(args.Server) {
			return failure("server_not_available")
		}
		status, err := s.engine.ActivateTemporary(ctx, p, srv, dec)
		if err != nil {
			return failure("temporary_access_unavailable")
		}
		return result(map[string]any{"server": srv.Alias, "status": status, "expires_at": dec.ExpiresAt})
	default:
		return failure("unknown_tool")
	}
}
