package manage

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

// checkTimeout bounds check_server, like "Check now" in the UI.
const checkTimeout = 50 * time.Second

const (
	serverOnlySchema = `{"type":"object","properties":{"server":{"type":"string","description":"Server alias."}},"required":["server"],"additionalProperties":false}`
)

// serverFields are the server form's HTTP fields, shared by the
// install and update schemas.
func serverFields(install bool) map[string]any {
	alias := "Server alias."
	if install {
		alias = "Alias of the new server, ^[a-z][a-z0-9]{0,15}$. Its tools appear as \"<alias>__<tool>\"."
	}
	return map[string]any{
		"http_transfers": map[string]any{"type": "object", "additionalProperties": false,
			"properties":  map[string]any{"enabled": map[string]any{"type": "boolean"}, "origin": map[string]any{"type": "string"}, "access": map[string]any{"type": "string", "enum": []string{"read", "read_write"}}},
			"required":    []string{"enabled", "origin", "access"},
			"description": "Explicit file-transfer policy; disabled by default. Only Nebartva HTTP registrations. Origin is exact HTTPS with no path."},
		"server":                 map[string]any{"type": "string", "description": alias},
		"description":            map[string]any{"type": "string", "maxLength": 1000, "description": "Public plain-text catalog description. Never include secrets."},
		"allow_temporary_access": map[string]any{"type": "boolean", "description": "Allow temporary MCP access grants. New registrations default to true; omitted updates preserve the current value. When false, only explicitly assigned catalogs can access this server."},
		"display_name":           map[string]any{"type": "string", "description": "Shown in the UI and the management tools. Defaults to the alias."},
		"kind": map[string]any{"type": "string", "enum": []string{"open", "granted", "nebartva"},
			"description": "open: assignment is access. granted: each call also needs an ilekun.server grant. nebartva: the upstream checks the caller's Nebartva attestation itself."},
		"transport": map[string]any{"type": "string", "enum": []string{"http"}, "description": "Only http. Stdio servers are set up in the operator UI."},
		"url":       map[string]any{"type": "string", "description": "The server's MCP endpoint. HTTPS, except for a loopback host; no credentials or fragment. The URL is not secret: get_server shows it, query string included, to every holder of ilekun.read, so send secrets in a credential header instead."},
		"credential_headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "Credential name to the HTTP header its value is sent in, for example {\"token\": \"Authorization\"}. Set values with credentials. Not for nebartva kind."},
		"nebartva_service": map[string]any{"type": "string", "description": "nebartva kind only: the upstream's Nebartva service ID."},
		"generation": map[string]any{"type": "string", "enum": []string{store.GenerationAuto, store.GenerationModern, store.GenerationLegacy},
			"description": "MCP protocol generation. auto, the default, probes."},
		"isolation": map[string]any{"type": "string", "enum": []string{store.IsolationShared, store.IsolationPerPrincipal, store.IsolationPerProfile},
			"description": "shared, the default: one upstream connection for every principal. per_principal: one connection each. per_profile, Nebartva http servers only: one connection per (principal, profile), reaching the upstream at <url>/p/<profile> so it can serve that profile's own tools under the same verified agent."},
	}
}

func mustSchema(properties map[string]any, required ...string) json.RawMessage {
	b, err := json.Marshal(map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false})
	if err != nil {
		panic(err)
	}
	return b
}

// toolGrantsSchema is a granted server's whole grant policy.
var toolGrantsSchema = map[string]any{"type": "object", "additionalProperties": false, "required": []string{"grants", "tools"},
	"description": "granted kind only. Replaces the server's grant policy. A tool needs the grant tools names for it; a tool not named there needs what unassigned says: by default (\"hint\") read when its readOnlyHint is true and write otherwise. \"closed\" means no grant opens the tool: nobody can call it and it isn't listed. grants are the server's own grants besides read and write; a tool assigned one is covered only by it, never by read or write. An agent asks for one as the ilekun.server capability {\"server\": alias, \"access\": <grant name>}. Changing a tool's grant takes effect on the next call. get_server shows the current policy and the grant each tool needs.",
	"properties": map[string]any{
		"grants": map[string]any{"type": "array", "maxItems": 32, "items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"name", "description"},
			"properties": map[string]any{
				"name":        map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,31}$", "description": "Not read, write, closed or hint."},
				"description": map[string]any{"type": "string", "minLength": 1, "maxLength": 300, "description": "What the grant allows, shown to the approver."},
			}}},
		"tools": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "Upstream tool name (without the alias prefix) to read, write, closed or a named grant."},
		"unassigned": map[string]any{"type": "string", "description": "What tools not in tools need: \"hint\" (default), \"closed\", read, write or a named grant (a catch-all grant)."},
	}}

var (
	installSchema = func() json.RawMessage {
		p := serverFields(true)
		p["description"].(map[string]any)["minLength"] = 1
		p["enabled"] = map[string]any{"type": "boolean", "description": "Defaults to true."}
		p["credentials"] = map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "Values of credentials declared in credential_headers, by name. Write-only: never shown back."}
		return mustSchema(p, "server", "description", "kind", "url")
	}()
	updateSchema = func() json.RawMessage {
		p := serverFields(false)
		p["tool_grants"] = toolGrantsSchema
		p["enabled"] = map[string]any{"type": "boolean", "description": "Turn the server on or off. A disabled server disappears from every catalog and keeps its definition, credentials and assignments."}
		p["credentials"] = map[string]any{"type": "object", "additionalProperties": map[string]any{"type": []string{"string", "null"}},
			"description": "Credentials to set (a value) or clear (null), by declared name. Write-only: values are never shown back. Applied after the definition change, so they are kept when the URL moves to another origin."}
		return mustSchema(p, "server")
	}()
)

// serverDetail is get_server's view of an installed server. It carries no
// credential values; a stdio server's environment is shown by name only.
type serverDetail struct {
	Alias                string             `json:"alias"`
	DisplayName          string             `json:"display_name"`
	Description          string             `json:"description"`
	AllowTemporaryAccess bool               `json:"allow_temporary_access"`
	Kind                 core.ServerKind    `json:"kind"`
	Transport            core.Transport     `json:"transport"`
	URL                  string             `json:"url,omitempty"`
	Command              []string           `json:"command,omitempty"`
	EnvNames             []string           `json:"env_names,omitempty"`
	NebartvaService      string             `json:"nebartva_service,omitempty"`
	HTTPTransfers        core.HTTPTransfers `json:"http_transfers"`
	// Companion is the companion HTTP routes the server advertised; Ilekun
	// signs exactly these. Absent until Ilekun has seen them.
	Companion   *companionView   `json:"companion_http,omitempty"`
	Generation  string           `json:"generation"`
	Isolation   string           `json:"isolation"`
	Enabled     bool             `json:"enabled"`
	Credentials []credentialView `json:"credentials"`
	// ToolGrants is a granted server's grant policy.
	ToolGrants *core.ToolGrants `json:"tool_grants,omitempty"`
	Health     *healthView      `json:"health,omitempty"`
	Tools      *toolsView       `json:"tools,omitempty"`
}

type companionView struct {
	// Routes are the advertised "METHOD /path" pairs Ilekun signs; empty
	// when the server advertises none.
	Routes []string  `json:"routes"`
	Origin string    `json:"origin"`
	SeenAt time.Time `json:"seen_at"`
}

type toolsView struct {
	ListedAt time.Time `json:"listed_at"`
	// ListedFor is who the listing was made for; empty when Ilekun listed
	// the server itself.
	ListedFor string     `json:"listed_for,omitempty"`
	Tools     []toolView `json:"tools"`
}

type toolView struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	ReadOnly    bool   `json:"read_only"`
	// Access is the ilekun.server access a call needs, for granted servers.
	Access string `json:"access,omitempty"`
}

func (s *Server) detail(ctx context.Context, srv core.Server) (serverDetail, error) {
	statuses, err := s.store.CredentialStatuses(ctx, srv.Alias)
	if err != nil {
		return serverDetail{}, err
	}
	d := serverDetail{Alias: srv.Alias, DisplayName: srv.DisplayName, Description: srv.Description, AllowTemporaryAccess: srv.TemporaryAccessAllowed(), Kind: srv.Kind, Transport: srv.Transport, URL: srv.URL,
		Command: srv.Command, NebartvaService: srv.NebartvaService, Generation: srv.Generation, Isolation: srv.Isolation,
		Enabled: srv.Enabled, HTTPTransfers: srv.HTTPTransfers, Credentials: make([]credentialView, 0, len(statuses))}
	if srv.Kind == core.KindGranted {
		grants := srv.ToolGrants
		d.ToolGrants = &grants
	}
	for name := range srv.Env {
		d.EnvNames = append(d.EnvNames, name)
	}
	sort.Strings(d.EnvNames)
	for _, c := range statuses {
		v := credentialView{Name: c.Name, Set: c.Set, SetAt: timePtr(c.SetAt)}
		if srv.Transport == core.TransportStdio {
			v.Variable = c.Target
		} else {
			v.Header = c.Target
		}
		d.Credentials = append(d.Credentials, v)
	}
	if h, ok := s.healthByAlias()[srv.Alias]; ok {
		d.Health = viewHealth(h)
	}
	if s.engine != nil {
		if l, ok := s.engine.ToolListing(srv.Alias); ok {
			d.Tools = &toolsView{ListedAt: l.At, ListedFor: l.PrincipalID, Tools: listedTools(l.Tools, srv)}
		}
		if r, ok := s.engine.(core.CompanionReader); ok {
			if ad, ok := r.CompanionRoutes(srv.Alias); ok {
				d.Companion = &companionView{Routes: append([]string{}, ad.Routes...), Origin: ad.Origin, SeenAt: ad.SeenAt}
			}
		}
	}
	return d, nil
}

func listedTools(raw []json.RawMessage, srv core.Server) []toolView {
	out := make([]toolView, 0, len(raw))
	for _, item := range raw {
		var t struct {
			Name        string `json:"name"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Annotations struct {
				ReadOnlyHint bool `json:"readOnlyHint"`
			} `json:"annotations"`
		}
		if json.Unmarshal(item, &t) != nil || t.Name == "" {
			continue
		}
		v := toolView{Name: t.Name, Title: t.Title, Description: t.Description, ReadOnly: t.Annotations.ReadOnlyHint}
		if srv.Kind == core.KindGranted {
			v.Access = store.ToolAccess(srv, v.Name, v.ReadOnly)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// installedServer reads the server argument of a tool that names one
// installed server and loads it.
func (s *Server) installedServer(ctx context.Context, alias string) (core.Server, json.RawMessage, error) {
	if alias == "" {
		res, err := toolError("server is required")
		return core.Server{}, res, err
	}
	if store.ReservedAlias(alias) {
		res, err := toolError("%q is a built-in server; list_servers describes it", alias)
		return core.Server{}, res, err
	}
	srv, ok, err := s.store.Server(ctx, alias)
	if err != nil {
		return core.Server{}, nil, err
	}
	if !ok {
		res, err := toolError("server %q does not exist", alias)
		return core.Server{}, res, err
	}
	return srv, nil, nil
}

type serverArg struct {
	Server string `json:"server"`
}

func (s *Server) getServer(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args serverArg
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	srv, res, err := s.installedServer(ctx, args.Server)
	if res != nil || err != nil {
		return res, err
	}
	d, err := s.detail(ctx, srv)
	if err != nil {
		return nil, err
	}
	return result(map[string]any{"server": d})
}

func (s *Server) checkServer(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args serverArg
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	srv, res, err := s.installedServer(ctx, args.Server)
	if res != nil || err != nil {
		return res, err
	}
	if s.engine == nil {
		return toolError("the MCP engine is not running, so the server can't be checked")
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	h, err := s.engine.CheckHealth(cctx, srv.Alias)
	cancel()
	if err != nil {
		return toolError("the check could not run: %v", err)
	}
	out := map[string]any{"server": srv.Alias, "health": viewHealth(h)}
	if !srv.Enabled {
		out["note"] = "The server is disabled, so it was not contacted."
	}
	return result(out)
}

// argsError is the error for arguments that don't decode. It never quotes
// the decoder's view of the input, which may contain a credential value.
const argsError = "invalid arguments: check the field names and types against the tool's input schema"

type installArgs struct {
	Server               string             `json:"server"`
	DisplayName          string             `json:"display_name"`
	Description          string             `json:"description"`
	AllowTemporaryAccess *bool              `json:"allow_temporary_access"`
	Kind                 core.ServerKind    `json:"kind"`
	Transport            core.Transport     `json:"transport"`
	URL                  string             `json:"url"`
	CredentialHeaders    map[string]string  `json:"credential_headers"`
	NebartvaService      string             `json:"nebartva_service"`
	HTTPTransfers        core.HTTPTransfers `json:"http_transfers"`
	Generation           string             `json:"generation"`
	Isolation            string             `json:"isolation"`
	Enabled              *bool              `json:"enabled"`
	Credentials          map[string]string  `json:"credentials"`
}

func (s *Server) installServer(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args installArgs
	if filetransfers.DecodeStrict(arguments, &args) != nil || !validTransferPolicyArgument(arguments) {
		return toolError(argsError)
	}
	if args.Transport == "" {
		args.Transport = core.TransportHTTP
	}
	if args.Transport == core.TransportStdio {
		return toolError("%s", stdioRefusal)
	}
	srv := core.Server{Alias: args.Server, DisplayName: args.DisplayName, Description: args.Description, Kind: args.Kind, Transport: args.Transport, URL: args.URL,
		CredentialHeaders: args.CredentialHeaders, NebartvaService: args.NebartvaService, Generation: args.Generation,
		AllowTemporaryAccess: args.AllowTemporaryAccess, HTTPTransfers: args.HTTPTransfers, Isolation: args.Isolation, Enabled: args.Enabled == nil || *args.Enabled}
	created, err := s.store.CreateServerWithCredentials(ctx, srv, args.Credentials)
	if err != nil {
		return storeError(err)
	}
	d, err := s.detail(ctx, created)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"server": d, "installed": true}
	var unset []string
	for _, c := range d.Credentials {
		if !c.Set {
			unset = append(unset, c.Name)
		}
	}
	if len(unset) > 0 {
		out["note"] = fmt.Sprintf("Set the declared credentials (%s) with update_server's credentials.", strings.Join(unset, ", "))
	}
	return result(out)
}

type updateArgs struct {
	Server               string              `json:"server"`
	DisplayName          *string             `json:"display_name"`
	Description          *string             `json:"description"`
	AllowTemporaryAccess *bool               `json:"allow_temporary_access"`
	Kind                 *core.ServerKind    `json:"kind"`
	Transport            *core.Transport     `json:"transport"`
	URL                  *string             `json:"url"`
	CredentialHeaders    *map[string]string  `json:"credential_headers"`
	NebartvaService      *string             `json:"nebartva_service"`
	HTTPTransfers        *core.HTTPTransfers `json:"http_transfers"`
	Generation           *string             `json:"generation"`
	Isolation            *string             `json:"isolation"`
	Enabled              *bool               `json:"enabled"`
	Credentials          map[string]*string  `json:"credentials"`
	ToolGrants           *toolGrantsArg      `json:"tool_grants"`
}

// toolGrantsArg is update_server's tool_grants; both fields are required,
// so a call can't clear one by leaving it out.
type toolGrantsArg struct {
	Grants     *[]core.NamedGrant `json:"grants"`
	Tools      *map[string]string `json:"tools"`
	Unassigned string             `json:"unassigned"`
}

// changesDefinition reports whether the call changes the definition.
func (a updateArgs) changesDefinition() bool {
	return a.DisplayName != nil || a.Kind != nil || a.Transport != nil || a.URL != nil || a.CredentialHeaders != nil ||
		a.HTTPTransfers != nil || a.NebartvaService != nil || a.Generation != nil || a.Isolation != nil
}

func (s *Server) updateServer(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args updateArgs
	if filetransfers.DecodeStrict(arguments, &args) != nil || !validTransferPolicyArgument(arguments) {
		return toolError(argsError)
	}
	srv, res, err := s.installedServer(ctx, args.Server)
	if res != nil || err != nil {
		return res, err
	}
	if !args.changesDefinition() && args.Description == nil && args.AllowTemporaryAccess == nil && args.Enabled == nil && len(args.Credentials) == 0 && args.ToolGrants == nil {
		return toolError("nothing to change: give definition fields, description, allow_temporary_access, enabled, credentials or tool_grants")
	}
	change := store.ServerChange{AllowTemporaryAccess: args.AllowTemporaryAccess, Description: args.Description, Enabled: args.Enabled, Credentials: args.Credentials}
	if args.ToolGrants != nil {
		if args.ToolGrants.Grants == nil || args.ToolGrants.Tools == nil {
			return toolError("tool_grants needs both grants and tools; give empty ones to clear them")
		}
		change.ToolGrants = &core.ToolGrants{Grants: *args.ToolGrants.Grants, Tools: *args.ToolGrants.Tools, Unassigned: args.ToolGrants.Unassigned}
	}
	if args.changesDefinition() {
		if srv.Transport != core.TransportHTTP {
			return toolError("%s A stdio server's description, temporary-access policy, enabled state and credentials can be changed here.", stdioRefusal)
		}
		def := srv
		if args.Transport != nil {
			// Anything but http is refused by the store.
			def.Transport = *args.Transport
		}
		if args.DisplayName != nil {
			def.DisplayName = *args.DisplayName
		}
		if args.Kind != nil {
			def.Kind = *args.Kind
		}
		if args.URL != nil {
			def.URL = *args.URL
		}
		if args.CredentialHeaders != nil {
			def.CredentialHeaders = *args.CredentialHeaders
		}
		if args.NebartvaService != nil {
			def.NebartvaService = *args.NebartvaService
		}
		if args.HTTPTransfers != nil {
			def.HTTPTransfers = *args.HTTPTransfers
		}
		if args.Generation != nil {
			def.Generation = *args.Generation
		}
		if args.Isolation != nil {
			def.Isolation = *args.Isolation
		}
		// As in the UI's form, fields the new kind doesn't use go with a
		// kind change, unless the call sets them, in which case validation
		// says why they don't fit.
		if def.Kind == core.KindNebartva && args.CredentialHeaders == nil {
			def.CredentialHeaders = nil
		}
		if (def.Kind != core.KindNebartva || def.Transport != core.TransportHTTP) && args.HTTPTransfers == nil {
			def.HTTPTransfers = core.HTTPTransfers{}
		}
		if def.Kind != core.KindNebartva && args.NebartvaService == nil {
			def.NebartvaService = ""
		}
		// Only granted servers have a grant policy: a kind change away
		// from granted drops it, unless the call also sets tool_grants.
		if def.Kind != core.KindGranted && args.ToolGrants == nil {
			def.ToolGrants = core.ToolGrants{}
		}
		// per_profile is a Nebartva http mode: a kind or transport change
		// drops it to per_principal, what a Nebartva server already uses,
		// unless the call names an isolation itself.
		if (def.Kind != core.KindNebartva || def.Transport != core.TransportHTTP) && args.Isolation == nil && def.Isolation == store.IsolationPerProfile {
			def.Isolation = store.IsolationPerPrincipal
		}
		change.Definition = &def
	}
	updated, cleared, err := s.store.ChangeServer(ctx, srv.Alias, change)
	if err != nil {
		return storeError(err)
	}
	d, err := s.detail(ctx, updated)
	if err != nil {
		return nil, err
	}
	set, removed := []string{}, []string{}
	for name, value := range args.Credentials {
		if value == nil {
			removed = append(removed, name)
		} else {
			set = append(set, name)
		}
	}
	sort.Strings(set)
	sort.Strings(removed)
	if cleared == nil {
		cleared = []string{}
	}
	out := map[string]any{"server": d, "enabled_changed": srv.Enabled != updated.Enabled, "credentials_set": set, "credentials_removed": removed, "credentials_cleared": cleared}
	if len(cleared) > 0 {
		out["note"] = fmt.Sprintf("The URL's origin changed, so the stored credentials not set in this call (%s) were cleared. Set them again with update_server's credentials.", strings.Join(cleared, ", "))
	}
	return result(out)
}

func (s *Server) removeServer(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args serverArg
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	srv, res, err := s.installedServer(ctx, args.Server)
	if res != nil || err != nil {
		return res, err
	}
	if err := s.store.DeleteServer(ctx, srv.Alias); err != nil {
		return storeError(err)
	}
	return result(map[string]any{"server": srv.Alias, "removed": true})
}

// A supplied transfer policy is a complete strict object, including enabled.
// Null is not an instruction to leave this security policy unchanged.
func validTransferPolicyArgument(arguments json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(arguments, &fields) != nil {
		return false
	}
	raw, ok := fields["http_transfers"]
	if !ok {
		return true
	}
	var policy map[string]json.RawMessage
	if json.Unmarshal(raw, &policy) != nil || policy == nil || len(policy) != 3 {
		return false
	}
	for _, key := range []string{"enabled", "origin", "access"} {
		if _, ok := policy[key]; !ok {
			return false
		}
	}
	return true
}
