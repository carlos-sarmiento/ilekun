// Package manage is the "ilekun" management built-in server.
//
// It is assigned like an installed server; only principals assigned to the
// alias "ilekun" see it. Every tool declares a Nebartva capability through
// Capability, which the engine checks before calling Call: the read
// tools ilekun.read, the server tools ilekun.server.install or
// ilekun.server.manage, and the identity tools ilekun.profile.assign,
// ilekun.profile.create or ilekun.profile.manage. No tool ever returns a
// credential value. Servers are installed and reconfigured here over HTTP
// only; stdio servers are set up in the operator UI.
package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// Alias is the built-in's alias.
const Alias = store.BuiltinManage

// Capability types of the management tools, all on Nebartva
// service ilekun.
const (
	TypeRead          = "ilekun.read"
	TypeServerInstall = "ilekun.server.install"
	TypeServerManage  = "ilekun.server.manage"
	TypeProfileAssign = "ilekun.profile.assign"
	TypeProfileCreate = "ilekun.profile.create"
	TypeProfileManage = "ilekun.profile.manage"
)

// ReadResource is the one payload of ilekun.read grants.
const ReadResource = "ilekun"

// ErrUnknownTool is returned by Call for a name this server does not have.
var ErrUnknownTool = errors.New("unknown tool")

// Store is what the built-in needs from the store.
type Store interface {
	IsAssigned(ctx context.Context, principalID, alias string) (bool, error)
	ListServers(ctx context.Context) ([]core.Server, error)
	Server(ctx context.Context, alias string) (core.Server, bool, error)
	CredentialStatuses(ctx context.Context, alias string) ([]store.CredentialStatus, error)
	ListTokenPrincipals(ctx context.Context) ([]store.TokenPrincipal, error)
	AgentFootprints(ctx context.Context) ([]string, error)
	ListProfiles(ctx context.Context, principalID string) ([]store.Profile, error)
	ListAssignments(ctx context.Context, principalID string) ([]store.Assignment, error)
	Assign(ctx context.Context, principalID, alias string) (bool, error)
	Unassign(ctx context.Context, principalID, alias string) (bool, error)
	CreateServerWithCredentials(ctx context.Context, srv core.Server, credentials map[string]string) (core.Server, error)
	ChangeServer(ctx context.Context, alias string, change store.ServerChange) (core.Server, []string, error)
	DeleteServer(ctx context.Context, alias string) error
	ParseIdentity(id string) (store.Identity, error)
	LookupIdentity(ctx context.Context, id string) (store.Identity, error)
	CreateTokenPrincipal(ctx context.Context, name string) (store.TokenPrincipal, string, error)
	AddProfile(ctx context.Context, principalID, name, note string) (bool, error)
	RotateToken(ctx context.Context, name string) (string, store.TokenInfo, error)
	RemoveProfile(ctx context.Context, principalID, name string) (bool, error)
	DeletePrincipal(ctx context.Context, principalID string) (bool, error)
}

// Engine is what the built-in needs from the MCP engine.
type Engine interface {
	Health() []core.ServerHealth
	CheckHealth(ctx context.Context, alias string) (core.ServerHealth, error)
	ToolListing(alias string) (core.ToolListing, bool)
}

// Server implements core.Builtin.
type Server struct {
	store  Store
	engine Engine
	// agents answers which agents Nebartva registers. Ilekun holds
	// no agent list, so every tool that creates or assigns an agent identity
	// asks it and fails closed when it cannot answer. Nil means Nebartva is
	// not configured, which denies all of them.
	agents core.AgentDirectory
}

var _ core.Builtin = (*Server)(nil)

// New returns the management built-in. engine supplies health, checks and
// tool listings; nil reports no health and can't check. agents is Nebartva's
// agent registry, typically the internal/nebartva client; nil denies every
// agent identity rather than allowing an unverified one.
func New(s Store, engine Engine, agents core.AgentDirectory) *Server {
	return &Server{store: s, engine: engine, agents: agents}
}

// Alias implements core.Builtin.
func (*Server) Alias() string { return Alias }

// Visible implements core.Builtin: only principals assigned to "ilekun",
// in the catalog they called with (a profile's, on its path).
func (s *Server) Visible(ctx context.Context, p core.Principal) bool {
	if p.ID == "" {
		return false
	}
	ok, err := s.store.IsAssigned(ctx, p.CatalogKey(), Alias)
	return err == nil && ok
}

const (
	emptySchema     = `{"type":"object","properties":{},"additionalProperties":false}`
	assignSchema    = `{"type":"object","properties":{"principal":{"type":"string","description":"Identity: a Nebartva agent ID such as \"agent-b\", \"ilekun.<name>\" for a token principal, or \"<id>@<profile>\" for one of their profiles."},"server":{"type":"string","description":"Server alias, or \"ilekun\" for this management server. The \"nebartva\" grant tools are always on and can't be assigned or unassigned."}},"required":["principal","server"],"additionalProperties":false}`
	listAssignments = `{"type":"object","properties":{"principal":{"type":"string","description":"Only this principal's assignments; \"<id>@<profile>\" for one of its profiles."}},"additionalProperties":false}`
)

type toolDef struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations map[string]any  `json:"annotations"`
}

// Grant descriptions shared by the tools' descriptions.
const (
	readGrant    = `Needs the Nebartva grant ilekun.read {"resource":"ilekun"}.`
	installGrant = `Needs the Nebartva grant ilekun.server.install {"servers":[{"server":S,"url":U}]}, naming the exact URL; one grant may list several servers.`
	manageGrant  = `Needs the Nebartva grant ilekun.server.manage {"servers":[S]}; one grant may list several servers.`
	assignGrant  = `Needs the Nebartva grant ilekun.profile.assign {"identities":[I],"servers":[S]}; one grant may list several identities and servers, and covers every pair of them.`
	createGrant  = `Needs the Nebartva grant ilekun.profile.create {"identities":[I]}; one grant may list several identities.`
	identGrant   = `Needs the Nebartva grant ilekun.profile.manage {"identities":[I]}; one grant may list several identities.`
)

var tools = []toolDef{
	{"list_servers", "List servers", "List installed servers with kind, transport, enabled state, health and which credentials are set (never their values), plus the built-in servers. " + readGrant, json.RawMessage(emptySchema), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"get_server", "Get server", "Show one installed server: its definition, including its full URL with any query string, which credentials it declares and whether each is set (never their values), its health, and its tools from the last listing. " + readGrant, json.RawMessage(serverOnlySchema), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"check_server", "Check server", "Check one installed server now, like \"Check now\" in the operator UI: Ilekun connects and lists its tools (a Nebartva-kind server as ilekun.gateway, or with a reachability request), and returns its health. A disabled server is not contacted. " + readGrant, json.RawMessage(serverOnlySchema), map[string]any{"readOnlyHint": true, "idempotentHint": true, "openWorldHint": true}},
	{"list_principals", "List principals", "List token principals, the agents Nebartva registers (read live from Nebartva, with each one's enabled state), and the profiles defined for either. Refused while Nebartva cannot be reached, rather than listing a partial set. " + readGrant, json.RawMessage(emptySchema), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"list_assignments", "List assignments", "List server assignments, optionally for one principal or profile. A profile's assignments are listed under \"<id>@<profile>\". " + readGrant, json.RawMessage(listAssignments), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"install_server", "Install server", "Install an HTTP MCP server, optionally with the values of the credentials it declares. Stdio servers are set up only in the operator UI. " + installGrant, installSchema, map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}},
	{"update_server", "Update server", "Change an installed server: its HTTP definition (omitted fields keep their values), whether it is enabled, and its credentials (set or clear by name; values are write-only). Changing the URL's origin (scheme, host or port) clears every stored credential the same call doesn't set again. A stdio server's definition is changed only in the operator UI; its enabled state and credentials can be changed here. tool_grants replaces a granted server's grant policy: named grants of its own, and which grant (read, write or a named one) each tool needs. " + manageGrant, updateSchema, map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
	{"remove_server", "Remove server", "Remove an installed server with its credentials and assignments. " + manageGrant, json.RawMessage(serverOnlySchema), map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
	{"assign_server", "Assign server", "Assign a server to an identity: an agent, a token principal, or one of their profiles as \"<id>@<profile>\". The agent must be one Nebartva registers; refused while Nebartva cannot be reached. " + assignGrant, json.RawMessage(assignSchema), map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
	{"unassign_server", "Unassign server", "Remove a server assignment from an identity: an agent, a token principal, or one of their profiles as \"<id>@<profile>\". " + assignGrant, json.RawMessage(assignSchema), map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
	{"create_principal", "Create principal", "Create a token principal (\"ilekun.<name>\"), returning its bearer token once. Agents are not created here: Nebartva's operator console registers them, and they appear in Ilekun on their own. " + createGrant, json.RawMessage(createPrincipalSchema), map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}},
	{"create_profile", "Create profile", "Create a profile \"<id>@<profile>\" of an agent or token principal: a catalog of its own, served at /mcp/p/<profile>, with no servers until some are assigned. The agent must be one Nebartva registers; refused while Nebartva cannot be reached. " + createGrant, json.RawMessage(createProfileSchema), map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}},
	{"rotate_token", "Rotate token", "Replace a token principal's bearer token: the old one is revoked and its sessions end; the new one is returned once. " + identGrant, json.RawMessage(principalOnlySchema), map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false}},
	{"delete_profile", "Delete profile", "Delete a profile with its assignments; its sessions end. " + identGrant, json.RawMessage(profileOnlySchema), map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
	{"delete_principal", "Delete principal", "Delete a token principal (with its tokens) or an agent ID, with its profiles and all their assignments; their sessions end. For an agent this clears only Ilekun's own state for it: agents are registered and deregistered in Nebartva, and it works whether or not Nebartva still lists the agent. " + identGrant, json.RawMessage(principalOnlySchema), map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}},
}

// Tools implements core.Builtin.
func (*Server) Tools(context.Context, core.Principal) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		b, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// Capability payloads. Ilekun always names one target per list
// and asks with allow_target_subset, so a grant may list several.
type (
	readPayload struct {
		Resource string `json:"resource"`
	}
	installTarget struct {
		Server string `json:"server"`
		URL    string `json:"url"`
	}
	installPayload struct {
		Servers []installTarget `json:"servers"`
	}
	serversPayload struct {
		Servers []string `json:"servers"`
	}
	assignPayload struct {
		Identities []string `json:"identities"`
		Servers    []string `json:"servers"`
	}
	identitiesPayload struct {
		Identities []string `json:"identities"`
	}
)

// Capability implements core.Builtin. Every tool gets a capability, even
// when its arguments do not parse, so a malformed call can never skip the
// grant check. The exceptions are calls that no grant could allow, judged
// from the arguments alone (see refusal); Call refuses them, by the same
// reading of the arguments, without a grant check.
func (s *Server) Capability(name string, arguments json.RawMessage) *core.Capability {
	if s.refusal(name, arguments) != "" {
		return nil
	}
	server := argString(arguments, "server")
	var (
		capType string
		payload any
	)
	switch name {
	case "list_servers", "get_server", "check_server", "list_principals", "list_assignments":
		b, _ := json.Marshal(readPayload{Resource: ReadResource})
		return &core.Capability{Type: TypeRead, Payload: b}
	case "install_server":
		capType, payload = TypeServerInstall, installPayload{Servers: []installTarget{{Server: server, URL: strings.TrimSpace(argString(arguments, "url"))}}}
	case "update_server", "remove_server":
		capType, payload = TypeServerManage, serversPayload{Servers: []string{server}}
	case "assign_server", "unassign_server":
		capType, payload = TypeProfileAssign, assignPayload{Identities: []string{argString(arguments, "principal")}, Servers: []string{server}}
	case "create_principal":
		capType, payload = TypeProfileCreate, identitiesPayload{Identities: []string{argString(arguments, "principal")}}
	case "create_profile":
		capType, payload = TypeProfileCreate, identitiesPayload{Identities: []string{argString(arguments, "profile")}}
	case "rotate_token", "delete_principal":
		capType, payload = TypeProfileManage, identitiesPayload{Identities: []string{argString(arguments, "principal")}}
	case "delete_profile":
		capType, payload = TypeProfileManage, identitiesPayload{Identities: []string{argString(arguments, "profile")}}
	default:
		return nil
	}
	b, _ := json.Marshal(payload)
	return &core.Capability{Type: capType, Payload: b, AllowTargetSubset: true}
}

// argString reads one string argument leniently, as the capability is
// computed before the call's arguments are validated: anything that is not
// an object with a string there reads as "", which no grant names.
func argString(arguments json.RawMessage, key string) string {
	var args map[string]json.RawMessage
	if json.Unmarshal(arguments, &args) != nil {
		return ""
	}
	var value string
	json.Unmarshal(args[key], &value)
	return value
}

// nebartvaLocked is the refusal for assigning or unassigning nebartva.
const nebartvaLocked = "the nebartva built-in (grant tools) is always on for every agent, token principal and profile; it can't be assigned or unassigned"

// refusal is the refusal of a call no grant could allow, judged from its
// arguments alone, read as leniently as Capability reads them; empty when
// the call may go ahead. Capability asks no grant for these calls and Call
// refuses them first, so both must use this one reading. Malformed
// arguments are never refused here: they still need a grant.
func (s *Server) refusal(name string, arguments json.RawMessage) string {
	server := argString(arguments, "server")
	switch name {
	case "assign_server", "unassign_server":
		// Assigning the management server itself is allowed.
		if server == store.BuiltinNebartva {
			return nebartvaLocked
		}
	case "install_server", "update_server", "remove_server":
		if store.ReservedAlias(server) {
			return builtinLocked(server)
		}
		if name != "remove_server" && strings.TrimSpace(argString(arguments, "transport")) == string(core.TransportStdio) {
			return stdioRefusal
		}
	case "create_principal", "rotate_token", "delete_principal":
		if name == "create_principal" && store.IdentityKind(argString(arguments, "kind")) == store.IdentityAgent {
			// Judged from the arguments alone, so no grant is asked for a
			// call that no grant could allow.
			return agentRefusal
		}
		ident, err := s.store.ParseIdentity(argString(arguments, "principal"))
		switch {
		case err != nil:
		case ident.Kind == store.IdentityProfile:
			return fmt.Sprintf("%q is a profile; use create_profile or delete_profile", ident.ID)
		case name == "rotate_token" && ident.Kind != store.IdentityToken:
			return fmt.Sprintf("%q is an agent ID; only token principals (%q) have a token", ident.ID, "ilekun.<name>")
		case name == "create_principal" && ident.Kind != store.IdentityToken:
			return notTokenPrincipal(ident)
		}
	case "create_profile", "delete_profile":
		ident, err := s.store.ParseIdentity(argString(arguments, "profile"))
		if err == nil && ident.Kind != store.IdentityProfile {
			return fmt.Sprintf("%q is not a profile: give \"<id>@<profile>\"", ident.ID)
		}
	}
	return ""
}

func builtinLocked(alias string) string {
	return fmt.Sprintf("%q is a built-in server: it can't be installed, changed or removed", alias)
}

// stdioRefusal explains why the tools set up HTTP servers only.
const stdioRefusal = "stdio servers are set up only in the operator UI: a stdio server runs inside Ilekun's container as Ilekun's user, so it could read Ilekun's signing and credential keys (see docs/stdio-isolation.md). The management tools install and reconfigure HTTP servers only."

// Call implements core.Builtin. The engine has already enforced the
// capability; Call re-checks only visibility.
func (s *Server) Call(ctx context.Context, in core.Inbound, name string, arguments json.RawMessage) (json.RawMessage, error) {
	known := false
	for _, t := range tools {
		known = known || t.Name == name
	}
	if !known {
		return nil, fmt.Errorf("%w: %s", ErrUnknownTool, name)
	}
	if !s.Visible(ctx, in.Principal) {
		return toolError("this principal is not assigned to the ilekun management server")
	}
	// Checked first, as Capability skipped the grant check for exactly
	// these calls.
	if msg := s.refusal(name, arguments); msg != "" {
		return toolError("%s", msg)
	}
	if len(bytes.TrimSpace(arguments)) == 0 || string(bytes.TrimSpace(arguments)) == "null" {
		arguments = json.RawMessage(`{}`)
	}
	if msg := exactKeys(name, arguments); msg != "" {
		return toolError("%s", msg)
	}
	switch name {
	case "list_servers":
		return s.listServers(ctx, arguments)
	case "get_server":
		return s.getServer(ctx, arguments)
	case "check_server":
		return s.checkServer(ctx, arguments)
	case "list_principals":
		return s.listPrincipals(ctx, arguments)
	case "list_assignments":
		return s.listAssignments(ctx, arguments)
	case "install_server":
		return s.installServer(ctx, arguments)
	case "update_server":
		return s.updateServer(ctx, arguments)
	case "remove_server":
		return s.removeServer(ctx, arguments)
	case "assign_server":
		return s.assign(ctx, arguments, true)
	case "unassign_server":
		return s.assign(ctx, arguments, false)
	case "create_principal":
		return s.createPrincipal(ctx, arguments)
	case "create_profile":
		return s.createProfile(ctx, arguments)
	case "rotate_token":
		return s.rotateToken(ctx, arguments)
	case "delete_profile":
		return s.deleteProfile(ctx, arguments)
	default:
		return s.deletePrincipal(ctx, arguments)
	}
}

// exactKeys refuses arguments whose top-level keys are not exactly the
// tool's property names. encoding/json matches struct fields without regard
// to case, so "Server" or "ſerver" would otherwise reach the server field
// while Capability, which reads exact keys, named another server.
func exactKeys(name string, arguments json.RawMessage) string {
	var args map[string]json.RawMessage
	if json.Unmarshal(arguments, &args) != nil {
		return "invalid arguments: expected a JSON object"
	}
	for key := range args {
		if !toolProperties[name][key] {
			return fmt.Sprintf("invalid arguments: unknown field %q", key)
		}
	}
	return ""
}

// toolProperties are the property names of each tool's input schema.
var toolProperties = func() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, t := range tools {
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
			panic(err)
		}
		out[t.Name] = map[string]bool{}
		for key := range schema.Properties {
			out[t.Name][key] = true
		}
	}
	return out
}()

func decodeArgs(arguments json.RawMessage, into any) error {
	dec := json.NewDecoder(bytes.NewReader(arguments))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	return nil
}

func result(structured any) (json.RawMessage, error) {
	text, err := json.MarshalIndent(structured, "", "  ")
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(text)}},
		"structuredContent": structured,
	})
}

func toolError(format string, args ...any) (json.RawMessage, error) {
	return json.Marshal(map[string]any{
		"content": []map[string]string{{"type": "text", "text": fmt.Sprintf(format, args...)}},
		"isError": true,
	})
}

// storeError turns a store error into a tool error without internal detail.
func storeError(err error) (json.RawMessage, error) {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		return toolError("%s", ve.Error())
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		return toolError("%s", err.Error())
	default:
		return nil, err
	}
}

type credentialView struct {
	Name string `json:"name"`
	// Header or Variable is where the value is sent, in get_server only.
	Header   string     `json:"header,omitempty"`
	Variable string     `json:"variable,omitempty"`
	Set      bool       `json:"set"`
	SetAt    *time.Time `json:"set_at,omitempty"`
}

type healthView struct {
	State       core.HealthState `json:"state"`
	Detail      string           `json:"detail"`
	Connected   bool             `json:"connected"`
	Generation  string           `json:"generation,omitempty"`
	LastError   string           `json:"last_error,omitempty"`
	LastErrorAt *time.Time       `json:"last_error_at,omitempty"`
	CheckedAt   *time.Time       `json:"checked_at,omitempty"`
	// ToolCount is omitted when no listing is known (Nebartva-kind servers
	// nobody has listed through Ilekun).
	ToolCount *int `json:"tool_count,omitempty"`
	// ExcludedTools lists the tools left out of the last listing because
	// their definition is not valid MCP, "name: reason" each; omitted when
	// nothing was excluded. The state stays healthy: the upstream has a
	// broken tool to fix.
	ExcludedTools []string `json:"excluded_tools,omitempty"`
}

type serverView struct {
	Alias                string           `json:"alias"`
	DisplayName          string           `json:"display_name"`
	Description          string           `json:"description"`
	AllowTemporaryAccess bool             `json:"allow_temporary_access"`
	Kind                 core.ServerKind  `json:"kind"`
	Transport            core.Transport   `json:"transport"`
	Enabled              bool             `json:"enabled"`
	Generation           string           `json:"generation"`
	Isolation            string           `json:"isolation"`
	Credentials          []credentialView `json:"credentials"`
	Health               *healthView      `json:"health,omitempty"`
}

func (s *Server) healthByAlias() map[string]core.ServerHealth {
	health := map[string]core.ServerHealth{}
	if s.engine != nil {
		for _, h := range s.engine.Health() {
			health[h.Alias] = h
		}
	}
	return health
}

// viewHealth leaves out the stdio stderr tail: it may echo secrets.
func viewHealth(h core.ServerHealth) *healthView {
	v := &healthView{State: h.State, Detail: h.Detail, Connected: h.Connected, Generation: h.Generation,
		LastError: h.LastError, LastErrorAt: timePtr(h.LastErrAt), CheckedAt: timePtr(h.CheckedAt)}
	if h.ToolsKnown {
		v.ToolCount = &h.ToolCount
	}
	v.ExcludedTools = h.ExcludedTools
	return v
}

type builtinView struct {
	Alias string `json:"alias"`
	Note  string `json:"note"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *Server) listServers(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	if err := decodeArgs(arguments, &struct{}{}); err != nil {
		return toolError("%v", err)
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	health := s.healthByAlias()
	views := make([]serverView, 0, len(servers))
	for _, srv := range servers {
		statuses, err := s.store.CredentialStatuses(ctx, srv.Alias)
		if err != nil {
			return nil, err
		}
		creds := make([]credentialView, 0, len(statuses))
		for _, c := range statuses {
			creds = append(creds, credentialView{Name: c.Name, Set: c.Set, SetAt: timePtr(c.SetAt)})
		}
		v := serverView{Alias: srv.Alias, DisplayName: srv.DisplayName, Description: srv.Description, AllowTemporaryAccess: srv.TemporaryAccessAllowed(), Kind: srv.Kind, Transport: srv.Transport, Enabled: srv.Enabled,
			Generation: srv.Generation, Isolation: srv.Isolation, Credentials: creds}
		if h, ok := health[srv.Alias]; ok {
			v.Health = viewHealth(h)
		}
		views = append(views, v)
	}
	return result(map[string]any{
		"servers": views,
		"builtins": []builtinView{
			{Alias: store.BuiltinAccess, Note: "Temporary MCP discovery and activation. Assignable; no default assignments."},
			{Alias: store.BuiltinManage, Note: "Management tools. Assignable like any server."},
			{Alias: store.BuiltinNebartva, Note: "Grant tools. Always on for every agent, token principal and profile; can't be assigned or unassigned."},
		},
	})
}

type principalView struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	HasToken       bool       `json:"has_token"`
	TokenCreatedAt *time.Time `json:"token_created_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// agentView is one agent as Nebartva registers it. Ilekun holds no
// note for an agent: all it can know is whether Nebartva has it enabled.
type agentView struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	// HasState is whether Ilekun holds profiles or assignments for it: the
	// difference between "registered" and "registered and used here".
	HasState bool `json:"has_state"`
}

type profileView struct {
	// ID is the catalog key assignments use, "<principal>@<name>".
	ID        string `json:"id"`
	Principal string `json:"principal"`
	Name      string `json:"name"`
	Note      string `json:"note,omitempty"`
}

func (s *Server) listPrincipals(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	if err := decodeArgs(arguments, &struct{}{}); err != nil {
		return toolError("%v", err)
	}
	principals, err := s.store.ListTokenPrincipals(ctx)
	if err != nil {
		return nil, err
	}
	// The agents come from Nebartva, and the read is part of the answer: a
	// list that quietly omitted them would read as "no agents exist".
	agents, err := core.ListAgents(ctx, s.agents)
	if err != nil {
		return toolError("%s", err.Error())
	}
	footprints, err := s.store.AgentFootprints(ctx)
	if err != nil {
		return nil, err
	}
	pv := make([]principalView, 0, len(principals))
	for _, p := range principals {
		v := principalView{ID: p.ID, Name: p.Name, Enabled: p.Enabled, HasToken: p.ActiveToken != nil, CreatedAt: p.CreatedAt}
		if p.ActiveToken != nil {
			v.TokenCreatedAt = timePtr(p.ActiveToken.CreatedAt)
		}
		pv = append(pv, v)
	}
	av := make([]agentView, 0, len(agents))
	for _, a := range agents {
		av = append(av, agentView{ID: a.ID, Enabled: a.Enabled, HasState: slices.Contains(footprints, a.ID)})
	}
	profiles, err := s.store.ListProfiles(ctx, "")
	if err != nil {
		return nil, err
	}
	prv := make([]profileView, 0, len(profiles))
	for _, p := range profiles {
		prv = append(prv, profileView{ID: p.Key(), Principal: p.PrincipalID, Name: p.Name, Note: p.Note})
	}
	return result(map[string]any{"token_principals": pv, "known_agents": av, "profiles": prv})
}

type assignmentView struct {
	Principal string `json:"principal"`
	Server    string `json:"server"`
}

func (s *Server) listAssignments(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args struct {
		Principal string `json:"principal"`
	}
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	list, err := s.store.ListAssignments(ctx, args.Principal)
	if err != nil {
		return nil, err
	}
	views := make([]assignmentView, 0, len(list))
	for _, a := range list {
		views = append(views, assignmentView{Principal: a.PrincipalID, Server: a.Alias})
	}
	return result(map[string]any{"assignments": views})
}

func (s *Server) assign(ctx context.Context, arguments json.RawMessage, add bool) (json.RawMessage, error) {
	var args struct {
		Principal string `json:"principal"`
		Server    string `json:"server"`
	}
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	if args.Principal == "" || args.Server == "" {
		return toolError("principal and server are required")
	}
	var changed bool
	var err error
	if add {
		// Only an existing agent gets a server. Unassigning stays
		// allowed whatever Nebartva answers, so state left by an agent that
		// has since been deregistered can always be removed.
		if res, err := s.requireAgent(ctx, args.Principal); res != nil || err != nil {
			return res, err
		}
		changed, err = s.store.Assign(ctx, args.Principal, args.Server)
	} else {
		changed, err = s.store.Unassign(ctx, args.Principal, args.Server)
	}
	if err != nil {
		return storeError(err)
	}
	return result(map[string]any{"principal": args.Principal, "server": args.Server, "assigned": add, "changed": changed})
}
