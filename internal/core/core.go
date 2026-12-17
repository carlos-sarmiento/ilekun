// Package core holds the types and interfaces shared by Ilekun's packages.
//
// The MCP engine (internal/mcp) depends only on these interfaces. The
// platform packages (store, auth, nebartva) implement them, and cmd/ilekun
// wires them together.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// PrincipalKind says how a caller authenticated.
type PrincipalKind string

const (
	// PrincipalAgent is a Nebartva agent that signed the request with its
	// local request signer.
	PrincipalAgent PrincipalKind = "agent"
	// PrincipalToken is a bearer-token principal issued by Ilekun.
	PrincipalToken PrincipalKind = "token"
	// PrincipalGateway is Ilekun's own discovery identity, ilekun.gateway.
	// It never comes from an inbound request.
	PrincipalGateway PrincipalKind = "gateway"
)

// GatewayName is the token principal name reserved for Ilekun's discovery
// identity: its agent ID is the token principal prefix and GatewayName
// ("ilekun.gateway"). GatewaySessionID is its fixed Nebartva session ID.
const (
	GatewayName      = "gateway"
	GatewaySessionID = "gateway"
)

// DiscoveryMethods are the only JSON-RPC methods Ilekun sends upstream
// under its discovery identity: the handshakes of both
// protocol generations, ping, and the list methods with their pagination.
var DiscoveryMethods = map[string]bool{
	"initialize":                true,
	"notifications/initialized": true,
	"server/discover":           true,
	"ping":                      true,
	"tools/list":                true,
	"prompts/list":              true,
	"resources/list":            true,
	"resources/templates/list":  true,
	"skills/list":               true,
}

// ErrDiscoveryOnly means a request other than discovery was about to be
// sent under Ilekun's discovery identity. It is refused before any network
// I/O.
var ErrDiscoveryOnly = errors.New("the ilekun.gateway identity may only discover and list")

// CheckDiscovery reports whether an outgoing HTTP request may be sent
// under the discovery identity: a POST whose body is one JSON-RPC message
// with a method in DiscoveryMethods. Batches, responses, GET streams and
// DELETE are refused. The error names the refused method.
func CheckDiscovery(httpMethod string, body []byte) error {
	if httpMethod != http.MethodPost {
		return fmt.Errorf("%w: HTTP %s is not discovery", ErrDiscoveryOnly, httpMethod)
	}
	// A map matches keys exactly, unlike struct decoding.
	var msg map[string]json.RawMessage
	var method string
	if err := json.Unmarshal(body, &msg); err != nil || json.Unmarshal(msg["method"], &method) != nil {
		return fmt.Errorf("%w: not a single JSON-RPC request", ErrDiscoveryOnly)
	}
	if !DiscoveryMethods[method] {
		return fmt.Errorf("%w: %s refused", ErrDiscoveryOnly, method)
	}
	return nil
}

// Principal is an authenticated MCP caller.
type Principal struct {
	Kind PrincipalKind
	// ID is the Nebartva agent ID: "agent-b" for an agent, "ilekun.<name>" for a
	// token principal. Assignments, sessions and tasks key on it.
	ID string
	// RuntimeID is the verified runtime (for example "agent-runtime" for an
	// agent's runtime, "ilekun" for token principals).
	RuntimeID string
	// TokenID identifies the bearer token a token principal used. It is the
	// principal's Nebartva session ID. Empty for agents.
	TokenID string
	// Profile is the profile the caller addressed with /mcp/p/<profile>,
	// empty on /mcp. It selects the catalog, never the
	// identity: Nebartva sees the same principal on every path. The one
	// exception is a per_profile server, whose upstream connection and
	// request target carry the profile too.
	Profile string
}

// CatalogKey is what assignments, sessions' list changes and tasks key on:
// the principal ID on /mcp, "<id>@<profile>" on a profile's path.
func (p Principal) CatalogKey() string { return CatalogKey(p.ID, p.Profile) }

// ProfileSeparator joins a principal ID and a profile name in a catalog
// key. Neither agent IDs nor token principal IDs contain it.
const ProfileSeparator = "@"

// CatalogKey joins a principal ID and an optional profile name.
func CatalogKey(principalID, profile string) string {
	if profile == "" {
		return principalID
	}
	return principalID + ProfileSeparator + profile
}

// SplitCatalogKey splits a catalog key into its principal ID and profile
// name; the profile is empty for a principal's main catalog.
func SplitCatalogKey(key string) (principalID, profile string) {
	id, profile, _ := strings.Cut(key, ProfileSeparator)
	return id, profile
}

// profileNamePattern is the shape of a profile name.
var profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidProfileName reports whether name is a well-formed profile name.
func ValidProfileName(name string) bool { return profileNamePattern.MatchString(name) }

// ProfilePathPrefix starts the MCP path of a profile: /mcp/p/<profile>.
const ProfilePathPrefix = "/mcp/p/"

// Inbound is the proof that came with one inbound HTTP request. The MCP
// engine passes it back to the Attester when it forwards that request to a
// Nebartva-aware upstream, or to the grant check.
type Inbound struct {
	Principal Principal
	// Attestation is the agent's Nebartva-Request header value. Empty for
	// token principals.
	Attestation string
	// Method, PathQuery, Header and Body are the request as Ilekun received
	// it, for binding checks and for minting attestations of it.
	Method    string
	PathQuery string
	Header    http.Header
	Body      []byte
}

// Capability is a Nebartva capability Ilekun itself decides on:
// "ilekun.server", or for the management tools "ilekun.read" and
// the identity change types (create, assign, manage).
type Capability struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
	// AllowTargetSubset lets a grant whose payload lists more targets
	// cover this one: Nebartva then matches a grant whose lists
	// contain every target of the payload's lists.
	AllowTargetSubset bool `json:"allow_target_subset,omitempty"`
}

// Decision is the result of a grant check.
type Decision struct {
	GrantID   string
	ExpiresAt *int64
	Allowed   bool
	// Reason is Nebartva's deny reason, for the error text shown to the
	// caller. Never contains secrets.
	Reason string
}

// ErrUnauthenticated means the request carried no valid credential.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrNebartvaUnavailable means a step needed Nebartva and it could not be
// reached or Ilekun is not configured for it. Callers fail closed.
var ErrNebartvaUnavailable = errors.New("nebartva unavailable")

// ErrServiceIdentityHTTPOnly means Nebartva verified a service identity (an
// agent ID beginning "service.") on one of Ilekun's MCP paths. MCP is for
// agents; a service identity calls a service's HTTP API, and no grant makes
// MCP right for it. It wraps ErrUnauthenticated, but no credential can answer
// it, so HTTP refuses it (403) rather than issuing a bearer challenge. The
// reason is nebartvaresource.CategoryServiceIdentityHTTPOnly spelled out: core
// stays free of the resource package.
var ErrServiceIdentityHTTPOnly = fmt.Errorf("%w: service_identity_http_only", ErrUnauthenticated)

// Authenticator authenticates one inbound MCP HTTP request.
//
// Exactly one Nebartva call is made per agent request, because each consumes
// the attestation's jti: request-authorize when capability is non-nil,
// request-authenticate otherwise. Token principals are checked locally; with
// a non-nil capability Ilekun mints an attestation of the inbound request
// for itself and asks request-authorize.
//
// The returned Decision is meaningful only when capability is non-nil.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request, body []byte, capability *Capability) (Inbound, Decision, error)
}

// Attester produces the Nebartva-Request header value for a request Ilekun
// sends to a Nebartva-aware upstream on behalf of in.Principal:
// a relayed attestation for agents, an Ilekun-signed v1 attestation for
// token principals and for the gateway principal, which it signs only for
// requests CheckDiscovery allows. serviceID is the upstream's Nebartva
// service ID; req and body are the exact outgoing request.
type Attester interface {
	AttestUpstream(ctx context.Context, in Inbound, serviceID string, req *http.Request, body []byte) (string, error)
}

// HTTPTransferSigner signs an already-validated request binding without receiving
// file bytes. The implementation must preserve the inbound principal/session.
type HTTPTransferSigner interface {
	SignHTTPTransfer(context.Context, Inbound, string, string, string, string, string, string) (string, int64, error)
}

// AuthorityServiceID is the service ID Nebartva reserves for its own
// authority MCP: the audience of the relayed attestations Ilekun sends it
// for agents.
const AuthorityServiceID = "nebartva"

// AuthorityProxy supplies what the built-in "nebartva" server needs to call
// Nebartva's authority MCP for a caller.
type AuthorityProxy interface {
	// AuthorityURL is Nebartva's authority MCP URL.
	AuthorityURL() string
	// AuthorityHeaders returns Agent-Session and Agent-Approval-Assertion
	// values signed for token principal p, with the operator approval
	// channel.
	AuthorityHeaders(ctx context.Context, p Principal) (http.Header, error)
	// AuthorityAttestation returns the Nebartva-Request value for an agent's
	// call: a relayed attestation with audience AuthorityServiceID nesting
	// in.Attestation, which Nebartva must already have accepted for Ilekun,
	// and binding req and body exactly.
	AuthorityAttestation(ctx context.Context, in Inbound, req *http.Request, body []byte) (string, error)
}

// ServerKind is how an upstream is authorized.
type ServerKind string

const (
	KindNebartva ServerKind = "nebartva"
	KindGranted  ServerKind = "granted"
	KindOpen     ServerKind = "open"
)

// Transport is how Ilekun reaches an upstream.
type Transport string

const (
	TransportHTTP  Transport = "http"
	TransportStdio Transport = "stdio"
)

// HTTPTransfers is an explicit operator policy for digest-bound file signing.
// Zero value disables signing and discovery for existing registrations.
type HTTPTransfers struct {
	Enabled bool   `json:"enabled"`
	Origin  string `json:"origin"`
	Access  string `json:"access"`
}

// Server is one installed upstream.
type Server struct {
	Alias       string
	DisplayName string
	Description string
	Kind        ServerKind
	Transport   Transport
	URL         string            // http
	Command     []string          // stdio argv
	Env         map[string]string // stdio, non-secret
	// CredentialHeaders maps a credential name to the HTTP header it is sent
	// in (http). CredentialEnv maps a credential name to an environment
	// variable (stdio). Values come from Catalog.Credentials.
	CredentialHeaders map[string]string
	CredentialEnv     map[string]string
	NebartvaService   string // nebartva kind
	HTTPTransfers     HTTPTransfers
	Generation        string // "auto", "2026-07-28" or "legacy"
	Isolation         string // "shared", "per_principal" or "per_profile"
	Enabled           bool
	// AllowTemporaryAccess defaults to true when omitted. False makes this
	// server available only through explicit assignments.
	AllowTemporaryAccess *bool
	// ToolGrants, granted kind only, names the operator's own grants and
	// which grant each tool needs. A tool it doesn't name needs read or
	// write by its readOnlyHint.
	ToolGrants ToolGrants
	// Revision changes whenever the server's definition or credentials
	// change, so connections built from an older revision are replaced.
	Revision int64
}

// The grants every granted server has. A tool needs one of them unless the
// operator assigned it a named grant of the server's own.
const (
	GrantRead  = "read"
	GrantWrite = "write"
	// GrantClosed is what a tool needs that no grant opens: nobody can
	// call it, and it is left out of tool lists. A tool can be assigned
	// it, and it can be what every unassigned tool needs.
	GrantClosed = "closed"
	// UnassignedByHint makes an unassigned tool need read when its
	// readOnlyHint is true and write otherwise.
	UnassignedByHint = "hint"
)

// NamedGrant is an operator-defined grant of one granted server: the
// access value of an ilekun.server capability, next to read and write.
type NamedGrant struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ToolGrants is a granted server's grant policy: the operator's named
// grants, the grant (read, write, a named one, or closed) each listed
// tool needs, and what every other tool needs. Grants don't overlap: each
// covers only the tools that need exactly it.
type ToolGrants struct {
	Grants []NamedGrant      `json:"grants"`
	Tools  map[string]string `json:"tools"`
	// Unassigned is what a tool Tools doesn't name needs: "hint" (read or
	// write by its readOnlyHint; also when empty), "closed", or a grant.
	Unassigned string `json:"unassigned,omitempty"`
}

// Empty reports whether the policy names no grants, assigns no tools and
// leaves unassigned tools to their hints.
func (g ToolGrants) Empty() bool {
	return len(g.Grants) == 0 && len(g.Tools) == 0 && g.ByHint()
}

// ByHint reports whether an unassigned tool needs read or write by its
// readOnlyHint.
func (g ToolGrants) ByHint() bool { return g.Unassigned == "" || g.Unassigned == UnassignedByHint }

// Assignable reports whether a tool can be assigned name: a grant, or
// closed.
func (g ToolGrants) Assignable(name string) bool { return name == GrantClosed || g.Has(name) }

// Has reports whether name is read, write or one of the named grants.
func (g ToolGrants) Has(name string) bool {
	if name == GrantRead || name == GrantWrite {
		return true
	}
	_, ok := g.Named(name)
	return ok
}

// Named returns the named grant called name.
func (g ToolGrants) Named(name string) (NamedGrant, bool) {
	for _, n := range g.Grants {
		if n.Name == name {
			return n, true
		}
	}
	return NamedGrant{}, false
}

// For returns the grant a call of tool needs, or closed: its assignment,
// or else what unassigned tools need. A policy naming a grant that no
// longer exists fails closed.
func (g ToolGrants) For(tool string, readOnly bool) string {
	if name, ok := g.Tools[tool]; ok {
		if g.Assignable(name) {
			return name
		}
		return GrantClosed
	}
	return g.Default(readOnly)
}

// Default is what an unassigned tool with this readOnlyHint needs.
func (g ToolGrants) Default(readOnly bool) string {
	switch {
	case g.ByHint() && readOnly:
		return GrantRead
	case g.ByHint():
		return GrantWrite
	case g.Assignable(g.Unassigned):
		return g.Unassigned
	}
	return GrantClosed
}

// CoversUnassigned reports whether name is the grant every unassigned
// tool needs.
func (g ToolGrants) CoversUnassigned(name string) bool {
	return !g.ByHint() && g.Unassigned == name
}

// ToolsOf lists the tools assigned to grant name, sorted.
func (g ToolGrants) ToolsOf(name string) []string {
	var out []string
	for tool, n := range g.Tools {
		if n == name {
			out = append(out, tool)
		}
	}
	slices.Sort(out)
	return out
}

func (s Server) TemporaryAccessAllowed() bool {
	return s.AllowTemporaryAccess == nil || *s.AllowTemporaryAccess
}

// ChangeKind classifies catalog changes.
type ChangeKind string

const (
	// ChangeAssignment: the assignments of PrincipalID, a catalog key
	// (a principal ID or "<id>@<profile>"), changed.
	ChangeAssignment ChangeKind = "assignment"
	// ChangeServer: the server Alias was added, edited, enabled, disabled,
	// removed, or had a credential changed.
	ChangeServer ChangeKind = "server"
	// ChangePrincipal: PrincipalID was disabled or a token revoked; its
	// sessions and listen streams must end. A catalog key with a profile
	// means that profile was removed: only its streams end.
	ChangePrincipal ChangeKind = "principal"
)

// Change is one catalog change event.
type Change struct {
	Kind        ChangeKind
	PrincipalID string
	Alias       string
	// TokenID is set for ChangePrincipal when one token was revoked.
	TokenID string
}

// Catalog is Ilekun's view of installed servers and assignments.
type Catalog interface {
	IsAssigned(context.Context, string, string) (bool, error)
	CatalogsAssigned(context.Context, string, string) ([]string, error)
	// ServersFor returns the enabled, assigned servers of p's catalog
	// (p.CatalogKey()), not including built-ins.
	ServersFor(ctx context.Context, p Principal) ([]Server, error)
	// HasProfile reports whether the operator defined profile for
	// principalID.
	HasProfile(ctx context.Context, principalID, profile string) (bool, error)
	// Server returns one server by alias.
	Server(ctx context.Context, alias string) (Server, bool, error)
	// ListServers returns every installed server, enabled or not, for
	// health checks.
	ListServers(ctx context.Context) ([]Server, error)
	// Credentials returns the decrypted credentials of a server by name.
	Credentials(ctx context.Context, alias string) (map[string]string, error)
	// Subscribe registers fn for every change. fn must not block.
	Subscribe(fn func(Change)) (unsubscribe func())
}

// Session is a durable legacy MCP session.
type Session struct {
	ID          string
	PrincipalID string
	// Profile is the profile whose path created the session, empty for
	// /mcp. The session answers only on that path.
	Profile    string
	TokenID    string
	Version    string
	ClientInfo json.RawMessage
	// Capabilities is the client's initialize capabilities object.
	Capabilities json.RawMessage
	LogLevel     string
	CreatedAt    time.Time
	LastUsedAt   time.Time
}

// SessionStore persists legacy sessions.
type SessionStore interface {
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, id string) (Session, bool, error)
	// TouchSession updates LastUsedAt, at most about once a minute per
	// session.
	TouchSession(ctx context.Context, id string, at time.Time) error
	SetSessionLogLevel(ctx context.Context, id, level string) error
	DeleteSession(ctx context.Context, id string) error
}

// Task maps an Ilekun task ID to an upstream task.
type Task struct {
	ID string
	// PrincipalID is the owner's catalog key, so a task started on a
	// profile's path is the profile's.
	PrincipalID    string
	Alias          string
	UpstreamTaskID string
	ExpiresAt      time.Time
}

// TaskStore persists task mappings.
type TaskStore interface {
	PutTask(ctx context.Context, t Task) error
	GetTask(ctx context.Context, id string) (Task, bool, error)
	// TaskByUpstream finds the Ilekun task for an upstream task ID, for
	// rewriting notifications/tasks.
	TaskByUpstream(ctx context.Context, alias, upstreamTaskID string) (Task, bool, error)
}

// Activity is one recorded call, without arguments or results.
type Activity struct {
	At          time.Time
	PrincipalID string
	// Profile is the profile the call came in on, empty for /mcp.
	Profile string
	Alias   string
	Method  string
	Name    string // tool or prompt name (upstream form) or URI
	Outcome string // "ok", "error", "denied"
	Latency time.Duration
}

// ActivityLog records calls. Record must not block.
type ActivityLog interface {
	Record(a Activity)
}

// HealthState summarizes a server's health.
type HealthState string

const (
	// HealthHealthy: Ilekun connected and listed the server's tools (a
	// Nebartva-kind server as ilekun.gateway), or holds a live connection to
	// it.
	HealthHealthy HealthState = "healthy"
	// HealthNeedsGrant: a Nebartva-kind server verified ilekun.gateway but
	// refused it the listing for want of a grant (HTTP 403).
	HealthNeedsGrant HealthState = "needs_grant"
	// HealthReachable: a Nebartva-kind server answered a request without an
	// agent identity, and Ilekun couldn't list it as ilekun.gateway: Nebartva
	// isn't configured or the server refused the identity.
	HealthReachable HealthState = "reachable"
	// HealthDown: the last check failed: no answer, a 5xx, a missing
	// endpoint, or a failed connect or listing.
	HealthDown HealthState = "down"
	// HealthChecking: the first check since the server was added, changed or
	// Ilekun started has not finished yet.
	HealthChecking HealthState = "checking"
	// HealthDisabled: the server is disabled and not checked.
	HealthDisabled HealthState = "disabled"
)

// ServerHealth is what the engine reports about an upstream, for the UI and
// the management tools.
type ServerHealth struct {
	Alias string
	State HealthState
	// Detail is one sentence explaining State, safe to show operators.
	Detail     string
	Generation string // detected: "2026-07-28" or a legacy version
	Connected  bool
	LastError  string
	LastErrAt  time.Time
	// CheckedAt is when Ilekun last checked the server or saw it answer.
	CheckedAt time.Time
	// ToolsKnown says whether ToolCount, ListedAt and ListedFor come from a
	// listing. A Nebartva-kind server has one once Ilekun listed it as
	// ilekun.gateway or a principal listed its tools through Ilekun.
	ToolsKnown bool
	ToolCount  int
	ListedAt   time.Time
	// ListedFor is the principal the last listing was made for; empty when
	// Ilekun listed the server itself, as ilekun.gateway for a Nebartva-kind
	// server.
	ListedFor string
	// StderrTail is the end of a stdio server's stderr, bounded.
	StderrTail string
	// ExcludedTools names the tools Ilekun left out of the last listing it
	// took from this server because their definition is not valid MCP, one
	// "name: reason" entry each. The server itself answered and listed its
	// other tools, so State is unaffected: this is a warning that the
	// upstream has a broken tool to fix, not a failure of the server.
	// Empty when nothing was excluded.
	ExcludedTools []string
}

// ToolListing is a server's tools as last listed through Ilekun, with
// upstream names.
type ToolListing struct {
	Alias string
	// PrincipalID is who the listing was made for; empty when Ilekun listed
	// the server itself (health checks, shared connections, and
	// ilekun.gateway listings of Nebartva-kind servers).
	PrincipalID string
	At          time.Time
	Tools       []json.RawMessage
}

// ListingStore keeps the last tool listing per server across restarts, so
// a Nebartva-kind server's tools stay visible after Ilekun restarts.
type ListingStore interface {
	PutListing(ctx context.Context, l ToolListing) error
	Listings(ctx context.Context) ([]ToolListing, error)
}

// Engine is the MCP engine as seen by the rest of Ilekun.
type Engine interface {
	// Handler serves /mcp and /mcp/p/<profile>.
	Handler() http.Handler
	// Health reports the status of every installed server.
	Health() []ServerHealth
	// CheckHealth checks one server now (connect and list its tools; a
	// Nebartva-kind server as ilekun.gateway, or by a reachability request
	// when that isn't possible) and returns its health.
	CheckHealth(ctx context.Context, alias string) (ServerHealth, error)
	// ToolListing returns the server's last tool listing, if any.
	ToolListing(alias string) (ToolListing, bool)
	// Close stops upstream connections and children.
	Close() error
}

// Builtin is a server implemented inside Ilekun. The engine
// exposes its tools under its alias like an installed server's.
type Builtin interface {
	Alias() string
	// Visible says whether p's catalog includes this built-in.
	Visible(ctx context.Context, p Principal) bool
	// Tools returns the MCP tools list (unprefixed names).
	Tools(ctx context.Context, p Principal) ([]json.RawMessage, error)
	// Call runs a tool and returns an MCP CallToolResult.
	Call(ctx context.Context, in Inbound, name string, arguments json.RawMessage) (json.RawMessage, error)
	// Capability returns the capability a call needs, or nil.
	Capability(name string, arguments json.RawMessage) *Capability
}

// AuthorizedBuiltin receives the verified decision for the current call.
type AuthorizedBuiltin interface {
	Builtin
	CallAuthorized(context.Context, Inbound, Decision, string, json.RawMessage) (json.RawMessage, error)
}

// GrantStatus is the owning service view of a Nebartva grant.
type GrantStatus struct {
	GrantID   string `json:"grant_id"`
	Active    bool   `json:"active"`
	ExpiresAt *int64 `json:"expires_at"`
	RevokedAt *int64 `json:"revoked_at"`
}

// GrantStatusReader checks the exact grant bound during activation online.
type GrantStatusReader interface {
	GrantStatus(context.Context, string) (GrantStatus, error)
}

// TokenDirectory resolves bearer tokens. The store implements
// it by comparing SHA-256 hashes; the raw token is never stored.
type TokenDirectory interface {
	// ResolveToken returns the principal for a presented bearer token, or
	// false when the token is unknown, revoked, or its principal disabled.
	ResolveToken(ctx context.Context, token string) (Principal, bool, error)
}

// EngineOptions configures the MCP engine. internal/mcp provides
// New(EngineOptions) (Engine, error).
type EngineOptions struct {
	GrantStatus GrantStatusReader
	Catalog     Catalog
	Auth        Authenticator
	Attester    Attester
	Sessions    SessionStore
	Tasks       TaskStore
	Activity    ActivityLog
	// Listings persists tool listings. Nil keeps them in memory only.
	Listings ListingStore
	Builtins []Builtin
	// StateKey is a 32-byte key for sealing MRTR requestState.
	StateKey []byte
	// DataDir is where stdio servers get their working directories
	// (DataDir/stdio/<alias>[/<principal>]).
	DataDir string
	// StdioBaseEnv is the environment every stdio child starts from (PATH,
	// HOME, cache directories). Server env and credentials are added to it.
	StdioBaseEnv []string
	// HealthInterval is how often a server without a live connection is
	// checked. Zero means 5 minutes; negative turns background
	// checks off, leaving CheckHealth. Nebartva-kind servers that answered
	// ilekun.gateway are listed again every 30 minutes instead.
	HealthInterval time.Duration
	// Gateway is Ilekun's discovery identity, which the
	// Attester signs for. A zero value turns gateway listing off: health
	// checks of Nebartva-kind servers fall back to reachability requests.
	Gateway Principal
	// HTTPClient is used for HTTP upstreams. Nil means a default client with
	// sensible timeouts that never follows redirects, so a server's
	// credential headers are never re-sent to another URL. A client given
	// here should do the same.
	HTTPClient *http.Client
	// ServerInfo name and version Ilekun reports.
	Name    string
	Version string
	Logger  *slog.Logger
}
