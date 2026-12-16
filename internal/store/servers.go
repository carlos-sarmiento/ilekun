package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/carlos-sarmiento/ilekun/internal/config"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

// Generation and isolation values.
const (
	GenerationAuto   = "auto"
	GenerationModern = "2026-07-28"
	GenerationLegacy = "legacy"

	IsolationShared       = "shared"
	IsolationPerPrincipal = "per_principal"
	IsolationPerProfile   = "per_profile"

	AccessRead  = "read"
	AccessWrite = "write"
)

var (
	aliasPattern          = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
	credentialNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	envNamePattern        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	headerNamePattern     = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
	nebartvaIDPattern     = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// Headers Ilekun sets itself or that would break framing; a credential may
// not be sent in them.
var reservedHeaders = map[string]bool{
	"accept": true, "connection": true, "content-encoding": true, "content-length": true,
	"content-type": true, "host": true, "idempotency-key": true, "keep-alive": true,
	"last-event-id": true, "mcp-method": true, "mcp-name": true, "mcp-protocol-version": true,
	"mcp-session-id": true, "nebartva-request": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true, "proxy-authorization": true, "proxy-connection": true,
}

// ReservedAlias reports whether alias belongs to a built-in server.
func ReservedAlias(alias string) bool {
	return alias == BuiltinManage || alias == BuiltinNebartva || alias == BuiltinAccess
}

// ValidAlias reports whether alias is syntactically a server alias.
func ValidAlias(alias string) bool { return aliasPattern.MatchString(alias) }

// NormalizeServer fills defaults and replaces nil collections with empty
// ones. It does not validate.
func NormalizeServer(srv core.Server) core.Server {
	srv.Alias = strings.TrimSpace(srv.Alias)
	srv.DisplayName = strings.TrimSpace(srv.DisplayName)
	srv.Description = strings.TrimSpace(strings.ReplaceAll(srv.Description, "\r\n", "\n"))
	if srv.AllowTemporaryAccess == nil {
		allow := true
		srv.AllowTemporaryAccess = &allow
	}
	if srv.DisplayName == "" {
		srv.DisplayName = srv.Alias
	}
	srv.URL = strings.TrimSpace(srv.URL)
	srv.NebartvaService = strings.TrimSpace(srv.NebartvaService)
	if srv.Generation == "" {
		srv.Generation = GenerationAuto
	}
	if srv.Isolation == "" {
		srv.Isolation = IsolationShared
	}
	if srv.Command == nil {
		srv.Command = []string{}
	}
	srv.ToolGrants = normalizeToolGrants(srv.ToolGrants)
	for _, m := range []*map[string]string{&srv.Env, &srv.CredentialHeaders, &srv.CredentialEnv} {
		if *m == nil {
			*m = map[string]string{}
		}
	}
	return srv
}

// ValidateServer checks a normalized server definition.
func ValidateServer(srv core.Server) error {
	var p []string
	add := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }

	switch {
	case !aliasPattern.MatchString(srv.Alias):
		add("alias must match ^[a-z][a-z0-9]{0,15}$")
	case ReservedAlias(srv.Alias):
		add("alias %q is reserved for a built-in server", srv.Alias)
	}
	if len(srv.DisplayName) > 100 || strings.IndexFunc(srv.DisplayName, unicode.IsControl) >= 0 {
		add("display name must be at most 100 characters without control characters")
	}
	if !utf8.ValidString(srv.Description) || len(srv.Description) > 1000 || strings.IndexFunc(srv.Description, func(r rune) bool {
		return r != '\n' && unicode.IsControl(r)
	}) >= 0 {
		add("description must be valid UTF-8, at most 1000 bytes, without control characters other than line breaks")
	}
	switch srv.Kind {
	case core.KindNebartva, core.KindGranted, core.KindOpen:
	default:
		add("kind must be nebartva, granted or open")
	}
	switch srv.Generation {
	case GenerationAuto, GenerationModern, GenerationLegacy:
	default:
		add("generation must be auto, 2026-07-28 or legacy")
	}
	switch srv.Isolation {
	case IsolationShared, IsolationPerPrincipal, IsolationPerProfile:
	default:
		add("isolation must be shared, per_principal or per_profile")
	}

	switch srv.Transport {
	case core.TransportHTTP:
		if srv.URL == "" {
			add("url is required for http servers")
		} else if err := CheckUpstreamURL(srv.URL); err != nil {
			add("url %v", err)
		}
		if len(srv.Command) > 0 || len(srv.Env) > 0 || len(srv.CredentialEnv) > 0 {
			add("command, env and credential environment variables are for stdio servers only")
		}
		seen := map[string]string{}
		for name, header := range srv.CredentialHeaders {
			checkCredentialName(name, add)
			lower := strings.ToLower(header)
			switch {
			case !headerNamePattern.MatchString(header):
				add("credential %q: %q is not a header name", name, header)
			case reservedHeaders[lower] || strings.HasPrefix(lower, "mcp-param-"):
				add("credential %q: header %q is reserved", name, header)
			case seen[lower] != "":
				add("credentials %q and %q use the same header", seen[lower], name)
			}
			seen[lower] = name
		}
	case core.TransportStdio:
		if srv.URL != "" {
			add("url is for http servers only")
		}
		if len(srv.CredentialHeaders) > 0 {
			add("credential headers are for http servers only")
		}
		if len(srv.Command) == 0 {
			add("command is required for stdio servers")
		}
		for i, arg := range srv.Command {
			if strings.ContainsRune(arg, 0) || len(arg) > 4096 || (i == 0 && strings.TrimSpace(arg) == "") {
				add("command argument %d is invalid", i)
			}
		}
		for key, value := range srv.Env {
			if !envNamePattern.MatchString(key) {
				add("env name %q is invalid", key)
			}
			if strings.ContainsRune(value, 0) || len(value) > 8192 {
				add("env %q value is invalid", key)
			}
		}
		seen := map[string]string{}
		for name, variable := range srv.CredentialEnv {
			checkCredentialName(name, add)
			switch {
			case !envNamePattern.MatchString(variable):
				add("credential %q: %q is not an environment variable name", name, variable)
			case seen[variable] != "":
				add("credentials %q and %q use the same variable", seen[variable], name)
			}
			if _, clash := srv.Env[variable]; clash {
				add("credential %q: variable %q is also set in env", name, variable)
			}
			seen[variable] = name
		}
	default:
		add("transport must be http or stdio")
	}

	if srv.Kind == core.KindNebartva {
		if srv.Transport != core.TransportHTTP {
			add("nebartva kind servers must use http")
		}
		if len(srv.CredentialHeaders) > 0 || len(srv.CredentialEnv) > 0 {
			add("nebartva kind servers carry no credentials")
		}
		if !nebartvaIDPattern.MatchString(srv.NebartvaService) {
			add("nebartva kind servers need the upstream's Nebartva service ID")
		}
	} else if srv.NebartvaService != "" {
		add("a Nebartva service ID is for nebartva kind servers only")
	}
	// per_profile means the upstream serves each profile at its own path,
	// which only a Nebartva HTTP server can be told about: the
	// profile rides in the attestation's request target, and the upstream
	// reads the verified agent behind it.
	if srv.Isolation == IsolationPerProfile && (srv.Kind != core.KindNebartva || srv.Transport != core.TransportHTTP) {
		add("per_profile isolation is for Nebartva http servers only")
	}
	if !srv.ToolGrants.Empty() && srv.Kind != core.KindGranted {
		add("tool grants are for granted kind servers only")
	}
	checkToolGrants(srv.ToolGrants, add)
	policy := srv.HTTPTransfers
	if policy.Enabled || policy.Origin != "" || policy.Access != "" {
		if srv.Kind != core.KindNebartva || srv.Transport != core.TransportHTTP || srv.NebartvaService == "" {
			add("http_transfers requires a Nebartva HTTP server with an audience")
		}
		if filetransfers.ValidateOrigin(policy.Origin) != nil {
			add("http_transfers origin must be an exact HTTPS origin")
		}
		if policy.Access != "read" && policy.Access != "read_write" {
			add("http_transfers access must be read or read_write")
		}
	}
	if len(p) == 0 {
		return nil
	}
	sort.Strings(p)
	return invalid(p...)
}

func checkCredentialName(name string, add func(string, ...any)) {
	if !credentialNamePattern.MatchString(name) {
		add("credential name %q must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", name)
	}
}

// CheckUpstreamURL checks an HTTP server's URL: absolute, HTTPS unless the
// host is loopback, without credentials or a fragment.
func CheckUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("must be an absolute URL")
	}
	if u.User != nil {
		return errors.New("must not contain credentials; use a credential header")
	}
	if u.Fragment != "" {
		return errors.New("must not contain a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !config.IsLoopbackHost(u.Hostname()) {
			return errors.New("must use https unless the host is loopback")
		}
	default:
		return errors.New("must use https")
	}
	return nil
}

// SameOrigin reports whether two URLs have the same scheme, host and port,
// with the scheme's default port filled in. A URL that does not parse has
// no origin and matches nothing.
func SameOrigin(a, b string) bool {
	oa, okA := origin(a)
	ob, okB := origin(b)
	return okA && okB && oa == ob
}

func origin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port, true
}

// ToolAccess is the access a call of a granted server's tool needs: the
// grant the server's policy assigns it, or else read for a tool its
// readOnlyHint marks read-only and write for every other.
func ToolAccess(srv core.Server, tool string, readOnly bool) string {
	return srv.ToolGrants.For(tool, readOnly)
}

// Limits of a granted server's grant policy.
const (
	maxNamedGrants          = 32
	maxGrantDescriptionSize = 300
	maxToolGrantEntries     = 2000
	maxToolNameSize         = 128
)

// grantNamePattern is a named grant's name. It is the access value of an
// ilekun.server capability, so it is short and plain.
var grantNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidGrantName reports whether name can name a grant of its own.
func ValidGrantName(name string) bool {
	return grantNamePattern.MatchString(name) && !reservedGrantName(name)
}

// reservedGrantName reports whether name is built in: read, write,
// closed, or hint.
func reservedGrantName(name string) bool {
	switch name {
	case core.GrantRead, core.GrantWrite, core.GrantClosed, core.UnassignedByHint:
		return true
	}
	return false
}

func normalizeToolGrants(g core.ToolGrants) core.ToolGrants {
	out := core.ToolGrants{Grants: make([]core.NamedGrant, 0, len(g.Grants)), Tools: make(map[string]string, len(g.Tools))}
	for _, n := range g.Grants {
		out.Grants = append(out.Grants, core.NamedGrant{Name: strings.TrimSpace(n.Name), Description: strings.TrimSpace(n.Description)})
	}
	sort.SliceStable(out.Grants, func(i, j int) bool { return out.Grants[i].Name < out.Grants[j].Name })
	for tool, name := range g.Tools {
		out.Tools[tool] = strings.TrimSpace(name)
	}
	// "hint" and empty mean the same; store the empty form.
	if u := strings.TrimSpace(g.Unassigned); u != core.UnassignedByHint {
		out.Unassigned = u
	}
	return out
}

// checkToolGrants checks a normalized grant policy: named grants have
// valid, distinct names other than the built-in ones and a description;
// every tool names read, write, closed or a named grant; and unassigned
// tools are left to their hints, closed, or need one of those grants. A
// named grant may have no tools yet.
func checkToolGrants(g core.ToolGrants, add func(string, ...any)) {
	if len(g.Grants) > maxNamedGrants {
		add("at most %d named grants", maxNamedGrants)
	}
	seen := map[string]bool{}
	for _, n := range g.Grants {
		switch {
		case reservedGrantName(n.Name):
			add("grant name %q is built in", n.Name)
		case !grantNamePattern.MatchString(n.Name):
			add("grant name %q must match ^[a-z][a-z0-9_-]{0,31}$", n.Name)
		case seen[n.Name]:
			add("grant %q is named twice", n.Name)
		}
		seen[n.Name] = true
		if n.Description == "" || !utf8.ValidString(n.Description) || len(n.Description) > maxGrantDescriptionSize || strings.IndexFunc(n.Description, unicode.IsControl) >= 0 {
			add("grant %q needs a description of at most %d bytes without control characters", n.Name, maxGrantDescriptionSize)
		}
	}
	if len(g.Tools) > maxToolGrantEntries {
		add("at most %d tool assignments", maxToolGrantEntries)
	}
	tools := make([]string, 0, len(g.Tools))
	for tool := range g.Tools {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		name := g.Tools[tool]
		if tool == "" || !utf8.ValidString(tool) || len(tool) > maxToolNameSize || strings.IndexFunc(tool, unicode.IsControl) >= 0 {
			add("tool name %q is invalid", tool)
			continue
		}
		if !g.Assignable(name) {
			add("tool %q: grant %q is not read, write, closed or a named grant", tool, name)
		}
	}
	if !g.ByHint() && !g.Assignable(g.Unassigned) {
		add("unassigned tools: %q is not hint, closed, read, write or a named grant", g.Unassigned)
	}
}

// CredentialNames lists the credential names a server declares.
func CredentialNames(srv core.Server) []string {
	m := srv.CredentialHeaders
	if srv.Transport == core.TransportStdio {
		m = srv.CredentialEnv
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

const serverColumns = `id, alias, display_name, kind, transport, url, command, env, credential_headers, credential_env, nebartva_service, generation, isolation, enabled, revision, http_transfers, description, allow_temporary_access, tool_grants`

type rowScanner interface{ Scan(...any) error }

func scanServer(row rowScanner) (string, core.Server, error) {
	var (
		id                                        string
		srv                                       core.Server
		kind, transport                           string
		command, env, headers, credEnv, transfers string
		toolGrants                                string
		enabled, allowTemporaryAccess             int
	)
	err := row.Scan(&id, &srv.Alias, &srv.DisplayName, &kind, &transport, &srv.URL, &command, &env, &headers, &credEnv, &srv.NebartvaService, &srv.Generation, &srv.Isolation, &enabled, &srv.Revision, &transfers, &srv.Description, &allowTemporaryAccess, &toolGrants)
	if err != nil {
		return "", srv, err
	}
	srv.Kind = core.ServerKind(kind)
	srv.Transport = core.Transport(transport)
	srv.Enabled = enabled == 1
	allow := allowTemporaryAccess == 1
	srv.AllowTemporaryAccess = &allow
	for _, f := range []struct {
		raw  string
		into any
	}{{command, &srv.Command}, {env, &srv.Env}, {headers, &srv.CredentialHeaders}, {credEnv, &srv.CredentialEnv}, {transfers, &srv.HTTPTransfers}, {toolGrants, &srv.ToolGrants}} {
		if err := json.Unmarshal([]byte(f.raw), f.into); err != nil {
			return "", srv, fmt.Errorf("store: decode server %s: %w", srv.Alias, err)
		}
	}
	return id, NormalizeServer(srv), nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func nextRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v int64
	err := tx.QueryRowContext(ctx, `UPDATE counters SET value = value + 1 WHERE name = 'server_revision' RETURNING value`).Scan(&v)
	return v, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ListServers returns every installed server, enabled or not, by alias.
func (s *Store) ListServers(ctx context.Context) ([]core.Server, error) {
	return s.queryServers(ctx, `SELECT `+serverColumns+` FROM servers ORDER BY alias`)
}

func (s *Store) queryServers(ctx context.Context, query string, args ...any) ([]core.Server, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Server
	for rows.Next() {
		_, srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

// ServersFor implements core.Catalog: the enabled servers assigned to p's
// catalog key, so a profile gets its own set.
func (s *Store) ServersFor(ctx context.Context, p core.Principal) ([]core.Server, error) {
	return s.queryServers(ctx, `SELECT s.`+strings.ReplaceAll(serverColumns, ", ", ", s.")+`
FROM servers s JOIN assignments a ON a.alias = s.alias
WHERE a.principal_id = ? AND s.enabled = 1 ORDER BY s.alias`, p.CatalogKey())
}

// Server implements core.Catalog.
func (s *Store) Server(ctx context.Context, alias string) (core.Server, bool, error) {
	_, srv, err := scanServer(s.db.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE alias = ?`, alias))
	if errors.Is(err, sql.ErrNoRows) {
		return core.Server{}, false, nil
	}
	if err != nil {
		return core.Server{}, false, err
	}
	return srv, true, nil
}

func (s *Store) serverInTx(ctx context.Context, tx *sql.Tx, alias string) (string, core.Server, error) {
	id, srv, err := scanServer(tx.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE alias = ?`, alias))
	if errors.Is(err, sql.ErrNoRows) {
		return "", srv, fmt.Errorf("server %q: %w", alias, ErrNotFound)
	}
	return id, srv, err
}

// CreateServer installs a server. Revision is assigned by the store.
func (s *Store) CreateServer(ctx context.Context, srv core.Server) (core.Server, error) {
	return s.CreateServerWithCredentials(ctx, srv, nil)
}

// CreateServerWithCredentials installs a server and sets the named
// credentials it declares in the same transaction.
func (s *Store) CreateServerWithCredentials(ctx context.Context, srv core.Server, credentials map[string]string) (core.Server, error) {
	srv = NormalizeServer(srv)
	if err := ValidateServer(srv); err != nil {
		return core.Server{}, err
	}
	if srv.Description == "" {
		return core.Server{}, invalid("description is required for new server registrations")
	}
	names := make([]string, 0, len(credentials))
	for name, value := range credentials {
		if err := declared(srv, name); err != nil {
			return core.Server{}, err
		}
		if err := checkCredentialValue(value); err != nil {
			return core.Server{}, invalid(fmt.Sprintf("credential %q: %s", name, err.(*ValidationError).Problems[0]))
		}
		names = append(names, name)
	}
	sort.Strings(names)
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return core.Server{}, err
	}
	now := ms(s.now())
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE alias = ?`, srv.Alias).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return fmt.Errorf("server %q: %w", srv.Alias, ErrConflict)
		}
		rev, err := nextRevision(ctx, tx)
		if err != nil {
			return err
		}
		srv.Revision = rev
		_, err = tx.ExecContext(ctx, `INSERT INTO servers (`+serverColumns+`, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hex.EncodeToString(idBytes), srv.Alias, srv.DisplayName, string(srv.Kind), string(srv.Transport), srv.URL,
			mustJSON(srv.Command), mustJSON(srv.Env), mustJSON(srv.CredentialHeaders), mustJSON(srv.CredentialEnv),
			srv.NebartvaService, srv.Generation, srv.Isolation, boolInt(srv.Enabled), srv.Revision, mustJSON(srv.HTTPTransfers), srv.Description, boolInt(srv.TemporaryAccessAllowed()), mustJSON(srv.ToolGrants), now, now)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := s.storeCredential(ctx, tx, hex.EncodeToString(idBytes), name, credentials[name]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return core.Server{}, err
	}
	s.emit(core.Change{Kind: core.ChangeServer, Alias: srv.Alias})
	return srv, nil
}

// UpdateServer replaces the definition of the server with srv.Alias. The
// alias itself cannot change. Credentials whose names the new definition no
// longer declares are deleted.
func (s *Store) UpdateServer(ctx context.Context, srv core.Server) (core.Server, error) {
	srv = NormalizeServer(srv)
	if err := ValidateServer(srv); err != nil {
		return core.Server{}, err
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, _, err := s.serverInTx(ctx, tx, srv.Alias)
		if err != nil {
			return err
		}
		return s.writeServer(ctx, tx, id, &srv)
	})
	if err != nil {
		return core.Server{}, err
	}
	s.emit(core.Change{Kind: core.ChangeServer, Alias: srv.Alias})
	return srv, nil
}

// writeServer stores srv as the definition of server id with a new
// revision, and deletes the credentials it no longer declares.
func (s *Store) writeServer(ctx context.Context, tx *sql.Tx, id string, srv *core.Server) error {
	rev, err := nextRevision(ctx, tx)
	if err != nil {
		return err
	}
	srv.Revision = rev
	_, err = tx.ExecContext(ctx, `UPDATE servers SET display_name = ?, kind = ?, transport = ?, url = ?, command = ?, env = ?,
credential_headers = ?, credential_env = ?, nebartva_service = ?, generation = ?, isolation = ?,
enabled = ?, revision = ?, http_transfers = ?, description = ?, allow_temporary_access = ?, tool_grants = ?, updated_at = ? WHERE id = ?`,
		srv.DisplayName, string(srv.Kind), string(srv.Transport), srv.URL, mustJSON(srv.Command), mustJSON(srv.Env),
		mustJSON(srv.CredentialHeaders), mustJSON(srv.CredentialEnv), srv.NebartvaService, srv.Generation, srv.Isolation,
		boolInt(srv.Enabled), srv.Revision, mustJSON(srv.HTTPTransfers), srv.Description, boolInt(srv.TemporaryAccessAllowed()), mustJSON(srv.ToolGrants), ms(s.now()), id)
	if err != nil {
		return err
	}
	return deleteUndeclaredCredentials(ctx, tx, id, CredentialNames(*srv))
}

// ServerChange is one update_server call of the management tools, applied by ChangeServer in one transaction.
type ServerChange struct {
	AllowTemporaryAccess *bool
	Description          *string
	// Definition, when set, replaces the definition of an HTTP server,
	// except its alias and enabled state. It must stay HTTP.
	Definition *core.Server
	// Enabled, when set, turns the server on or off.
	Enabled *bool
	// Credentials sets (a value) or clears (nil) named credentials, which
	// the server must declare after the change.
	Credentials map[string]*string
	// ToolGrants, when set, replaces a granted server's grant policy. It
	// applies to stdio servers too.
	ToolGrants *core.ToolGrants
}

// ChangeServer applies a management tool's change to the server alias in
// one transaction and emits one ChangeServer. A new definition must keep an
// HTTP server HTTP; a stdio server takes only Enabled and Credentials. When
// the definition moves the URL to another origin, every stored credential
// is deleted first, so a manage grant can't send them to another host; the
// change's own credentials are then set on the new origin. It returns the
// names of credentials deleted that way and not set again by the change.
func (s *Store) ChangeServer(ctx context.Context, alias string, change ServerChange) (core.Server, []string, error) {
	var problems []string
	for name, value := range change.Credentials {
		checkCredentialName(name, func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) })
		if value != nil {
			if err := checkCredentialValue(*value); err != nil {
				problems = append(problems, fmt.Sprintf("credential %q: %s", name, err.(*ValidationError).Problems[0]))
			}
		}
	}
	var def core.Server
	if change.Definition != nil {
		def = NormalizeServer(*change.Definition)
		def.Alias = alias
		if def.Transport != core.TransportHTTP {
			problems = append(problems, "only http servers can be configured here")
		} else if err := ValidateServer(def); err != nil {
			problems = append(problems, err.(*ValidationError).Problems...)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return core.Server{}, nil, invalid(problems...)
	}
	var (
		srv     core.Server
		cleared []string
	)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, old, err := s.serverInTx(ctx, tx, alias)
		if err != nil {
			return err
		}
		srv = old
		if change.Definition != nil {
			if old.Transport != core.TransportHTTP {
				return invalid(fmt.Sprintf("server %q is a stdio server; only its enabled state and credentials can be changed here", alias))
			}
			def.Enabled = old.Enabled
			def.AllowTemporaryAccess = old.AllowTemporaryAccess
			srv = def
			if !SameOrigin(old.URL, srv.URL) {
				if cleared, err = deleteAllCredentials(ctx, tx, id); err != nil {
					return err
				}
			}
		}
		if change.Enabled != nil {
			srv.Enabled = *change.Enabled
		}
		if change.AllowTemporaryAccess != nil {
			allow := *change.AllowTemporaryAccess
			srv.AllowTemporaryAccess = &allow
		}
		if change.Description != nil {
			srv.Description = strings.TrimSpace(*change.Description)
		}
		if change.ToolGrants != nil {
			srv.ToolGrants = normalizeToolGrants(*change.ToolGrants)
		}
		if change.Description != nil || change.ToolGrants != nil {
			if err := ValidateServer(srv); err != nil {
				return err
			}
		}
		if err := s.writeServer(ctx, tx, id, &srv); err != nil {
			return err
		}
		names := make([]string, 0, len(change.Credentials))
		for name := range change.Credentials {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := declared(srv, name); err != nil {
				return err
			}
			value := change.Credentials[name]
			if value == nil {
				_, err = tx.ExecContext(ctx, `DELETE FROM credentials WHERE server_id = ? AND name = ?`, id, name)
			} else {
				cleared = slices.DeleteFunc(cleared, func(n string) bool { return n == name })
				err = s.storeCredential(ctx, tx, id, name, *value)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return core.Server{}, nil, err
	}
	s.emit(core.Change{Kind: core.ChangeServer, Alias: alias})
	return srv, cleared, nil
}

// deleteAllCredentials deletes every stored credential of a server and
// returns their names, sorted.
func deleteAllCredentials(ctx context.Context, tx *sql.Tx, serverID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM credentials WHERE server_id = ? RETURNING name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, rows.Err()
}

func deleteUndeclaredCredentials(ctx context.Context, tx *sql.Tx, serverID string, declared []string) error {
	keep := map[string]bool{}
	for _, n := range declared {
		keep[n] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT name FROM credentials WHERE server_id = ?`, serverID)
	if err != nil {
		return err
	}
	var drop []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if !keep[name] {
			drop = append(drop, name)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE server_id = ? AND name = ?`, serverID, name); err != nil {
			return err
		}
	}
	return nil
}

// mutateServer runs fn on the stored server inside a transaction, bumps its
// revision and emits ChangeServer.
func (s *Store) mutateServer(ctx context.Context, alias string, fn func(tx *sql.Tx, id string, srv *core.Server) error) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, srv, err := s.serverInTx(ctx, tx, alias)
		if err != nil {
			return err
		}
		if err := fn(tx, id, &srv); err != nil {
			return err
		}
		rev, err := nextRevision(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE servers SET enabled = ?, revision = ?, updated_at = ? WHERE id = ?`,
			boolInt(srv.Enabled), rev, ms(s.now()), id)
		return err
	})
	if err != nil {
		return err
	}
	s.emit(core.Change{Kind: core.ChangeServer, Alias: alias})
	return nil
}

// SetToolGrants replaces a granted server's grant policy: its named grants
// and the grant each tool needs.
func (s *Store) SetToolGrants(ctx context.Context, alias string, grants core.ToolGrants) (core.Server, error) {
	srv, _, err := s.ChangeServer(ctx, alias, ServerChange{ToolGrants: &grants})
	return srv, err
}

// SetServerEnabled enables or disables a server.
func (s *Store) SetServerEnabled(ctx context.Context, alias string, enabled bool) error {
	return s.mutateServer(ctx, alias, func(_ *sql.Tx, _ string, srv *core.Server) error {
		srv.Enabled = enabled
		return nil
	})
}

// DeleteServer removes a server, its credentials and its assignments.
func (s *Store) DeleteServer(ctx context.Context, alias string) error {
	var principals []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		id, _, err := s.serverInTx(ctx, tx, alias)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT principal_id FROM assignments WHERE alias = ? ORDER BY principal_id`, alias)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return err
			}
			principals = append(principals, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assignments WHERE alias = ?`, alias); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return err
	}
	changes := []core.Change{{Kind: core.ChangeServer, Alias: alias}}
	for _, p := range principals {
		changes = append(changes, core.Change{Kind: core.ChangeAssignment, PrincipalID: p, Alias: alias})
	}
	s.emit(changes...)
	return nil
}

// credentialAD binds a ciphertext to its server and name.
func credentialAD(serverID, name string) []byte {
	return []byte("ilekun-credential/v1\x00" + serverID + "\x00" + name)
}

// SetCredential encrypts and stores one named credential. The name must be
// declared by the server's credential headers (http) or variables (stdio).
func (s *Store) SetCredential(ctx context.Context, alias, name, value string) error {
	if err := checkCredentialValue(value); err != nil {
		return err
	}
	return s.mutateServer(ctx, alias, func(tx *sql.Tx, id string, srv *core.Server) error {
		if err := declared(*srv, name); err != nil {
			return err
		}
		return s.storeCredential(ctx, tx, id, name, value)
	})
}

// checkCredentialValue checks a credential value before it is stored.
func checkCredentialValue(value string) error {
	if value == "" {
		return invalid("credential value must not be empty; clear it instead")
	}
	if len(value) > 16*1024 || strings.ContainsAny(value, "\x00\r\n") {
		return invalid("credential value must be at most 16 KiB on one line")
	}
	return nil
}

// storeCredential encrypts and stores one credential of server id.
func (s *Store) storeCredential(ctx context.Context, tx *sql.Tx, id, name, value string) error {
	sealed, err := s.sealer.Seal([]byte(value), credentialAD(id, name))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO credentials (server_id, name, ciphertext, set_at) VALUES (?, ?, ?, ?)
ON CONFLICT (server_id, name) DO UPDATE SET ciphertext = excluded.ciphertext, set_at = excluded.set_at`,
		id, name, sealed, ms(s.now()))
	return err
}

// ClearCredential removes one named credential. Clearing an unset
// credential is not an error.
func (s *Store) ClearCredential(ctx context.Context, alias, name string) error {
	return s.mutateServer(ctx, alias, func(tx *sql.Tx, id string, srv *core.Server) error {
		if err := declared(*srv, name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE server_id = ? AND name = ?`, id, name)
		return err
	})
}

func declared(srv core.Server, name string) error {
	for _, n := range CredentialNames(srv) {
		if n == name {
			return nil
		}
	}
	return invalid(fmt.Sprintf("server %q declares no credential named %q", srv.Alias, name))
}

// CredentialStatus is whether one declared credential is set. It never
// carries the value.
type CredentialStatus struct {
	Name string
	// Target is the header (http) or environment variable (stdio).
	Target string
	Set    bool
	SetAt  time.Time
}

// CredentialStatuses lists the declared credentials of a server.
func (s *Store) CredentialStatuses(ctx context.Context, alias string) ([]CredentialStatus, error) {
	var id string
	srv, ok, err := s.Server(ctx, alias)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("server %q: %w", alias, ErrNotFound)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM servers WHERE alias = ?`, alias).Scan(&id); err != nil {
		return nil, err
	}
	setAt := map[string]time.Time{}
	rows, err := s.db.QueryContext(ctx, `SELECT name, set_at FROM credentials WHERE server_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var at int64
		if err := rows.Scan(&name, &at); err != nil {
			return nil, err
		}
		setAt[name] = fromMS(at)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	targets := srv.CredentialHeaders
	if srv.Transport == core.TransportStdio {
		targets = srv.CredentialEnv
	}
	var out []CredentialStatus
	for _, name := range CredentialNames(srv) {
		at, set := setAt[name]
		out = append(out, CredentialStatus{Name: name, Target: targets[name], Set: set, SetAt: at})
	}
	return out, nil
}

// Credentials implements core.Catalog: the decrypted credentials of a
// server, by name.
func (s *Store) Credentials(ctx context.Context, alias string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.id, c.name, c.ciphertext FROM credentials c JOIN servers s ON s.id = c.server_id WHERE s.alias = ?`, alias)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		var sealed []byte
		if err := rows.Scan(&id, &name, &sealed); err != nil {
			return nil, err
		}
		plain, err := s.sealer.Open(sealed, credentialAD(id, name))
		if err != nil {
			return nil, fmt.Errorf("store: credential %q of %q: %w", name, alias, err)
		}
		out[name] = string(plain)
	}
	return out, rows.Err()
}
