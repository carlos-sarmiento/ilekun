package ui

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// checkTimeout bounds a "Check now" from the UI.
const checkTimeout = 50 * time.Second

func (u *UI) health() map[string]core.ServerHealth {
	out := map[string]core.ServerHealth{}
	if u.engine == nil {
		return out
	}
	for _, h := range u.engine.Health() {
		out[h.Alias] = h
	}
	return out
}

// healthOf returns the engine's report for srv. A server the engine has not
// picked up yet (it was added a moment ago) is shown as being checked.
func healthOf(health map[string]core.ServerHealth, srv core.Server) core.ServerHealth {
	if h, ok := health[srv.Alias]; ok {
		return h
	}
	if !srv.Enabled {
		return core.ServerHealth{Alias: srv.Alias, State: core.HealthDisabled, Detail: "Disabled, so not checked."}
	}
	return core.ServerHealth{Alias: srv.Alias, State: core.HealthChecking, Detail: "First check in progress."}
}

type serverRow struct {
	Server core.Server
	Health core.ServerHealth
	// Companion is the server's last companion-http advertisement; nil
	// when Ilekun hasn't seen one or the server can't advertise.
	Companion *core.CompanionRoutes
}

// companionOf returns srv's last companion advertisement, when
// the engine records them and the server is a Nebartva HTTP registration.
func (u *UI) companionOf(srv core.Server) *core.CompanionRoutes {
	r, ok := u.engine.(core.CompanionReader)
	if !ok || srv.Kind != core.KindNebartva || srv.Transport != core.TransportHTTP {
		return nil
	}
	ad, ok := r.CompanionRoutes(srv.Alias)
	if !ok {
		return nil
	}
	return &ad
}

// Sort keys of the servers table. Each column sorts by one value; ties
// sort by alias. Health sorts problems first.
var serverSorts = []struct {
	Key, Label string
	// Num sorts numerically; Right aligns the column right.
	Num, Right bool
}{
	{"server", "Server", false, false},
	{"kind", "Authorization", false, false},
	{"transport", "Transport", false, false},
	{"state", "State", true, false},
	{"temporary_access", "Temporary access", false, false},
	{"companion", "Companion signing", true, false},
	{"health", "Health", true, false},
	{"tools", "Tools", true, true},
	{"checked", "Last checked", true, true},
}

var healthRank = map[core.HealthState]int{
	core.HealthDown: 0, core.HealthNeedsGrant: 1, core.HealthChecking: 2, core.HealthReachable: 3, core.HealthHealthy: 4, core.HealthDisabled: 5,
}

// sortValue is a row's value for a sort key, also written into the page so
// the script sorts exactly like the server does.
func (r serverRow) sortValue(key string) string {
	switch key {
	case "kind":
		return string(r.Server.Kind)
	case "transport":
		return string(r.Server.Transport)
	case "temporary_access":
		if r.Server.TemporaryAccessAllowed() {
			return "allowed"
		}
		return "assignment only"
	case "state":
		if r.Server.Enabled {
			return "0"
		}
		return "1"
	case "companion":
		// Unknown sorts first, then by the number of advertised routes.
		if r.Companion == nil {
			return "-1"
		}
		return strconv.Itoa(len(r.Companion.Routes))
	case "health":
		return strconv.Itoa(healthRank[r.Health.State])
	case "tools":
		if !r.Health.ToolsKnown {
			return "-1"
		}
		return strconv.Itoa(r.Health.ToolCount)
	case "checked":
		if r.Health.CheckedAt.IsZero() {
			return "0"
		}
		return strconv.FormatInt(r.Health.CheckedAt.Unix(), 10)
	default:
		return r.Server.Alias
	}
}

// SortValues maps each sort key to the row's value, for the template.
func (r serverRow) SortValues() map[string]string {
	out := make(map[string]string, len(serverSorts))
	for _, s := range serverSorts {
		out[s.Key] = r.sortValue(s.Key)
	}
	return out
}

func sortRows(rows []serverRow, key string, desc bool) {
	num := false
	for _, s := range serverSorts {
		if s.Key == key {
			num = s.Num
		}
	}
	slices.SortStableFunc(rows, func(a, b serverRow) int {
		va, vb := a.sortValue(key), b.sortValue(key)
		c := 0
		if num {
			na, _ := strconv.ParseInt(va, 10, 64)
			nb, _ := strconv.ParseInt(vb, 10, 64)
			c = cmp.Compare(na, nb)
		} else {
			c = strings.Compare(va, vb)
		}
		if desc {
			c = -c
		}
		if c == 0 {
			c = strings.Compare(a.Server.Alias, b.Server.Alias)
		}
		return c
	})
}

type sortColumn struct {
	Key, Label string
	Num, Right bool
	// ARIA is the column's aria-sort value; empty when it isn't the sort.
	ARIA string
	// Href sorts by this column, toggling the direction when it already is
	// the sort.
	Href string
}

type serversPage struct {
	Rows    []serverRow
	Sort    string
	Desc    bool
	Columns []sortColumn
	Tally   map[string]int
}

func (u *UI) listServers(w http.ResponseWriter, r *http.Request) {
	servers, err := u.store.ListServers(r.Context())
	if err != nil {
		u.fail(w, r, err)
		return
	}
	health := u.health()
	p := serversPage{Sort: "server", Tally: map[string]int{}}
	q := r.URL.Query()
	for _, s := range serverSorts {
		if q.Get("sort") == s.Key {
			p.Sort = s.Key
		}
	}
	p.Desc = q.Get("dir") == "desc"
	for _, srv := range servers {
		row := serverRow{Server: srv, Health: healthOf(health, srv), Companion: u.companionOf(srv)}
		p.Tally[string(row.Health.State)]++
		p.Rows = append(p.Rows, row)
	}
	sortRows(p.Rows, p.Sort, p.Desc)
	for _, s := range serverSorts {
		col := sortColumn{Key: s.Key, Label: s.Label, Num: s.Num, Right: s.Right}
		dir := "asc"
		if s.Key == p.Sort {
			col.ARIA = "ascending"
			if p.Desc {
				col.ARIA = "descending"
			} else {
				dir = "desc"
			}
		}
		col.Href = "/servers?sort=" + s.Key + "&dir=" + dir
		p.Columns = append(p.Columns, col)
	}
	u.render(w, r, http.StatusOK, "servers", "Servers", page{Data: p})
}

// serverForm is the editable text form of a server definition.
type serverForm struct {
	IsNew                bool
	Alias                string
	Description          string
	DisplayName          string
	Kind                 string
	Transport            string
	URL                  string
	Command              string
	Env                  string
	Credentials          string
	NebartvaService      string
	Generation           string
	Isolation            string
	Enabled              bool
	AllowTemporaryAccess bool
}

func formFromServer(srv core.Server) serverForm {
	creds := srv.CredentialHeaders
	if srv.Transport == core.TransportStdio {
		creds = srv.CredentialEnv
	}
	return serverForm{
		Alias: srv.Alias, DisplayName: srv.DisplayName, Description: srv.Description, Kind: string(srv.Kind), Transport: string(srv.Transport), URL: srv.URL,
		Command: strings.Join(srv.Command, "\n"), Env: pairs(srv.Env), Credentials: pairs(creds),
		NebartvaService: srv.NebartvaService, Generation: srv.Generation, Isolation: srv.Isolation, Enabled: srv.Enabled, AllowTemporaryAccess: srv.TemporaryAccessAllowed(),
	}
}

func pairs(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, m[k])
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func lines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, strings.TrimRight(line, "\r"))
		}
	}
	return out
}

func parsePairs(field, s string) (map[string]string, []string) {
	out := map[string]string{}
	var problems []string
	for _, line := range lines(s) {
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			problems = append(problems, fmt.Sprintf("%s: %q is not NAME=VALUE", field, truncateRunes(line, 40)))
			continue
		}
		if _, dup := out[k]; dup {
			problems = append(problems, fmt.Sprintf("%s: %q appears twice", field, k))
		}
		out[k] = v
	}
	return out, problems
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func readServerForm(r *http.Request) serverForm {
	return serverForm{
		Alias:                strings.TrimSpace(r.PostFormValue("alias")),
		DisplayName:          r.PostFormValue("display_name"),
		Description:          r.PostFormValue("description"),
		Kind:                 r.PostFormValue("kind"),
		Transport:            r.PostFormValue("transport"),
		URL:                  r.PostFormValue("url"),
		Command:              r.PostFormValue("command"),
		Env:                  r.PostFormValue("env"),
		Credentials:          r.PostFormValue("credentials"),
		NebartvaService:      r.PostFormValue("nebartva_service"),
		Generation:           r.PostFormValue("generation"),
		Isolation:            r.PostFormValue("isolation"),
		Enabled:              r.PostFormValue("enabled") == "on",
		AllowTemporaryAccess: r.PostFormValue("allow_temporary_access") == "on",
	}
}

// toServer converts the form, keeping fields the form does not edit from
// existing. The form shows only the fields of the chosen kind and
// transport, so the others are dropped rather than kept stale: a Nebartva
// server is HTTP and carries no credentials, and fields of the other
// transport go.
func (f serverForm) toServer(existing core.Server) (core.Server, error) {
	srv := core.Server{
		Alias: f.Alias, DisplayName: f.DisplayName, Description: f.Description, Kind: core.ServerKind(f.Kind), Transport: core.Transport(f.Transport),
		NebartvaService: strings.TrimSpace(f.NebartvaService), Generation: f.Generation, Isolation: f.Isolation, Enabled: f.Enabled, AllowTemporaryAccess: &f.AllowTemporaryAccess,
	}
	if srv.Kind == core.KindNebartva {
		srv.Transport = core.TransportHTTP
		f.Credentials = ""
		// The current form does not edit transfer policy. Preserve an explicit
		// policy on ordinary edits; changing kind drops the unsupported policy.
		if existing.Kind == core.KindNebartva && existing.Transport == core.TransportHTTP {
			srv.HTTPTransfers = existing.HTTPTransfers
		}
	}
	env, p1 := parsePairs("env", f.Env)
	creds, p2 := parsePairs("credentials", f.Credentials)
	problems := append(p1, p2...)
	for k, v := range creds {
		creds[k] = strings.TrimSpace(v)
	}
	switch srv.Transport {
	case core.TransportStdio:
		srv.Command, srv.Env, srv.CredentialEnv = lines(f.Command), env, creds
	default:
		srv.URL = strings.TrimSpace(f.URL)
		srv.CredentialHeaders = creds
	}
	if srv.Kind != core.KindNebartva {
		srv.NebartvaService = ""
	}
	// The form doesn't edit the grant policy, which has its own panel: an
	// edit keeps it while the server stays granted.
	if srv.Kind == core.KindGranted && existing.Kind == core.KindGranted {
		srv.ToolGrants = existing.ToolGrants
	}
	// per_profile needs the Nebartva attestation to carry the profile, so
	// it is a Nebartva http mode only. The form hides its option for other
	// kinds; a value left over from a kind change falls back to the mode a
	// Nebartva server already connects with.
	if (srv.Kind != core.KindNebartva || srv.Transport != core.TransportHTTP) && srv.Isolation == store.IsolationPerProfile {
		srv.Isolation = store.IsolationPerPrincipal
	}
	if len(problems) > 0 {
		return srv, &store.ValidationError{Problems: problems}
	}
	return srv, nil
}

type serverPage struct {
	Form        serverForm
	Server      *core.Server
	Health      core.ServerHealth
	Credentials []store.CredentialStatus
	// Listing is the server's last tool listing; nil when there is none.
	Listing *listingView
	// Gateway is the discovery identity's ID, ilekun.gateway, when Nebartva
	// is configured and Ilekun lists Nebartva-kind servers with it.
	Gateway string
	// Companion is the server's last companion-http advertisement; nil when
	// Ilekun hasn't seen one yet.
	Companion *core.CompanionRoutes
}

type listingView struct {
	At    time.Time
	For   string
	Tools []listedTool
}

type listedTool struct {
	Name        string
	Title       string
	Description string
	ReadOnly    bool
	// Access is the ilekun.server access a call needs on a granted server.
	Access string
	// Assigned is the grant the operator assigned the tool; empty when it
	// needs read or write by its readOnlyHint.
	Assigned string
}

// grantRow is one grant of a granted server in its Grants panel.
type grantRow struct {
	Name        string
	Description string
	BuiltIn     bool
	// Closed is the row of tools no grant opens; nobody asks for it.
	Closed bool
	Tools  []string
}

// grantRows lists read, write and the server's named grants, with the
// listed tools each one covers.
func (p serverPage) GrantRows() []grantRow {
	if p.Server == nil {
		return nil
	}
	covered := map[string][]string{}
	if p.Listing != nil {
		for _, t := range p.Listing.Tools {
			covered[t.Access] = append(covered[t.Access], t.Name)
		}
	}
	readDesc, writeDesc := "Tools assigned read, and prompts, resources and completions.", "Tools assigned write. It doesn't cover what read does: an agent that also reads needs both."
	if p.Server.ToolGrants.ByHint() {
		readDesc = "Unassigned tools marked read-only, tools assigned read, and prompts, resources and completions."
		writeDesc = "Every other unassigned tool, and tools assigned write. It doesn't cover what read does: an agent that also reads needs both."
	}
	rows := []grantRow{
		{Name: core.GrantRead, BuiltIn: true, Description: readDesc, Tools: covered[core.GrantRead]},
		{Name: core.GrantWrite, BuiltIn: true, Description: writeDesc, Tools: covered[core.GrantWrite]},
	}
	for _, n := range p.Server.ToolGrants.Grants {
		tools := covered[n.Name]
		if p.Listing == nil {
			tools = p.Server.ToolGrants.ToolsOf(n.Name)
		}
		rows = append(rows, grantRow{Name: n.Name, Description: n.Description, Tools: tools})
	}
	rows = append(rows, grantRow{Name: core.GrantClosed, BuiltIn: true, Closed: true, Description: "No grant opens these tools: nobody can call them, and agents don't see them.", Tools: covered[core.GrantClosed]})
	return rows
}

// UnassignedLabel says what a tool without an assignment needs.
func (p serverPage) UnassignedLabel() string {
	if p.Server == nil || p.Server.ToolGrants.ByHint() {
		return "read or write by its hint"
	}
	return p.Server.ToolGrants.Default(false)
}

// UnassignedValue is the Grants panel's current choice for unassigned
// tools.
func (p serverPage) UnassignedValue() string {
	if p.Server == nil || p.Server.ToolGrants.ByHint() {
		return core.UnassignedByHint
	}
	return p.Server.ToolGrants.Unassigned
}

func (u *UI) newServer(w http.ResponseWriter, r *http.Request) {
	form := serverForm{IsNew: true, Kind: string(core.KindOpen), Transport: string(core.TransportHTTP), Generation: store.GenerationAuto, Isolation: store.IsolationShared, Enabled: true, AllowTemporaryAccess: true}
	u.render(w, r, http.StatusOK, "server", "Add server", page{Nav: "servers", Data: serverPage{Form: form}})
}

func (u *UI) createServer(w http.ResponseWriter, r *http.Request) {
	form := readServerForm(r)
	form.IsNew = true
	srv, err := form.toServer(core.Server{})
	if err == nil {
		_, err = u.store.CreateServer(r.Context(), srv)
	}
	if err != nil {
		status, msg := errorStatus(err)
		if status == http.StatusInternalServerError {
			u.fail(w, r, err)
			return
		}
		u.render(w, r, status, "server", "Add server", page{Nav: "servers", Error: msg, Data: serverPage{Form: form}})
		return
	}
	u.log.Info("server created", operatorAttr(r), "alias", srv.Alias)
	redirect(w, r, "/servers/"+srv.Alias, "created")
}

func (u *UI) loadServerPage(ctx context.Context, alias string) (serverPage, error) {
	srv, ok, err := u.store.Server(ctx, alias)
	if err != nil {
		return serverPage{}, err
	}
	if !ok {
		return serverPage{}, fmt.Errorf("server %q: %w", alias, store.ErrNotFound)
	}
	creds, err := u.store.CredentialStatuses(ctx, alias)
	if err != nil {
		return serverPage{}, err
	}
	p := serverPage{Form: formFromServer(srv), Server: &srv, Health: healthOf(u.health(), srv), Credentials: creds, Companion: u.companionOf(srv)}
	if u.cfg.NebartvaConfigured() {
		p.Gateway = u.store.AgentIDPrefix() + core.GatewayName
	}
	if u.engine != nil {
		if l, ok := u.engine.ToolListing(alias); ok {
			p.Listing = &listingView{At: l.At, For: l.PrincipalID, Tools: listedTools(srv, l.Tools)}
		}
	}
	return p, nil
}

// listedTools describes listed tools for the page, with the access each
// needs on a granted server.
func listedTools(srv core.Server, raw []json.RawMessage) []listedTool {
	out := make([]listedTool, 0, len(raw))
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
		lt := listedTool{Name: t.Name, Title: t.Title, Description: t.Description, ReadOnly: t.Annotations.ReadOnlyHint,
			Access: store.ToolAccess(srv, t.Name, t.Annotations.ReadOnlyHint)}
		if name, ok := srv.ToolGrants.Tools[t.Name]; ok && srv.ToolGrants.Assignable(name) {
			lt.Assigned = name
		}
		out = append(out, lt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (u *UI) showServer(w http.ResponseWriter, r *http.Request) {
	p, err := u.loadServerPage(r.Context(), r.PathValue("alias"))
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.render(w, r, http.StatusOK, "server", p.Server.Alias, page{Nav: "servers", Data: p})
}

func (u *UI) updateServer(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	p, err := u.loadServerPage(r.Context(), alias)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	form := readServerForm(r)
	form.Alias = alias
	// Only the dedicated enable/disable actions change an existing server's
	// state. Saving a definition must also preserve changes from other tabs.
	form.Enabled = p.Server.Enabled
	srv, err := form.toServer(*p.Server)
	if err == nil {
		_, err = u.store.UpdateServer(r.Context(), srv)
	}
	if err != nil {
		status, msg := errorStatus(err)
		if status == http.StatusInternalServerError {
			u.fail(w, r, err)
			return
		}
		p.Form = form
		u.render(w, r, status, "server", alias, page{Nav: "servers", Error: msg, Data: p})
		return
	}
	u.log.Info("server updated", operatorAttr(r), "alias", alias)
	redirect(w, r, "/servers/"+alias, "saved")
}

func (u *UI) setServerEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		alias := r.PathValue("alias")
		if err := u.store.SetServerEnabled(r.Context(), alias, enabled); err != nil {
			u.fail(w, r, err)
			return
		}
		u.log.Info("server enabled changed", operatorAttr(r), "alias", alias, "enabled", enabled)
		done := "disabled"
		if enabled {
			done = "enabled"
		}
		back := "/servers"
		if r.PostFormValue("back") == "server" {
			back += "/" + alias
		}
		redirect(w, r, back, done)
	}
}

func (u *UI) deleteServer(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	if err := u.store.DeleteServer(r.Context(), alias); err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("server deleted", operatorAttr(r), "alias", alias)
	redirect(w, r, "/servers", "deleted")
}

// checkServer checks the server now: it connects and lists the tools, or,
// for a Nebartva-kind server, tests that it answers.
func (u *UI) checkServer(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	p, err := u.loadServerPage(r.Context(), alias)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if u.engine == nil {
		u.render(w, r, http.StatusServiceUnavailable, "server", alias, page{Nav: "servers", Error: "The MCP engine is not running.", Data: p})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	_, err = u.engine.CheckHealth(ctx, alias)
	cancel()
	if err != nil {
		u.log.Warn("health check failed", "alias", alias, "error", err)
		u.render(w, r, http.StatusOK, "server", alias, page{Nav: "servers", Error: "The check could not run: " + err.Error(), Data: p})
		return
	}
	u.log.Info("server checked", operatorAttr(r), "alias", alias)
	redirect(w, r, "/servers/"+alias+"#health", "checked")
}

// Grants: a granted server's named grants and the grant each tool needs
// are managed on its page, in the Grants and Tools panels.

// addGrant adds a named grant with no tools yet.
func (u *UI) addGrant(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	u.changeGrants(w, r, alias, "#grants", "grant added", func(g *core.ToolGrants) {
		g.Grants = append(g.Grants, core.NamedGrant{Name: strings.TrimSpace(r.PostFormValue("name")), Description: r.PostFormValue("description")})
	})
}

// removeGrant removes a named grant. Its tools go back to what unassigned
// tools need; when it was that, unassigned tools become closed rather
// than opening to read or write.
func (u *UI) removeGrant(w http.ResponseWriter, r *http.Request) {
	alias, name := r.PathValue("alias"), r.PostFormValue("name")
	u.changeGrants(w, r, alias, "#grants", "grant removed", func(g *core.ToolGrants) {
		g.Grants = slices.DeleteFunc(g.Grants, func(n core.NamedGrant) bool { return n.Name == name })
		for tool, n := range g.Tools {
			if n == name {
				delete(g.Tools, tool)
			}
		}
		if g.Unassigned == name {
			g.Unassigned = core.GrantClosed
		}
	})
}

// setUnassigned sets what a tool without an assignment needs: read or
// write by its hint, closed, or one grant.
func (u *UI) setUnassigned(w http.ResponseWriter, r *http.Request) {
	alias, value := r.PathValue("alias"), r.PostFormValue("unassigned")
	u.changeGrants(w, r, alias, "#grants", "unassigned tools changed", func(g *core.ToolGrants) {
		g.Unassigned = value
	})
}

// toolGrantDefault is the form value of a tool that needs read or write by
// its readOnlyHint, with no assignment.
const toolGrantDefault = ""

// setToolGrants saves the grant of every tool the form lists or, for
// "Set checked", the one grant chosen for every checked tool. A tool the
// form doesn't list, such as one the upstream no longer offers, keeps its
// assignment.
func (u *UI) setToolGrants(w http.ResponseWriter, r *http.Request) {
	alias := r.PathValue("alias")
	if err := r.ParseForm(); err != nil {
		u.fail(w, r, err)
		return
	}
	set := func(g *core.ToolGrants, tool, grant string) {
		if grant == toolGrantDefault {
			delete(g.Tools, tool)
			return
		}
		g.Tools[tool] = grant
	}
	if r.PostForm.Get("action") == "bulk" {
		picked := r.PostForm["pick"]
		if len(picked) == 0 {
			p, err := u.loadServerPage(r.Context(), alias)
			if err != nil {
				u.fail(w, r, err)
				return
			}
			u.render(w, r, http.StatusBadRequest, "server", alias, page{Nav: "servers", Error: "Check the tools to set first.", Data: p})
			return
		}
		grant := r.PostForm.Get("bulk_grant")
		u.changeGrants(w, r, alias, "#tools", "tool grants saved", func(g *core.ToolGrants) {
			for _, tool := range picked {
				set(g, tool, grant)
			}
		})
		return
	}
	u.changeGrants(w, r, alias, "#tools", "tool grants saved", func(g *core.ToolGrants) {
		for _, tool := range r.PostForm["tool"] {
			set(g, tool, r.PostForm.Get("grant:"+tool))
		}
	})
}

// changeGrants applies fn to a copy of the server's grant policy and saves
// it; a policy the store refuses is shown on the page.
func (u *UI) changeGrants(w http.ResponseWriter, r *http.Request, alias, anchor, what string, fn func(*core.ToolGrants)) {
	p, err := u.loadServerPage(r.Context(), alias)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if p.Server.Kind != core.KindGranted {
		u.render(w, r, http.StatusBadRequest, "server", alias, page{Nav: "servers", Error: "Only granted servers have grants.", Data: p})
		return
	}
	grants := core.ToolGrants{Grants: slices.Clone(p.Server.ToolGrants.Grants), Tools: maps.Clone(p.Server.ToolGrants.Tools), Unassigned: p.Server.ToolGrants.Unassigned}
	if grants.Tools == nil {
		grants.Tools = map[string]string{}
	}
	fn(&grants)
	if _, err := u.store.SetToolGrants(r.Context(), alias, grants); err != nil {
		status, msg := errorStatus(err)
		if status == http.StatusInternalServerError {
			u.fail(w, r, err)
			return
		}
		u.render(w, r, status, "server", alias, page{Nav: "servers", Error: msg, Data: p})
		return
	}
	u.log.Info(what, operatorAttr(r), "alias", alias)
	redirect(w, r, "/servers/"+alias+anchor, "saved")
}

// Credentials are managed on the server's own page; values are write-only.

func (u *UI) setCredential(w http.ResponseWriter, r *http.Request) {
	alias, name := r.PathValue("alias"), r.PostFormValue("name")
	if err := u.store.SetCredential(r.Context(), alias, name, r.PostFormValue("value")); err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("credential set", operatorAttr(r), "alias", alias, "name", name)
	redirect(w, r, "/servers/"+alias+"#credentials", "set")
}

func (u *UI) clearCredential(w http.ResponseWriter, r *http.Request) {
	alias, name := r.PathValue("alias"), r.PostFormValue("name")
	if err := u.store.ClearCredential(r.Context(), alias, name); err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("credential cleared", operatorAttr(r), "alias", alias, "name", name)
	redirect(w, r, "/servers/"+alias+"#credentials", "cleared")
}
