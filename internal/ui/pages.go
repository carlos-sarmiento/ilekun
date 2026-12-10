package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// Principals

type principalsPage struct {
	Principals []store.TokenPrincipal
	// Agents is Nebartva's registry beside what Ilekun holds for each agent,
	// including the agents Nebartva no longer lists.
	Agents   agentPanel
	Profiles []profileRow
	Prefix   string
	MaxName  int
	// ProfileURL is the MCP URL of a profile without its name.
	ProfileURL string
}

// profileRow is one profile on the Principals page.
type profileRow struct {
	store.Profile
	Kind string // principal kind: "agent" or "token"
	URL  string
}

func (u *UI) principalsData(r *http.Request) (principalsPage, error) {
	principals, err := u.store.ListTokenPrincipals(r.Context())
	if err != nil {
		return principalsPage{}, err
	}
	profiles, err := u.store.ListProfiles(r.Context(), "")
	if err != nil {
		return principalsPage{}, err
	}
	agents, err := u.agentPanelData(r.Context())
	if err != nil {
		return principalsPage{}, err
	}
	data := principalsPage{Principals: principals, Agents: agents, Prefix: u.store.AgentIDPrefix(), MaxName: 64 - len(u.store.AgentIDPrefix()),
		ProfileURL: u.cfg.Server.PublicOrigin + core.ProfilePathPrefix}
	for _, p := range profiles {
		data.Profiles = append(data.Profiles, profileRow{Profile: p, Kind: u.principalKind(p.PrincipalID), URL: data.ProfileURL + p.Name})
	}
	return data, nil
}

// principalKind is "token" for a token principal's ID, "agent" otherwise.
func (u *UI) principalKind(principalID string) string {
	if _, ok := u.store.TokenPrincipalName(principalID); ok {
		return "token"
	}
	return "agent"
}

func (u *UI) listPrincipals(w http.ResponseWriter, r *http.Request) {
	data, err := u.principalsData(r)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.render(w, r, http.StatusOK, "principals", "Principals", page{Data: data})
}

// renderPrincipalsError re-renders the principals page with a form error.
func (u *UI) renderPrincipalsError(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := errorStatus(err)
	data, derr := u.principalsData(r)
	if status == http.StatusInternalServerError || derr != nil {
		u.fail(w, r, err)
		return
	}
	u.render(w, r, status, "principals", "Principals", page{Error: msg, Data: data})
}

type tokenPage struct {
	PrincipalID string
	Name        string
	Token       string
	TokenID     string
	Rotated     bool
	Commands    connectCommands
}

// connectCommands fills the connect-commands template: the MCP server name
// the client registers, the URL it calls and, only on the page that issues
// it, the token.
type connectCommands struct {
	Server string
	URL    string
	Token  string
}

func (u *UI) showToken(w http.ResponseWriter, r *http.Request, name, token, tokenID string, rotated bool) {
	// The token is rendered into this response only; it is never stored
	// and no later page can show it again.
	u.render(w, r, http.StatusOK, "token", "Token for "+name, page{Nav: "principals", Data: tokenPage{
		PrincipalID: u.store.PrincipalID(name), Name: name, Token: token, TokenID: tokenID, Rotated: rotated,
		Commands: connectCommands{Server: "ilekun", URL: u.cfg.Server.PublicOrigin + "/mcp", Token: token},
	}})
}

// connectPage shows the client commands for an existing token principal or
// one of its profiles without issuing a token: the commands read the token
// from the client's environment.
type connectPage struct {
	Key         string
	PrincipalID string
	Profile     string
	HasToken    bool
	TokenID     string
	Commands    connectCommands
}

// showConnect shows the commands for a token principal's /mcp endpoint.
func (u *UI) showConnect(w http.ResponseWriter, r *http.Request) {
	u.renderConnect(w, r, r.PathValue("name"), "")
}

// showProfileConnect shows the commands for a token principal's profile.
// Agents sign their requests and use no token, so their profiles have no
// such commands.
func (u *UI) showProfileConnect(w http.ResponseWriter, r *http.Request) {
	principalID, profile := r.PathValue("principal"), r.PathValue("name")
	name, ok := u.store.TokenPrincipalName(principalID)
	if !ok {
		u.fail(w, r, fmt.Errorf("%s is not a token principal: %w", principalID, store.ErrNotFound))
		return
	}
	exists, err := u.store.HasProfile(r.Context(), principalID, profile)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if !exists {
		u.fail(w, r, fmt.Errorf("profile %s: %w", core.CatalogKey(principalID, profile), store.ErrNotFound))
		return
	}
	u.renderConnect(w, r, name, profile)
}

func (u *UI) renderConnect(w http.ResponseWriter, r *http.Request, name, profile string) {
	p, ok, err := u.store.GetTokenPrincipal(r.Context(), name)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if !ok {
		u.fail(w, r, fmt.Errorf("token principal %s: %w", u.store.PrincipalID(name), store.ErrNotFound))
		return
	}
	data := connectPage{Key: p.ID, PrincipalID: p.ID, Profile: profile, HasToken: p.ActiveToken != nil,
		Commands: connectCommands{Server: "ilekun", URL: u.cfg.Server.PublicOrigin + "/mcp"}}
	if p.ActiveToken != nil {
		data.TokenID = p.ActiveToken.ID
	}
	if profile != "" {
		// A profile gets its own server name, so it can sit beside the
		// principal's /mcp entry in the same client.
		data.Key = core.CatalogKey(p.ID, profile)
		data.Commands = connectCommands{Server: "ilekun-" + profile, URL: u.cfg.Server.PublicOrigin + core.ProfilePathPrefix + profile}
	}
	u.render(w, r, http.StatusOK, "connect", "Connect "+data.Key, page{Nav: "principals", Data: data})
}

func (u *UI) createPrincipal(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	p, token, err := u.store.CreateTokenPrincipal(r.Context(), name)
	if err != nil {
		u.renderPrincipalsError(w, r, err)
		return
	}
	u.log.Info("token principal created", operatorAttr(r), "principal", p.ID, "token_id", p.ActiveToken.ID)
	u.showToken(w, r, name, token, p.ActiveToken.ID, false)
}

func (u *UI) rotateToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	token, info, err := u.store.RotateToken(r.Context(), name)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("token rotated", operatorAttr(r), "principal", u.store.PrincipalID(name), "token_id", info.ID)
	u.showToken(w, r, name, token, info.ID, true)
}

func (u *UI) revokeToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	revoked, err := u.store.RevokeToken(r.Context(), name)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("token revoked", operatorAttr(r), "principal", u.store.PrincipalID(name), "revoked", revoked)
	done := "revoked"
	if !revoked {
		done = "unchanged"
	}
	redirect(w, r, "/principals", done)
}

func (u *UI) setPrincipalEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := u.store.SetPrincipalEnabled(r.Context(), name, enabled); err != nil {
			u.fail(w, r, err)
			return
		}
		u.log.Info("token principal enabled changed", operatorAttr(r), "principal", u.store.PrincipalID(name), "enabled", enabled)
		done := "disabled"
		if enabled {
			done = "enabled"
		}
		redirect(w, r, "/principals", done)
	}
}

// deletePrincipal deletes a token principal (by name) or an agent ID with
// its tokens, profiles, assignments, sessions and task records, as the
// delete_principal tool does. For an agent that is all Ilekun holds: the
// agent itself is Nebartva's to register and deregister, and the
// page only offers this where Ilekun actually holds state.
func (u *UI) deletePrincipal(principalID func(r *http.Request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := principalID(r)
		deleted, err := u.store.DeletePrincipal(r.Context(), id)
		if err != nil {
			u.fail(w, r, err)
			return
		}
		if !deleted {
			u.fail(w, r, fmt.Errorf("%s: %w", id, store.ErrNotFound))
			return
		}
		u.log.Info("principal deleted", operatorAttr(r), "principal", id)
		redirect(w, r, "/principals", "principal-deleted")
	}
}

func (u *UI) addProfile(w http.ResponseWriter, r *http.Request) {
	principalID := strings.TrimSpace(r.PostFormValue("principal"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	added, err := u.store.AddProfile(r.Context(), principalID, name, r.PostFormValue("note"))
	if err != nil {
		u.renderPrincipalsError(w, r, err)
		return
	}
	u.log.Info("profile added", operatorAttr(r), "profile", core.CatalogKey(principalID, name), "new", added)
	done := "profile-added"
	if !added {
		done = "profile-updated"
	}
	redirect(w, r, "/principals#profiles", done)
}

func (u *UI) removeProfile(w http.ResponseWriter, r *http.Request) {
	principalID, name := r.PathValue("principal"), r.PathValue("name")
	if _, err := u.store.RemoveProfile(r.Context(), principalID, name); err != nil {
		u.fail(w, r, err)
		return
	}
	u.log.Info("profile removed", operatorAttr(r), "profile", core.CatalogKey(principalID, name))
	redirect(w, r, "/principals#profiles", "profile-removed")
}

// Assignments

// The matrix has a row per server, built-ins first, and a column per
// principal, so it grows downward as servers are added. Each profile of a
// principal is a column of its own right after the principal's, and the
// principal's columns form a group.

type matrixColumn struct {
	// PrincipalID is the catalog key the toggles assign to: the principal
	// ID, or "<id>@<profile>" for a profile's column.
	PrincipalID string
	// Principal and Profile are its parts; Profile is empty for the
	// principal's main column.
	Principal string
	Profile   string
	Kind      string // "agent", "token"
	Note      string
	// GroupStart marks the first visible column of a principal's group.
	GroupStart bool
	// Hidden: the column doesn't match the identity filter. It is still
	// rendered, so the filter can widen without a reload.
	Hidden bool
}

type matrixCell struct {
	PrincipalID string
	Assigned    bool
	GroupStart  bool
	Hidden      bool
}

type matrixRow struct {
	Alias       string
	DisplayName string
	Kind        string // server kind, or "built-in"
	Builtin     bool
	// Locked: the row's cells can't be toggled. Only the nebartva built-in,
	// which every identity has.
	Locked   bool
	Disabled bool
	Cells    []matrixCell
}

type assignmentsPage struct {
	Columns []matrixColumn
	Rows    []matrixRow
	// Picked and Kind are the identity filter (no identities picked means
	// all of them); Shown counts the columns it keeps; Back is the filter
	// as a query string, kept across toggles.
	Picked map[string]bool
	// PickedLabel is the picker's closed label.
	PickedLabel string
	Kind        string
	Shown       int
	Back        string
	// AgentError says why no agent column came from Nebartva: an unreachable
	// authority, or list_agents not enabled for Ilekun's service. Columns for
	// identities Ilekun can account for on its own are still shown, and a
	// toggle that would give an agent new state is refused.
	AgentError string
}

// matrixKinds are the identity filter's kind choices.
var matrixKinds = map[string]bool{"": true, "agent": true, "token": true, "profile": true}

// matchesFilter reports whether a column passes the identity filter: picked
// holds the identity keys to show (empty: all); kind is a principal kind or
// "profile".
func (c matrixColumn) matchesFilter(picked map[string]bool, kind string) bool {
	switch kind {
	case "profile":
		if c.Profile == "" {
			return false
		}
	case "agent", "token":
		if c.Kind != kind {
			return false
		}
	}
	return len(picked) == 0 || picked[c.PrincipalID]
}

// pickedLabel names the picked identities in column order: "All identities"
// when none are picked, the names when one or two, else a count.
func pickedLabel(cols []matrixColumn, picked map[string]bool) string {
	var names []string
	for _, c := range cols {
		if picked[c.PrincipalID] {
			names = append(names, c.PrincipalID)
		}
	}
	switch {
	case len(names) == 0:
		return "All identities"
	case len(names) <= 2:
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%d selected", len(names))
}

// matrixFilter reads the identity filter from query values: repeated "id"
// and one "kind". Anything else is ignored.
func matrixFilter(v url.Values) (map[string]bool, string) {
	picked := map[string]bool{}
	for _, id := range v["id"] {
		if id = strings.TrimSpace(id); id != "" {
			picked[id] = true
		}
	}
	kind := v.Get("kind")
	if !matrixKinds[kind] {
		kind = ""
	}
	return picked, kind
}

// assignmentsQuery is the filter as a query string ("" without one).
func assignmentsQuery(picked map[string]bool, kind string) string {
	v := url.Values{}
	ids := make([]string, 0, len(picked))
	for id := range picked {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	v["id"] = ids
	if kind != "" {
		v.Set("kind", kind)
	}
	if len(ids) == 0 {
		delete(v, "id")
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

func (u *UI) listAssignments(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var agentError string
	servers, err := u.store.ListServers(ctx)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	principals, err := u.store.ListTokenPrincipals(ctx)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	agents, err := core.ListAgents(ctx, u.agents)
	if err != nil {
		// A page that cannot ask Nebartva shows the reason and the columns
		// Ilekun can account for on its own; it does not guess an agent list.
		agentError = err.Error()
		u.log.Warn("agent registry unavailable", "error", err)
	}
	assignments, err := u.store.ListAssignments(ctx, "")
	if err != nil {
		u.fail(w, r, err)
		return
	}
	profiles, err := u.store.ListProfiles(ctx, "")
	if err != nil {
		u.fail(w, r, err)
		return
	}
	rows := []matrixRow{
		{Alias: store.BuiltinNebartva, DisplayName: "Grant tools", Kind: "built-in", Builtin: true, Locked: true},
		{Alias: store.BuiltinAccess, DisplayName: "Temporary MCP access", Kind: "built-in", Builtin: true},
		{Alias: store.BuiltinManage, DisplayName: "Management tools", Kind: "built-in", Builtin: true},
	}
	for _, s := range servers {
		rows = append(rows, matrixRow{Alias: s.Alias, DisplayName: s.DisplayName, Kind: string(s.Kind), Disabled: !s.Enabled})
	}
	assigned := map[[2]string]bool{}
	seen := map[string]bool{}
	var cols []matrixColumn
	addCol := func(id, kind, note string) {
		if !seen[id] {
			seen[id] = true
			cols = append(cols, matrixColumn{PrincipalID: id, Principal: id, Kind: kind, Note: note})
		}
	}
	for _, p := range principals {
		note := ""
		if !p.Enabled {
			note = "disabled"
		}
		addCol(p.ID, "token", note)
	}
	for _, a := range agents {
		note := ""
		if !a.Enabled {
			note = "disabled in Nebartva"
		}
		addCol(a.ID, "agent", note)
	}
	// An agent with state here that the list lacks is not registered; with
	// no list there is no telling, so the column says only that.
	unlisted := "not registered in Nebartva"
	if agentError != "" {
		unlisted = "agent list unavailable"
	}
	for _, a := range assignments {
		assigned[[2]string{a.PrincipalID, a.Alias}] = true
		if id, _ := core.SplitCatalogKey(a.PrincipalID); id == a.PrincipalID {
			addCol(id, u.principalKind(id), unlisted)
		}
	}
	byPrincipal := map[string][]store.Profile{}
	for _, p := range profiles {
		addCol(p.PrincipalID, u.principalKind(p.PrincipalID), unlisted)
		byPrincipal[p.PrincipalID] = append(byPrincipal[p.PrincipalID], p)
	}
	sort.SliceStable(cols, func(i, j int) bool {
		if cols[i].Kind != cols[j].Kind {
			return cols[i].Kind == "agent"
		}
		return cols[i].PrincipalID < cols[j].PrincipalID
	})
	grouped := make([]matrixColumn, 0, len(cols)+len(profiles))
	for _, c := range cols {
		c.GroupStart = true
		grouped = append(grouped, c)
		for _, p := range byPrincipal[c.Principal] {
			grouped = append(grouped, matrixColumn{PrincipalID: p.Key(), Principal: p.PrincipalID, Profile: p.Name, Kind: c.Kind, Note: p.Note})
		}
	}
	cols = grouped
	picked, kind := matrixFilter(r.URL.Query())
	shown, prev := 0, ""
	for i := range cols {
		cols[i].Hidden = !cols[i].matchesFilter(picked, kind)
		cols[i].GroupStart = false
		if !cols[i].Hidden {
			cols[i].GroupStart = cols[i].Principal != prev
			prev = cols[i].Principal
			shown++
		}
	}
	for i := range rows {
		for _, c := range cols {
			// Every column is an agent, a token principal or a profile, and
			// each has nebartva; ilekun.gateway is never a column.
			on := rows[i].Locked || assigned[[2]string{c.PrincipalID, rows[i].Alias}]
			rows[i].Cells = append(rows[i].Cells, matrixCell{PrincipalID: c.PrincipalID, Assigned: on, GroupStart: c.GroupStart, Hidden: c.Hidden})
		}
	}
	u.render(w, r, http.StatusOK, "assignments", "Assignments", page{Data: assignmentsPage{Columns: cols, Rows: rows, Picked: picked, PickedLabel: pickedLabel(cols, picked), Kind: kind, Shown: shown, Back: assignmentsQuery(picked, kind), AgentError: agentError}})
}

// setAssignment applies one matrix toggle. Assigning a server to an agent
// requires Nebartva to register that agent, so an identity nobody
// can verify never gains a catalog; unassigning stays allowed whatever
// Nebartva answers, so state left behind can always be removed.
func (u *UI) setAssignment(r *http.Request, principalID, alias string, assign bool) error {
	var err error
	if assign {
		if err := u.requireKnownAgent(r.Context(), principalID); err != nil {
			return err
		}
		_, err = u.store.Assign(r.Context(), principalID, alias)
	} else {
		_, err = u.store.Unassign(r.Context(), principalID, alias)
	}
	if err == nil {
		u.log.Info("assignment changed", operatorAttr(r), "principal", principalID, "alias", alias, "assigned", assign)
	}
	return err
}

func (u *UI) toggleAssignment(w http.ResponseWriter, r *http.Request) {
	principalID := strings.TrimSpace(r.PostFormValue("principal"))
	alias := strings.TrimSpace(r.PostFormValue("server"))
	assign := r.PostFormValue("assign") == "1"
	if err := u.setAssignment(r, principalID, alias, assign); err != nil {
		u.fail(w, r, err)
		return
	}
	done := "unassigned"
	if assign {
		done = "assigned"
	}
	// "back" carries the page's filter; only its id and kind survive.
	back, _ := url.ParseQuery(strings.TrimPrefix(r.PostFormValue("back"), "?"))
	picked, kind := matrixFilter(back)
	redirect(w, r, "/assignments"+assignmentsQuery(picked, kind), done)
}

// apiAssignment is the live toggle used by the assignments page script.
func (u *UI) apiAssignment(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "expected application/json"})
		return
	}
	var in struct {
		Principal string `json:"principal"`
		Server    string `json:"server"`
		Assigned  bool   `json:"assigned"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := u.setAssignment(r, in.Principal, in.Server, in.Assigned); err != nil {
		status, msg := errorStatus(err)
		if status == http.StatusInternalServerError {
			u.log.Error("assignment failed", "error", err)
		}
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": in.Principal, "server": in.Server, "assigned": in.Assigned})
}

// Activity

// activityLimit is how many calls the page shows.
const activityLimit = 200

var outcomes = []string{"ok", "error", "denied"}

type activityRow struct {
	core.Activity
	// PrincipalKind is "agent" or "token".
	PrincipalKind string
	// Call is what kind of request it was: tool, prompt, resource or
	// completion.
	Call string
}

type activityPage struct {
	Principal  string
	Server     string
	Outcome    string
	Principals []string
	Servers    []string
	Outcomes   []string
	Records    []activityRow
	Day        store.ActivitySummary
	Filtered   bool
	Limit      int
	Dropped    int64
}

var callKinds = map[string]string{
	"tools/call": "tool", "prompts/get": "prompt", "resources/read": "resource", "completion/complete": "completion",
}

func (u *UI) listActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	f := store.ActivityFilter{PrincipalID: strings.TrimSpace(q.Get("principal")), Alias: strings.TrimSpace(q.Get("server")), Limit: activityLimit}
	if o := q.Get("outcome"); slices.Contains(outcomes, o) {
		f.Outcome = o
	}
	records, err := u.store.RecentActivity(ctx, f)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	day, err := u.store.SummarizeActivity(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		u.fail(w, r, err)
		return
	}
	principals, servers, err := u.store.ActivityFacets(ctx)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	// A filter value from a link stays selectable even when no call has it.
	if f.PrincipalID != "" && !slices.Contains(principals, f.PrincipalID) {
		principals = append(principals, f.PrincipalID)
	}
	if f.Alias != "" && !slices.Contains(servers, f.Alias) {
		servers = append(servers, f.Alias)
	}
	p := activityPage{Principal: f.PrincipalID, Server: f.Alias, Outcome: f.Outcome, Principals: principals, Servers: servers,
		Outcomes: outcomes, Day: day, Filtered: f.PrincipalID != "" || f.Alias != "" || f.Outcome != "", Limit: activityLimit,
		Dropped: u.store.DroppedActivity()}
	for _, a := range records {
		row := activityRow{Activity: a, PrincipalKind: u.principalKind(a.PrincipalID), Call: callKinds[a.Method]}
		if row.Call == "" {
			row.Call = a.Method
		}
		p.Records = append(p.Records, row)
	}
	u.render(w, r, http.StatusOK, "activity", "Activity", page{Data: p})
}

// Status

type statusPage struct {
	Version          string
	PublicOrigin     string
	MCPURL           string
	ProfileURL       string
	DataDir          string
	SigningPublicKey string
	SchemaVersion    int
	Nebartva         bool
	NebartvaURL      string
	ServiceID        string
	ServiceToken     bool
	CallbackToken    bool
	IssuerID         string
	SignerID         string
	RelayID          string
	AgentIDPrefix    string
	EngineRunning    bool
}

func (u *UI) status(w http.ResponseWriter, r *http.Request) {
	v, err := u.store.SchemaVersion(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		u.fail(w, r, err)
		return
	}
	s := statusPage{Version: u.version, PublicOrigin: u.cfg.Server.PublicOrigin, MCPURL: u.cfg.Server.PublicOrigin + "/mcp",
		ProfileURL: u.cfg.Server.PublicOrigin + core.ProfilePathPrefix, DataDir: u.cfg.Server.DataDir, SigningPublicKey: u.pubKey,
		SchemaVersion: v, Nebartva: u.cfg.NebartvaConfigured(), AgentIDPrefix: u.store.AgentIDPrefix(), EngineRunning: u.engine != nil}
	if n := u.cfg.Nebartva; n != nil {
		s.NebartvaURL, s.ServiceID, s.IssuerID, s.SignerID, s.RelayID = n.AuthorityURL, n.ServiceID, n.IssuerID, n.SignerID, n.RelayID
		s.ServiceToken, s.CallbackToken = n.ServiceToken.IsSet(), n.ValidationToken.IsSet()
	}
	u.render(w, r, http.StatusOK, "status", "Status", page{Data: s})
}
