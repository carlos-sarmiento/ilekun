package ui

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sort"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// The tool grants page of a granted server is the Assignments matrix with
// tools for rows and grants for columns: a tick gives a tool that grant,
// at most one per row, and a row without a tick needs the default. The
// first row sets the default.

// grantColumn is one grant column of the matrix.
type grantColumn struct {
	Value       string
	Description string
	Named       bool
	// Count is how many listed tools need this grant, by assignment or by
	// default.
	Count int
}

// grantCell is one cell of a row.
type grantCell struct {
	Column grantColumn
	On     bool
}

// grantMatrixRow is one tool's row.
type grantMatrixRow struct {
	listedTool
	// Listed is false for a tool with an assignment that the last listing
	// didn't include.
	Listed bool
	// Default is what the tool needs while no cell of its row is ticked.
	Default string
	Cells   []grantCell
}

type grantsPage struct {
	Server  *core.Server
	Listing *listingView
	Columns []grantColumn
	// DefaultCells is the first row: the grant every tool without a tick
	// needs. With none ticked it goes by each tool's readOnlyHint.
	DefaultCells []grantCell
	ByHint       bool
	Rows         []grantMatrixRow
	// Assigned counts tools with a grant of their own.
	Assigned int
}

func (u *UI) loadGrantsPage(r *http.Request, alias string) (grantsPage, serverPage, error) {
	sp, err := u.loadServerPage(r.Context(), alias)
	if err != nil {
		return grantsPage{}, sp, err
	}
	return buildGrantsPage(sp), sp, nil
}

func buildGrantsPage(sp serverPage) grantsPage {
	srv := sp.Server
	g := srv.ToolGrants
	p := grantsPage{Server: srv, Listing: sp.Listing, ByHint: g.ByHint()}
	cols := []grantColumn{
		{Value: core.GrantRead, Description: "Built in. Also covers prompts, resources and completions."},
		{Value: core.GrantWrite, Description: "Built in. Doesn't cover read tools."},
	}
	for _, n := range g.Grants {
		cols = append(cols, grantColumn{Value: n.Name, Description: n.Description, Named: true})
	}
	cols = append(cols, grantColumn{Value: core.GrantClosed, Description: "No grant opens these tools: nobody can call them, and agents don't see them."})

	var tools []listedTool
	listed := map[string]bool{}
	if sp.Listing != nil {
		tools = sp.Listing.Tools
		for _, t := range tools {
			listed[t.Name] = true
		}
	}
	var stale []listedTool
	for name, grant := range g.Tools {
		if !listed[name] {
			stale = append(stale, listedTool{Name: name, Assigned: grant, Access: store.ToolAccess(*srv, name, false)})
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].Name < stale[j].Name })

	needs := map[string]int{}
	for _, t := range tools {
		needs[t.Access]++
	}
	for i := range cols {
		cols[i].Count = needs[cols[i].Value]
	}
	for _, c := range cols {
		p.DefaultCells = append(p.DefaultCells, grantCell{Column: c, On: !p.ByHint && c.Value == g.Unassigned})
	}
	addRow := func(t listedTool, isListed bool) {
		row := grantMatrixRow{listedTool: t, Listed: isListed, Default: g.Default(t.ReadOnly)}
		for _, c := range cols {
			row.Cells = append(row.Cells, grantCell{Column: c, On: c.Value == t.Assigned})
		}
		if t.Assigned != "" {
			p.Assigned++
		}
		p.Rows = append(p.Rows, row)
	}
	for _, t := range tools {
		addRow(t, true)
	}
	for _, t := range stale {
		addRow(t, false)
	}
	p.Columns = cols
	return p
}

func (u *UI) showGrants(w http.ResponseWriter, r *http.Request) {
	p, sp, err := u.loadGrantsPage(r, r.PathValue("alias"))
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if sp.Server.Kind != core.KindGranted {
		http.Redirect(w, r, "/servers/"+sp.Server.Alias, http.StatusSeeOther)
		return
	}
	u.render(w, r, http.StatusOK, "grants", sp.Server.Alias+" tool grants", page{Nav: "servers", Matrix: true, Data: p})
}

// apiToolGrant sets one tool's grant ("" for the default) and answers with
// the tool's assignment and the grant it now needs.
func (u *UI) apiToolGrant(w http.ResponseWriter, r *http.Request) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "expected application/json"})
		return
	}
	var in struct {
		Tool     string `json:"tool"`
		Grant    string `json:"grant"`
		ReadOnly bool   `json:"read_only"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.Decode(&struct{}{}) != io.EOF || in.Tool == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	alias := r.PathValue("alias")
	srv, err := u.updateGrants(r, alias, func(g *core.ToolGrants) { setToolGrant(g, in.Tool, in.Grant) })
	if err != nil {
		status, msg := errorStatus(err)
		if status == http.StatusInternalServerError {
			u.log.Error("tool grant failed", "error", err)
		}
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	u.log.Info("tool grant changed", operatorAttr(r), "alias", alias, "tool", in.Tool, "grant", in.Grant)
	writeJSON(w, http.StatusOK, map[string]any{"tool": in.Tool, "assigned": srv.ToolGrants.Tools[in.Tool], "needs": store.ToolAccess(srv, in.Tool, in.ReadOnly)})
}
