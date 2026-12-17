package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// operatorAttr is the audit attribution for the request's operator: the
// stable human:<subject> principal with the decoded display name beside it.
func operatorAttr(r *http.Request) slog.Attr {
	op := operatorOf(r)
	return slog.Group("operator", "principal", op.principal(), "name", op.display())
}

// page is what every template receives.
type page struct {
	Title string
	Nav   string
	// Operator is the signed-in human's display name and Principal their
	// stable human:<subject> identity.
	Operator  string
	Principal string
	CSRF      string
	Version   string
	Flash     string
	Error     string
	Data      any
	// Matrix lays the page out like Assignments: the matrix fills the
	// window below the heading.
	Matrix bool
}

// Flash messages are chosen by code, so a link cannot inject text.
var flashes = map[string]string{
	"created":    "Created.",
	"saved":      "Saved.",
	"deleted":    "Deleted.",
	"enabled":    "Enabled.",
	"disabled":   "Disabled.",
	"set":        "Credential set.",
	"cleared":    "Credential cleared.",
	"revoked":    "Token revoked.",
	"assigned":   "Assigned.",
	"unassigned": "Unassigned.",
	"added":      "Added.",
	"removed":    "Removed.",
	"unchanged":  "Nothing to change.",
	"checked":    "Checked.",

	"profile-added":   "Profile added.",
	"profile-updated": "Profile note updated.",
	"profile-removed": "Profile removed, with its assignments.",

	"principal-deleted": "Deleted, with its profiles, assignments and sessions.",

	"agent-state-removed": "Removed from Ilekun: its profiles, assignments and sessions are gone. Its Nebartva registration is untouched.",
}

func (u *UI) render(w http.ResponseWriter, r *http.Request, status int, name, title string, p page) {
	p.Title = title
	if p.Nav == "" {
		p.Nav = name
	}
	op := operatorOf(r)
	p.Operator, p.Principal = op.display(), op.principal()
	p.CSRF = u.csrfToken(op)
	p.Version = u.version
	if p.Flash == "" {
		p.Flash = flashes[r.URL.Query().Get("done")]
	}
	var buf bytes.Buffer
	if err := u.pages[name].ExecuteTemplate(&buf, "layout.html", p); err != nil {
		u.log.Error("render page", "page", name, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// fail renders an error page for err, mapping store errors to statuses.
func (u *UI) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := errorStatus(err)
	if status == http.StatusInternalServerError {
		u.log.Error("operator request failed", "path", r.URL.Path, "error", err)
	}
	u.render(w, r, status, "error", "Error", page{Nav: "", Error: msg})
}

func errorStatus(err error) (int, string) {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		return http.StatusBadRequest, ve.Error()
	// The agent registry. These name a cause the operator can act
	// on, so the reason is shown rather than hidden behind a generic 500.
	case errors.Is(err, core.ErrAgentListNotPermitted):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, core.ErrNebartvaUnavailable):
		return http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, core.ErrUnknownAgent):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, err.Error()
	default:
		return http.StatusInternalServerError, "Internal error. See the Ilekun log."
	}
}

// redirect sends the browser to path, which may end in a #fragment, with
// the flash code done.
func redirect(w http.ResponseWriter, r *http.Request, path, done string) {
	if done != "" {
		path, fragment, found := strings.Cut(path, "#")
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "done=" + url.QueryEscape(done)
		if found {
			path += "#" + fragment
		}
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
