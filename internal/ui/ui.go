// Package ui is Ilekun's operator web UI: server-rendered HTML
// with a little vanilla JavaScript, embedded in the binary.
//
// Every request must come from a trusted proxy address, for the configured
// Host, carrying the auth gateway's verified human identity (kind, issuer,
// subject, session) and exactly one well-formed X-Auth-Groups header (design
// 1.3); anything else is 401. A verified human in none of the allowed groups
// gets 403. Every mutation needs a CSRF token bound to the origin, issuer,
// subject and gateway session, and an Origin equal to the public origin.
// Responses are never cached.
package ui

import (
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/config"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// CSRFHeader carries the CSRF token on JavaScript requests; forms use the
// "csrf" field.
const CSRFHeader = "X-Ilekun-CSRF"

// Options configures the UI.
type Options struct {
	Store  *store.Store
	Config *config.Config
	// Engine supplies health and the "test" tool listing. May be nil.
	Engine core.Engine
	// Agents is Nebartva's agent registry, normally the internal/nebartva
	// client. Ilekun keeps no agent list of its own, so the pages
	// that show or assign agents read it. Nil means Nebartva is not
	// configured, which shows as such and denies every agent operation.
	Agents core.AgentDirectory
	// CSRFKey is a 32-byte HMAC key (secrets.Keys.CSRFKey).
	CSRFKey []byte
	// SigningPublicKey is Ilekun's Ed25519 public key in base64url.
	SigningPublicKey string
	Version          string
	Logger           *slog.Logger
}

// UI is the operator UI handler.
type UI struct {
	store   *store.Store
	cfg     *config.Config
	engine  core.Engine
	agents  core.AgentDirectory
	csrfKey []byte
	pubKey  string
	version string
	log     *slog.Logger
	proxies []netip.Addr
	// allowedGroups admits members of any listed gateway group; empty
	// admits nobody.
	allowedGroups []string
	origin        string
	pages         map[string]*template.Template
	mux           *http.ServeMux
	patterns      []string
}

// New builds the UI.
func New(o Options) (*UI, error) {
	if o.Store == nil || o.Config == nil {
		return nil, errors.New("ui: store and config are required")
	}
	if len(o.CSRFKey) < 32 {
		return nil, errors.New("ui: a 32-byte CSRF key is required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	u := &UI{store: o.Store, cfg: o.Config, engine: o.Engine, agents: o.Agents, csrfKey: o.CSRFKey, pubKey: o.SigningPublicKey,
		version: o.Version, log: o.Logger, origin: o.Config.Origin(), allowedGroups: slices.Clone(o.Config.Browser.AllowedGroups)}
	for _, raw := range o.Config.Browser.TrustedProxyIPs {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("ui: trusted proxy address %q must be an unscoped IP address", raw)
		}
	}
	u.proxies = o.Config.TrustedProxies()
	if len(u.allowedGroups) == 0 {
		u.log.Warn("browser.allowed_groups is empty: the operator UI admits nobody")
	}
	if err := u.parseTemplates(); err != nil {
		return nil, err
	}
	u.routes()
	return u, nil
}

var funcs = template.FuncMap{
	"shellQuote": shellQuote,
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04:05Z")
	},
	"latency": func(d time.Duration) string {
		switch {
		case d < time.Millisecond:
			return fmt.Sprintf("%dµs", d.Microseconds())
		case d < 10*time.Second:
			return fmt.Sprintf("%dms", d.Milliseconds())
		default:
			return d.Round(100 * time.Millisecond).String()
		}
	},
	// breakable escapes an identifier and lets it wrap only after ".", "@"
	// and "-", so a long ID breaks at its natural boundaries.
	"breakable": func(s string) template.HTML {
		var b strings.Builder
		for _, r := range s {
			b.WriteString(template.HTMLEscapeString(string(r)))
			if r == '.' || r == '@' || r == '-' {
				b.WriteString("<wbr>")
			}
		}
		return template.HTML(b.String())
	},
	"truncate": func(n int, s string) string {
		if r := []rune(s); len(r) > n {
			return string(r[:n]) + "…"
		}
		return s
	},
	"join": strings.Join,
	"ago":  ago,
	"isoTime": func(t time.Time) string {
		return t.UTC().Format(time.RFC3339)
	},
	"healthLabel": func(s core.HealthState) string {
		switch s {
		case core.HealthDisabled:
			return "not checked"
		case core.HealthNeedsGrant:
			return "needs grant"
		}
		return string(s)
	},
	"kindTitle": func(kind string) string { return kindTitles[kind] },
	"kindHelp":  func(kind string) string { return kindHelp[kind] },
}

var kindTitles = map[string]string{
	"nebartva": "Nebartva-authorized: the server checks each caller with Nebartva",
	"granted":  "Token, with grants: Ilekun holds the credentials and asks Nebartva for a grant per call",
	"open":     "Token, open: Ilekun holds the credentials; assignment is access",
	"built-in": "Built into Ilekun",
}

var kindHelp = map[string]string{
	"nebartva": "Nebartva-authorized: the server checks every caller with Nebartva, and Ilekun passes on the caller's identity. No credentials.",
	"granted":  "Token, with grants: Ilekun holds the server's credentials and asks Nebartva for an ilekun.server grant before each call.",
	"open":     "Token, open: Ilekun holds the server's credentials, if any, and being assigned the server is enough to call it.",
}

// ago is a short relative time such as "3 min ago".
func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 10*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
}

// shellQuote makes s one POSIX shell argument: it is single-quoted, and
// each single quote in it ends the quoting, is escaped and restarts it.
// The copy buttons copy the decoded page text, so HTML escaping alone does
// not keep a pasted command intact.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var pageNames = []string{"servers", "server", "grants", "principals", "token", "connect", "assignments", "activity", "status", "error"}

func (u *UI) parseTemplates() error {
	u.pages = map[string]*template.Template{}
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html", "templates/"+name+".html")
		if err != nil {
			return fmt.Errorf("ui: parse %s: %w", name, err)
		}
		u.pages[name] = t
	}
	return nil
}

// ServeHTTP implements http.Handler.
func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// same-origin, not no-referrer: under no-referrer browsers send
	// "Origin: null" on form posts, which the origin check must refuse.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	op, status := u.operator(r)
	switch status {
	case 0:
	case http.StatusForbidden:
		// The subject is an opaque identifier, not a credential.
		u.log.Warn("operator in no allowed group", "subject", op.subject, "allowed_groups", u.allowedGroups)
		http.Error(w, "group_not_allowed: this account is not in a group allowed to use Ilekun", http.StatusForbidden)
		return
	default:
		u.log.Warn("operator request without a verified gateway identity", "method", r.Method, "path", r.URL.Path)
		http.Error(w, "authentication_required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !u.validCSRF(r, op) {
		http.Error(w, "forbidden: CSRF or origin check failed", http.StatusForbidden)
		return
	}
	u.mux.ServeHTTP(w, r.WithContext(withOperator(r.Context(), op)))
}

// sameOrigin accepts a write only from Ilekun's own pages: exactly one
// Origin equal to the public origin (the auth gateway requires the same for
// every cookie-authenticated write), and no cross-site Fetch Metadata.
func (u *UI) sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if u.origin == "" || len(origins) != 1 || origins[0] != u.origin {
		return false
	}
	site := r.Header.Values("Sec-Fetch-Site")
	return len(site) == 0 || (len(site) == 1 && site[0] == "same-origin")
}

// csrfToken is bound to the origin, issuer, subject and gateway session, so
// a token from another operator or another login session of the same
// operator cannot authorize a write. Gateway identity values are printable
// ASCII, so NUL separators are unambiguous.
func (u *UI) csrfToken(op operatorIdentity) string {
	mac := hmac.New(sha256.New, u.csrfKey)
	mac.Write([]byte("ilekun-ui-csrf/v2\x00" + u.origin + "\x00" + u.cfg.Browser.Issuer + "\x00" + op.subject + "\x00" + op.session))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (u *UI) validCSRF(r *http.Request, op operatorIdentity) bool {
	if !u.sameOrigin(r) {
		return false
	}
	presented := r.Header.Get(CSRFHeader)
	if presented == "" {
		// Read the form only after the origin check passed.
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			return false
		}
		presented = r.PostFormValue("csrf")
	}
	return presented != "" && hmac.Equal([]byte(presented), []byte(u.csrfToken(op)))
}

// routeMux records each pattern it registers, so the OpenAPI document can be
// checked against the UI's real routes.
type routeMux struct {
	*http.ServeMux
	patterns []string
}

func (m *routeMux) Handle(pattern string, h http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, h)
}

func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(h))
}

// Patterns returns every route pattern the UI registers.
func Patterns() []string {
	u := &UI{}
	u.routes()
	return u.patterns
}

func (u *UI) routes() {
	m := &routeMux{ServeMux: http.NewServeMux()}
	static, _ := fs.Sub(staticFS, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/servers", http.StatusSeeOther) })

	m.HandleFunc("GET /servers", u.listServers)
	m.HandleFunc("GET /servers/_new", u.newServer)
	m.HandleFunc("POST /servers", u.createServer)
	m.HandleFunc("GET /servers/{alias}", u.showServer)
	m.HandleFunc("POST /servers/{alias}", u.updateServer)
	m.HandleFunc("POST /servers/{alias}/enable", u.setServerEnabled(true))
	m.HandleFunc("POST /servers/{alias}/disable", u.setServerEnabled(false))
	m.HandleFunc("POST /servers/{alias}/delete", u.deleteServer)
	m.HandleFunc("POST /servers/{alias}/check", u.checkServer)
	m.HandleFunc("POST /servers/{alias}/credentials/set", u.setCredential)
	m.HandleFunc("POST /servers/{alias}/credentials/clear", u.clearCredential)
	m.HandleFunc("GET /servers/{alias}/grants", u.showGrants)
	m.HandleFunc("POST /servers/{alias}/grants/add", u.addGrant)
	m.HandleFunc("POST /servers/{alias}/grants/remove", u.removeGrant)
	m.HandleFunc("POST /servers/{alias}/grants/tools", u.setToolGrants)
	m.HandleFunc("POST /servers/{alias}/grants/unassigned", u.setUnassigned)
	// Credentials used to have a page of their own; they are on each
	// server's page now.
	m.HandleFunc("GET /credentials", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/servers", http.StatusMovedPermanently)
	})

	m.HandleFunc("GET /principals", u.listPrincipals)
	m.HandleFunc("POST /principals", u.createPrincipal)
	m.HandleFunc("GET /principals/{name}/connect", u.showConnect)
	m.HandleFunc("POST /principals/{name}/rotate", u.rotateToken)
	m.HandleFunc("POST /principals/{name}/revoke", u.revokeToken)
	m.HandleFunc("POST /principals/{name}/enable", u.setPrincipalEnabled(true))
	m.HandleFunc("POST /principals/{name}/disable", u.setPrincipalEnabled(false))
	m.HandleFunc("POST /principals/{name}/delete", u.deletePrincipal(func(r *http.Request) string { return u.store.PrincipalID(r.PathValue("name")) }))
	m.HandleFunc("POST /agents/{id}/delete", u.deletePrincipal(func(r *http.Request) string { return r.PathValue("id") }))
	m.HandleFunc("POST /profiles", u.addProfile)
	m.HandleFunc("GET /profiles/{principal}/{name}/connect", u.showProfileConnect)
	m.HandleFunc("POST /profiles/{principal}/{name}/delete", u.removeProfile)

	m.HandleFunc("GET /assignments", u.listAssignments)
	m.HandleFunc("POST /assignments", u.toggleAssignment)
	m.HandleFunc("POST /api/assignments", u.apiAssignment)
	m.HandleFunc("POST /api/servers/{alias}/tool-grants", u.apiToolGrant)

	m.HandleFunc("GET /activity", u.listActivity)
	m.HandleFunc("GET /status", u.status)
	u.mux = m.ServeMux
	u.patterns = m.patterns
}
