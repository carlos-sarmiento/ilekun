package core

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"
	"time"
)

// CompanionExtensionID is the MCP extension in which a Nebartva-authorized
// server advertises the HTTP routes of its companion CLI. Ilekun
// signs exactly the advertised routes for the registration URL's origin;
// there is no operator policy to enable or disable it.
const CompanionExtensionID = "pw.oripoto/companion-http"

// MaxCompanionRoutes bounds one server's advertised routes.
const MaxCompanionRoutes = 32

// CompanionRoutes is what a server last advertised, as Ilekun saw it.
type CompanionRoutes struct {
	// Routes are exact "METHOD /path" pairs; empty when the server
	// advertises none.
	Routes []string
	// Origin is the registration URL's HTTPS origin the routes are signed
	// for.
	Origin string
	// SeenAt is when Ilekun read the advertisement.
	SeenAt time.Time
}

// CompanionReader is implemented by an engine that records companion
// advertisements; the UI and management tools show them when it does.
type CompanionReader interface {
	CompanionRoutes(alias string) (CompanionRoutes, bool)
}

// Allows reports whether method and target are an advertised route.
func (c CompanionRoutes) Allows(method, target string) bool {
	route := method + " " + target
	if c.Origin == "" || !ValidHTTPRoute(route) {
		return false
	}
	for _, r := range c.Routes {
		if r == route {
			return true
		}
	}
	return false
}

// ErrCompanionAdvertisement is a malformed companion-http extension.
var ErrCompanionAdvertisement = errors.New("invalid companion-http advertisement")

// ParseCompanionRoutes reads a companion-http extension value. A missing
// extension (nil or JSON null) advertises no routes. A malformed one is an
// error, and advertises none either.
func ParseCompanionRoutes(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, ErrCompanionAdvertisement
	}
	for key := range fields {
		if key != "routes" {
			return nil, ErrCompanionAdvertisement
		}
	}
	var routes []string
	if json.Unmarshal(fields["routes"], &routes) != nil || len(routes) == 0 || len(routes) > MaxCompanionRoutes {
		return nil, ErrCompanionAdvertisement
	}
	seen := map[string]bool{}
	for _, route := range routes {
		if !ValidHTTPRoute(route) || seen[route] {
			return nil, ErrCompanionAdvertisement
		}
		seen[route] = true
	}
	return routes, nil
}

// HTTPSOrigin is the origin of an HTTPS URL without user information, or ""
// for any other URL. Companion routes are signed for the registration URL's
// origin only, never for one a server names.
func HTTPSOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
		return ""
	}
	return "https://" + strings.ToLower(u.Host)
}

// ValidHTTPRoute reports whether route is one exact "METHOD /path" pair:
// GET, PUT or POST and a canonical absolute path without a query, fragment,
// percent-encoding, wildcard or dot segment.
func ValidHTTPRoute(route string) bool {
	method, target, ok := strings.Cut(route, " ")
	if !ok || (method != "GET" && method != "PUT" && method != "POST") || len(target) > 2048 || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.ContainsAny(target, "%? #\\\r\n\t*") || path.Clean(target) != target {
		return false
	}
	parsed, err := url.ParseRequestURI(target)
	return err == nil && parsed.Path == target && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.Host == ""
}
