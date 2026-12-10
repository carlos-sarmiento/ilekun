// Package httpserver routes Ilekun's HTTP surface and runs the
// listener with graceful shutdown.
//
// Routing is by exact path: /mcp and every path under /mcp/p/ (profiles)
// go to the MCP engine, /.well-known/nebartva/validate to
// Nebartva's validation callback, /.well-known/nebartva/revocations to Nebartva's revocation push, /healthz
// answers a fixed body, /.well-known/openapi.json serves the OpenAPI document
// without authentication, and every other path (including /mcpx, /mcp/ and
// any other /.well-known/ path) goes to the operator UI.
//
// The MCP routes are reachable only through the reverse proxy. Before the
// engine sees a request, the actual socket peer must be one of the configured
// proxies (403 proxy_required) and any Origin must be exactly the public
// origin (403 origin_not_allowed). The request Host is not checked.
package httpserver

import (
	"context"
	_ "embed"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// Request body limits.
const (
	MaxMCPBody         = 16 << 20
	MaxValidateBody    = 1 << 20
	MaxRevocationsBody = 16 << 10
	MaxUIBody          = 1 << 20
)

// Nebartva callback paths, the standard paths on the public origin root.
const (
	ValidatePath    = "/.well-known/nebartva/validate"
	RevocationsPath = "/.well-known/nebartva/revocations"
)

// OpenAPIPath serves the OpenAPI document publicly at this exact path.
const OpenAPIPath = "/.well-known/openapi.json"

//go:embed openapi.json
var openAPIDocument []byte

// OpenAPIDocument returns the embedded OpenAPI document.
func OpenAPIDocument() []byte { return openAPIDocument }

// Routes lists the routes Handler serves itself; every other path goes to
// the UI. The OpenAPI document must describe each of them.
var Routes = []string{
	"POST /mcp", "GET /mcp", "DELETE /mcp",
	"POST /mcp/p/{profile}", "GET /mcp/p/{profile}", "DELETE /mcp/p/{profile}",
	"POST " + ValidatePath,
	"POST " + RevocationsPath,
	"GET /healthz",
	"GET " + OpenAPIPath,
}

// Options are the handlers behind each route.
type Options struct {
	// MCP serves /mcp and /mcp/p/… (all methods; the engine answers
	// unsupported ones and paths that name no valid profile).
	MCP http.Handler
	// GrantsValidate serves POST /.well-known/nebartva/validate. Nil
	// answers 503.
	GrantsValidate http.Handler
	// GrantsRevocations serves POST /.well-known/nebartva/revocations. Nil
	// answers 503.
	GrantsRevocations http.Handler
	// UI serves everything else.
	UI http.Handler
	// TrustedProxies are the socket peers allowed to reach the MCP routes
	// (config.TrustedProxies: IPv4-mapped entries already unmapped). Empty
	// admits no MCP request.
	TrustedProxies []netip.Addr
	// Origin is the exact Origin a browser on the public origin sends
	// (config.Config.Origin). An MCP request may carry no Origin, or exactly
	// this one.
	Origin string
}

var (
	healthBody      = []byte(`{"status":"ok"}`)
	unavailableBody = []byte(`{"error":"nebartva_not_configured"}`)
	proxyBody       = []byte(`{"error":"proxy_required"}`)
	originBody      = []byte(`{"error":"origin_not_allowed"}`)
)

// mcpRefusal applies the MCP boundary and returns the 403 body to send, or nil
// to proceed. The peer is the real socket address (RemoteAddr is never
// rewritten from forwarded headers), unmapped so an IPv4 peer arriving on a
// dual-stack listener matches its IPv4 entry. Origin header names are folded
// by net/http, so differently cased duplicates arrive as several values and
// are refused; the value is compared byte for byte, never normalised.
func mcpRefusal(o Options, r *http.Request) []byte {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !slices.Contains(o.TrustedProxies, peer.Addr().Unmap()) {
		return proxyBody
	}
	switch origins := r.Header.Values("Origin"); {
	case len(origins) == 0:
	case len(origins) == 1 && o.Origin != "" && origins[0] == o.Origin:
	default:
		return originBody
	}
	return nil
}

// Handler builds the router.
func Handler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, core.ProfilePathPrefix) {
			path = core.ProfilePathPrefix
		}
		switch path {
		case "/mcp", core.ProfilePathPrefix:
			if body := mcpRefusal(o, r); body != nil {
				writeJSON(w, http.StatusForbidden, body)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxMCPBody)
			o.MCP.ServeHTTP(w, r)
		case ValidatePath:
			servePost(w, r, o.GrantsValidate, MaxValidateBody)
		case RevocationsPath:
			servePost(w, r, o.GrantsRevocations, MaxRevocationsBody)
		case "/healthz":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			writeJSON(w, http.StatusOK, healthBody)
		case OpenAPIPath:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				w.Write(openAPIDocument)
			}
		default:
			r.Body = http.MaxBytesReader(w, r.Body, MaxUIBody)
			o.UI.ServeHTTP(w, r)
		}
	})
}

// servePost hands a POST-only Nebartva callback to h with its body capped
// at limit. A nil h answers 503.
func servePost(w http.ResponseWriter, r *http.Request, h http.Handler, limit int64) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h == nil {
		writeJSON(w, http.StatusServiceUnavailable, unavailableBody)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	h.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write(body)
}

// NewServer returns an http.Server with Ilekun's timeouts. There is no read
// or write timeout, because /mcp serves long-lived SSE streams and a read
// deadline would cancel their contexts; header reads and idle connections
// are bounded instead.
func NewServer(addr string, h http.Handler, logger *slog.Logger) *http.Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// Run serves on ln until ctx ends, then shuts down: request contexts are
// cancelled so streams end, connections that never sent a request are
// closed, in-flight requests get shutdownTimeout to finish, and remaining
// connections are closed.
//
// http.Server.Shutdown treats a connection that has not yet sent a request
// (StateNew) as active until it is 5 seconds old, so a client's spare
// pre-dialed connection would otherwise hold shutdown for those 5 seconds.
func Run(ctx context.Context, srv *http.Server, ln net.Listener, shutdownTimeout time.Duration) error {
	base, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	srv.BaseContext = func(net.Listener) context.Context { return base }
	fresh := trackFreshConns(srv)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	cancelBase()
	fresh.closeAll()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := srv.Shutdown(sctx)
	if errors.Is(err, context.DeadlineExceeded) {
		srv.Close()
		err = nil
	}
	if serveErr := <-errc; !errors.Is(serveErr, http.ErrServerClosed) && err == nil {
		err = serveErr
	}
	return err
}

// freshConns tracks connections that have not started a request yet.
type freshConns struct {
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
}

// trackFreshConns wraps srv.ConnState, keeping any hook already set.
func trackFreshConns(srv *http.Server) *freshConns {
	f := &freshConns{conns: map[net.Conn]struct{}{}}
	prev := srv.ConnState
	srv.ConnState = func(c net.Conn, s http.ConnState) {
		f.mu.Lock()
		switch {
		case s == http.StateNew && f.closing:
			c.Close()
		case s == http.StateNew:
			f.conns[c] = struct{}{}
		default:
			delete(f.conns, c)
		}
		f.mu.Unlock()
		if prev != nil {
			prev(c, s)
		}
	}
	return f
}

// closeAll closes every connection still waiting for its first request, and
// any accepted from now on.
func (f *freshConns) closeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closing = true
	for c := range f.conns {
		c.Close()
		delete(f.conns, c)
	}
}
