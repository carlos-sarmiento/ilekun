package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/access"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
	"strings"
)

// Limits and timeouts.
const (
	maxRequestBody    = 16 << 20
	maxUpstreamMsg    = 100 << 20
	callTimeout       = 10 * time.Minute
	listTimeout       = 10 * time.Second
	maxListPages      = 64
	maxMergedTTL      = 60 * time.Second
	defaultRelist     = 2 * time.Minute
	minRelist         = 30 * time.Second
	maxRelist         = 10 * time.Minute
	inboundFreshness  = 50 * time.Second
	elicitHoldTimeout = 5 * time.Minute
	sessionIdle       = 30 * 24 * time.Hour
	keepAliveInterval = 25 * time.Second
	stateTTL          = 10 * time.Minute
	idleConnTimeout   = 30 * time.Minute
)

var supportedLegacy = []string{wire.Version20251125, wire.Version20250618, wire.Version20250326}

// Engine implements core.Engine.
type Engine struct {
	temporary temporaryRegistry
	opts      core.EngineOptions
	log       *slog.Logger
	names     *names
	seal      *sealer
	hub       *hub
	http      *http.Client

	builtins map[string]core.Builtin

	mu       sync.Mutex
	conns    map[connKey]*upConn
	toolMeta map[string]map[string]toolMeta // alias → upstream tool → meta
	inbounds map[string]inboundRec
	held     map[string]*heldCall
	waiters  map[string]chan *wire.Message // legacy client answers to our requests
	cancels  map[string]context.CancelFunc // legacy in-flight requests
	subs     map[subKey]map[string]subscriber
	health   map[string]*healthRec
	listings map[string]*listingRec
	// companion is each server's last companion-http advertisement,
	// kept for the operator UI and the management tools. Signing
	// reads the caller's own connection instead.
	companion map[string]core.CompanionRoutes
	// relisted holds the sessions from before started that were already
	// told to list again (see staleSession).
	relisted map[string]bool
	closed   bool

	// excludedTools is, per alias, the tools of the last listing Ilekun left
	// out because their definition is not valid MCP, formatted for
	// operators: a warning, not a failed health check.
	excludedTools map[string][]string

	started time.Time

	healthKick chan struct{}
	checkSlots chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	unsub  func()
	wg     sync.WaitGroup
}

type toolMeta struct {
	readOnly bool
}

type inboundRec struct {
	in core.Inbound
	at time.Time
}

// New builds the engine.
func New(opts core.EngineOptions) (core.Engine, error) {
	return newEngine(opts)
}

func newEngine(opts core.EngineOptions) (*Engine, error) {
	if opts.Catalog == nil || opts.Auth == nil || opts.Sessions == nil || opts.Tasks == nil {
		return nil, errors.New("mcp: Catalog, Auth, Sessions and Tasks are required")
	}
	if opts.GrantStatus == nil {
		opts.GrantStatus, _ = opts.Attester.(core.GrantStatusReader)
	}
	seal, err := newSealer(opts.StateKey)
	if err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Name == "" {
		opts.Name = "ilekun"
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				MaxIdleConnsPerHost:   16,
				IdleConnTimeout:       90 * time.Second,
				ExpectContinueTimeout: time.Second,
			},
			// Never follow a redirect: Go would re-send the server's
			// credential headers (X-Api-Key and the like) to wherever it
			// points, another origin included. The redirect answer
			// reaches the caller as an upstream error instead.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		opts:      opts,
		temporary: temporaryRegistry{entries: map[temporaryKey]*temporaryActivation{}, slots: make(chan struct{}, 8)},
		log:       opts.Logger,
		names:     newNames(),
		seal:      seal,
		hub:       newHub(),
		http:      hc,
		builtins:  map[string]core.Builtin{},
		conns:     map[connKey]*upConn{},
		toolMeta:  map[string]map[string]toolMeta{},
		inbounds:  map[string]inboundRec{},
		held:      map[string]*heldCall{},
		waiters:   map[string]chan *wire.Message{},
		cancels:   map[string]context.CancelFunc{},
		subs:      map[subKey]map[string]subscriber{},
		health:    map[string]*healthRec{},
		listings:  map[string]*listingRec{},
		companion: map[string]core.CompanionRoutes{},
		relisted:  map[string]bool{},
		ctx:       ctx,
		cancel:    cancel,

		excludedTools: map[string][]string{},
		// Session times are stored to the millisecond.
		started: time.Now().Truncate(time.Millisecond),

		healthKick: make(chan struct{}, 1),
		checkSlots: make(chan struct{}, maxHealthChecks),
	}
	for _, b := range opts.Builtins {
		e.builtins[b.Alias()] = b
	}
	e.builtins[access.Alias] = access.New(opts.Catalog, e)
	e.loadListings()
	e.unsub = opts.Catalog.Subscribe(e.onChange)
	e.wg.Add(2)
	go e.relistLoop()
	go e.healthLoop()
	return e, nil
}

// Handler serves /mcp and /mcp/p/<profile>.
func (e *Engine) Handler() http.Handler { return http.HandlerFunc(e.serveHTTP) }

// Close stops streams and upstream connections.
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	conns := make([]*upConn, 0, len(e.conns))
	for _, c := range e.conns {
		conns = append(conns, c)
	}
	e.conns = map[connKey]*upConn{}
	e.mu.Unlock()
	if e.unsub != nil {
		e.unsub()
	}
	e.hub.endAll()
	e.cancel()
	e.closeTemporary()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.client.Close()
		}()
	}
	wg.Wait()
	e.wg.Wait()
	return nil
}

// rememberInbound keeps the newest inbound per principal for background
// work toward Nebartva-kind upstreams. Background signing proves who the
// agent is, not which path it arrived on, so the profile is dropped: a
// per_profile connection relists with its principal's newest inbound too.
func (e *Engine) rememberInbound(in core.Inbound) {
	in.Principal.Profile = ""
	e.mu.Lock()
	e.inbounds[in.Principal.ID] = inboundRec{in: in, at: time.Now()}
	e.mu.Unlock()
}

func (e *Engine) freshInbound(principalID string) (core.Inbound, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.inbounds[principalID]
	if !ok || time.Since(r.at) > inboundFreshness {
		return core.Inbound{}, false
	}
	return r.in, true
}

// onChange reacts to catalog changes.
func (e *Engine) onChange(ch core.Change) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
		defer cancel()
		e.temporaryChanged(ctx, ch)
		switch ch.Kind {
		case core.ChangeAssignment:
			e.hub.listChangedAll(ch.PrincipalID, allKinds)
		case core.ChangeServer:
			e.serverChanged(ctx, ch.Alias)
		case core.ChangePrincipal:
			e.endPrincipal(ctx, ch.PrincipalID, ch.TokenID)
		}
	}()
}

func (e *Engine) serverChanged(ctx context.Context, alias string) {
	srv, ok, err := e.opts.Catalog.Server(ctx, alias)
	if err != nil {
		e.log.Warn("catalog lookup failed", "alias", alias, "err", err)
	} else {
		if !ok {
			srv.Alias = alias
		}
		e.healthServerChanged(srv, ok)
	}
	var stale []*upConn
	e.mu.Lock()
	for k, c := range e.conns {
		if k.alias != alias {
			continue
		}
		if !ok || !srv.Enabled || c.server.Revision != srv.Revision {
			stale = append(stale, c)
			delete(e.conns, k)
		}
	}
	delete(e.toolMeta, alias)
	delete(e.excludedTools, alias)
	if prev, seen := e.companion[alias]; seen && (!ok || !companionEligible(srv) || prev.Origin != core.HTTPSOrigin(srv.URL)) {
		// The advertisement belongs to the old definition.
		delete(e.companion, alias)
	}
	e.mu.Unlock()
	for _, c := range stale {
		go c.client.Close()
	}
	// Every catalog with a stream that has, or had, the server hears about
	// it: while the server is enabled that is the catalogs that have it. A
	// disabled or removed server can't be checked against catalogs any
	// more, so everyone with a stream is told.
	for _, p := range e.hub.principals() {
		if ok && srv.Enabled {
			servers, err := e.opts.Catalog.ServersFor(ctx, p)
			if err != nil {
				continue
			}
			if !slices.ContainsFunc(servers, func(s core.Server) bool { return s.Alias == alias }) {
				continue
			}
		}
		e.hub.listChangedAll(p.CatalogKey(), allKinds)
	}
}

func (e *Engine) endPrincipal(ctx context.Context, principalID, tokenID string) {
	for _, sid := range e.hub.endPrincipal(principalID, tokenID) {
		if tokenID != "" {
			// The session's token was revoked: the session ends.
			_ = e.opts.Sessions.DeleteSession(ctx, sid)
			e.dropSessionSubs(sid)
		}
	}
	e.mu.Lock()
	if r, ok := e.inbounds[principalID]; ok && (tokenID == "" || r.in.Principal.TokenID == tokenID) {
		delete(e.inbounds, principalID)
	}
	e.mu.Unlock()
}

// catalogEntry is one server in a principal's catalog: installed or
// built-in.
type catalogEntry struct {
	server  core.Server
	builtin core.Builtin
}

// catalog returns the catalog of p's catalog key (its profile's, on a
// profile's path) by alias.
func (e *Engine) catalog(ctx context.Context, p core.Principal) (map[string]catalogEntry, error) {
	servers, err := e.opts.Catalog.ServersFor(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make(map[string]catalogEntry, len(servers)+len(e.builtins))
	for _, s := range servers {
		if s.Enabled {
			out[s.Alias] = catalogEntry{server: s}
		}
	}
	if err := e.temporaryCatalog(ctx, p, out); err != nil {
		return nil, err
	}
	for alias, b := range e.builtins {
		if b.Visible(ctx, p) {
			out[alias] = catalogEntry{builtin: b}
		}
	}
	return out, nil
}

func (e *Engine) record(p core.Principal, alias, method, name, outcome string, start time.Time) {
	if e.opts.Activity == nil {
		return
	}
	e.opts.Activity.Record(core.Activity{
		At: start, PrincipalID: p.ID, Profile: p.Profile, Alias: alias, Method: method, Name: name,
		Outcome: outcome, Latency: time.Since(start),
	})
}

func (e *Engine) serverInfo() json.RawMessage {
	return wire.Marshal(map[string]string{"name": e.opts.Name, "version": e.opts.Version})
}

// ilekunCapabilities are the server capabilities Ilekun advertises.
func (e *Engine) ilekunCapabilities() json.RawMessage {
	// Legacy clients subscribe with resources/subscribe, modern ones with
	// subscriptions/listen; both are offered.
	resources := map[string]any{"listChanged": true, "subscribe": true}
	extensions := map[string]any{wire.ExtSkills: map[string]any{"directoryRead": true}, wire.ExtTasks: map[string]any{}}
	if _, ok := e.transferSigner(); ok {
		extensions["pw.oripoto/file-transfers"] = map[string]any{"role": "gateway", "discoveryTool": fileServicesTool, "signerTool": signHTTPTool}
	}
	return wire.Marshal(map[string]any{
		"tools":       map[string]any{"listChanged": true},
		"prompts":     map[string]any{"listChanged": true},
		"resources":   resources,
		"completions": map[string]any{},
		"logging":     map[string]any{},
		"extensions":  extensions,
	})
}

// upstreamClientCapabilities are what Ilekun declares to legacy upstreams
// and sends modern upstreams for its own background requests.
var upstreamClientCapabilities = json.RawMessage(`{"elicitation":{"form":{},"url":{}},"sampling":{},"extensions":{"io.modelcontextprotocol/tasks":{}}}`)

var _ core.Engine = (*Engine)(nil)

func (e *Engine) builtinOrServer(ctx context.Context, alias string) (catalogEntry, bool, error) {
	if b, ok := e.builtins[alias]; ok {
		return catalogEntry{builtin: b}, true, nil
	}
	s, ok, err := e.opts.Catalog.Server(ctx, alias)
	if err != nil || !ok {
		return catalogEntry{}, false, err
	}
	return catalogEntry{server: s}, true, nil
}

// upstreamErr turns a failed upstream request into the error the client sees. An upstream that
// answered 401 or 403 refused the request rather than failing, for example for want of a
// Nebartva grant, so its original error is the message, unchanged, and a JSON body is also the
// data: agents read the grant to request from it. Many clients show an agent only the message,
// so nothing in it is picked out, reworded or shortened. A transport failure names the server's
// alias and the kind of failure, never the upstream URL: its query may carry a secret.
func upstreamErr(alias string, err error) *wire.Error {
	var we *wire.Error
	if errors.As(err, &we) {
		return we
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return wire.Errorf(wire.CodeInternalError, "upstream timed out")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return wire.Errorf(wire.CodeInternalError, "upstream unavailable: server %s: %s", alias, transportReason(ue))
	}
	var he *upstream.HTTPError
	if errors.As(err, &he) && (he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden) {
		raw := he.Refusal
		if raw == "" {
			raw = he.Body
		}
		body := json.RawMessage(strings.TrimSpace(raw))
		refusal := wire.Errorf(wire.CodeInternalError, "%s", originalRefusal(he))
		if json.Valid(body) && len(body) > 0 && body[0] == '{' {
			refusal = refusal.WithData(body)
		}
		return refusal
	}
	return wire.Errorf(wire.CodeInternalError, "upstream unavailable: %v", err)
}

// transportReason describes a failed HTTP request to an upstream without its URL.
func transportReason(ue *url.Error) string {
	var dnsErr *net.DNSError
	var opErr *net.OpError
	switch {
	case ue.Timeout():
		return "request timed out"
	case errors.As(ue.Err, &dnsErr):
		return "DNS lookup failed"
	case errors.As(ue.Err, &opErr):
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return "connection refused"
		}
		return "connection failed"
	case errors.Is(ue.Err, io.EOF), errors.Is(ue.Err, io.ErrUnexpectedEOF):
		return "connection closed"
	}
	return "transport error"
}

// originalRefusal is the upstream's own error for a 401 or 403: its JSON object whole, on one
// line, or the text it sent. Only a body that is not a JSON object up to the refusal bound is
// kept as a preview, and then the message says it was cut. An empty body has no words to pass
// on, so the message names the status.
func originalRefusal(he *upstream.HTTPError) string {
	if he.Refusal != "" {
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(he.Refusal)) == nil {
			return compact.String()
		}
		return he.Refusal
	}
	text := strings.TrimSpace(he.Body)
	if text == "" {
		return fmt.Sprintf("upstream refused the request (HTTP %d)", he.Status)
	}
	if len(he.Body) >= upstream.ErrorPreviewBytes {
		text += fmt.Sprintf(" [cut: only the first %d bytes of this upstream error were kept]", upstream.ErrorPreviewBytes)
	}
	return text
}
