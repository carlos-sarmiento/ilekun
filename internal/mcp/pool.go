package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// connKey identifies an upstream connection: per server, per (server,
// principal) for Nebartva-kind and per_principal servers, or per (server,
// principal, profile) for per_profile servers. profile is
// empty unless the server isolates per profile.
type connKey struct {
	alias     string
	principal string
	profile   string
}

// connKeyFor is the connection a request from principalID, addressed on
// profile, uses for s. Only per_profile takes the profile into account: the
// main /mcp session of every isolation mode, and every session of the other
// modes, keys exactly as before.
func connKeyFor(s core.Server, principalID, profile string) connKey {
	switch s.Isolation {
	case "per_profile":
		return connKey{s.Alias, principalID, profile}
	case "per_principal":
		return connKey{s.Alias, principalID, ""}
	}
	if s.Kind == core.KindNebartva {
		return connKey{s.Alias, principalID, ""}
	}
	return connKey{s.Alias, "", ""}
}

// upstreamURL is the URL one connection dials. A per_profile connection
// reaches the upstream's per-profile endpoint, so the attestation binds
// "/p/<profile>" as part of the signed request target and the agent cannot
// claim a profile it was not addressed on. The segment
// goes into the path, so a configured query survives.
func upstreamURL(s core.Server, key connKey) string {
	if s.Isolation != "per_profile" || key.profile == "" {
		return s.URL
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" {
		// ValidateServer checks every stored URL; leave a surprise as it is
		// rather than invent one.
		return s.URL
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/p/" + key.profile
	return u.String()
}

// upConn is one upstream connection with its list caches.
type upConn struct {
	e      *Engine
	key    connKey
	server core.Server
	client *upstream.Client

	mu    sync.Mutex
	lists map[string]*listCache
	// observed tracks refresh timing/fingerprints, never reusable responses.
	observed map[string]*listCache
	tools    map[string]wire.Object // upstream tool name → tool
}

type listCache struct {
	items []json.RawMessage
	at    time.Time
	ttl   time.Duration
	sum   [32]byte
}

// interval is how long a cached list is served before it is fetched again,
// and how often it is relisted.
func (l *listCache) interval() time.Duration {
	if l.ttl <= 0 {
		return defaultRelist
	}
	return min(max(l.ttl, minRelist), maxRelist)
}

var listKeys = map[string]string{
	"tools/list":               "tools",
	"prompts/list":             "prompts",
	"resources/list":           "resources",
	"resources/templates/list": "resourceTemplates",
	"skills/list":              "skills",
}

var unsafePathRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// conn returns the connection srv uses on behalf of principalID, whose
// request arrived on profile, replacing one built from an older revision.
// connKeyFor decides which connection that is and upstreamURL the URL it
// dials.
func (e *Engine) conn(ctx context.Context, srv core.Server, principalID, profile string) (*upConn, error) {
	key := connKeyFor(srv, principalID, profile)
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, upstream.ErrClosed
	}
	c := e.conns[key]
	if c != nil && c.server.Revision == srv.Revision {
		e.mu.Unlock()
		return c, nil
	}
	old := c
	e.mu.Unlock()
	if old != nil {
		go old.client.Close()
	}
	c, err := e.newConn(ctx, srv, key)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if cur := e.conns[key]; cur != nil && cur != old && cur.server.Revision == srv.Revision {
		e.mu.Unlock()
		c.client.Close()
		return cur, nil
	}
	e.conns[key] = c
	e.mu.Unlock()
	e.resubscribe(c)
	return c, nil
}

func (e *Engine) newConn(ctx context.Context, srv core.Server, key connKey) (*upConn, error) {
	c := &upConn{e: e, key: key, server: srv, lists: map[string]*listCache{}, tools: map[string]wire.Object{}}
	cfg := upstream.Config{
		Name:         srv.Alias,
		Transport:    string(srv.Transport),
		URL:          upstreamURL(srv, key),
		HTTPClient:   e.http,
		Generation:   srv.Generation,
		ClientInfo:   e.serverInfo(),
		Capabilities: upstreamClientCapabilities,
		Logger:       e.log,
		MaxMessage:   maxUpstreamMsg,
		OnNotification: func(m *wire.Message) {
			c.onNotification(m)
		},
		OnRequest:   c.onRequest,
		OnReconnect: c.onReconnect,
	}
	var creds map[string]string
	if srv.Kind != core.KindNebartva && (len(srv.CredentialHeaders) > 0 || len(srv.CredentialEnv) > 0) {
		var err error
		creds, err = e.opts.Catalog.Credentials(ctx, srv.Alias)
		if err != nil {
			return nil, fmt.Errorf("loading credentials: %w", err)
		}
	}
	switch srv.Transport {
	case core.TransportStdio:
		cfg.Command = srv.Command
		env := slices.Clone(e.opts.StdioBaseEnv)
		for _, k := range slices.Sorted(maps.Keys(srv.Env)) {
			env = append(env, k+"="+srv.Env[k])
		}
		for _, name := range slices.Sorted(maps.Keys(srv.CredentialEnv)) {
			if v, ok := creds[name]; ok {
				env = append(env, srv.CredentialEnv[name]+"="+v)
			}
		}
		cfg.Env = env
		dir := filepath.Join(e.opts.DataDir, "stdio", srv.Alias)
		if key.principal != "" {
			dir = filepath.Join(dir, unsafePathRE.ReplaceAllString(key.principal, "_"))
		}
		cfg.Dir = dir
	default:
		h := http.Header{}
		for name, header := range srv.CredentialHeaders {
			if v, ok := creds[name]; ok {
				h.Set(header, v)
			}
		}
		cfg.Header = h
	}
	if srv.Kind == core.KindNebartva {
		cfg.Sign = e.backgroundSigner(key.principal, srv.NebartvaService)
	}
	c.client = upstream.New(cfg)
	return c, nil
}

// callSigner signs requests for a Nebartva-kind upstream with an
// attestation derived from in. Other kinds need none.
func (e *Engine) callSigner(srv core.Server, in core.Inbound) upstream.SignFunc {
	if srv.Kind != core.KindNebartva {
		return nil
	}
	return e.attestWith(in, srv.NebartvaService)
}

func (e *Engine) attestWith(in core.Inbound, service string) upstream.SignFunc {
	return func(ctx context.Context, req *http.Request, body []byte) error {
		if e.opts.Attester == nil {
			return core.ErrNebartvaUnavailable
		}
		v, err := e.opts.Attester.AttestUpstream(ctx, in, service, req, body)
		if err != nil {
			return err
		}
		req.Header.Set("Nebartva-Request", v)
		return nil
	}
}

// backgroundSigner signs background traffic with the principal's most
// recent inbound, and skips it when none is fresh.
func (e *Engine) backgroundSigner(principalID, service string) upstream.SignFunc {
	return func(ctx context.Context, req *http.Request, body []byte) error {
		in, ok := e.freshInbound(principalID)
		if !ok {
			return upstream.ErrNoSigner
		}
		return e.attestWith(in, service)(ctx, req, body)
	}
}

func (c *upConn) toolCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l := c.lists["tools/list"]; l != nil {
		return len(l.items)
	}
	return 0
}

// supports reports whether the upstream declares what a list method needs.
func supports(caps wire.Object, method string) bool {
	switch method {
	case "tools/list":
		return caps.Has("tools")
	case "prompts/list":
		return caps.Has("prompts")
	case "resources/list", "resources/templates/list":
		return caps.Has("resources")
	case "skills/list":
		return caps.Obj("extensions").Has(wire.ExtSkills)
	}
	return false
}

// callerBound lists depend on the relayed request identity, which may include
// a run session not represented by the principal-keyed connection.
func (c *upConn) callerBound(o *upstream.CallOptions) bool {
	return c.server.Kind == core.KindNebartva && o != nil && o.Sign != nil && !o.Background
}

// list returns an upstream list (all pages), from cache only for shared traffic.
func (c *upConn) list(ctx context.Context, method string, o *upstream.CallOptions, force bool) ([]json.RawMessage, time.Duration, error) {
	bound := c.callerBound(o)
	if !force && !bound {
		c.mu.Lock()
		l := c.lists[method]
		c.mu.Unlock()
		if l != nil && time.Since(l.at) < l.interval() {
			return l.items, l.ttl, nil
		}
	}
	var sign upstream.SignFunc
	if o != nil {
		sign = o.Sign
	}
	if err := c.client.Connect(ctx, sign); err != nil {
		return nil, 0, err
	}
	_, _, caps := c.client.Info()
	if !supports(caps, method) {
		return nil, 0, nil
	}
	items, ttl, err := listPages(ctx, c.client, method, o)
	if err != nil {
		return nil, 0, err
	}
	if method == "tools/list" {
		// Validate before anything is cached, stored or served: one tool a
		// strict client rejects would hide every tool of every server.
		// Excluded tools are recorded for the operator.
		var excluded []excludedTool
		items, excluded = sanitizeTools(items)
		// Recorded on every listing, an empty set included, so the warning
		// goes away once the upstream is fixed.
		c.e.noteToolExclusions(c.key.alias, excluded)
	}
	if bound {
		c.mu.Lock()
		if c.observed == nil {
			c.observed = map[string]*listCache{}
		}
		// Foreground traffic must not postpone the independent refresh
		// deadline or consume its change-notification baseline.
		if c.observed[method] == nil {
			c.observed[method] = &listCache{at: time.Now(), ttl: ttl, sum: sha256.Sum256(wire.RawArray(items))}
		}
		c.mu.Unlock()
	}
	if !bound {
		c.store(method, items, ttl)
	} else if method == "tools/list" {
		// Preserve operator diagnostics, never use this observation as a
		// response cache or another caller's tool metadata.
		c.e.mu.Lock()
		listing, save := c.e.noteListingLocked(c.key.alias, c.key.principal, items, sha256.Sum256(wire.RawArray(items)))
		c.e.mu.Unlock()
		if save {
			c.e.saveListing(listing)
		}
	}
	return items, ttl, nil
}

// listPages fetches every page of an upstream list from a connected
// client.
func listPages(ctx context.Context, client *upstream.Client, method string, o *upstream.CallOptions) ([]json.RawMessage, time.Duration, error) {
	key := listKeys[method]
	var items []json.RawMessage
	var ttl time.Duration
	cursor := ""
	for page := 0; page < maxListPages; page++ {
		params := wire.Object{}
		if cursor != "" {
			params.Set("cursor", cursor)
		}
		res, err := client.Call(ctx, method, params.Raw(), o)
		if err != nil {
			return nil, 0, err
		}
		obj := wire.MustObject(res)
		items = append(items, obj.Array(key)...)
		if page == 0 {
			if ms, ok := obj.Int("ttlMs"); ok && ms > 0 {
				ttl = time.Duration(ms) * time.Millisecond
			}
		}
		cursor = obj.String("nextCursor")
		if cursor == "" {
			break
		}
	}
	return items, ttl, nil
}

// store caches a list and reports whether it differs from the previous one.
func (c *upConn) store(method string, items []json.RawMessage, ttl time.Duration) bool {
	sum := sha256.Sum256(wire.RawArray(items))
	c.mu.Lock()
	prev := c.lists[method]
	c.lists[method] = &listCache{items: items, at: time.Now(), ttl: ttl, sum: sum}
	if c.observed[method] != nil {
		c.observed[method] = &listCache{at: time.Now(), ttl: ttl, sum: sum}
	}
	var listing core.ToolListing
	save := false
	if method == "tools/list" {
		c.tools = map[string]wire.Object{}
		meta := map[string]toolMeta{}
		for _, raw := range items {
			t := wire.MustObject(raw)
			name := t.String("name")
			c.tools[name] = t
			meta[name] = toolMeta{readOnly: t.Obj("annotations").Bool("readOnlyHint")}
		}
		c.e.mu.Lock()
		c.e.toolMeta[c.key.alias] = meta
		listing, save = c.e.noteListingLocked(c.key.alias, c.key.principal, items, sum)
		c.e.mu.Unlock()
	}
	c.mu.Unlock()
	if save {
		c.e.saveListing(listing)
	}
	return prev != nil && prev.sum != sum
}

func (c *upConn) invalidate(methods ...string) {
	c.mu.Lock()
	for _, m := range methods {
		delete(c.lists, m)
	}
	c.mu.Unlock()
}

// tool returns the upstream tool definition, listing once if needed.
func (c *upConn) tool(ctx context.Context, name string, o *upstream.CallOptions) (wire.Object, bool) {
	if c.callerBound(o) {
		items, _, err := c.list(ctx, "tools/list", o, false)
		if err != nil {
			return nil, false
		}
		for _, raw := range items {
			t := wire.MustObject(raw)
			if t.String("name") == name {
				return t, true
			}
		}
		return nil, false
	}
	c.mu.Lock()
	t, ok := c.tools[name]
	c.mu.Unlock()
	if ok {
		return t, true
	}
	lctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	if _, _, err := c.list(lctx, "tools/list", o, false); err != nil {
		return nil, false
	}
	c.mu.Lock()
	t, ok = c.tools[name]
	c.mu.Unlock()
	return t, ok
}

// kindOf maps a list method to the list_changed kind it belongs to.
func kindOf(method string) listKind {
	switch method {
	case "tools/list":
		return kindTools
	case "prompts/list":
		return kindPrompts
	}
	return kindResources
}

// onNotification handles an upstream notification not tied to a call.
func (c *upConn) onNotification(m *wire.Message) {
	e := c.e
	params := wire.MustObject(m.Params)
	switch m.Method {
	case "notifications/tools/list_changed":
		c.invalidate("tools/list")
		go e.fanoutList(c.key, map[listKind]bool{kindTools: true})
	case "notifications/prompts/list_changed":
		c.invalidate("prompts/list")
		go e.fanoutList(c.key, map[listKind]bool{kindPrompts: true})
	case "notifications/resources/list_changed":
		c.invalidate("resources/list", "resources/templates/list", "skills/list")
		go e.fanoutList(c.key, map[listKind]bool{kindResources: true})
	case "notifications/resources/updated":
		if uri := params.String("uri"); uri != "" {
			go e.resourceUpdated(c, uri)
		}
	case "notifications/tasks":
		go e.taskNotification(c, params)
	case "notifications/message":
		if c.key.principal != "" {
			go func() {
				for _, p := range e.servedBy(c.key) {
					ctx, cancel := context.WithTimeout(e.ctx, listTimeout)
					if e.principalServerAllowed(ctx, p, c.key.alias) && e.connectionCurrent(ctx, c) {
						e.hub.logMessage(p.CatalogKey(), params)
					}
					cancel()
				}
			}()
		}
	}
}

// onRequest answers an upstream request that belongs to no call: Ilekun
// can't tell which client it is for, so elicitation is declined and
// everything else refused.
func (c *upConn) onRequest(ctx context.Context, m *wire.Message) (json.RawMessage, *wire.Error) {
	if m.Method == "elicitation/create" {
		return json.RawMessage(`{"action":"decline"}`), nil
	}
	return nil, wire.Errorf(wire.CodeMethodNotFound, "%s is only forwarded during a call", m.Method)
}

// onReconnect relists everything cached after a stream came back.
func (c *upConn) onReconnect() {
	c.relist(true)
}

// relist refreshes cached lists that are due (or all, when force) and
// tells affected principals about any change.
func (c *upConn) relist(force bool) {
	e := c.e
	if !c.client.Status().Connected {
		// Don't wake an idle or broken upstream just to relist it; the
		// next call reconnects and lists afresh.
		return
	}
	c.mu.Lock()
	var due []string
	tracked := make(map[string]*listCache, len(c.lists)+len(c.observed))
	for m, l := range c.lists {
		tracked[m] = l
	}
	for m, l := range c.observed {
		tracked[m] = l
	}
	for m, l := range tracked {
		if force || time.Since(l.at) >= l.interval() {
			due = append(due, m)
		}
	}
	c.mu.Unlock()
	changed := map[listKind]bool{}
	for _, m := range due {
		ctx, cancel := context.WithTimeout(e.ctx, listTimeout)
		before := c.sum(m)
		_, _, err := c.list(ctx, m, &upstream.CallOptions{Background: true}, true)
		cancel()
		if err != nil {
			continue
		}
		if c.sum(m) != before {
			changed[kindOf(m)] = true
		}
	}
	if len(changed) > 0 {
		e.fanoutList(c.key, changed)
	}
}

func (c *upConn) sum(method string) [32]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l := c.observed[method]; l != nil {
		return l.sum
	}
	if l := c.lists[method]; l != nil {
		return l.sum
	}
	return [32]byte{}
}

// relistLoop periodically relists upstreams to catch silent redeploys.
func (e *Engine) relistLoop() {
	defer e.wg.Done()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-t.C:
		}
		e.mu.Lock()
		conns := make([]*upConn, 0, len(e.conns))
		var idle []*upConn
		for k, c := range e.conns {
			// Per-principal connections end when their principal stops
			// using them, so their streams don't pile up.
			if k.principal != "" && time.Since(c.client.LastUse()) > idleConnTimeout && !e.hasSubs(k) {
				idle = append(idle, c)
				delete(e.conns, k)
				continue
			}
			conns = append(conns, c)
		}
		e.mu.Unlock()
		for _, c := range idle {
			go c.client.Close()
		}
		for _, c := range conns {
			c.relist(false)
		}
	}
}

// hasSubs reports whether a connection carries resource subscriptions.
// e.mu must be held.
func (e *Engine) hasSubs(key connKey) bool {
	for k := range e.subs {
		if k.conn == key {
			return true
		}
	}
	return false
}

// fanoutList sends list_changed for kinds to every catalog key the
// connection serves: each open stream's principal and profile whose
// catalog has the server on this connection.
func (e *Engine) fanoutList(key connKey, kinds map[listKind]bool) {
	for _, p := range e.servedBy(key) {
		e.hub.listChangedAll(p.CatalogKey(), kinds)
	}
}

// servedBy returns the principals, with their profiles, that have an open
// stream and reach the server through the connection key.
func (e *Engine) servedBy(key connKey) []core.Principal {
	ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
	defer cancel()
	var out []core.Principal
	for _, p := range e.hub.principals() {
		if key.principal != "" && p.ID != key.principal {
			continue
		}
		cat, err := e.catalog(ctx, p)
		if err != nil {
			continue
		}
		if ent, ok := cat[key.alias]; ok && ent.builtin == nil && connKeyFor(ent.server, p.ID, p.Profile) == key {
			out = append(out, p)
		}
	}
	return out
}

// connectionCurrent prevents callbacks from an obsolete registration connection
// from being delivered under a replacement registration's access decision.
func (e *Engine) connectionCurrent(ctx context.Context, c *upConn) bool {
	srv, found, err := e.opts.Catalog.Server(ctx, c.key.alias)
	if err != nil || !found || !srv.Enabled || srv.Revision != c.server.Revision {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.closed && e.conns[c.key] == c
}
