package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Health checks. Every enabled server is checked when Ilekun
// starts, when it is added or changed, and then every healthInterval while
// it has no live connection. stdio servers that passed are checked only
// every stdioHealthInterval, because each check may start the child and
// that would keep idle children running. A check of an open, granted or
// stdio server connects and lists its tools. A Nebartva-kind server is
// listed as ilekun.gateway (gateway.go), every gatewayListInterval once it
// answered; without Nebartva, or when the server refuses the identity, its
// check is an unauthenticated request that should be refused.
const (
	healthTick          = 5 * time.Second
	defaultHealthEvery  = 5 * time.Minute
	stdioHealthInterval = time.Hour
	gatewayListInterval = 30 * time.Minute
	healthTimeout       = 45 * time.Second
	reachTimeout        = 15 * time.Second
	maxHealthChecks     = 4
	healthCatalogEvery  = time.Minute
	listingSaveInterval = 15 * time.Minute
)

// healthRec is the check state of one server.
type healthRec struct {
	srv       core.Server
	checked   bool
	ok        bool
	state     core.HealthState
	detail    string
	err       string
	errAt     time.Time
	checkedAt time.Time
	next      time.Time
	// gatewayListed: the last check listed the server as ilekun.gateway.
	gatewayListed bool
	// generation is the protocol version the last check negotiated.
	generation string
	// failing: the last check failed or was refused. Kept when the
	// definition changes, so the check after a fix logs the recovery.
	failing bool
	// running is closed when the check in progress ends; nil when idle.
	running chan struct{}
}

type listingRec struct {
	l     core.ToolListing
	sum   [32]byte
	saved time.Time
}

type checkResult struct {
	ok     bool
	state  core.HealthState
	detail string
	err    string
	// gateway: the server answered ilekun.gateway, so the next check is
	// gatewayListInterval away. listed: it listed its tools to it.
	gateway bool
	listed  bool
	// generation is the protocol version a one-shot check negotiated.
	generation string
}

func (e *Engine) healthEvery() time.Duration {
	if e.opts.HealthInterval > 0 {
		return e.opts.HealthInterval
	}
	return defaultHealthEvery
}

// healthLoop runs background checks until the engine closes.
func (e *Engine) healthLoop() {
	defer e.wg.Done()
	t := time.NewTicker(healthTick)
	defer t.Stop()
	var synced time.Time
	for {
		if time.Since(synced) >= healthCatalogEvery {
			e.syncHealth()
			synced = time.Now()
		}
		e.startDueChecks()
		select {
		case <-e.ctx.Done():
			return
		case <-t.C:
		case <-e.healthKick:
		}
	}
}

// syncHealth brings the check set in line with the catalog.
func (e *Engine) syncHealth() {
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	servers, err := e.opts.Catalog.ListServers(ctx)
	if err != nil {
		e.log.Warn("health: listing servers failed", "err", err)
		return
	}
	seen := map[string]bool{}
	e.mu.Lock()
	for _, s := range servers {
		seen[s.Alias] = true
		e.trackLocked(s)
	}
	for alias := range e.health {
		if !seen[alias] {
			delete(e.health, alias)
		}
	}
	e.mu.Unlock()
}

// trackLocked adds or updates a server's check state; a changed definition
// is checked again at once. e.mu must be held.
func (e *Engine) trackLocked(s core.Server) {
	r := e.health[s.Alias]
	if r == nil {
		e.health[s.Alias] = &healthRec{srv: s, next: time.Now()}
		return
	}
	if r.srv.Revision != s.Revision || r.srv.Enabled != s.Enabled {
		*r = healthRec{srv: s, next: time.Now(), running: r.running, failing: r.failing}
	}
}

// healthServerChanged reacts to a catalog change of one server.
func (e *Engine) healthServerChanged(srv core.Server, ok bool) {
	e.mu.Lock()
	if ok {
		e.trackLocked(srv)
	} else {
		delete(e.health, srv.Alias)
		delete(e.listings, srv.Alias)
	}
	e.mu.Unlock()
	select {
	case e.healthKick <- struct{}{}:
	default:
	}
}

// startDueChecks starts the checks that are due, at most maxHealthChecks
// at a time.
func (e *Engine) startDueChecks() {
	if e.opts.HealthInterval < 0 {
		return
	}
	now := time.Now()
	e.mu.Lock()
	var due []string
	for alias, r := range e.health {
		if r.srv.Enabled && r.running == nil && !now.Before(r.next) {
			due = append(due, alias)
		}
	}
	e.mu.Unlock()
	slices.Sort(due)
	for _, alias := range due {
		select {
		case e.checkSlots <- struct{}{}:
		default:
			return // the rest wait for the next tick
		}
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer func() { <-e.checkSlots }()
			ctx, cancel := context.WithTimeout(e.ctx, healthTimeout)
			defer cancel()
			e.runCheck(ctx, alias, false)
		}()
	}
}

// CheckHealth checks one server now and returns its health.
func (e *Engine) CheckHealth(ctx context.Context, alias string) (core.ServerHealth, error) {
	srv, ok, err := e.opts.Catalog.Server(ctx, alias)
	if err != nil {
		return core.ServerHealth{}, err
	}
	if !ok {
		return core.ServerHealth{}, fmt.Errorf("unknown server %q", alias)
	}
	e.mu.Lock()
	e.trackLocked(srv)
	e.mu.Unlock()
	if srv.Enabled {
		ctx, cancel := context.WithTimeout(ctx, healthTimeout)
		defer cancel()
		e.runCheck(ctx, alias, true)
	}
	for _, h := range e.Health() {
		if h.Alias == alias {
			return h, nil
		}
	}
	return core.ServerHealth{}, fmt.Errorf("unknown server %q", alias)
}

// runCheck checks a server once. A check already running is waited for
// instead of starting another.
func (e *Engine) runCheck(ctx context.Context, alias string, manual bool) {
	e.mu.Lock()
	r := e.health[alias]
	if r == nil || e.closed {
		e.mu.Unlock()
		return
	}
	if r.running != nil {
		ch := r.running
		e.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		return
	}
	// Another queued background check may have finished since this check
	// was selected. Respect the next check time while holding the lock.
	if !manual && time.Now().Before(r.next) {
		e.mu.Unlock()
		return
	}
	done := make(chan struct{})
	r.running = done
	srv := r.srv
	e.mu.Unlock()

	res := e.check(ctx, srv, manual)

	e.mu.Lock()
	r.running = nil
	applied := false
	prevFailing, prevState := r.failing, r.state
	if e.health[alias] == r && r.srv.Revision == srv.Revision {
		applied = true
		now := time.Now()
		r.checked, r.ok, r.state, r.detail, r.checkedAt, r.gatewayListed = true, res.ok, res.state, res.detail, now, res.listed
		r.failing = res.err != ""
		if res.generation != "" {
			r.generation = res.generation
		}
		if res.err != "" {
			r.err, r.errAt = res.err, now
		}
		every := e.healthEvery()
		if res.ok && srv.Transport == core.TransportStdio {
			every = max(every, stdioHealthInterval)
		}
		if res.gateway {
			every = max(every, gatewayListInterval)
		}
		r.next = now.Add(every)
	}
	e.mu.Unlock()
	if applied {
		e.logCheckChange(srv, prevFailing, prevState, res)
	}
	close(done)
}

// logCheckChange logs a check whose outcome changed, so a server that
// breaks shows in the log once, not only in the UI. A check that failed or
// was refused (one with an error) is a warning when the previous check
// passed or ended in another state; the first pass after a failure is
// noted. Unchanged outcomes log nothing.
func (e *Engine) logCheckChange(srv core.Server, prevFailing bool, prevState core.HealthState, res checkResult) {
	switch failing := res.err != ""; {
	case failing && (!prevFailing || prevState != res.state):
		e.log.Warn("server check failed", "alias", srv.Alias, "kind", srv.Kind, "state", res.state, "detail", res.detail, "err", res.err)
	case !failing && prevFailing:
		e.log.Info("server check passed again", "alias", srv.Alias, "kind", srv.Kind, "state", res.state, "detail", res.detail)
	}
}

// check performs one health check.
func (e *Engine) check(ctx context.Context, srv core.Server, manual bool) checkResult {
	if srv.Kind == core.KindNebartva {
		return e.checkNebartva(ctx, srv)
	}
	if !manual && e.connected(srv.Alias) {
		// Live connections are relisted by relistLoop; no extra traffic.
		return checkResult{ok: true, state: core.HealthHealthy, detail: "Connected."}
	}
	// Only non-Nebartva servers get here, so no server has a profile.
	c, err := e.conn(ctx, srv, "", "")
	if err != nil {
		return downResult(err)
	}
	items, _, err := c.list(ctx, "tools/list", &upstream.CallOptions{Background: true}, true)
	if err != nil {
		return downResult(err)
	}
	return checkResult{ok: true, state: core.HealthHealthy, detail: fmt.Sprintf("Connected and listed %s.", plural(len(items), "tool"))}
}

func downResult(err error) checkResult {
	msg := describeErr(err)
	return checkResult{state: core.HealthDown, detail: capitalize(msg) + ".", err: msg}
}

// describeErr turns a connection error into a short sentence for
// operators: the failing step and host, without Go's request wrapping.
func describeErr(err error) string {
	var (
		dnsErr  *net.DNSError
		opErr   *net.OpError
		httpErr *upstream.HTTPError
	)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer within " + healthTimeout.String()
	case errors.As(err, &dnsErr):
		return "can't resolve " + dnsErr.Name + ": " + dnsErr.Err
	case errors.As(err, &opErr) && opErr.Op == "dial":
		reason := opErr.Err.Error()
		if errors.Is(err, syscall.ECONNREFUSED) {
			reason = "connection refused"
		}
		addr := ""
		if opErr.Addr != nil {
			addr = " " + opErr.Addr.String()
		}
		return "can't connect to" + addr + ": " + reason
	case errors.As(err, &httpErr):
		msg := fmt.Sprintf("HTTP %d from the server", httpErr.Status)
		if body := strings.TrimSpace(httpErr.Body); body != "" {
			msg += ": " + truncateText(body, 120)
		}
		return msg
	}
	return truncateText(tidyErr(err.Error()), 200)
}

var requestPrefix = regexp.MustCompile(`^(?:Get|Post|Delete) "[^"]*": `)

// tidyErr drops the method and URL net/http puts in front of an error.
func tidyErr(s string) string {
	return requestPrefix.ReplaceAllString(s, "")
}

func truncateText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// checkReachable sends a Nebartva-kind server a discovery request without
// an attestation. The server is expected to refuse it; any answer short of
// a server error or a missing endpoint shows it is up.
func (e *Engine) checkReachable(ctx context.Context, srv core.Server) checkResult {
	ctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	body := `{"jsonrpc":"2.0","id":"ilekun-health","method":"server/discover","params":{}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(body))
	if err != nil {
		return downResult(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	client := *e.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return checkResult{state: core.HealthDown, detail: "No answer within " + reachTimeout.String() + ".", err: "no answer within " + reachTimeout.String()}
		}
		return downResult(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return classifyReach(resp.StatusCode, resp.Header.Get("Location"))
}

// classifyReach maps the answer to an unauthenticated request.
func classifyReach(status int, location string) checkResult {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return checkResult{ok: true, state: core.HealthReachable, detail: fmt.Sprintf("Answers and requires an agent identity (HTTP %d), as expected.", status)}
	case status >= 200 && status < 300:
		return checkResult{ok: true, state: core.HealthReachable, detail: fmt.Sprintf("Answers (HTTP %d) without an agent identity.", status)}
	case status >= 300 && status < 400:
		msg := fmt.Sprintf("HTTP %d redirect", status)
		if u, err := url.Parse(location); err == nil && u.Host != "" {
			msg += " to " + u.Host
		}
		return checkResult{state: core.HealthDown, detail: capitalize(msg) + "; an MCP endpoint must not redirect.", err: msg}
	case status == http.StatusNotFound || status == http.StatusGone:
		msg := fmt.Sprintf("HTTP %d: no MCP endpoint at this URL", status)
		return checkResult{state: core.HealthDown, detail: msg + ".", err: msg}
	case status >= 400 && status < 500:
		return checkResult{ok: true, state: core.HealthReachable, detail: fmt.Sprintf("Answers (HTTP %d) and refuses requests without an agent identity.", status)}
	default:
		msg := fmt.Sprintf("HTTP %d from the server", status)
		return checkResult{state: core.HealthDown, detail: msg + ".", err: msg}
	}
}

func (e *Engine) connected(alias string) bool {
	e.mu.Lock()
	var cs []*upConn
	for k, c := range e.conns {
		if k.alias == alias {
			cs = append(cs, c)
		}
	}
	e.mu.Unlock()
	for _, c := range cs {
		if c.client.Status().Connected {
			return true
		}
	}
	return false
}

// Health reports every installed server.
func (e *Engine) Health() []core.ServerHealth {
	e.mu.Lock()
	byAlias := map[string][]*upConn{}
	for k, c := range e.conns {
		byAlias[k.alias] = append(byAlias[k.alias], c)
	}
	recs := make(map[string]healthRec, len(e.health))
	for alias, r := range e.health {
		recs[alias] = *r
	}
	listings := make(map[string]core.ToolListing, len(e.listings))
	for alias, l := range e.listings {
		listings[alias] = l.l
	}
	excluded := make(map[string][]string, len(e.excludedTools))
	for alias, w := range e.excludedTools {
		excluded[alias] = slices.Clone(w)
	}
	e.mu.Unlock()
	for alias := range byAlias {
		if _, ok := recs[alias]; !ok {
			recs[alias] = healthRec{srv: byAlias[alias][0].server}
		}
	}
	out := make([]core.ServerHealth, 0, len(recs))
	for alias, r := range recs {
		l, listed := listings[alias]
		h := healthOf(r, byAlias[alias], l, listed)
		h.ExcludedTools = excluded[alias]
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b core.ServerHealth) int { return strings.Compare(a.Alias, b.Alias) })
	return out
}

// healthOf combines the last check with the live connections and the last
// listing.
func healthOf(r healthRec, conns []*upConn, l core.ToolListing, listed bool) core.ServerHealth {
	h := core.ServerHealth{Alias: r.srv.Alias, Generation: r.generation, CheckedAt: r.checkedAt, LastError: r.err, LastErrAt: r.errAt}
	live := 0
	var connErrAt time.Time
	for _, c := range conns {
		st := c.client.Status()
		if st.Version != "" {
			h.Generation = st.Version
		}
		if st.Connected {
			live++
		}
		if st.LastErrAt.After(h.LastErrAt) {
			h.LastError, h.LastErrAt = st.LastError, st.LastErrAt
		}
		if st.LastErrAt.After(connErrAt) {
			connErrAt = st.LastErrAt
		}
		if st.StderrTail != "" {
			h.StderrTail = st.StderrTail
		}
	}
	h.Connected = live > 0
	if listed {
		h.ToolsKnown, h.ToolCount, h.ListedAt, h.ListedFor = true, len(l.Tools), l.At, l.PrincipalID
		if r.srv.Kind != core.KindNebartva && l.At.After(h.CheckedAt) {
			h.CheckedAt = l.At
		}
	}
	srv := r.srv
	switch {
	case !srv.Enabled:
		h.State, h.Detail = core.HealthDisabled, "Disabled, so not checked."
	case srv.Kind == core.KindNebartva && r.checked && (r.gatewayListed || r.state == core.HealthNeedsGrant):
		// What the server told ilekun.gateway beats principals' connections.
		h.State, h.Detail = r.state, r.detail
	case srv.Kind == core.KindNebartva && live > 0:
		h.State, h.Detail = core.HealthHealthy, fmt.Sprintf("Connected on behalf of %s.", plural(live, "principal"))
	case srv.Kind != core.KindNebartva && live > 0:
		h.State, h.Detail = core.HealthHealthy, "Connected."
	case !r.checked:
		h.State, h.Detail = core.HealthChecking, "First check in progress."
	case !r.ok:
		h.State, h.Detail = r.state, r.detail
	case srv.Kind != core.KindNebartva && connErrAt.After(r.checkedAt):
		// The connection failed after the last check passed.
		h.State, h.Detail = core.HealthDown, capitalize(tidyErr(h.LastError))+"."
	case srv.Transport == core.TransportStdio && len(conns) > 0:
		h.State, h.Detail = core.HealthHealthy, "Stopped while unused; starts on the next call."
	default:
		h.State, h.Detail = r.state, r.detail
	}
	return h
}

// ToolListing returns the server's last tool listing.
func (e *Engine) ToolListing(alias string) (core.ToolListing, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if l, ok := e.listings[alias]; ok {
		return l.l, true
	}
	return core.ToolListing{}, false
}

// noteListingLocked records a fresh tools/list result of a server, made
// for principalID ("" when Ilekun listed it itself), and reports whether it
// should be persisted: when it changed, or the stored one is old. While the
// last check listed a Nebartva-kind server as ilekun.gateway, that listing
// stays and principals' listings are not recorded. e.mu must be held.
func (e *Engine) noteListingLocked(alias, principalID string, items []json.RawMessage, sum [32]byte) (core.ToolListing, bool) {
	if r := e.health[alias]; principalID != "" && r != nil && r.gatewayListed {
		return core.ToolListing{}, false
	}
	now := time.Now()
	l := core.ToolListing{Alias: alias, PrincipalID: principalID, At: now, Tools: items}
	prev := e.listings[alias]
	rec := &listingRec{l: l, sum: sum}
	save := e.opts.Listings != nil && (prev == nil || prev.sum != sum || prev.l.PrincipalID != l.PrincipalID || now.Sub(prev.saved) >= listingSaveInterval)
	if save {
		rec.saved = now
	} else if prev != nil {
		rec.saved = prev.saved
	}
	e.listings[alias] = rec
	return l, save
}

func (e *Engine) saveListing(l core.ToolListing) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.opts.Listings.PutListing(ctx, l); err != nil {
		e.log.Warn("saving tool listing failed", "alias", l.Alias, "err", err)
	}
}

// loadListings restores persisted listings at start.
func (e *Engine) loadListings() {
	if e.opts.Listings == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ls, err := e.opts.Listings.Listings(ctx)
	if err != nil {
		e.log.Warn("loading tool listings failed", "err", err)
		return
	}
	e.mu.Lock()
	for _, l := range ls {
		e.listings[l.Alias] = &listingRec{l: l, sum: sha256.Sum256(wire.RawArray(l.Tools)), saved: l.At}
	}
	e.mu.Unlock()
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
