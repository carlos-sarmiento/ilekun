package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// reqCtx carries one inbound request through routing.
type reqCtx struct {
	ctx context.Context
	e   *Engine
	r   *http.Request
	in  core.Inbound
	p   core.Principal

	modern     bool
	sess       *core.Session
	caps       wire.Object // client capabilities
	capsRaw    json.RawMessage
	clientInfo json.RawMessage
	logLevel   string // modern: requested level, "" for none

	msg    *wire.Message
	params wire.Object
	out    *responder

	capability *core.Capability
	decision   core.Decision
}

// responder answers one POST, as a JSON body or, once something has to be
// streamed first, as SSE.
type responder struct {
	w         http.ResponseWriter
	acceptSSE bool

	mu       sync.Mutex
	sse      *wire.SSEWriter
	finished bool
}

func newResponder(w http.ResponseWriter, r *http.Request) *responder {
	return &responder{w: w, acceptSSE: strings.Contains(r.Header.Get("Accept"), "text/event-stream")}
}

// stream switches to SSE. It returns nil when the client can't take SSE or
// the response is already finished.
func (o *responder) stream() *wire.SSEWriter {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.finished || !o.acceptSSE {
		return nil
	}
	if o.sse == nil {
		o.sse = wire.NewSSEWriter(o.w, http.StatusOK)
	}
	return o.sse
}

// notify sends a message before the final response; it is dropped when
// the client can't take a stream.
func (o *responder) notify(m *wire.Message) bool {
	s := o.stream()
	if s == nil {
		return false
	}
	return s.Send(m.Encode()) == nil
}

// finish writes the final response.
func (o *responder) finish(m *wire.Message, status int, header http.Header) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.finished {
		return
	}
	o.finished = true
	if o.sse != nil {
		_ = o.sse.Send(m.Encode())
		o.sse.Close()
		return
	}
	for k, vs := range header {
		for _, v := range vs {
			o.w.Header().Add(k, v)
		}
	}
	o.w.Header().Set("Content-Type", "application/json")
	o.w.WriteHeader(status)
	_, _ = o.w.Write(m.Encode())
}

func (o *responder) isFinished() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.finished
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, e *wire.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(wire.NewError(id, e).Encode())
}

func (e *Engine) serveHTTP(w http.ResponseWriter, r *http.Request) {
	profile, ok := profileOf(r)
	if !ok {
		writeError(w, http.StatusNotFound, nil, wire.Errorf(wire.CodeInvalidRequest, "no MCP endpoint at this path: use /mcp or /mcp/p/<profile>"))
		return
	}
	switch r.Method {
	case http.MethodPost:
		e.servePOST(w, r, profile)
	case http.MethodGet:
		e.serveGET(w, r, profile)
	case http.MethodDelete:
		e.serveDELETE(w, r, profile)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// profileOf returns the profile a request's path names: the name for
// /mcp/p/<name>, "" for any other path the router sends here
// (/mcp). A profile's path must be sent unescaped, so the profile is the
// one in the signed request target.
func profileOf(r *http.Request) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, core.ProfilePathPrefix)
	if !ok {
		return "", r.URL.RawPath == ""
	}
	if r.URL.RawPath != "" || !core.ValidProfileName(rest) {
		return "", false
	}
	return rest, true
}

// bindProfile puts the request's profile on the authenticated principal.
// A profile the operator didn't define for the principal is 404 with a
// JSON-RPC error, and no catalog is used.
func (e *Engine) bindProfile(w http.ResponseWriter, r *http.Request, in *core.Inbound, profile string, id json.RawMessage) bool {
	if profile == "" {
		return true
	}
	ok, err := e.opts.Catalog.HasProfile(r.Context(), in.Principal.ID, profile)
	if err != nil {
		e.log.Error("profile lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, id, wire.Errorf(wire.CodeInternalError, "profile lookup failed"))
		return false
	}
	if !ok {
		writeError(w, http.StatusNotFound, id, wire.Errorf(wire.CodeInvalidRequest, "profile %q is not defined for %s", profile, in.Principal.ID).
			WithData(map[string]any{"profile": profile, "principal": in.Principal.ID}))
		return false
	}
	in.Principal.Profile = profile
	return true
}

// modernMethods are the methods a modern client may call.
var modernMethods = map[string]bool{
	"server/discover": true, "tools/list": true, "tools/call": true,
	"prompts/list": true, "prompts/get": true, "resources/list": true,
	"resources/templates/list": true, "resources/read": true,
	"resources/directory/read": true, "skills/list": true, "skills/get": true,
	"subscriptions/listen": true, "completion/complete": true,
	"tasks/get": true, "tasks/update": true, "tasks/cancel": true,
}

func supportedVersions() []string {
	return append([]string{wire.VersionModern}, supportedLegacy...)
}

func (e *Engine) servePOST(w http.ResponseWriter, r *http.Request, profile string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "reading request body failed", http.StatusBadRequest)
		return
	}
	hv := r.Header.Get("MCP-Protocol-Version")
	sid := r.Header.Get("Mcp-Session-Id")
	modern := hv == wire.VersionModern
	msg, perr := wire.Decode(body)
	if perr != nil || (!msg.IsRequest() && !msg.IsNotification() && !msg.IsResponse()) {
		if _, _, err := e.opts.Auth.Authenticate(r.Context(), r, body, nil); err != nil {
			e.authFailed(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, nil, wire.Errorf(wire.CodeParseError, "body is not a single JSON-RPC message"))
		return
	}
	if modern && sid != "" {
		writeError(w, http.StatusBadRequest, msg.ID, wire.Errorf(wire.CodeInvalidRequest, "Mcp-Session-Id is not used with protocol version %s", wire.VersionModern))
		return
	}
	if !modern && !(msg.Method == "initialize" && msg.IsRequest()) && sid == "" {
		if hv != "" && !slices.Contains(supportedLegacy, hv) {
			writeError(w, http.StatusBadRequest, msg.ID, wire.Errorf(wire.CodeUnsupportedVersion, "Unsupported protocol version").
				WithData(map[string]any{"supported": supportedVersions(), "requested": hv}))
			return
		}
		writeError(w, http.StatusBadRequest, msg.ID, wire.Errorf(wire.CodeInvalidRequest, "Bad Request: no Mcp-Session-Id; send initialize first, or use protocol version %s", wire.VersionModern))
		return
	}
	if !modern && sid != "" && hv != "" && !slices.Contains(supportedLegacy, hv) {
		writeError(w, http.StatusBadRequest, msg.ID, wire.Errorf(wire.CodeUnsupportedVersion, "Unsupported protocol version").
			WithData(map[string]any{"supported": supportedVersions(), "requested": hv}))
		return
	}
	params, err := wire.ParseObject(msg.Params)
	if err != nil {
		writeError(w, http.StatusBadRequest, msg.ID, wire.Errorf(wire.CodeInvalidParams, "params must be an object"))
		return
	}
	rc := &reqCtx{ctx: r.Context(), e: e, r: r, modern: modern, msg: msg, params: params, out: newResponder(w, r)}
	if modern && msg.IsRequest() {
		if status, werr := rc.validateModern(); werr != nil {
			writeError(w, status, msg.ID, werr)
			return
		}
	}
	if msg.IsRequest() {
		rc.capability = e.capabilityFor(r.Context(), msg.Method, params)
	}
	in, dec, err := e.opts.Auth.Authenticate(r.Context(), r, body, rc.capability)
	if err != nil {
		if rc.capability != nil && in.Principal.ID != "" && errors.Is(err, core.ErrNebartvaUnavailable) {
			dec = core.Decision{Allowed: false, Reason: "Nebartva is unavailable"}
		} else {
			e.authFailed(w, err)
			return
		}
	}
	if !e.bindProfile(w, r, &in, profile, msg.ID) {
		return
	}
	rc.in, rc.p, rc.decision = in, in.Principal, dec
	e.rememberInbound(in)

	if !modern {
		if msg.Method == "initialize" && msg.IsRequest() && sid == "" {
			e.handleInitialize(rc)
			return
		}
		sess, status := e.loadSession(r.Context(), sid, in.Principal)
		if sess == nil {
			http.Error(w, http.StatusText(status), status)
			return
		}
		rc.sess = sess
		rc.caps = wire.MustObject(sess.Capabilities)
		rc.capsRaw = sess.Capabilities
		rc.clientInfo = sess.ClientInfo
		rc.logLevel = sess.LogLevel
		if rc.logLevel == "" {
			rc.logLevel = "info"
		}
	}

	switch {
	case msg.IsResponse():
		if rc.sess != nil {
			e.deliverAnswer(rc.sess.ID, msg)
		}
		w.WriteHeader(http.StatusAccepted)
	case msg.IsNotification():
		e.handleClientNotification(rc)
		w.WriteHeader(http.StatusAccepted)
	default:
		if msg.Method == "subscriptions/listen" && modern {
			e.serveListen(rc)
			return
		}
		e.serveRequest(rc)
	}
}

// authFailed answers a request that didn't authenticate. Nebartva being
// unreachable for a caller that couldn't be identified is also 401; an
// identified caller whose grant check couldn't be made is a denial instead
// (see servePOST). A verified service identity is refused outright (403): it
// is unauthenticated for MCP, and no bearer credential it could send next
// would change that, so a bearer challenge would only invite a retry loop.
func (e *Engine) authFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, core.ErrServiceIdentityHTTPOnly) {
		http.Error(w, "a Nebartva service identity calls Ilekun's HTTP API, not MCP", http.StatusForbidden)
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="ilekun"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// validateModern checks a modern request's _meta and mirrored headers.
func (rc *reqCtx) validateModern() (int, *wire.Error) {
	r, msg := rc.r, rc.msg
	meta := rc.params.Obj("_meta")
	pv := meta.String(wire.MetaProtocolVersion)
	if pv == "" {
		return http.StatusBadRequest, wire.Errorf(wire.CodeInvalidParams, "missing _meta %q", wire.MetaProtocolVersion)
	}
	if pv != wire.VersionModern {
		return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "MCP-Protocol-Version header %q does not match _meta protocolVersion %q", wire.VersionModern, pv)
	}
	if !meta.Has(wire.MetaClientCapabilities) {
		return http.StatusBadRequest, wire.Errorf(wire.CodeInvalidParams, "missing _meta %q", wire.MetaClientCapabilities)
	}
	caps, err := wire.ParseObject(meta[wire.MetaClientCapabilities])
	if err != nil {
		return http.StatusBadRequest, wire.Errorf(wire.CodeInvalidParams, "clientCapabilities must be an object")
	}
	rc.caps = caps
	rc.capsRaw = meta[wire.MetaClientCapabilities]
	rc.clientInfo = meta[wire.MetaClientInfo]
	rc.logLevel = meta.String(wire.MetaLogLevel)

	hm := r.Header.Get("Mcp-Method")
	if hm == "" {
		return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "missing Mcp-Method header")
	}
	if hm != msg.Method {
		return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "Mcp-Method header %q does not match body method %q", hm, msg.Method)
	}
	var want string
	needName := true
	switch msg.Method {
	case "tools/call", "prompts/get":
		want = rc.params.String("name")
	case "resources/read":
		want = rc.params.String("uri")
	case "tasks/get", "tasks/update", "tasks/cancel":
		want = rc.params.String("taskId")
	default:
		needName = false
	}
	if needName {
		raw := r.Header.Get("Mcp-Name")
		if raw == "" {
			return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "missing Mcp-Name header")
		}
		got, ok := wire.DecodeHeaderValue(raw)
		if !ok {
			return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "malformed Mcp-Name header")
		}
		if got != want {
			return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "Mcp-Name header does not match the request body")
		}
	}
	if !modernMethods[msg.Method] {
		return http.StatusNotFound, wire.Errorf(wire.CodeMethodNotFound, "Method not found: %s", msg.Method)
	}
	return 0, nil
}

// loadSession finds a legacy session and checks its owner and path.
func (e *Engine) loadSession(ctx context.Context, sid string, p core.Principal) (*core.Session, int) {
	sess, ok, err := e.opts.Sessions.GetSession(ctx, sid)
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	if !ok {
		return nil, http.StatusNotFound
	}
	if sess.PrincipalID != p.ID || sess.Profile != p.Profile {
		// A session created on one path is never used on another.
		return nil, http.StatusForbidden
	}
	if sess.TokenID != "" && p.TokenID != "" && sess.TokenID != p.TokenID {
		// A session ends with the token it was created with.
		return nil, http.StatusNotFound
	}
	if !sess.LastUsedAt.IsZero() && time.Since(sess.LastUsedAt) > sessionIdle {
		_ = e.opts.Sessions.DeleteSession(ctx, sid)
		return nil, http.StatusNotFound
	}
	if time.Since(sess.LastUsedAt) > time.Minute {
		_ = e.opts.Sessions.TouchSession(ctx, sid, time.Now())
	}
	return &sess, 0
}

func (e *Engine) handleInitialize(rc *reqCtx) {
	requested := rc.params.String("protocolVersion")
	version := wire.Version20251125
	if slices.Contains(supportedLegacy, requested) {
		version = requested
	}
	caps := rc.params["capabilities"]
	if len(caps) == 0 {
		caps = json.RawMessage(`{}`)
	}
	now := time.Now()
	sess := core.Session{
		ID:           randomID(32),
		PrincipalID:  rc.p.ID,
		Profile:      rc.p.Profile,
		TokenID:      rc.p.TokenID,
		Version:      version,
		ClientInfo:   rc.params["clientInfo"],
		Capabilities: caps,
		CreatedAt:    now,
		LastUsedAt:   now,
	}
	if err := e.opts.Sessions.CreateSession(rc.ctx, sess); err != nil {
		e.log.Error("creating session failed", "err", err)
		writeError(rc.out.w, http.StatusInternalServerError, rc.msg.ID, wire.Errorf(wire.CodeInternalError, "creating session failed"))
		return
	}
	res := wire.Object{}
	res.Set("protocolVersion", version)
	res.Set("capabilities", e.ilekunCapabilities())
	res.Set("serverInfo", e.serverInfo())
	res.Set("instructions", instructions)
	h := http.Header{}
	h.Set("Mcp-Session-Id", sess.ID)
	rc.out.finish(wire.NewResult(rc.msg.ID, res.Raw()), http.StatusOK, h)
}

const instructions = "Ilekun is a gateway to several MCP servers. Tool and prompt names are prefixed with the server alias (<alias>__<name>); resource URIs are prefixed with <alias>+, and skill URIs read skill://<alias>/…"

func (e *Engine) serveGET(w http.ResponseWriter, r *http.Request, profile string) {
	sid := r.Header.Get("Mcp-Session-Id")
	if sid == "" {
		if _, _, err := e.opts.Auth.Authenticate(r.Context(), r, nil, nil); err != nil {
			e.authFailed(w, err)
			return
		}
		w.Header().Set("Allow", "POST")
		http.Error(w, "GET needs an Mcp-Session-Id", http.StatusMethodNotAllowed)
		return
	}
	in, _, err := e.opts.Auth.Authenticate(r.Context(), r, nil, nil)
	if err != nil {
		e.authFailed(w, err)
		return
	}
	if !e.bindProfile(w, r, &in, profile, nil) {
		return
	}
	e.rememberInbound(in)
	sess, status := e.loadSession(r.Context(), sid, in.Principal)
	if sess == nil {
		http.Error(w, http.StatusText(status), status)
		return
	}
	s := &sessStream{
		sessionID: sess.ID,
		principal: in.Principal,
		tokenID:   sess.TokenID,
		caps:      wire.MustObject(sess.Capabilities),
		logLevel:  sess.LogLevel,
		done:      make(chan struct{}),
	}
	s.w = wire.NewSSEWriter(w, http.StatusOK)
	// Nothing may write to w once the handler returns.
	defer s.w.Close()
	e.hub.addSession(s)
	defer e.hub.removeSession(s)
	if e.staleSession(sess) {
		for _, k := range []listKind{kindTools, kindPrompts, kindResources} {
			s.send(wire.NewNotification(kindMethods[k], nil))
		}
	}
	tick := time.NewTicker(keepAliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			s.w.Close()
			return
		case <-tick.C:
			if s.w.Comment() != nil {
				return
			}
		}
	}
}

// staleSession reports, once per session, whether a legacy session was
// created before this engine started. Its client listed tools, prompts and
// resources from an earlier Ilekun, whose catalogs may differ (a release
// can add a built-in to every catalog), so its first stream here
// tells it to list them again.
func (e *Engine) staleSession(sess *core.Session) bool {
	if !sess.CreatedAt.Before(e.started) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.relisted[sess.ID] {
		return false
	}
	e.relisted[sess.ID] = true
	return true
}

func (e *Engine) serveDELETE(w http.ResponseWriter, r *http.Request, profile string) {
	in, _, err := e.opts.Auth.Authenticate(r.Context(), r, nil, nil)
	if err != nil {
		e.authFailed(w, err)
		return
	}
	if !e.bindProfile(w, r, &in, profile, nil) {
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	if sid == "" {
		http.Error(w, "DELETE needs an Mcp-Session-Id", http.StatusBadRequest)
		return
	}
	sess, status := e.loadSession(r.Context(), sid, in.Principal)
	if sess == nil {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if err := e.opts.Sessions.DeleteSession(r.Context(), sid); err != nil {
		http.Error(w, "deleting session failed", http.StatusInternalServerError)
		return
	}
	e.hub.endSession(sid)
	e.dropSessionSubs(sid)
	w.WriteHeader(http.StatusOK)
}

// handleClientNotification handles notifications from clients.
func (e *Engine) handleClientNotification(rc *reqCtx) {
	switch rc.msg.Method {
	case "notifications/cancelled":
		if rc.sess == nil {
			return
		}
		key := rc.sess.ID + "|" + wire.IDKey(rc.params["requestId"])
		e.mu.Lock()
		cancel := e.cancels[key]
		e.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
}

// deliverAnswer hands a legacy client's response to the request Ilekun
// sent it.
func (e *Engine) deliverAnswer(sessionID string, m *wire.Message) {
	key := sessionID + "|" + wire.IDKey(m.ID)
	e.mu.Lock()
	ch := e.waiters[key]
	delete(e.waiters, key)
	e.mu.Unlock()
	if ch != nil {
		ch <- m
	}
}

// serveRequest runs a request and writes its response.
func (e *Engine) serveRequest(rc *reqCtx) {
	ctx := rc.ctx
	if rc.sess != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		key := rc.sess.ID + "|" + wire.IDKey(rc.msg.ID)
		e.mu.Lock()
		e.cancels[key] = cancel
		e.mu.Unlock()
		defer func() {
			e.mu.Lock()
			delete(e.cancels, key)
			e.mu.Unlock()
			cancel()
		}()
		rc.ctx = ctx
	}
	result, rerr := rc.handle()
	if rc.ctx.Err() != nil && rc.sess != nil && rc.r.Context().Err() == nil {
		// Cancelled by notifications/cancelled: the legacy spec says no
		// response is sent, but the HTTP request still needs an answer.
		rerr = wire.Errorf(wire.CodeInternalError, "request cancelled")
	}
	rc.reply(result, rerr)
}

// reply writes a result or error in the client's era.
func (rc *reqCtx) reply(result json.RawMessage, rerr *wire.Error) {
	if rerr != nil {
		status := http.StatusOK
		if rc.modern {
			switch rerr.Code {
			case wire.CodeHeaderMismatch, wire.CodeMissingCapability, wire.CodeUnsupportedVersion, wire.CodeInvalidRequest, wire.CodeParseError:
				status = http.StatusBadRequest
			case wire.CodeMethodNotFound:
				status = http.StatusNotFound
			}
		}
		rc.out.finish(wire.NewError(rc.msg.ID, rerr), status, nil)
		return
	}
	rc.out.finish(wire.NewResult(rc.msg.ID, rc.finalize(result)), http.StatusOK, nil)
}

// finalize adapts a result to the client's era: modern results carry
// resultType and serverInfo; legacy ones drop resultType "complete".
func (rc *reqCtx) finalize(result json.RawMessage) json.RawMessage {
	obj := wire.MustObject(result)
	if rc.modern {
		if !obj.Has("resultType") {
			obj.Set("resultType", "complete")
		}
		meta := obj.Obj("_meta")
		meta.Set(wire.MetaServerInfo, rc.e.serverInfo())
		obj.Set("_meta", meta)
	} else {
		if obj.String("resultType") == "complete" {
			delete(obj, "resultType")
		}
		delete(obj, "ttlMs")
		delete(obj, "cacheScope")
	}
	return obj.Raw()
}

// ask sends a request to a legacy client on the current call's response
// stream and waits for its answer.
func (rc *reqCtx) ask(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, *wire.Error) {
	if rc.modern || rc.sess == nil {
		return nil, wire.Errorf(wire.CodeInternalError, "client can't receive requests")
	}
	id := wire.StringID("ilk-" + randomID(9))
	key := rc.sess.ID + "|" + wire.IDKey(id)
	ch := make(chan *wire.Message, 1)
	e := rc.e
	e.mu.Lock()
	e.waiters[key] = ch
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.waiters, key)
		e.mu.Unlock()
	}()
	if !rc.out.notify(wire.NewRequest(id, method, params)) {
		return nil, wire.Errorf(wire.CodeInternalError, "client can't receive requests on this call")
	}
	t := time.NewTimer(elicitHoldTimeout)
	defer t.Stop()
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	case <-ctx.Done():
		return nil, wire.Errorf(wire.CodeInternalError, "request cancelled")
	case <-t.C:
		return nil, wire.Errorf(wire.CodeInternalError, "client did not answer %s", method)
	}
}

func (rc *reqCtx) canAsk() bool {
	return !rc.modern && rc.sess != nil && rc.out.acceptSSE
}

func (rc *reqCtx) hasTasks() bool {
	return rc.caps.Obj("extensions").Has(wire.ExtTasks)
}
