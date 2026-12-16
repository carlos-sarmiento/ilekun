package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// handle routes one request.
func (rc *reqCtx) handle() (json.RawMessage, *wire.Error) {
	m := rc.msg.Method
	switch m {
	case "server/discover":
		return rc.e.discoverResult(), nil
	case "ping":
		if !rc.modern {
			return json.RawMessage(`{}`), nil
		}
	case "tools/list", "prompts/list", "resources/list", "resources/templates/list", "skills/list":
		return rc.mergedList(m)
	case "tools/call", "prompts/get", "resources/read":
		return rc.forward(m)
	case "resources/directory/read", "skills/get":
		return rc.forwardByURI(m)
	case "completion/complete":
		return rc.complete()
	case "resources/subscribe", "resources/unsubscribe":
		if !rc.modern {
			return rc.legacySubscribe(m == "resources/subscribe")
		}
	case "logging/setLevel":
		if !rc.modern {
			return rc.setLevel()
		}
	case "tasks/get", "tasks/update", "tasks/cancel":
		return rc.taskOp(m)
	}
	return nil, wire.Errorf(wire.CodeMethodNotFound, "Method not found: %s", m)
}

func (e *Engine) discoverResult() json.RawMessage {
	res := wire.Object{}
	res.Set("supportedVersions", supportedVersions())
	res.Set("capabilities", e.ilekunCapabilities())
	res.Set("instructions", instructions)
	res.Set("ttlMs", 300000)
	res.Set("cacheScope", "public")
	return res.Raw()
}

// capabilityFor computes the Nebartva capability a request needs, before
// authentication: granted-kind servers and built-ins only. Reads (prompts,
// resources, skills, completions, polling a task) need read access; a tool
// call needs what its readOnlyHint says; driving a task with tasks/update or
// tasks/cancel needs write. A task's server is the stored task's; who owns
// the task is checked after authentication (taskOp).
func (e *Engine) capabilityFor(ctx context.Context, method string, params wire.Object) *core.Capability {
	var alias, name string
	access := "read"
	switch method {
	case "tools/call":
		a, n, known := e.names.split(params.String("name"))
		alias, name = a, n
		if selfTransferTool(params.String("name")) {
			return nil
		}
		if b, ok := e.builtins[alias]; ok {
			return b.Capability(name, params["arguments"])
		}
		if !known && alias != "" {
			name = e.resolveShortPreAuth(ctx, alias, params.String("name"))
		}
	case "prompts/get":
		alias, _, _ = e.names.split(params.String("name"))
	case "resources/read", "resources/directory/read", "skills/get":
		alias, _, _ = splitURI(params.String("uri"))
	case "tasks/get", "tasks/update", "tasks/cancel":
		task, ok, err := e.opts.Tasks.GetTask(ctx, params.String("taskId"))
		if err != nil || !ok {
			return nil
		}
		alias = task.Alias
		if method != "tasks/get" {
			access = "write"
		}
	case "completion/complete":
		alias, _ = refAlias(params.Obj("ref"))
	default:
		return nil
	}
	if alias == "" {
		return nil
	}
	srv, ok, err := e.opts.Catalog.Server(ctx, alias)
	if err != nil || !ok || srv.Kind != core.KindGranted {
		return nil
	}
	if method == "tools/call" {
		access = e.toolAccess(ctx, srv, name)
		// No grant opens a closed tool, so there is nothing to ask
		// Nebartva; the call is refused once the name is resolved.
		if access == core.GrantClosed {
			return nil
		}
	}
	return &core.Capability{Type: "ilekun.server", Payload: wire.Marshal(map[string]string{"server": alias, "access": access})}
}

// toolAccess is the grant a call of a granted server's tool needs, or
// closed: the operator's assignment, or else what the server's unassigned
// tools need, which may depend on the tool's readOnlyHint.
func (e *Engine) toolAccess(ctx context.Context, srv core.Server, tool string) string {
	if _, ok := srv.ToolGrants.Tools[tool]; ok || !srv.ToolGrants.ByHint() {
		return srv.ToolGrants.For(tool, false)
	}
	e.mu.Lock()
	meta, ok := e.toolMeta[srv.Alias][tool]
	e.mu.Unlock()
	if !ok && srv.Isolation != "per_principal" {
		// Nothing cached yet: list through the shared connection, which a
		// granted server can do without a caller's attestation. Only
		// granted servers reach here, so none isolates per profile.
		if c, err := e.conn(ctx, srv, "", ""); err == nil {
			lctx, cancel := context.WithTimeout(ctx, listTimeout)
			_, _, _ = c.list(lctx, "tools/list", nil, false)
			cancel()
			e.mu.Lock()
			meta, ok = e.toolMeta[srv.Alias][tool]
			e.mu.Unlock()
		}
	}
	return srv.ToolGrants.For(tool, ok && meta.readOnly)
}

// resolveShortPreAuth resolves a shortened tool name for capability
// computation, when that can be done without a caller.
func (e *Engine) resolveShortPreAuth(ctx context.Context, alias, exposed string) string {
	srv, ok, err := e.opts.Catalog.Server(ctx, alias)
	if err != nil || !ok || srv.Kind != core.KindGranted || srv.Isolation == "per_principal" {
		return ""
	}
	c, err := e.conn(ctx, srv, "", "")
	if err != nil {
		return ""
	}
	name, _ := e.resolveShort(ctx, c, "tools/list", exposed, nil)
	return name
}

// resolveShort finds the upstream name behind a shortened exposed name by
// listing the server.
func (e *Engine) resolveShort(ctx context.Context, c *upConn, method, exposed string, o *upstream.CallOptions) (string, bool) {
	lctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	items, _, err := c.list(lctx, method, o, false)
	if err != nil {
		return "", false
	}
	for _, raw := range items {
		n := wire.MustObject(raw).String("name")
		if e.names.expose(c.key.alias, n) == exposed {
			return n, true
		}
	}
	return "", false
}

func refAlias(ref wire.Object) (string, bool) {
	switch ref.String("type") {
	case "ref/prompt":
		a, _, ok := splitNameOnly(ref.String("name"))
		return a, ok
	case "ref/resource":
		a, _, ok := splitURI(ref.String("uri"))
		return a, ok
	}
	return "", false
}

func splitNameOnly(exposed string) (string, string, bool) {
	a, rest, ok := strings.Cut(exposed, nameSep)
	if !ok || !aliasRE.MatchString(a) {
		return "", "", false
	}
	return a, rest, true
}

// target is a resolved request target.
type target struct {
	alias   string
	name    string // upstream name or URI
	exposed string
	entry   catalogEntry
	conn    *upConn
}

var errUnknown = func(kind, name string) *wire.Error {
	return wire.Errorf(wire.CodeInvalidParams, "Unknown %s: %s", kind, name)
}

// resolve maps the request's exposed name or URI to a target in the
// caller's catalog.
func (rc *reqCtx) resolve(method string) (*target, *wire.Error) {
	e := rc.e
	var t target
	var kind string
	known := true
	switch method {
	case "tools/call", "prompts/get":
		kind = map[string]string{"tools/call": "tool", "prompts/get": "prompt"}[method]
		t.exposed = rc.params.String("name")
		t.alias, t.name, known = e.names.split(t.exposed)
	default:
		kind = "resource"
		t.exposed = rc.params.String("uri")
		var ok bool
		t.alias, t.name, ok = splitURI(t.exposed)
		if !ok {
			t.alias = ""
		}
	}
	if t.alias == "" {
		return nil, errUnknown(kind, t.exposed)
	}
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable")
	}
	ent, ok := cat[t.alias]
	if !ok {
		return nil, errUnknown(kind, t.exposed)
	}
	t.entry = ent
	if ent.builtin != nil {
		return &t, nil
	}
	if err := e.requireServerAccess(rc.ctx, rc.p, ent.server); err != nil {
		return nil, temporaryDenied(ent.server.Alias, err)
	}
	c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile)
	if err != nil {
		return nil, upstreamErr(t.alias, err)
	}
	t.conn = c
	if !known {
		list := map[string]string{"tools/call": "tools/list", "prompts/get": "prompts/list"}[method]
		name, ok := e.resolveShort(rc.ctx, c, list, t.exposed, rc.callOptions(c))
		if !ok {
			return nil, errUnknown(kind, t.exposed)
		}
		t.name = name
	}
	return &t, nil
}

// denied answers a granted-server call the decision refused.
// grantMismatch rechecks a granted server's tool call once its name is
// resolved. The capability was computed before authentication, from a
// name that may not have resolved then, and grants don't overlap, so the
// call is refused unless the authorized access is exactly the grant the
// resolved tool needs. It returns that grant and false on a mismatch.
func (rc *reqCtx) grantMismatch(method string, t *target) (string, bool) {
	if method != "tools/call" || t.entry.builtin != nil || t.entry.server.Kind != core.KindGranted {
		return "", true
	}
	// No capability was asked for: the name looked closed before it
	// resolved. The tool it resolved to needs a grant nobody checked.
	if rc.capability == nil {
		return rc.e.toolAccess(rc.ctx, t.entry.server, t.name), false
	}
	var payload struct {
		Access string `json:"access"`
	}
	if json.Unmarshal(rc.capability.Payload, &payload) != nil {
		return core.GrantClosed, false
	}
	if need := rc.e.toolAccess(rc.ctx, t.entry.server, t.name); need != payload.Access {
		return need, false
	}
	return "", true
}

// closedTool answers a call of a tool no grant opens as an unknown tool:
// it isn't listed, and there is nothing to ask for.
func closedTool(exposed string) (json.RawMessage, *wire.Error) {
	return nil, errUnknown("tool", exposed)
}

func (rc *reqCtx) denied(method string) (json.RawMessage, *wire.Error) {
	capJSON, _ := json.Marshal(rc.capability)
	// Every agent and token principal has the nebartva built-in.
	how := `request it with the built-in nebartva__request_grant tool for service "ilekun"`
	text := fmt.Sprintf("Ilekun denied this call: it needs the Nebartva capability %s; %s, then retry.", capJSON, how)
	if rc.capability != nil && rc.capability.AllowTargetSubset {
		text += " The grant's payload may list more targets in the same lists, to cover later calls too."
	}
	if rc.decision.Reason != "" {
		text += " Nebartva said: " + rc.decision.Reason
	}
	if method == "tools/call" {
		res := wire.Object{}
		res.Set("content", []map[string]string{{"type": "text", "text": text}})
		res.Set("isError", true)
		return res.Raw(), nil
	}
	return nil, (&wire.Error{Code: codeGrantRequired, Message: text}).WithData(map[string]any{"capability": rc.capability, "service": "ilekun"})
}

// codeGrantRequired is Ilekun's error code for a missing grant on a
// non-tool request; tool calls get an isError result instead.
const codeGrantRequired = -31403

// callOptions builds the upstream call options for this request.
func (rc *reqCtx) callOptions(c *upConn) *upstream.CallOptions {
	o := &upstream.CallOptions{
		Sign:       rc.e.callSigner(c.server, rc.in),
		ClientInfo: rc.clientInfo,
		LogLevel:   rc.logLevel,
		OnNotify:   rc.onUpstreamNotify,
	}
	if rc.modern {
		o.ClientCapabilities = rc.capsRaw
	} else {
		// Only elicitation crosses eras.
		caps := wire.Object{}
		if rc.caps.Has("elicitation") {
			caps.Set("elicitation", rc.caps["elicitation"])
		}
		if rc.hasTasks() {
			caps.Set("extensions", map[string]any{wire.ExtTasks: map[string]any{}})
		}
		o.ClientCapabilities = caps.Raw()
	}
	return o
}

// onUpstreamNotify relays progress and log notifications of a call to the
// client's response stream.
func (rc *reqCtx) onUpstreamNotify(m *wire.Message) {
	if m.Method == "notifications/message" {
		level := wire.MustObject(m.Params).String("level")
		if rc.logLevel == "" || !levelAtLeast(level, rc.logLevel) {
			return
		}
	}
	rc.out.notify(m)
}

// mergedList answers a list method across the caller's catalog.
func (rc *reqCtx) mergedList(method string) (json.RawMessage, *wire.Error) {
	e := rc.e
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable")
	}
	type part struct {
		items []json.RawMessage
		ttl   time.Duration
	}
	var mu sync.Mutex
	var parts []part
	var wg sync.WaitGroup
	for alias, ent := range cat {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(rc.ctx, listTimeout)
			defer cancel()
			var items []json.RawMessage
			var ttl time.Duration
			if ent.builtin != nil {
				if method != "tools/list" {
					return
				}
				tools, err := ent.builtin.Tools(ctx, rc.p)
				if err != nil {
					e.log.Warn("built-in tools failed", "alias", alias, "err", err)
					return
				}
				items = tools
			} else {
				if err := e.requireServerAccess(ctx, rc.p, ent.server); err != nil {
					return
				}
				c, err := e.conn(ctx, ent.server, rc.p.ID, rc.p.Profile)
				if err != nil {
					return
				}
				items, ttl, err = c.list(ctx, method, rc.callOptions(c), false)
				if err != nil {
					e.log.Debug("listing upstream failed", "alias", alias, "method", method, "err", err)
					return
				}
			}
			out := make([]json.RawMessage, 0, len(items))
			for _, raw := range items {
				if method == "tools/list" && ent.builtin == nil && closedListed(ent.server, raw) {
					continue
				}
				if r := e.exposeItem(alias, method, raw); r != nil {
					out = append(out, r)
				}
			}
			mu.Lock()
			parts = append(parts, part{out, ttl})
			mu.Unlock()
		}()
	}
	wg.Wait()
	var all []json.RawMessage
	if method == "tools/list" {
		all = append(all, e.transferTools()...)
	}
	ttl := maxMergedTTL
	for _, p := range parts {
		all = append(all, p.items...)
		if p.ttl > 0 && p.ttl < ttl {
			ttl = p.ttl
		}
	}
	sortField := map[string]string{
		"tools/list": "name", "prompts/list": "name", "resources/list": "uri",
		"resources/templates/list": "uriTemplate", "skills/list": "uri",
	}[method]
	keys := make(map[int]string, len(all))
	for i, raw := range all {
		keys[i] = wire.MustObject(raw).String(sortField)
	}
	idx := make([]int, len(all))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int { return strings.Compare(keys[a], keys[b]) })
	sorted := make([]json.RawMessage, len(all))
	for i, j := range idx {
		sorted[i] = all[j]
	}
	res := wire.Object{}
	res.Set(listKeys[method], wire.RawArray(sorted))
	if rc.modern {
		res.Set("ttlMs", ttl.Milliseconds())
		res.Set("cacheScope", "private")
	}
	return res.Raw(), nil
}

// closedListed reports whether a listed tool of a granted server is one no
// grant opens, which tool lists leave out.
func closedListed(srv core.Server, raw json.RawMessage) bool {
	if srv.Kind != core.KindGranted || srv.ToolGrants.Empty() {
		return false
	}
	var t struct {
		Name        string `json:"name"`
		Annotations struct {
			ReadOnlyHint bool `json:"readOnlyHint"`
		} `json:"annotations"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return false
	}
	return srv.ToolGrants.For(t.Name, t.Annotations.ReadOnlyHint) == core.GrantClosed
}

// exposeItem rewrites one upstream list item to its exposed form.
func (e *Engine) exposeItem(alias, method string, raw json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(raw)
	if err != nil {
		return nil
	}
	switch method {
	case "tools/list", "prompts/list":
		n := obj.String("name")
		if n == "" {
			return nil
		}
		obj.Set("name", e.names.expose(alias, n))
	case "resources/list":
		obj.Set("uri", exposeURI(alias, obj.String("uri")))
	case "resources/templates/list":
		obj.Set("uriTemplate", exposeURI(alias, obj.String("uriTemplate")))
	case "skills/list":
		return rewriteSkill(alias, raw)
	}
	return obj.Raw()
}

// forward routes tools/call, prompts/get and resources/read.
func (rc *reqCtx) forward(method string) (json.RawMessage, *wire.Error) {
	e := rc.e
	start := time.Now()
	if method == "tools/call" && selfTransferTool(rc.params.String("name")) {
		result, err := rc.transferTool()
		outcome := "ok"
		if err != nil || wire.MustObject(result).Bool("isError") {
			outcome = "error"
		}
		e.record(rc.p, "ilekun", method, rc.params.String("name"), outcome, start)
		return result, err
	}
	t, werr := rc.resolve(method)
	if werr != nil {
		if werr.Code == codeGrantRequired {
			alias, _, _ := e.names.split(rc.params.String("name"))
			e.record(rc.p, alias, method, rc.params.String("name"), "denied", start)
			if method == "tools/call" {
				res := wire.Object{}
				res.Set("isError", true)
				res.Set("content", []map[string]string{{"type": "text", "text": werr.Message}})
				return res.Raw(), nil
			}
		}
		return nil, werr
	}
	if method == "tools/call" && t.entry.builtin == nil && t.entry.server.Kind == core.KindGranted && e.toolAccess(rc.ctx, t.entry.server, t.name) == core.GrantClosed {
		e.record(rc.p, t.alias, method, t.name, "denied", start)
		return closedTool(t.exposed)
	}
	if rc.capability != nil && !rc.decision.Allowed {
		e.record(rc.p, t.alias, method, t.name, "denied", start)
		return rc.denied(method)
	}
	if need, ok := rc.grantMismatch(method, t); !ok {
		if need == core.GrantClosed {
			e.record(rc.p, t.alias, method, t.name, "denied", start)
			return closedTool(t.exposed)
		}
		rc.capability = &core.Capability{Type: "ilekun.server", Payload: wire.Marshal(map[string]string{"server": t.alias, "access": need})}
		rc.decision = core.Decision{}
		e.record(rc.p, t.alias, method, t.name, "denied", start)
		return rc.denied(method)
	}
	if t.entry.builtin != nil {
		if method != "tools/call" {
			return nil, errUnknown("resource", t.exposed)
		}
		var res json.RawMessage
		var err error
		if authorized, ok := t.entry.builtin.(core.AuthorizedBuiltin); ok {
			res, err = authorized.CallAuthorized(rc.ctx, rc.in, rc.decision, t.name, rc.params["arguments"])
		} else {
			res, err = t.entry.builtin.Call(rc.ctx, rc.in, t.name, rc.params["arguments"])
		}
		outcome := "ok"
		if err != nil {
			e.record(rc.p, t.alias, method, t.name, "error", start)
			return nil, wire.Errorf(wire.CodeInternalError, "%v", err)
		}
		if wire.MustObject(res).Bool("isError") {
			outcome = "error"
		}
		e.record(rc.p, t.alias, method, t.name, outcome, start)
		return res, nil
	}
	res, werr := rc.forwardUpstream(t, method)
	if werr != nil && werr.Code == codeGrantRequired && method == "tools/call" {
		denied := wire.Object{}
		denied.Set("isError", true)
		denied.Set("content", []map[string]string{{"type": "text", "text": werr.Message}})
		e.record(rc.p, t.alias, method, t.name, "denied", start)
		return denied.Raw(), nil
	}
	outcome := "ok"
	if werr != nil || wire.MustObject(res).Bool("isError") {
		outcome = "error"
	}
	e.record(rc.p, t.alias, method, t.name, outcome, start)
	return res, werr
}

// upstreamParams builds the params sent upstream: the upstream name or URI,
// without Ilekun's own MRTR fields.
func (rc *reqCtx) upstreamParams(t *target, method string) wire.Object {
	p := rc.params.Clone()
	switch method {
	case "tools/call", "prompts/get":
		p.Set("name", t.name)
	default:
		p.Set("uri", t.name)
	}
	delete(p, "requestState")
	return p
}

func (rc *reqCtx) forwardUpstream(t *target, method string) (json.RawMessage, *wire.Error) {
	e := rc.e
	c := t.conn
	o := rc.callOptions(c)
	if err := c.client.Connect(rc.ctx, o.Sign); err != nil {
		return nil, upstreamErr(t.alias, err)
	}
	era, _, _ := c.client.Info()
	params := rc.upstreamParams(t, method)

	// A modern client retrying after input_required carries Ilekun's sealed
	// requestState.
	if rc.modern && rc.params.Has("requestState") {
		st, err := e.seal.open(rc.params.String("requestState"))
		if err != nil || st.Principal != rc.p.CatalogKey() || st.Alias != t.alias || st.Method != method || st.Name != t.exposed {
			return nil, wire.Errorf(wire.CodeInvalidParams, "invalid requestState")
		}
		if st.Held != "" {
			hc := e.takeHeld(st.Held, rc.p.CatalogKey())
			if hc == nil {
				return nil, wire.Errorf(wire.CodeInvalidParams, "invalid requestState: the held call has ended")
			}
			return rc.resumeHeld(hc, wire.MustObject(rc.params["inputResponses"]))
		}
		if st.HasUpstream {
			params.Set("requestState", st.Upstream)
		}
	}

	if method == "tools/call" {
		o.Header = rc.toolHeaders(c, t, era, o)
	}
	ctx, cancel := context.WithTimeout(rc.ctx, callTimeout)
	defer cancel()

	switch {
	case !rc.modern && era == upstream.EraLegacy:
		o.OnRequest = rc.forwardServerRequest
	case !rc.modern && era == upstream.EraModern:
		return rc.legacyClientModernUpstream(ctx, t, method, params, o)
	case rc.modern && era == upstream.EraLegacy:
		return rc.startHeld(t, method, params, o)
	}
	if err := e.requireServerAccess(ctx, rc.p, t.entry.server); err != nil {
		return nil, temporaryDenied(t.alias, err)
	}
	res, err := c.client.Call(ctx, method, params.Raw(), o)
	if err != nil {
		return nil, upstreamErr(t.alias, err)
	}
	return rc.postProcess(ctx, t, method, res, o)
}

// toolHeaders builds Mcp-Param-* and Idempotency-Key headers for an
// upstream tools/call.
func (rc *reqCtx) toolHeaders(c *upConn, t *target, era upstream.Era, o *upstream.CallOptions) map[string][]string {
	h := map[string][]string{}
	if c.server.Kind == core.KindNebartva {
		key := rc.r.Header.Get("Idempotency-Key")
		if key == "" {
			key = randomID(16)
		}
		h["Idempotency-Key"] = []string{key}
	}
	if era != upstream.EraModern {
		return h
	}
	computed := map[string]bool{}
	if tool, ok := c.tool(rc.ctx, t.name, o); ok {
		for name, v := range paramHeaders(tool, rc.params.Obj("arguments")) {
			h["Mcp-Param-"+name] = []string{v}
			computed[strings.ToLower(name)] = true
		}
	}
	for k, vs := range rc.r.Header {
		if name, ok := strings.CutPrefix(k, "Mcp-Param-"); ok && !computed[strings.ToLower(name)] {
			h[k] = vs
		}
	}
	return h
}

// postProcess rewrites a final upstream result and handles tasks and
// input_required.
func (rc *reqCtx) postProcess(ctx context.Context, t *target, method string, res json.RawMessage, o *upstream.CallOptions) (json.RawMessage, *wire.Error) {
	obj := wire.MustObject(res)
	switch obj.String("resultType") {
	case "task":
		if method == "tools/call" {
			return rc.taskResult(ctx, t, obj, o)
		}
	case "input_required":
		if rc.modern {
			st := requestState{Alias: t.alias, Principal: rc.p.CatalogKey(), Method: method, Name: t.exposed, Expires: time.Now().Add(stateTTL).Unix()}
			if obj.Has("requestState") {
				st.Upstream, st.HasUpstream = obj.String("requestState"), true
			}
			obj.Set("requestState", rc.e.seal.seal(st))
			return obj.Raw(), nil
		}
	}
	out := rewriteResult(t.alias, method, res)
	if rc.modern && method == "resources/read" {
		out = cacheable(out)
	}
	return out, nil
}

// cacheable gives a modern result the CacheableResult fields: the
// upstream's ttlMs, or 0, and a private scope, since what a caller may read
// depends on its catalog.
func cacheable(res json.RawMessage) json.RawMessage {
	obj := wire.MustObject(res)
	if _, ok := obj.Int("ttlMs"); !ok {
		obj.Set("ttlMs", 0)
	}
	obj.Set("cacheScope", "private")
	return obj.Raw()
}

func rewriteResult(alias, method string, res json.RawMessage) json.RawMessage {
	switch method {
	case "tools/call":
		return rewriteToolResult(alias, res)
	case "prompts/get":
		return rewritePromptResult(alias, res)
	case "resources/read":
		return rewriteReadResult(alias, res)
	}
	return res
}

// forwardByURI routes resources/directory/read and skills/get.
func (rc *reqCtx) forwardByURI(method string) (json.RawMessage, *wire.Error) {
	t, werr := rc.resolve(method)
	if werr != nil {
		return nil, werr
	}
	if t.entry.builtin != nil {
		return nil, errUnknown("resource", t.exposed)
	}
	if rc.capability != nil && !rc.decision.Allowed {
		return rc.denied(method)
	}
	c := t.conn
	o := rc.callOptions(c)
	if err := c.client.Connect(rc.ctx, o.Sign); err != nil {
		return nil, upstreamErr(t.alias, err)
	}
	_, _, caps := c.client.Info()
	ext := caps.Obj("extensions").Obj(wire.ExtSkills)
	if !caps.Obj("extensions").Has(wire.ExtSkills) || (method == "resources/directory/read" && !ext.Bool("directoryRead")) {
		return nil, errUnknown("resource", t.exposed)
	}
	params := rc.params.Clone()
	params.Set("uri", t.name)
	ctx, cancel := context.WithTimeout(rc.ctx, callTimeout)
	defer cancel()
	res, err := c.client.Call(ctx, method, params.Raw(), o)
	if err != nil {
		return nil, upstreamErr(t.alias, err)
	}
	obj := wire.MustObject(res)
	switch method {
	case "skills/get":
		if obj.Has("skill") {
			obj.Set("skill", rewriteSkill(t.alias, obj["skill"]))
		}
	case "resources/directory/read":
		items := obj.Array("resources")
		for i, raw := range items {
			io := wire.MustObject(raw)
			if u := io.String("uri"); u != "" {
				io.Set("uri", exposeURI(t.alias, u))
			}
			items[i] = io.Raw()
		}
		obj.Set("resources", wire.RawArray(items))
	}
	if rc.modern {
		return cacheable(obj.Raw()), nil
	}
	return obj.Raw(), nil
}

// complete routes completion/complete by its ref.
func (rc *reqCtx) complete() (json.RawMessage, *wire.Error) {
	e := rc.e
	ref := rc.params.Obj("ref")
	var alias, name string
	var known bool
	switch ref.String("type") {
	case "ref/prompt":
		alias, name, known = e.names.split(ref.String("name"))
	case "ref/resource":
		alias, name, known = splitURI(ref.String("uri"))
	}
	if alias == "" {
		return nil, wire.Errorf(wire.CodeInvalidParams, "unknown completion reference")
	}
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable")
	}
	ent, ok := cat[alias]
	if !ok || ent.builtin != nil {
		return nil, wire.Errorf(wire.CodeInvalidParams, "unknown completion reference")
	}
	if rc.capability != nil && !rc.decision.Allowed {
		return rc.denied("completion/complete")
	}
	if err := e.requireServerAccess(rc.ctx, rc.p, ent.server); err != nil {
		return nil, temporaryDenied(ent.server.Alias, err)
	}
	c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile)
	if err != nil {
		return nil, upstreamErr(alias, err)
	}
	o := rc.callOptions(c)
	if !known && ref.String("type") == "ref/prompt" {
		if name, known = e.resolveShort(rc.ctx, c, "prompts/list", ref.String("name"), o); !known {
			return nil, wire.Errorf(wire.CodeInvalidParams, "unknown completion reference")
		}
	}
	if ref.String("type") == "ref/prompt" {
		ref.Set("name", name)
	} else {
		ref.Set("uri", name)
	}
	params := rc.params.Clone()
	params.Set("ref", ref)
	ctx, cancel := context.WithTimeout(rc.ctx, callTimeout)
	defer cancel()
	start := time.Now()
	res, err := c.client.Call(ctx, "completion/complete", params.Raw(), o)
	if err != nil {
		e.record(rc.p, alias, "completion/complete", name, "error", start)
		return nil, upstreamErr(alias, err)
	}
	e.record(rc.p, alias, "completion/complete", name, "ok", start)
	return res, nil
}

// setLevel stores a legacy session's log level.
func (rc *reqCtx) setLevel() (json.RawMessage, *wire.Error) {
	level := rc.params.String("level")
	if _, ok := logLevels[level]; !ok {
		return nil, wire.Errorf(wire.CodeInvalidParams, "unknown log level %q", level)
	}
	if err := rc.e.opts.Sessions.SetSessionLogLevel(rc.ctx, rc.sess.ID, level); err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "storing log level failed")
	}
	rc.e.hub.setLogLevel(rc.sess.ID, level)
	return json.RawMessage(`{}`), nil
}

// forwardServerRequest forwards an upstream request during a legacy call
// to a legacy client.
func (rc *reqCtx) forwardServerRequest(ctx context.Context, m *wire.Message) (json.RawMessage, *wire.Error) {
	switch m.Method {
	case "elicitation/create":
		if !rc.caps.Has("elicitation") || !rc.canAsk() {
			return json.RawMessage(`{"action":"decline"}`), nil
		}
	case "sampling/createMessage":
		if !rc.caps.Has("sampling") || !rc.canAsk() {
			return nil, wire.Errorf(wire.CodeMethodNotFound, "the client does not support sampling")
		}
	case "roots/list":
		if !rc.caps.Has("roots") || !rc.canAsk() {
			return nil, wire.Errorf(wire.CodeMethodNotFound, "the client does not support roots")
		}
	default:
		return nil, wire.Errorf(wire.CodeMethodNotFound, "method %q is not forwarded", m.Method)
	}
	return rc.ask(ctx, m.Method, m.Params)
}

// legacyClientModernUpstream turns the upstream's input_required rounds
// into elicitation requests to a legacy client.
func (rc *reqCtx) legacyClientModernUpstream(ctx context.Context, t *target, method string, params wire.Object, o *upstream.CallOptions) (json.RawMessage, *wire.Error) {
	for round := 0; ; round++ {
		if err := rc.e.requireServerAccess(ctx, rc.p, t.entry.server); err != nil {
			return nil, temporaryDenied(t.alias, err)
		}
		res, err := t.conn.client.Call(ctx, method, params.Raw(), o)
		if err != nil {
			return nil, upstreamErr(t.alias, err)
		}
		obj := wire.MustObject(res)
		if obj.String("resultType") != "input_required" {
			return rc.postProcess(ctx, t, method, res, o)
		}
		if round >= 10 {
			return nil, wire.Errorf(wire.CodeInternalError, "upstream kept asking for input")
		}
		responses, werr := rc.fulfill(ctx, obj.Obj("inputRequests"))
		if werr != nil {
			return nil, werr
		}
		params.Set("inputResponses", responses)
		if obj.Has("requestState") {
			params["requestState"] = obj["requestState"]
		} else {
			delete(params, "requestState")
		}
	}
}

// fulfill answers MRTR input requests for a legacy client: elicitation is
// asked of the client, or declined; nothing else crosses eras.
func (rc *reqCtx) fulfill(ctx context.Context, reqs wire.Object) (wire.Object, *wire.Error) {
	responses := wire.Object{}
	for _, key := range slices.Sorted(mapKeys(reqs)) {
		ir := wire.MustObject(reqs[key])
		switch ir.String("method") {
		case "elicitation/create":
			if rc.caps.Has("elicitation") && rc.canAsk() {
				r, werr := rc.ask(ctx, "elicitation/create", ir["params"])
				if werr == nil {
					responses[key] = r
					continue
				}
			}
			responses[key] = json.RawMessage(`{"action":"decline"}`)
		default:
			return nil, wire.Errorf(wire.CodeInternalError, "the upstream asked for %s, which Ilekun does not forward across protocol eras", ir.String("method"))
		}
	}
	return responses, nil
}

func mapKeys(o wire.Object) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range o {
			if !yield(k) {
				return
			}
		}
	}
}
