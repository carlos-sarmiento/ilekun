// Package fixture is a hand-written MCP server used by Ilekun's protocol
// tests. It speaks either the legacy (initialize, sessions) or the modern
// (2026-07-28, stateless) era over Streamable HTTP or stdio, and implements
// the Tasks and Skills extensions, which the Go SDK lacks.
package fixture

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// LongToolName is a tool name of exactly 126 characters, so with any alias
// its exposed name passes the 128-character limit and is shortened.
const LongToolName = "a_very_long_tool_name_that_needs_shortening_by_the_gateway_because_it_runs_past_the_one_hundred_twenty_eight_character_limit_x"

// SkillMD is the exact content of skill://acme/hello/SKILL.md.
const SkillMD = "---\nname: hello\ndescription: Says hello\n---\n# Hello\nSee ref/GUIDE.md\n"

// GuideMD is the exact content of skill://acme/hello/ref/GUIDE.md.
const GuideMD = "guide\n"

// Options configures a Server.
type Options struct {
	// Era is "modern" or "legacy".
	Era string
	// Name is the serverInfo name.
	Name string
}

// RecordedRequest is one HTTP request the fixture received.
type RecordedRequest struct {
	HTTPMethod string
	// Method is the JSON-RPC method ("" for GET, DELETE and responses).
	Method    string
	McpMethod string
	McpName   string
	Header    http.Header
}

// Server is the fixture MCP server.
type Server struct {
	opts      Options
	stdioMode bool

	mu         sync.Mutex
	extraTools map[string]bool
	sinks      map[*sink]bool
	sessions   map[string]*session
	tasks      map[string]*task
	requests   []RecordedRequest
	asks       map[string]chan *wire.Message
	inflight   map[string]context.CancelFunc
	nextID     int
	cancelled  int
	toolCalls  map[string]int
	done       chan struct{}
	closeOnce  sync.Once

	// rawTools, added by AddRawTool, are served by tools/list verbatim after
	// the standard ones: tests use them for definitions that are not valid
	// MCP, which the gateway has to catch.
	rawTools []json.RawMessage
}

type session struct {
	id      string
	version string
	caps    wire.Object
	subs    map[string]bool
	level   string
}

// sink receives unassociated notifications: a legacy GET stream (or the
// legacy stdio peer), or a modern listen stream.
type sink struct {
	send   func(*wire.Message) error
	modern bool
	subID  json.RawMessage
	sess   *session // legacy
	tools  bool
	uris   map[string]bool
	taskID map[string]bool
	end    func()

	// A listen sink is registered before its acknowledgement is written;
	// notifications that race ahead of it are held until then.
	gate   sync.Mutex
	acked  bool
	queued []*wire.Message
}

// open writes the acknowledgement, then anything held back.
func (k *sink) open(ackMsg *wire.Message) {
	k.gate.Lock()
	defer k.gate.Unlock()
	_ = k.send(ackMsg)
	for _, m := range k.queued {
		_ = k.send(m)
	}
	k.queued = nil
	k.acked = true
}

type task struct {
	id        string
	status    string
	created   time.Time
	updated   time.Time
	result    json.RawMessage
	cancelled bool
}

// New returns a fixture server.
func New(opts Options) *Server {
	if opts.Era == "" {
		opts.Era = "modern"
	}
	if opts.Name == "" {
		opts.Name = "fixture-" + opts.Era
	}
	return &Server{
		opts:       opts,
		extraTools: map[string]bool{},
		sinks:      map[*sink]bool{},
		sessions:   map[string]*session{},
		tasks:      map[string]*task{},
		asks:       map[string]chan *wire.Message{},
		inflight:   map[string]context.CancelFunc{},
		toolCalls:  map[string]int{},
		done:       make(chan struct{}),
	}
}

// Close ends every open notification and listen stream, so an
// httptest.Server serving the fixture can shut down.
func (s *Server) Close() {
	s.closeOnce.Do(func() { close(s.done) })
}

func (s *Server) modern() bool { return s.opts.Era == "modern" }

// AddTool adds a tool (behaving like echo) and announces the change.
func (s *Server) AddTool(name string) {
	s.mu.Lock()
	s.extraTools[name] = true
	s.mu.Unlock()
	s.broadcastToolsChanged()
}

// RemoveTool removes a tool added with AddTool and announces the change.
func (s *Server) RemoveTool(name string) {
	s.mu.Lock()
	delete(s.extraTools, name)
	s.mu.Unlock()
	s.broadcastToolsChanged()
}

func (s *Server) broadcastToolsChanged() {
	for _, k := range s.sinkList() {
		if k.modern && !k.tools {
			continue
		}
		_ = k.notify(wire.NewNotification("notifications/tools/list_changed", nil))
	}
}

// UpdateResource sends notifications/resources/updated to its subscribers.
func (s *Server) UpdateResource(uri string) {
	p := wire.Object{}
	p.Set("uri", uri)
	for _, k := range s.sinkList() {
		s.mu.Lock()
		subscribed := k.uris[uri] || (k.sess != nil && k.sess.subs[uri])
		s.mu.Unlock()
		if subscribed {
			_ = k.notify(wire.NewNotification("notifications/resources/updated", p.Raw()))
		}
	}
}

// EndListens ends every modern listen stream gracefully.
func (s *Server) EndListens() {
	for _, k := range s.sinkList() {
		if k.modern && k.end != nil {
			k.end()
		}
	}
}

// Requests returns the HTTP requests received so far.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RecordedRequest(nil), s.requests...)
}

// ResetRequests forgets recorded requests.
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.requests = nil
	s.mu.Unlock()
}

// ListenCount is the number of open modern listen streams.
func (s *Server) ListenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k := range s.sinks {
		if k.modern {
			n++
		}
	}
	return n
}

// StreamCount is the number of open legacy notification streams.
func (s *Server) StreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k := range s.sinks {
		if !k.modern {
			n++
		}
	}
	return n
}

// Cancelled is the number of requests that ended through cancellation.
func (s *Server) Cancelled() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled
}

// ToolCalls returns how often a tool was called.
func (s *Server) ToolCalls(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.toolCalls[name]
}

// Subscribed reports whether any session or listen stream subscribes uri.
func (s *Server) Subscribed(uri string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.sinks {
		if k.uris[uri] {
			return true
		}
	}
	for _, sess := range s.sessions {
		if sess.subs[uri] {
			return true
		}
	}
	return false
}

func (s *Server) sinkList() []*sink {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*sink, 0, len(s.sinks))
	for k := range s.sinks {
		out = append(out, k)
	}
	return out
}

func (s *Server) addSink(k *sink) {
	s.mu.Lock()
	s.sinks[k] = true
	s.mu.Unlock()
}

func (s *Server) dropSink(k *sink) {
	s.mu.Lock()
	delete(s.sinks, k)
	s.mu.Unlock()
}

func (k *sink) notify(m *wire.Message) error {
	if k.modern {
		p := wire.MustObject(m.Params)
		meta := p.Obj("_meta")
		meta.Set(wire.MetaSubscriptionID, k.subID)
		p.Set("_meta", meta)
		m = wire.NewNotification(m.Method, p.Raw())
		k.gate.Lock()
		defer k.gate.Unlock()
		if !k.acked {
			k.queued = append(k.queued, m)
			return nil
		}
	}
	return k.send(m)
}

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) newAskID() json.RawMessage {
	s.mu.Lock()
	s.nextID++
	id := s.nextID
	s.mu.Unlock()
	return wire.StringID(fmt.Sprintf("fx-%d", id))
}

// env is what a request handler can do besides returning its result.
type env struct {
	caps   wire.Object // client capabilities in effect
	meta   wire.Object // request _meta
	sess   *session    // legacy
	notify func(*wire.Message)
	ask    func(ctx context.Context, method string, params json.RawMessage) (*wire.Message, error)
}

func (s *Server) capabilities() wire.Object {
	c := wire.Object{}
	c.Set("tools", map[string]any{"listChanged": true})
	c.Set("prompts", map[string]any{"listChanged": true})
	res := map[string]any{"listChanged": true}
	if !s.modern() {
		res["subscribe"] = true
	}
	c.Set("resources", res)
	c.Set("completions", map[string]any{})
	c.Set("logging", map[string]any{})
	c.Set("extensions", map[string]any{
		wire.ExtSkills: map[string]any{"directoryRead": true},
		wire.ExtTasks:  map[string]any{},
	})
	return c
}

func (s *Server) serverInfo() map[string]any {
	return map[string]any{"name": s.opts.Name, "version": "1.0.0"}
}

func ok(id json.RawMessage, v any) *wire.Message {
	switch x := v.(type) {
	case wire.Object:
		return wire.NewResult(id, x.Raw())
	case json.RawMessage:
		return wire.NewResult(id, x)
	}
	return wire.NewResult(id, wire.Marshal(v))
}

func fail(id json.RawMessage, code int, format string, args ...any) *wire.Message {
	return wire.NewError(id, wire.Errorf(code, format, args...))
}

// handle answers one request.
func (s *Server) handle(ctx context.Context, e *env, m *wire.Message) *wire.Message {
	resp := s.dispatch(ctx, e, m)
	if s.modern() && resp.Error == nil {
		res := wire.MustObject(resp.Result)
		if !res.Has("resultType") {
			res.Set("resultType", "complete")
		}
		meta := res.Obj("_meta")
		meta.Set(wire.MetaServerInfo, s.serverInfo())
		res.Set("_meta", meta)
		resp.Result = res.Raw()
	}
	return resp
}

func cacheable(o wire.Object) wire.Object {
	o.Set("ttlMs", 60000)
	o.Set("cacheScope", "public")
	return o
}

func (s *Server) dispatch(ctx context.Context, e *env, m *wire.Message) *wire.Message {
	p := wire.MustObject(m.Params)
	switch m.Method {
	case "server/discover":
		if !s.modern() {
			return fail(m.ID, wire.CodeMethodNotFound, "method not found")
		}
		r := wire.Object{}
		r.Set("supportedVersions", []string{wire.VersionModern})
		r.Set("capabilities", s.capabilities())
		r.Set("instructions", "fixture server")
		return ok(m.ID, cacheable(r))
	case "ping":
		return ok(m.ID, wire.Object{})
	case "logging/setLevel":
		if e.sess != nil {
			s.mu.Lock()
			e.sess.level = p.String("level")
			s.mu.Unlock()
		}
		return ok(m.ID, wire.Object{})
	case "tools/list":
		r := wire.Object{}
		r.Set("tools", s.toolList())
		return ok(m.ID, cacheable(r))
	case "tools/call":
		return s.callTool(ctx, e, m, p)
	case "prompts/list":
		r := wire.Object{}
		r.Set("prompts", []any{map[string]any{
			"name": "greet", "description": "Greets someone",
			"arguments": []any{map[string]any{"name": "name", "required": true}},
		}})
		return ok(m.ID, cacheable(r))
	case "prompts/get":
		if p.String("name") != "greet" {
			return fail(m.ID, wire.CodeInvalidParams, "unknown prompt %q", p.String("name"))
		}
		name := p.Obj("arguments").String("name")
		r := wire.Object{}
		r.Set("description", "A greeting")
		r.Set("messages", []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": "Hello " + name}}})
		return ok(m.ID, r)
	case "completion/complete":
		ref := p.Obj("ref")
		vals := []string{}
		if ref.String("type") == "ref/prompt" && ref.String("name") == "greet" && p.Obj("argument").String("name") == "name" {
			vals = []string{"alice", "bob"}
		}
		r := wire.Object{}
		r.Set("completion", map[string]any{"values": vals, "total": len(vals), "hasMore": false})
		return ok(m.ID, r)
	case "resources/list":
		r := wire.Object{}
		r.Set("resources", s.resourceList())
		return ok(m.ID, cacheable(r))
	case "resources/templates/list":
		r := wire.Object{}
		r.Set("resourceTemplates", []any{map[string]any{"uriTemplate": "fixture://items/{id}", "name": "item", "mimeType": "text/plain"}})
		return ok(m.ID, cacheable(r))
	case "resources/read":
		uri := p.String("uri")
		text, mime, found := readResource(uri)
		if !found {
			code := wire.CodeInvalidParams
			if !s.modern() {
				code = wire.CodeLegacyResourceNotFound
			}
			return fail(m.ID, code, "resource not found: %s", uri)
		}
		r := wire.Object{}
		r.Set("contents", []any{map[string]any{"uri": uri, "mimeType": mime, "text": text}})
		return ok(m.ID, cacheable(r))
	case "resources/subscribe", "resources/unsubscribe":
		if s.modern() {
			return fail(m.ID, wire.CodeMethodNotFound, "method not found")
		}
		if e.sess != nil {
			s.mu.Lock()
			if m.Method == "resources/subscribe" {
				e.sess.subs[p.String("uri")] = true
			} else {
				delete(e.sess.subs, p.String("uri"))
			}
			s.mu.Unlock()
		}
		return ok(m.ID, wire.Object{})
	case "skills/list":
		r := wire.Object{}
		r.Set("skills", []any{skillEntry()})
		return ok(m.ID, cacheable(r))
	case "skills/get":
		if p.String("uri") != "skill://acme/hello/SKILL.md" {
			return fail(m.ID, wire.CodeInvalidParams, "not a skill: %s", p.String("uri"))
		}
		r := wire.Object{}
		r.Set("skill", skillEntry())
		return ok(m.ID, cacheable(r))
	case "resources/directory/read":
		children, found := directory(p.String("uri"))
		if !found {
			return fail(m.ID, wire.CodeInvalidParams, "not a directory: %s", p.String("uri"))
		}
		r := wire.Object{}
		r.Set("resources", children)
		return ok(m.ID, cacheable(r))
	case "tasks/get", "tasks/update", "tasks/cancel":
		return s.taskMethod(m, p)
	}
	return fail(m.ID, wire.CodeMethodNotFound, "method not found: %s", m.Method)
}

func (s *Server) toolList() []any {
	obj := map[string]any{"type": "object"}
	tools := []any{
		map[string]any{"name": "echo", "description": "Echoes text", "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}}},
		map[string]any{"name": "readonly", "description": "Read-only", "inputSchema": obj,
			"annotations": map[string]any{"readOnlyHint": true}},
		map[string]any{"name": LongToolName, "description": "Long name", "inputSchema": obj},
		map[string]any{"name": "slow", "description": "Sleeps", "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{"ms": map[string]any{"type": "integer"}}}},
		map[string]any{"name": "log", "description": "Logs", "inputSchema": obj},
		map[string]any{"name": "link", "description": "Links resources", "inputSchema": obj},
		map[string]any{"name": "ask", "description": "Elicits a name", "inputSchema": obj},
		map[string]any{"name": "task", "description": "Runs as a task", "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{"ms": map[string]any{"type": "integer"}}}},
		map[string]any{"name": "crash", "description": "Exits the stdio server", "inputSchema": obj},
		map[string]any{"name": "addtool", "description": "Adds a tool", "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}}},
	}
	s.mu.Lock()
	var extra []string
	for n := range s.extraTools {
		extra = append(extra, n)
	}
	raw := slices.Clone(s.rawTools)
	s.mu.Unlock()
	sort.Strings(extra)
	for _, n := range extra {
		tools = append(tools, map[string]any{"name": n, "description": "Added tool", "inputSchema": obj})
	}
	for _, t := range raw {
		tools = append(tools, t)
	}
	return tools
}

// AddRawTool serves one further tool from tools/list, exactly as given, so a
// test can advertise a definition that is not valid MCP.
func (s *Server) AddRawTool(tool json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rawTools = append(s.rawTools, tool)
}

func textResult(text string, isError bool) wire.Object {
	r := wire.Object{}
	r.Set("content", []any{map[string]any{"type": "text", "text": text}})
	if isError {
		r.Set("isError", true)
	}
	return r
}

var levels = map[string]int{"debug": 0, "info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5, "alert": 6, "emergency": 7}

func (s *Server) callTool(ctx context.Context, e *env, m *wire.Message, p wire.Object) *wire.Message {
	name := p.String("name")
	args := p.Obj("arguments")
	s.mu.Lock()
	s.toolCalls[name]++
	extra := s.extraTools[name]
	s.mu.Unlock()
	if extra {
		return ok(m.ID, textResult(name+": "+args.String("text"), false))
	}
	switch name {
	case "echo":
		return ok(m.ID, textResult(args.String("text"), false))
	case "readonly":
		return ok(m.ID, textResult("ro", false))
	case LongToolName:
		return ok(m.ID, textResult("long", false))
	case "addtool":
		s.AddTool(args.String("name"))
		return ok(m.ID, textResult("added", false))
	case "slow":
		ms, _ := args.Int("ms")
		tok, hasTok := e.meta[wire.MetaProgressToken]
		steps := 4
		for i := 0; i < steps; i++ {
			if hasTok {
				np := wire.Object{}
				np.Set("progressToken", tok)
				np.Set("progress", i+1)
				np.Set("total", steps)
				e.notify(wire.NewNotification("notifications/progress", np.Raw()))
			}
			select {
			case <-ctx.Done():
				s.mu.Lock()
				s.cancelled++
				s.mu.Unlock()
				return fail(m.ID, wire.CodeInternalError, "cancelled")
			case <-time.After(time.Duration(ms) * time.Millisecond / time.Duration(steps)):
			}
		}
		return ok(m.ID, textResult("slept", false))
	case "log":
		min := -1
		if s.modern() {
			lv := e.meta.String(wire.MetaLogLevel)
			if lv != "" {
				min = levels[lv]
			} else {
				min = 100
			}
		} else if e.sess != nil {
			s.mu.Lock()
			if e.sess.level != "" {
				min = levels[e.sess.level]
			}
			s.mu.Unlock()
		}
		for _, lv := range []string{"debug", "info", "error"} {
			if levels[lv] < min {
				continue
			}
			np := wire.Object{}
			np.Set("level", lv)
			np.Set("logger", "fixture")
			np.Set("data", "log at "+lv)
			e.notify(wire.NewNotification("notifications/message", np.Raw()))
		}
		return ok(m.ID, textResult("logged", false))
	case "link":
		r := wire.Object{}
		r.Set("content", []any{
			map[string]any{"type": "resource_link", "uri": "fixture://docs/a", "name": "a"},
			map[string]any{"type": "resource", "resource": map[string]any{"uri": "fixture://docs/b", "mimeType": "text/plain", "text": "B"}},
		})
		return ok(m.ID, r)
	case "ask":
		return s.ask(ctx, e, m, p)
	case "task":
		return s.startTask(ctx, e, m, args)
	case "crash":
		if s.stdioMode {
			os.Exit(3)
		}
		return ok(m.ID, textResult("crash is only supported over stdio", true))
	}
	return fail(m.ID, wire.CodeInvalidParams, "unknown tool %q", name)
}

func elicitParams() map[string]any {
	return map[string]any{
		"mode":    "form",
		"message": "Who are you?",
		"requestedSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{"name": map[string]any{"type": "string"}},
			"required":   []string{"name"},
		},
	}
}

func answerFromElicit(res wire.Object) string {
	if res.String("action") != "accept" {
		return "declined"
	}
	return "hello " + res.Obj("content").String("name")
}

func (s *Server) ask(ctx context.Context, e *env, m *wire.Message, p wire.Object) *wire.Message {
	if !s.modern() {
		if e.ask == nil {
			return ok(m.ID, textResult("no way to ask", true))
		}
		resp, err := e.ask(ctx, "elicitation/create", wire.Marshal(elicitParams()))
		if err != nil {
			return ok(m.ID, textResult("elicitation failed: "+err.Error(), true))
		}
		if resp.Error != nil {
			return ok(m.ID, textResult("elicitation error: "+resp.Error.Message, true))
		}
		return ok(m.ID, textResult(answerFromElicit(wire.MustObject(resp.Result)), false))
	}
	if !e.caps.Has("elicitation") {
		return wire.NewError(m.ID, wire.Errorf(wire.CodeMissingCapability, "missing required client capability").
			WithData(map[string]any{"requiredCapabilities": map[string]any{"elicitation": map[string]any{}}}))
	}
	if resps := p.Obj("inputResponses"); resps.Has("who") && p.String("requestState") == "fixture-state" {
		return ok(m.ID, textResult(answerFromElicit(resps.Obj("who")), false))
	}
	r := wire.Object{}
	r.Set("resultType", "input_required")
	r.Set("inputRequests", map[string]any{"who": map[string]any{"method": "elicitation/create", "params": elicitParams()}})
	r.Set("requestState", "fixture-state")
	return ok(m.ID, r)
}

func (s *Server) startTask(ctx context.Context, e *env, m *wire.Message, args wire.Object) *wire.Message {
	ms, _ := args.Int("ms")
	if !e.caps.Obj("extensions").Has(wire.ExtTasks) {
		select {
		case <-ctx.Done():
			return fail(m.ID, wire.CodeInternalError, "cancelled")
		case <-time.After(time.Duration(ms) * time.Millisecond):
		}
		return ok(m.ID, textResult("task done", false))
	}
	now := time.Now().UTC()
	t := &task{id: randomID(), status: "working", created: now, updated: now}
	s.mu.Lock()
	s.tasks[t.id] = t
	s.mu.Unlock()
	go func() {
		time.Sleep(time.Duration(ms) * time.Millisecond)
		s.mu.Lock()
		if t.status != "working" {
			s.mu.Unlock()
			return
		}
		t.status = "completed"
		t.updated = time.Now().UTC()
		t.result = textResult("task done", false).Raw()
		detail := s.taskObject(t)
		s.mu.Unlock()
		s.broadcastTask(t.id, detail)
	}()
	s.mu.Lock()
	r := s.taskObject(t)
	s.mu.Unlock()
	r.Set("resultType", "task")
	return ok(m.ID, r)
}

// taskObject renders a DetailedTask. Callers hold s.mu.
func (s *Server) taskObject(t *task) wire.Object {
	r := wire.Object{}
	r.Set("taskId", t.id)
	r.Set("status", t.status)
	r.Set("createdAt", t.created.Format(time.RFC3339))
	r.Set("lastUpdatedAt", t.updated.Format(time.RFC3339))
	r.Set("ttlMs", 60000)
	r.Set("pollIntervalMs", 100)
	if t.status == "completed" {
		r.Set("result", t.result)
	}
	return r
}

func (s *Server) broadcastTask(id string, detail wire.Object) {
	for _, k := range s.sinkList() {
		if k.modern && !k.taskID[id] {
			continue
		}
		_ = k.notify(wire.NewNotification("notifications/tasks", detail.Raw()))
	}
}

func (s *Server) taskMethod(m *wire.Message, p wire.Object) *wire.Message {
	id := p.String("taskId")
	s.mu.Lock()
	t := s.tasks[id]
	if t == nil {
		s.mu.Unlock()
		return fail(m.ID, wire.CodeInvalidParams, "Failed to retrieve task: Task not found")
	}
	var r wire.Object
	var detail wire.Object
	switch m.Method {
	case "tasks/get":
		r = s.taskObject(t)
	case "tasks/update":
		r = wire.Object{}
	case "tasks/cancel":
		if t.status == "working" || t.status == "input_required" {
			t.status = "cancelled"
			t.updated = time.Now().UTC()
			detail = s.taskObject(t)
		}
		r = wire.Object{}
	}
	s.mu.Unlock()
	if detail != nil {
		s.broadcastTask(id, detail)
	}
	r.Set("resultType", "complete")
	return ok(m.ID, r)
}

var files = map[string]string{
	"skill://acme/hello/SKILL.md":     SkillMD,
	"skill://acme/hello/ref/GUIDE.md": GuideMD,
}

func readResource(uri string) (text, mime string, found bool) {
	switch uri {
	case "fixture://docs/a":
		return "A", "text/plain", true
	case "fixture://docs/b":
		return "B", "text/plain", true
	}
	if id, ok := strings.CutPrefix(uri, "fixture://items/"); ok && id != "" {
		return "item " + id, "text/plain", true
	}
	if f, ok := files[uri]; ok {
		return f, "text/markdown", true
	}
	return "", "", false
}

func (s *Server) resourceList() []any {
	out := []any{
		map[string]any{"uri": "fixture://docs/a", "name": "a", "mimeType": "text/plain"},
		map[string]any{"uri": "fixture://docs/b", "name": "b", "mimeType": "text/plain"},
	}
	for _, uri := range sortedFiles() {
		out = append(out, map[string]any{"uri": uri, "name": uri[strings.LastIndex(uri, "/")+1:], "mimeType": "text/markdown"})
	}
	return out
}

func sortedFiles() []string {
	var out []string
	for k := range files {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Digest returns the skills-extension digest of s.
func Digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

func skillEntry() map[string]any {
	var res []any
	for _, uri := range sortedFiles() {
		res = append(res, map[string]any{"uri": uri, "digest": Digest(files[uri]), "size": len(files[uri])})
	}
	return map[string]any{
		"uri":         "skill://acme/hello/SKILL.md",
		"frontmatter": map[string]any{"name": "hello", "description": "Says hello"},
		"resources":   res,
	}
}

func directory(uri string) ([]any, bool) {
	if _, isFile := files[uri]; isFile {
		return nil, false
	}
	prefix := uri + "/"
	seen := map[string]bool{}
	var out []any
	for _, f := range sortedFiles() {
		rest, ok := strings.CutPrefix(f, prefix)
		if !ok {
			continue
		}
		seg, _, nested := strings.Cut(rest, "/")
		child := prefix + seg
		if seen[child] {
			continue
		}
		seen[child] = true
		if nested {
			out = append(out, map[string]any{"uri": child, "name": seg, "mimeType": "inode/directory"})
		} else {
			out = append(out, map[string]any{"uri": child, "name": seg, "mimeType": "text/markdown"})
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
