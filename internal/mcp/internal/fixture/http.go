package fixture

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Handler serves Streamable HTTP for the fixture's era.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) record(r *http.Request, method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, _ := wire.DecodeHeaderValue(r.Header.Get("Mcp-Name"))
	s.requests = append(s.requests, RecordedRequest{
		HTTPMethod: r.Method,
		Method:     method,
		McpMethod:  r.Header.Get("Mcp-Method"),
		McpName:    name,
		Header:     r.Header.Clone(),
	})
}

// lazyResp answers with JSON unless something must be sent before the
// result, in which case it switches to SSE.
type lazyResp struct {
	mu   sync.Mutex
	w    http.ResponseWriter
	sse  *wire.SSEWriter
	done bool
}

func (l *lazyResp) send(m *wire.Message) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return errors.New("response finished")
	}
	if l.sse == nil {
		l.sse = wire.NewSSEWriter(l.w, http.StatusOK)
	}
	return l.sse.Send(m.Encode())
}

func (l *lazyResp) finish(m *wire.Message, status int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done = true
	if l.sse != nil {
		_ = l.sse.Send(m.Encode())
		l.sse.Close()
		return
	}
	writeJSON(l.w, status, m)
}

func writeJSON(w http.ResponseWriter, status int, m *wire.Message) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(m.Encode())
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.servePOST(w, r)
	case http.MethodGet:
		s.record(r, "")
		if s.modern() {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serveGET(w, r)
	case http.MethodDelete:
		s.record(r, "")
		if s.modern() {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.mu.Lock()
		delete(s.sessions, r.Header.Get("Mcp-Session-Id"))
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) servePOST(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	m, err := wire.Decode(body)
	if err != nil {
		s.record(r, "")
		writeJSON(w, http.StatusBadRequest, fail(nil, wire.CodeParseError, "parse error"))
		return
	}
	s.record(r, m.Method)
	if s.modern() {
		s.serveModern(w, r, m)
	} else {
		s.serveLegacy(w, r, m)
	}
}

func (s *Server) newSession(caps wire.Object, version string) *session {
	sess := &session{id: randomID(), version: version, caps: caps, subs: map[string]bool{}}
	s.mu.Lock()
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	return sess
}

var legacyVersions = map[string]bool{wire.Version20251125: true, wire.Version20250618: true, wire.Version20250326: true, "2024-11-05": true}

func (s *Server) initializeResult(p wire.Object) (wire.Object, string) {
	version := p.String("protocolVersion")
	if !legacyVersions[version] {
		version = wire.Version20251125
	}
	r := wire.Object{}
	r.Set("protocolVersion", version)
	r.Set("capabilities", s.capabilities())
	r.Set("serverInfo", s.serverInfo())
	r.Set("instructions", "fixture server")
	return r, version
}

func (s *Server) serveLegacy(w http.ResponseWriter, r *http.Request, m *wire.Message) {
	if m.Method == "initialize" {
		p := wire.MustObject(m.Params)
		res, version := s.initializeResult(p)
		sess := s.newSession(p.Obj("capabilities"), version)
		w.Header().Set("Mcp-Session-Id", sess.id)
		writeJSON(w, http.StatusOK, ok(m.ID, res))
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	if sid == "" {
		// A modern server/discover probe lands here: no recognizable
		// modern error, so the caller falls back to initialize.
		http.Error(w, "Bad Request: missing session ID", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	sess := s.sessions[sid]
	s.mu.Unlock()
	if sess == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	switch {
	case m.IsResponse():
		s.deliverAnswer(sid, m)
		w.WriteHeader(http.StatusAccepted)
		return
	case m.IsNotification():
		if m.Method == "notifications/cancelled" {
			s.cancelInflight(sid, wire.MustObject(m.Params)["requestId"])
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	key := sid + "|" + wire.IDKey(m.ID)
	s.mu.Lock()
	s.inflight[key] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.inflight, key)
		s.mu.Unlock()
	}()
	lr := &lazyResp{w: w}
	e := &env{
		caps:   sess.caps,
		meta:   wire.MustObject(m.Params).Obj("_meta"),
		sess:   sess,
		notify: func(n *wire.Message) { _ = lr.send(n) },
		ask: func(ctx context.Context, method string, params json.RawMessage) (*wire.Message, error) {
			return s.askOver(ctx, sid, lr.send, method, params)
		},
	}
	resp := s.handle(ctx, e, m)
	lr.finish(resp, http.StatusOK)
}

func (s *Server) cancelInflight(scope string, reqID json.RawMessage) {
	if reqID == nil {
		return
	}
	s.mu.Lock()
	cancel := s.inflight[scope+"|"+wire.IDKey(reqID)]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// askOver sends a server-to-client request with send and waits for the
// answer, which arrives through deliverAnswer.
func (s *Server) askOver(ctx context.Context, scope string, send func(*wire.Message) error, method string, params json.RawMessage) (*wire.Message, error) {
	id := s.newAskID()
	ch := make(chan *wire.Message, 1)
	key := scope + "|" + wire.IDKey(id)
	s.mu.Lock()
	s.asks[key] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.asks, key)
		s.mu.Unlock()
	}()
	if err := send(wire.NewRequest(id, method, params)); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case resp := <-ch:
		return resp, nil
	}
}

func (s *Server) deliverAnswer(scope string, m *wire.Message) {
	s.mu.Lock()
	ch := s.asks[scope+"|"+wire.IDKey(m.ID)]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

func (s *Server) serveGET(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sess := s.sessions[r.Header.Get("Mcp-Session-Id")]
	s.mu.Unlock()
	if sess == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	sw := wire.NewSSEWriter(w, http.StatusOK)
	defer sw.Close()
	k := &sink{send: func(m *wire.Message) error { return sw.Send(m.Encode()) }, sess: sess}
	s.addSink(k)
	defer s.dropSink(k)
	select {
	case <-r.Context().Done():
	case <-s.done:
	}
}

func modernError(w http.ResponseWriter, status int, id json.RawMessage, e *wire.Error) {
	writeJSON(w, status, wire.NewError(id, e))
}

// validateModern checks the per-request metadata and headers (2026-07-28).
// It returns a non-nil status and error when the request must be rejected.
func validateModern(r *http.Request, m *wire.Message) (int, *wire.Error) {
	hv := r.Header.Get("MCP-Protocol-Version")
	if hv != wire.VersionModern {
		return http.StatusBadRequest, wire.Errorf(wire.CodeUnsupportedVersion, "Unsupported protocol version").
			WithData(map[string]any{"supported": []string{wire.VersionModern}, "requested": hv})
	}
	if m.Method == "initialize" {
		return http.StatusBadRequest, wire.Errorf(wire.CodeMethodNotFound, "initialize is not supported; this server speaks %s", wire.VersionModern)
	}
	meta := wire.MustObject(m.Params).Obj("_meta")
	if !meta.Has(wire.MetaProtocolVersion) || !meta.Has(wire.MetaClientCapabilities) {
		return http.StatusBadRequest, wire.Errorf(wire.CodeInvalidParams, "missing required _meta fields")
	}
	if meta.String(wire.MetaProtocolVersion) != hv {
		return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "Header mismatch: MCP-Protocol-Version")
	}
	if r.Header.Get("Mcp-Method") != m.Method {
		return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "Header mismatch: Mcp-Method")
	}
	p := wire.MustObject(m.Params)
	var want string
	need := true
	switch m.Method {
	case "tools/call", "prompts/get":
		want = p.String("name")
	case "resources/read":
		want = p.String("uri")
	case "tasks/get", "tasks/update", "tasks/cancel":
		want = p.String("taskId")
	default:
		need = false
	}
	if need {
		raw := r.Header.Get("Mcp-Name")
		got, okv := wire.DecodeHeaderValue(raw)
		if raw == "" || !okv || got != want {
			return http.StatusBadRequest, wire.Errorf(wire.CodeHeaderMismatch, "Header mismatch: Mcp-Name %q does not match %q", got, want)
		}
	}
	return 0, nil
}

func (s *Server) serveModern(w http.ResponseWriter, r *http.Request, m *wire.Message) {
	if m.IsNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if !m.IsRequest() {
		http.Error(w, "unexpected message", http.StatusBadRequest)
		return
	}
	if status, e := validateModern(r, m); e != nil {
		modernError(w, status, m.ID, e)
		return
	}
	meta := wire.MustObject(m.Params).Obj("_meta")
	caps := meta.Obj(wire.MetaClientCapabilities)
	if m.Method == "subscriptions/listen" {
		s.serveListenHTTP(w, r, m, caps)
		return
	}
	lr := &lazyResp{w: w}
	e := &env{caps: caps, meta: meta, notify: func(n *wire.Message) { _ = lr.send(n) }}
	resp := s.handle(r.Context(), e, m)
	status := http.StatusOK
	if resp.Error != nil {
		switch resp.Error.Code {
		case wire.CodeMethodNotFound:
			status = http.StatusNotFound
		case wire.CodeMissingCapability:
			status = http.StatusBadRequest
		}
	}
	lr.finish(resp, status)
}

// listenSink builds a modern listen sink from the request filter. It
// returns the honored filter, or an error for a taskIds request from a
// client without the Tasks extension.
func (s *Server) listenSink(m *wire.Message, caps wire.Object, send func(*wire.Message) error) (*sink, wire.Object, *wire.Error) {
	f := wire.MustObject(m.Params).Obj("notifications")
	k := &sink{send: send, modern: true, subID: m.ID, uris: map[string]bool{}, taskID: map[string]bool{}}
	honored := wire.Object{}
	if f.Bool("toolsListChanged") {
		k.tools = true
		honored.Set("toolsListChanged", true)
	}
	for _, key := range []string{"promptsListChanged", "resourcesListChanged"} {
		if f.Bool(key) {
			honored.Set(key, true)
		}
	}
	var uris []string
	_ = json.Unmarshal(f["resourceSubscriptions"], &uris)
	for _, u := range uris {
		k.uris[u] = true
	}
	if len(uris) > 0 {
		honored.Set("resourceSubscriptions", uris)
	}
	var ids []string
	_ = json.Unmarshal(f["taskIds"], &ids)
	if len(ids) > 0 {
		if !caps.Obj("extensions").Has(wire.ExtTasks) {
			return nil, nil, wire.Errorf(wire.CodeMissingCapability, "Missing required client capability").
				WithData(map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{wire.ExtTasks: map[string]any{}}}})
		}
		for _, id := range ids {
			k.taskID[id] = true
		}
		honored.Set("taskIds", ids)
	}
	return k, honored, nil
}

func ack(id json.RawMessage, honored wire.Object) *wire.Message {
	p := wire.Object{}
	p.Set("_meta", map[string]any{wire.MetaSubscriptionID: id})
	p.Set("notifications", honored)
	return wire.NewNotification("notifications/subscriptions/acknowledged", p.Raw())
}

func listenDone(id json.RawMessage) *wire.Message {
	r := wire.Object{}
	r.Set("resultType", "complete")
	r.Set("_meta", map[string]any{wire.MetaSubscriptionID: id})
	return wire.NewResult(id, r.Raw())
}

func (s *Server) serveListenHTTP(w http.ResponseWriter, r *http.Request, m *wire.Message, caps wire.Object) {
	var sw *wire.SSEWriter
	k, honored, e := s.listenSink(m, caps, func(n *wire.Message) error {
		if sw == nil {
			return errors.New("stream not open")
		}
		return sw.Send(n.Encode())
	})
	if e != nil {
		modernError(w, http.StatusBadRequest, m.ID, e)
		return
	}
	sw = wire.NewSSEWriter(w, http.StatusOK)
	defer sw.Close()
	ended := make(chan struct{})
	var once sync.Once
	k.end = func() {
		once.Do(func() {
			_ = sw.Send(listenDone(m.ID).Encode())
			close(ended)
		})
	}
	s.addSink(k)
	defer s.dropSink(k)
	k.open(ack(m.ID, honored))
	select {
	case <-r.Context().Done():
	case <-ended:
	case <-s.done:
	}
}
