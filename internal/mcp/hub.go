package mcp

import (
	"encoding/json"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

type listKind int

const (
	kindTools listKind = iota
	kindPrompts
	kindResources
)

var allKinds = map[listKind]bool{kindTools: true, kindPrompts: true, kindResources: true}

var kindMethods = map[listKind]string{
	kindTools:     "notifications/tools/list_changed",
	kindPrompts:   "notifications/prompts/list_changed",
	kindResources: "notifications/resources/list_changed",
}

// hub tracks open client streams: legacy session GET streams and modern
// listen streams.
type hub struct {
	mu       sync.Mutex
	sessions map[string]*sessStream
	listens  map[*listenStream]bool
}

func newHub() *hub {
	return &hub{sessions: map[string]*sessStream{}, listens: map[*listenStream]bool{}}
}

// sessStream is a legacy session's GET stream.
type sessStream struct {
	sessionID string
	principal core.Principal
	tokenID   string
	caps      wire.Object
	w         *wire.SSEWriter
	done      chan struct{}
	once      sync.Once

	mu       sync.Mutex
	logLevel string
}

func (s *sessStream) end() { s.once.Do(func() { close(s.done) }) }

func (s *sessStream) send(m *wire.Message) {
	if err := s.w.Send(m.Encode()); err != nil {
		s.end()
	}
}

// listenStream is a modern subscriptions/listen stream.
type listenStream struct {
	principal core.Principal
	id        json.RawMessage
	kinds     map[listKind]bool
	uris      map[string]bool // exposed URIs
	tasks     map[string]bool // Ilekun task IDs
	w         *wire.SSEWriter
	done      chan struct{}
	graceful  chan struct{}
	once      sync.Once

	// mu guards w, started, pending and uris: upstream resource updates can
	// arrive from the moment a subscription is registered, before the stream
	// has its writer and has sent the acknowledgement that must come first.
	mu      sync.Mutex
	started bool
	pending [][]byte
}

// end closes the stream; graceful sends the completion response first.
func (l *listenStream) end(graceful bool) {
	l.once.Do(func() {
		if graceful {
			close(l.graceful)
		}
		close(l.done)
	})
}

func (l *listenStream) send(method string, params wire.Object) {
	meta := params.Obj("_meta")
	meta.Set(wire.MetaSubscriptionID, l.id)
	params.Set("_meta", meta)
	msg := wire.NewNotification(method, params.Raw()).Encode()
	l.mu.Lock()
	if !l.started {
		l.pending = append(l.pending, msg)
		l.mu.Unlock()
		return
	}
	err := l.w.Send(msg)
	l.mu.Unlock()
	if err != nil {
		l.end(false)
	}
}

// start gives the stream its writer, sends the acknowledgement, then any
// notifications that arrived while the subscriptions were being set up.
func (l *listenStream) start(w *wire.SSEWriter, ack wire.Object) {
	meta := ack.Obj("_meta")
	meta.Set(wire.MetaSubscriptionID, l.id)
	ack.Set("_meta", meta)
	l.mu.Lock()
	l.w = w
	err := w.Send(wire.NewNotification("notifications/subscriptions/acknowledged", ack.Raw()).Encode())
	for _, msg := range l.pending {
		if err == nil {
			err = w.Send(msg)
		}
	}
	l.pending = nil
	l.started = true
	l.mu.Unlock()
	if err != nil {
		l.end(false)
	}
}

// watchesURI reports whether the stream subscribed to an exposed URI.
func (l *listenStream) watchesURI(exposed string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.uris[exposed]
}

// addSession registers a session stream, replacing an older one.
func (h *hub) addSession(s *sessStream) {
	h.mu.Lock()
	old := h.sessions[s.sessionID]
	h.sessions[s.sessionID] = s
	h.mu.Unlock()
	if old != nil {
		old.end()
	}
}

func (h *hub) removeSession(s *sessStream) {
	h.mu.Lock()
	if h.sessions[s.sessionID] == s {
		delete(h.sessions, s.sessionID)
	}
	h.mu.Unlock()
}

func (h *hub) session(id string) *sessStream {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[id]
}

func (h *hub) endSession(id string) {
	h.mu.Lock()
	s := h.sessions[id]
	delete(h.sessions, id)
	h.mu.Unlock()
	if s != nil {
		s.end()
	}
}

func (h *hub) setLogLevel(sessionID, level string) {
	if s := h.session(sessionID); s != nil {
		s.mu.Lock()
		s.logLevel = level
		s.mu.Unlock()
	}
}

func (h *hub) addListen(l *listenStream) {
	h.mu.Lock()
	h.listens[l] = true
	h.mu.Unlock()
}

func (h *hub) removeListen(l *listenStream) {
	h.mu.Lock()
	delete(h.listens, l)
	h.mu.Unlock()
}

// principals returns every principal with an open stream, once per
// catalog key: a principal streaming on /mcp and on a profile's path is
// returned with each profile.
func (h *hub) principals() []core.Principal {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := map[string]core.Principal{}
	for _, s := range h.sessions {
		seen[s.principal.CatalogKey()] = s.principal
	}
	for l := range h.listens {
		seen[l.principal.CatalogKey()] = l.principal
	}
	out := make([]core.Principal, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	return out
}

// snapshot returns the streams of one catalog key: a principal's /mcp
// streams, or one profile's.
func (h *hub) snapshot(key string) ([]*sessStream, []*listenStream) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var ss []*sessStream
	var ls []*listenStream
	for _, s := range h.sessions {
		if s.principal.CatalogKey() == key {
			ss = append(ss, s)
		}
	}
	for l := range h.listens {
		if l.principal.CatalogKey() == key {
			ls = append(ls, l)
		}
	}
	return ss, ls
}

// listChangedAll sends list_changed for each kind to the streams of a
// catalog key that want it.
func (h *hub) listChangedAll(key string, kinds map[listKind]bool) {
	ss, ls := h.snapshot(key)
	for k := range kinds {
		method := kindMethods[k]
		for _, s := range ss {
			s.send(wire.NewNotification(method, nil))
		}
		for _, l := range ls {
			if l.kinds[k] {
				l.send(method, wire.Object{})
			}
		}
	}
}

// task delivers a rewritten notifications/tasks to the task owner's
// streams (by catalog key): listen streams that asked for the task, and
// legacy sessions that declared the Tasks extension.
func (h *hub) task(key, taskID string, params wire.Object) {
	ss, ls := h.snapshot(key)
	for _, l := range ls {
		if l.tasks[taskID] {
			l.send("notifications/tasks", params.Clone())
		}
	}
	for _, s := range ss {
		if s.caps.Obj("extensions").Has(wire.ExtTasks) {
			s.send(wire.NewNotification("notifications/tasks", params.Raw()))
		}
	}
}

// logMessage relays an unassociated upstream log message to the legacy
// sessions of a catalog key at or above their level.
func (h *hub) logMessage(key string, params wire.Object) {
	ss, _ := h.snapshot(key)
	level := params.String("level")
	for _, s := range ss {
		s.mu.Lock()
		min := s.logLevel
		s.mu.Unlock()
		if min == "" {
			min = "info"
		}
		if levelAtLeast(level, min) {
			s.send(wire.NewNotification("notifications/message", params.Raw()))
		}
	}
}

// endPrincipal ends the principal's streams (all, or those created with
// tokenID) and returns the affected session IDs. A principal ID ends its
// streams on every path; a profile's catalog key ends only the profile's.
func (h *hub) endPrincipal(principalID, tokenID string) []string {
	match := func(p core.Principal) bool { return p.ID == principalID || p.CatalogKey() == principalID }
	h.mu.Lock()
	var ss []*sessStream
	var ls []*listenStream
	for _, s := range h.sessions {
		if match(s.principal) && (tokenID == "" || s.tokenID == tokenID) {
			ss = append(ss, s)
			delete(h.sessions, s.sessionID)
		}
	}
	for l := range h.listens {
		if match(l.principal) && (tokenID == "" || l.principal.TokenID == tokenID) {
			ls = append(ls, l)
		}
	}
	h.mu.Unlock()
	ids := make([]string, 0, len(ss))
	for _, s := range ss {
		s.end()
		ids = append(ids, s.sessionID)
	}
	for _, l := range ls {
		l.end(true)
	}
	return ids
}

func (h *hub) endAll() {
	h.mu.Lock()
	var ss []*sessStream
	var ls []*listenStream
	for _, s := range h.sessions {
		ss = append(ss, s)
	}
	for l := range h.listens {
		ls = append(ls, l)
	}
	h.mu.Unlock()
	for _, s := range ss {
		s.end()
	}
	for _, l := range ls {
		l.end(true)
	}
}

var logLevels = map[string]int{
	"debug": 0, "info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5, "alert": 6, "emergency": 7,
}

func levelAtLeast(level, min string) bool {
	l, ok := logLevels[level]
	if !ok {
		return true
	}
	m, ok := logLevels[min]
	if !ok {
		return true
	}
	return l >= m
}
