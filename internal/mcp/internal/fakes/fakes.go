// Package fakes holds in-memory implementations of Ilekun's core interfaces
// for the MCP engine's tests.
package fakes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// Catalog is an in-memory core.Catalog.
type Catalog struct {
	mu       sync.Mutex
	servers  map[string]core.Server
	assign   map[string]map[string]bool
	profiles map[string]bool // catalog keys of defined profiles
	creds    map[string]map[string]string
	subs     map[int]func(core.Change)
	nextSub  int
}

// NewCatalog returns an empty catalog.
func NewCatalog() *Catalog {
	return &Catalog{
		servers:  map[string]core.Server{},
		assign:   map[string]map[string]bool{},
		profiles: map[string]bool{},
		creds:    map[string]map[string]string{},
		subs:     map[int]func(core.Change){},
	}
}

func (c *Catalog) emit(ch core.Change) {
	c.mu.Lock()
	fns := make([]func(core.Change), 0, len(c.subs))
	for _, fn := range c.subs {
		fns = append(fns, fn)
	}
	c.mu.Unlock()
	for _, fn := range fns {
		fn(ch)
	}
}

// SetServer adds or replaces a server. A zero Revision is set to the
// previous revision plus one. It emits ChangeServer.
func (c *Catalog) SetServer(s core.Server) {
	c.mu.Lock()
	if s.Revision == 0 {
		s.Revision = c.servers[s.Alias].Revision + 1
	}
	c.servers[s.Alias] = s
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeServer, Alias: s.Alias})
}

// RemoveServer removes a server and emits ChangeServer.
func (c *Catalog) RemoveServer(alias string) {
	c.mu.Lock()
	delete(c.servers, alias)
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeServer, Alias: alias})
}

// SetCredential sets a credential, bumps the server's revision and emits
// ChangeServer.
func (c *Catalog) SetCredential(alias, name, value string) {
	c.mu.Lock()
	if c.creds[alias] == nil {
		c.creds[alias] = map[string]string{}
	}
	c.creds[alias][name] = value
	if s, ok := c.servers[alias]; ok {
		s.Revision++
		c.servers[alias] = s
	}
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeServer, Alias: alias})
}

// Assign assigns a server to a principal and emits ChangeAssignment.
func (c *Catalog) Assign(principalID, alias string) {
	c.mu.Lock()
	if c.assign[principalID] == nil {
		c.assign[principalID] = map[string]bool{}
	}
	c.assign[principalID][alias] = true
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: principalID, Alias: alias})
}

// Unassign removes an assignment and emits ChangeAssignment.
func (c *Catalog) Unassign(principalID, alias string) {
	c.mu.Lock()
	delete(c.assign[principalID], alias)
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: principalID, Alias: alias})
}

// AddProfile defines a profile of a principal.
func (c *Catalog) AddProfile(principalID, profile string) {
	c.mu.Lock()
	c.profiles[core.CatalogKey(principalID, profile)] = true
	c.mu.Unlock()
}

// RemoveProfile deletes a profile and its assignments, and emits
// ChangeAssignment and ChangePrincipal for its catalog key, as the store
// does.
func (c *Catalog) RemoveProfile(principalID, profile string) {
	key := core.CatalogKey(principalID, profile)
	c.mu.Lock()
	delete(c.profiles, key)
	delete(c.assign, key)
	c.mu.Unlock()
	c.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: key})
	c.emit(core.Change{Kind: core.ChangePrincipal, PrincipalID: key})
}

// HasProfile implements core.Catalog.
func (c *Catalog) HasProfile(ctx context.Context, principalID, profile string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profiles[core.CatalogKey(principalID, profile)], nil
}

// DisablePrincipal emits ChangePrincipal (tokenID set for one revoked
// token). Pair it with Auth.Revoke or Auth.DisableAgent.
func (c *Catalog) DisablePrincipal(principalID, tokenID string) {
	c.emit(core.Change{Kind: core.ChangePrincipal, PrincipalID: principalID, TokenID: tokenID})
}

// ServersFor implements core.Catalog.
func (c *Catalog) ServersFor(ctx context.Context, p core.Principal) ([]core.Server, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []core.Server
	for alias := range c.assign[p.CatalogKey()] {
		if s, ok := c.servers[alias]; ok && s.Enabled {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out, nil
}

// Server implements core.Catalog.
func (c *Catalog) Server(ctx context.Context, alias string) (core.Server, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.servers[alias]
	return s, ok, nil
}

// ListServers implements core.Catalog.
func (c *Catalog) ListServers(ctx context.Context) ([]core.Server, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]core.Server, 0, len(c.servers))
	for _, s := range c.servers {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out, nil
}

// Credentials implements core.Catalog.
func (c *Catalog) Credentials(ctx context.Context, alias string) (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, v := range c.creds[alias] {
		out[k] = v
	}
	return out, nil
}

// Subscribe implements core.Catalog.
func (c *Catalog) Subscribe(fn func(core.Change)) func() {
	c.mu.Lock()
	id := c.nextSub
	c.nextSub++
	c.subs[id] = fn
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.subs, id)
		c.mu.Unlock()
	}
}

// AuthCall is one recorded Authenticate call.
type AuthCall struct {
	PrincipalID string
	HTTPMethod  string
	Capability  *core.Capability
	Allowed     bool
	Err         error
}

// Auth is an in-memory core.Authenticator. Bearer tokens map to token
// principals; a "Nebartva-Request: agent:<id>" header authenticates agent
// <id>.
type Auth struct {
	mu          sync.Mutex
	tokens      map[string]core.Principal
	disabled    map[string]bool
	grants      map[string]map[string]bool
	calls       []AuthCall
	Unavailable bool
	decisions   map[string]core.Decision
}

// NewAuth returns an authenticator with no tokens.
func NewAuth() *Auth {
	return &Auth{tokens: map[string]core.Principal{}, disabled: map[string]bool{}, grants: map[string]map[string]bool{}}
}

// AddToken registers a bearer token for p. Kind defaults to token and
// RuntimeID to "ilekun".
func (a *Auth) AddToken(token string, p core.Principal) {
	if p.Kind == "" {
		p.Kind = core.PrincipalToken
	}
	if p.RuntimeID == "" {
		p.RuntimeID = "ilekun"
	}
	a.mu.Lock()
	a.tokens[token] = p
	a.mu.Unlock()
}

// Revoke forgets a bearer token.
func (a *Auth) Revoke(token string) {
	a.mu.Lock()
	delete(a.tokens, token)
	a.mu.Unlock()
}

// DisableAgent makes requests from agent id fail authentication.
func (a *Auth) DisableAgent(id string) {
	a.mu.Lock()
	a.disabled[id] = true
	a.mu.Unlock()
}

// Grant allows principalID access ("read", "write" or a named grant) on alias for
// ilekun.server, or, with alias "*" and access "type:<capability type>",
// every capability of that type.
func (a *Auth) Grant(principalID, alias, access string) {
	a.mu.Lock()
	if a.grants[principalID] == nil {
		a.grants[principalID] = map[string]bool{}
	}
	a.grants[principalID][alias+":"+access] = true
	a.mu.Unlock()
}

// RevokeGrant removes a grant.
func (a *Auth) RevokeGrant(principalID, alias, access string) {
	a.mu.Lock()
	delete(a.grants[principalID], alias+":"+access)
	a.mu.Unlock()
}

// Calls returns the recorded Authenticate calls.
func (a *Auth) Calls() []AuthCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuthCall(nil), a.calls...)
}

// ResetCalls forgets recorded calls.
func (a *Auth) ResetCalls() {
	a.mu.Lock()
	a.calls = nil
	a.mu.Unlock()
}

// Authenticate implements core.Authenticator.
func (a *Auth) Authenticate(ctx context.Context, r *http.Request, body []byte, capability *core.Capability) (core.Inbound, core.Decision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var p core.Principal
	var attestation string
	found := false
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		p, found = a.tokens[tok]
	} else if v := r.Header.Get("Nebartva-Request"); v != "" {
		if id, ok := strings.CutPrefix(v, "agent:"); ok && id != "" && !a.disabled[id] {
			p = core.Principal{Kind: core.PrincipalAgent, ID: id, RuntimeID: "agent-runtime"}
			attestation = v
			found = true
		}
	}
	call := AuthCall{PrincipalID: p.ID, HTTPMethod: r.Method, Capability: capability}
	if !found {
		call.Err = core.ErrUnauthenticated
		a.calls = append(a.calls, call)
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	in := core.Inbound{
		Principal:   p,
		Attestation: attestation,
		Method:      r.Method,
		PathQuery:   r.URL.RequestURI(),
		Header:      r.Header.Clone(),
		Body:        append([]byte(nil), body...),
	}
	var dec core.Decision
	if capability != nil {
		if a.Unavailable {
			call.Err = core.ErrNebartvaUnavailable
			a.calls = append(a.calls, call)
			return in, core.Decision{}, core.ErrNebartvaUnavailable
		}
		dec = a.decide(p.ID, capability)
		call.Allowed = dec.Allowed
	}
	a.calls = append(a.calls, call)
	return in, dec, nil
}

func (a *Auth) decide(principalID string, c *core.Capability) core.Decision {
	if dec, ok := a.decisions[principalID+":"+c.Type]; ok {
		return dec
	}
	g := a.grants[principalID]
	switch c.Type {
	case "ilekun.server":
		var p struct {
			Server string `json:"server"`
			Access string `json:"access"`
		}
		_ = json.Unmarshal(c.Payload, &p)
		// Grants don't overlap, as in Ilekun's authenticator: each covers
		// only itself.
		if g[p.Server+":"+p.Access] {
			return core.Decision{Allowed: true}
		}
	default:
		if g["*:type:"+c.Type] {
			return core.Decision{Allowed: true}
		}
	}
	return core.Decision{Allowed: false, Reason: "no matching grant"}
}

// AttestCall is one recorded AttestUpstream call.
type AttestCall struct {
	PrincipalID string
	ServiceID   string
	HTTPMethod  string
	URL         string
	Value       string
}

// Attester is an in-memory core.Attester.
type Attester struct {
	mu    sync.Mutex
	calls []AttestCall
	Fail  bool
	// Unavailable makes every attestation fail with
	// core.ErrNebartvaUnavailable, as when Nebartva isn't configured.
	Unavailable bool
}

// NewAttester returns an attester.
func NewAttester() *Attester { return &Attester{} }

// Value is the attestation the fake produces for a request body.
func Value(principalID, serviceID string, body []byte) string {
	h := sha256.Sum256(body)
	return "attested:" + principalID + ":" + serviceID + ":" + hex.EncodeToString(h[:])[:16]
}

// AttestUpstream implements core.Attester.
func (a *Attester) AttestUpstream(ctx context.Context, in core.Inbound, serviceID string, req *http.Request, body []byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Fail {
		return "", errors.New("attestation failed")
	}
	if a.Unavailable {
		return "", core.ErrNebartvaUnavailable
	}
	v := Value(in.Principal.ID, serviceID, body)
	a.calls = append(a.calls, AttestCall{PrincipalID: in.Principal.ID, ServiceID: serviceID, HTTPMethod: req.Method, URL: req.URL.String(), Value: v})
	return v, nil
}

// Calls returns the recorded calls.
func (a *Attester) Calls() []AttestCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AttestCall(nil), a.calls...)
}

// Sessions is an in-memory core.SessionStore.
type Sessions struct {
	mu sync.Mutex
	m  map[string]core.Session
}

// NewSessions returns an empty store.
func NewSessions() *Sessions { return &Sessions{m: map[string]core.Session{}} }

// CreateSession implements core.SessionStore.
func (s *Sessions) CreateSession(ctx context.Context, sess core.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[sess.ID]; ok {
		return errors.New("session exists")
	}
	s.m[sess.ID] = sess
	return nil
}

// GetSession implements core.SessionStore.
func (s *Sessions) GetSession(ctx context.Context, id string) (core.Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[id]
	return sess, ok, nil
}

// TouchSession implements core.SessionStore.
func (s *Sessions) TouchSession(ctx context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.m[id]; ok {
		sess.LastUsedAt = at
		s.m[id] = sess
	}
	return nil
}

// SetSessionLogLevel implements core.SessionStore.
func (s *Sessions) SetSessionLogLevel(ctx context.Context, id, level string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.m[id]; ok {
		sess.LogLevel = level
		s.m[id] = sess
	}
	return nil
}

// DeleteSession implements core.SessionStore.
func (s *Sessions) DeleteSession(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

// All returns every stored session.
func (s *Sessions) All() []core.Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.Session, 0, len(s.m))
	for _, v := range s.m {
		out = append(out, v)
	}
	return out
}

// Tasks is an in-memory core.TaskStore.
type Tasks struct {
	mu sync.Mutex
	m  map[string]core.Task
}

// NewTasks returns an empty store.
func NewTasks() *Tasks { return &Tasks{m: map[string]core.Task{}} }

// PutTask implements core.TaskStore.
func (t *Tasks) PutTask(ctx context.Context, task core.Task) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m[task.ID] = task
	return nil
}

// GetTask implements core.TaskStore.
func (t *Tasks) GetTask(ctx context.Context, id string) (core.Task, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	task, ok := t.m[id]
	return task, ok, nil
}

// TaskByUpstream implements core.TaskStore.
func (t *Tasks) TaskByUpstream(ctx context.Context, alias, upstreamTaskID string) (core.Task, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, task := range t.m {
		if task.Alias == alias && task.UpstreamTaskID == upstreamTaskID {
			return task, true, nil
		}
	}
	return core.Task{}, false, nil
}

// All returns every stored task.
func (t *Tasks) All() []core.Task {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]core.Task, 0, len(t.m))
	for _, v := range t.m {
		out = append(out, v)
	}
	return out
}

// Activity is an in-memory core.ActivityLog.
type Activity struct {
	mu      sync.Mutex
	entries []core.Activity
}

// NewActivity returns an empty log.
func NewActivity() *Activity { return &Activity{} }

// Record implements core.ActivityLog.
func (a *Activity) Record(e core.Activity) {
	a.mu.Lock()
	a.entries = append(a.entries, e)
	a.mu.Unlock()
}

// Entries returns the recorded activity.
func (a *Activity) Entries() []core.Activity {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]core.Activity(nil), a.entries...)
}

func (c *Catalog) IsAssigned(_ context.Context, key, alias string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.assign[key][alias], nil
}
func (c *Catalog) CatalogsAssigned(_ context.Context, principalID, alias string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var keys []string
	for key, aliases := range c.assign {
		id, _ := core.SplitCatalogKey(key)
		if id == principalID && aliases[alias] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// SetDecision supplies verified grant metadata in activation tests.
func (a *Auth) SetDecision(principalID, capType string, dec core.Decision) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.decisions == nil {
		a.decisions = map[string]core.Decision{}
	}
	a.decisions[principalID+":"+capType] = dec
}
