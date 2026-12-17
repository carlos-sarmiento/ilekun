package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type statusFixture struct {
	mu          sync.Mutex
	active      bool
	unavailable bool
	calls       int
	expiry      *int64
	hook        func()
}

func (s *statusFixture) GrantStatus(ctx context.Context, id string) (core.GrantStatus, error) {
	s.mu.Lock()
	s.calls++
	active, fail, expiry, hook := s.active, s.unavailable, s.expiry, s.hook
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail {
		return core.GrantStatus{}, errors.New("unavailable")
	}
	return core.GrantStatus{GrantID: id, Active: active, ExpiresAt: expiry}, nil
}
func (s *statusFixture) set(active, fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = active
	s.unavailable = fail
}
func (s *statusFixture) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }
func temporaryEnv(t *testing.T) (*env, *statusFixture, string, core.Principal) {
	e := newEnv(t)
	st := &statusFixture{active: true}
	e.grantStatus = st
	e.restart()
	tok, p := e.principal("temporary")
	e.cat.Assign(p.ID, "access")
	expiry := time.Now().Add(time.Hour).Unix()
	e.auth.SetDecision(p.ID, "ilekun.mcp.access", core.Decision{Allowed: true, GrantID: "grant", ExpiresAt: &expiry})
	return e, st, tok, p
}
func callTemporary(t *testing.T, c *sdk.ClientSession, name string, args map[string]any) *sdk.CallToolResult {
	t.Helper()
	res, err := c.CallTool(ctxT(t), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res
}
func activateTemporary(t *testing.T, c *sdk.ClientSession, alias string) {
	t.Helper()
	res := callTemporary(t, c, "access__activate_server", map[string]any{"server": alias})
	if res.IsError {
		t.Fatal(toolText(t, res))
	}
}

func TestAssignmentOnlyServerBlocksTemporaryAccess(t *testing.T) {
	e, _, tok, p := temporaryEnv(t)
	f := e.httpFixture("private", "modern", core.KindOpen)
	c := e.connect(tok, wire.Version20251125, nil)
	activateTemporary(t, c, "private")
	if callTemporary(t, c, "private__echo", map[string]any{"message": "before"}).IsError {
		t.Fatal("default temporary access denied")
	}
	srv := mustServer(t, e, "private")
	allow := false
	srv.AllowTemporaryAccess = &allow
	e.cat.SetServer(srv)
	list := toolText(t, callTemporary(t, c, "access__list_available_servers", nil))
	if strings.Contains(list, "private") {
		t.Fatalf("assignment-only server leaked through discovery: %s", list)
	}
	if !callTemporary(t, c, "access__activate_server", map[string]any{"server": "private"}).IsError {
		t.Fatal("activation accepted an existing grant after opt-out")
	}
	before := f.ToolCalls("echo")
	res, err := c.CallTool(ctxT(t), &sdk.CallToolParams{Name: "private__echo", Arguments: map[string]any{"message": "denied"}})
	if (err == nil && !res.IsError) || f.ToolCalls("echo") != before {
		t.Fatal("disabled temporary access reached upstream")
	}
	if e.engine().requireServerAccess(ctxT(t), p, mustServer(t, e, "private")) == nil {
		t.Fatal("per-call access check ignored opt-out")
	}
	if hasPrefixed(toolNames(t, c), "private") {
		t.Fatal("active tools remained visible after opt-out")
	}
	e.cat.Assign(p.ID, "private")
	if !hasPrefixed(toolNames(t, c), "private") || callTemporary(t, c, "private__echo", map[string]any{"message": "assigned"}).IsError {
		t.Fatal("opt-out blocked assigned access")
	}
}

func TestTemporaryAccessLifecycle(t *testing.T) {
	e, st, tok, p := temporaryEnv(t)
	f := e.httpFixture("temp", "modern", core.KindOpen)
	e.httpFixture("assigned", "modern", core.KindOpen)
	e.cat.Assign(p.ID, "assigned")
	e.httpFixture("off", "modern", core.KindOpen)
	srv, _, _ := e.cat.Server(ctxT(t), "off")
	srv.Enabled = false
	e.cat.SetServer(srv)
	c := e.connect(tok, wire.Version20251125, nil)
	if hasPrefixed(toolNames(t, c), "temp") {
		t.Fatal("approval alone exposed server")
	}
	list := toolText(t, callTemporary(t, c, "access__list_available_servers", nil))
	if list != `{"servers":[{"name":"temp","description":"Test MCP server."}]}` {
		t.Fatalf("catalog leaked or omitted fields: %s", list)
	}
	for _, args := range []map[string]any{{"server": "temp", "extra": 1}, {"server": "access"}, {"server": "off"}} {
		if !callTemporary(t, c, "access__activate_server", args).IsError {
			t.Fatalf("accepted %+v", args)
		}
	}
	activateTemporary(t, c, "temp")
	if !hasPrefixed(toolNames(t, c), "temp") {
		t.Fatal("activation did not expose tools")
	}
	before := st.count()
	for i := 0; i < 2; i++ {
		if callTemporary(t, c, "temp__echo", map[string]any{"text": "hello"}).IsError {
			t.Fatal("active grant denied")
		}
	}
	if st.count() < before+2 {
		t.Fatal("cached authorization")
	}
	list = toolText(t, callTemporary(t, c, "access__list_available_servers", nil))
	if list != `{"servers":[]}` {
		t.Fatal(list)
	}
	st.set(true, true)
	beforeCalls := f.ToolCalls("echo")
	if !callTemporary(t, c, "temp__echo", nil).IsError || f.ToolCalls("echo") != beforeCalls {
		t.Fatal("outage forwarded upstream")
	}
	st.set(true, false)
	if callTemporary(t, c, "temp__echo", nil).IsError {
		t.Fatal("outage discarded activation")
	}
	st.set(false, false)
	beforeCalls = f.ToolCalls("echo")
	if !callTemporary(t, c, "temp__echo", nil).IsError || f.ToolCalls("echo") != beforeCalls {
		t.Fatal("revocation forwarded upstream")
	}
	if e.engine().TemporaryActive(p, temporaryServer(t, e, "temp")) {
		t.Fatal("revoked binding retained")
	}
	st.set(true, false)
	if hasPrefixed(toolNames(t, c), "temp") {
		t.Fatal("status alone reactivated grant")
	}
	activateTemporary(t, c, "temp")
	e.restart()
	if hasPrefixed(toolNames(t, e.connect(tok, wire.Version20251125, nil)), "temp") {
		t.Fatal("activation survived restart")
	}
}
func temporaryServer(t *testing.T, e *env, alias string) core.Server {
	t.Helper()
	s, ok, err := e.cat.Server(ctxT(t), alias)
	if err != nil || !ok {
		t.Fatal("missing server")
	}
	return s
}

func TestTemporaryAccessAssignmentAndOperationGrants(t *testing.T) {
	e, st, tok, p := temporaryEnv(t)
	f := e.httpFixture("secured", "modern", core.KindGranted)
	c := e.connect(tok, wire.Version20251125, nil)
	activateTemporary(t, c, "secured")
	res := callTemporary(t, c, "secured__readonly", nil)
	if !res.IsError || !strings.Contains(toolText(t, res), "ilekun.server") || f.ToolCalls("readonly") != 0 {
		t.Fatal("temporary access bypassed operation grant")
	}
	e.auth.Grant(p.ID, "secured", "read")
	if callTemporary(t, c, "secured__readonly", nil).IsError {
		t.Fatal("independent operation grant denied")
	}
	e.cat.Assign(p.ID, "secured")
	st.set(false, true)
	before := st.count()
	if callTemporary(t, c, "secured__readonly", nil).IsError || st.count() != before {
		t.Fatal("actual assignment consulted temporary status")
	}
}

func TestTemporaryAccessProfilesAndNotificationFanout(t *testing.T) {
	e, _, tok, p := temporaryEnv(t)
	e.httpFixture("temp", "modern", core.KindOpen)
	for _, profile := range []string{"eligible", "restricted"} {
		e.cat.AddProfile(p.ID, profile)
	}
	e.cat.Assign(core.CatalogKey(p.ID, "eligible"), "access")
	type watched struct {
		client *sdk.ClientSession
		ch     chan struct{}
	}
	watches := []watched{}
	for _, path := range []string{"/mcp", "/mcp", "/mcp/p/eligible", "/mcp/p/eligible"} {
		ch := make(chan struct{}, 32)
		version := ""
		if len(watches)%2 == 0 {
			version = wire.Version20251125
		}
		c := e.connectAt(path, tok, version, &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) { ch <- struct{}{} }})
		toolNames(t, c)
		watches = append(watches, watched{c, ch})
	}
	restricted := e.connectAt("/mcp/p/restricted", tok, "", nil)
	waitFor(t, "all independent notification streams", func() bool {
		a, b := e.engine().hub.snapshot(p.ID)
		c, d := e.engine().hub.snapshot(core.CatalogKey(p.ID, "eligible"))
		return len(a)+len(b)+len(c)+len(d) == 4
	})
	for _, w := range watches {
		for len(w.ch) > 0 {
			<-w.ch
		}
	}
	activateTemporary(t, watches[0].client, "temp")
	for _, w := range watches {
		select {
		case <-w.ch:
		case <-time.After(5 * time.Second):
			t.Fatal("activation did not notify independent connection")
		}
		if !hasPrefixed(toolNames(t, w.client), "temp") {
			t.Fatal("eligible catalog omitted activation")
		}
	}
	if hasPrefixed(toolNames(t, restricted), "temp") || hasPrefixed(toolNames(t, restricted), "access") {
		t.Fatal("restricted profile inherited access")
	}
	e.cat.Unassign(core.CatalogKey(p.ID, "eligible"), "access")
	if hasPrefixed(toolNames(t, watches[2].client), "temp") {
		t.Fatal("unassigned profile retained temporary access")
	}
	if !hasPrefixed(toolNames(t, watches[0].client), "temp") {
		t.Fatal("one profile removed agent-wide activation")
	}
}

func TestTemporaryAccessRevisionAndPolicyRaces(t *testing.T) {
	for _, change := range []string{"revision", "unassignment", "replacement"} {
		t.Run(change, func(t *testing.T) {
			e, st, _, p := temporaryEnv(t)
			e.httpFixture("temp", "modern", core.KindOpen)
			srv := temporaryServer(t, e, "temp")
			eng := e.engine()
			dec := core.Decision{Allowed: true, GrantID: "grant"}
			if _, err := eng.ActivateTemporary(ctxT(t), p, srv, dec); err != nil {
				t.Fatal(err)
			}
			st.hook = func() {
				switch change {
				case "revision":
					next := srv
					next.Revision++
					e.cat.SetServer(next)
				case "unassignment":
					e.cat.Unassign(p.ID, "access")
				case "replacement":
					_, _ = eng.ActivateTemporary(ctxT(t), p, srv, core.Decision{Allowed: true, GrantID: "new"})
				}
			}
			if eng.requireServerAccess(ctxT(t), p, srv) == nil {
				t.Fatal("policy change across status check allowed")
			}
		})
	}
}
func TestTemporaryAccessExpiryAndPushGates(t *testing.T) {
	e, st, _, p := temporaryEnv(t)
	e.httpFixture("temp", "modern", core.KindOpen)
	srv := temporaryServer(t, e, "temp")
	eng := e.engine()
	expiry := time.Now().Unix()
	st.set(false, false)
	_, err := eng.ActivateTemporary(ctxT(t), p, srv, core.Decision{Allowed: true, GrantID: "grant", ExpiresAt: &expiry})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "expiry invalidation", func() bool { return !eng.TemporaryActive(p, srv) })
	st.set(true, false)
	_, _ = eng.ActivateTemporary(ctxT(t), p, srv, core.Decision{Allowed: true, GrantID: "grant"})
	l := &listenStream{principal: p}
	sub := listenSubscriber{l}
	if !eng.subscriberAllowed(ctxT(t), "temp", sub) {
		t.Fatal("valid resource subscriber denied")
	}
	st.set(false, false)
	if eng.subscriberAllowed(ctxT(t), "temp", sub) {
		t.Fatal("revoked resource subscriber allowed")
	}
	if eng.taskOwnerAllowed(ctxT(t), core.Task{PrincipalID: "untrusted", Alias: "temp"}) {
		t.Fatal("unverified task owner allowed")
	}
}

func TestTemporaryAccessAgentAndTokenIsolation(t *testing.T) {
	e, _, _, p := temporaryEnv(t)
	e.httpFixture("temp", "modern", core.KindOpen)
	srv := temporaryServer(t, e, "temp")
	eng := e.engine()
	_, err := eng.ActivateTemporary(ctxT(t), p, srv, core.Decision{Allowed: true, GrantID: "grant"})
	if err != nil {
		t.Fatal(err)
	}
	agent := p
	agent.Kind = core.PrincipalAgent
	if eng.TemporaryActive(agent, srv) {
		t.Fatal("different principal kind shared activation")
	}
	agent.ID = "agent-a"
	e.cat.Assign(agent.ID, "access")
	if _, err := eng.ActivateTemporary(ctxT(t), agent, srv, core.Decision{Allowed: true, GrantID: "agent-grant"}); err != nil {
		t.Fatal(err)
	}
	if !eng.TemporaryActive(agent, srv) {
		t.Fatal("agent activation unavailable")
	}
	other := p
	other.ID = "ilekun.other"
	e.cat.Assign(other.ID, "access")
	if eng.requireServerAccess(ctxT(t), other, srv) == nil {
		t.Fatal("another token inherited activation")
	}
	if slices.Contains(toolNames(t, e.connectAt("/mcp", "ilk_temporary", "", nil)), "ilekun__list_servers") {
		t.Fatal("access assignment exposed management")
	}
}

func TestTemporaryAccessNonToolRoutesFailClosed(t *testing.T) {
	e, st, tok, p := temporaryEnv(t)
	f := e.httpFixture("temp", "modern", core.KindOpen)
	srv := temporaryServer(t, e, "temp")
	eng := e.engine()
	_, err := eng.ActivateTemporary(ctxT(t), p, srv, core.Decision{Allowed: true, GrantID: "grant"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.tasks.PutTask(ctxT(t), core.Task{ID: "task", Alias: "temp", PrincipalID: p.CatalogKey(), UpstreamTaskID: "up", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	st.set(true, true)
	for _, tc := range []struct {
		method string
		params map[string]any
	}{
		{"prompts/get", map[string]any{"name": "temp__greet"}},
		{"resources/read", map[string]any{"uri": exposeURI("temp", "fixture://readme")}},
		{"resources/directory/read", map[string]any{"uri": exposeURI("temp", "fixture://items/")}},
		{"skills/get", map[string]any{"uri": exposeURI("temp", "skill://fixture/SKILL.md")}},
		{"completion/complete", map[string]any{"ref": map[string]any{"type": "ref/prompt", "name": "temp__greet"}, "argument": map[string]any{"name": "name", "value": "a"}}},
		{"tasks/get", map[string]any{"taskId": "task"}},
		{"tasks/update", map[string]any{"taskId": "task"}},
		{"tasks/cancel", map[string]any{"taskId": "task"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			f.ResetRequests()
			h, b := modern(1, tc.method, tc.params, modernCaps)
			r := e.post(tok, h, b)
			if r.last() == nil || r.last().Error == nil || r.last().Error.Code != codeGrantRequired {
				t.Fatalf("route did not require grant: %+v", r.last())
			}
			if len(f.Requests()) != 0 {
				t.Fatalf("denied route reached upstream: %+v", f.Requests())
			}
		})
	}
	for _, method := range []string{"tools/list", "prompts/list", "resources/list", "resources/templates/list", "skills/list"} {
		f.ResetRequests()
		h, b := modern(2, method, nil, nil)
		resultOf(t, e.post(tok, h, b))
		if len(f.Requests()) != 0 {
			t.Fatalf("%s bypassed unavailable grant status", method)
		}
	}
}

func TestTemporaryAccessContinuationAndPolling(t *testing.T) {
	t.Run("input continuation", func(t *testing.T) {
		e, st, tok, _ := temporaryEnv(t)
		f := e.httpFixture("temp", "modern", core.KindOpen)
		c := e.connect(tok, wire.Version20251125, &sdk.ClientOptions{ElicitationHandler: func(context.Context, *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
			st.set(false, false)
			return &sdk.ElicitResult{Action: "accept", Content: map[string]any{"name": "ada"}}, nil
		}})
		activateTemporary(t, c, "temp")
		res := callTemporary(t, c, "temp__ask", nil)
		if !res.IsError || f.ToolCalls("ask") != 1 {
			t.Fatalf("revoked continuation reached upstream: %+v calls=%d", res, f.ToolCalls("ask"))
		}
	})
	t.Run("polling", func(t *testing.T) {
		e, st, tok, _ := temporaryEnv(t)
		f := e.httpFixture("temp", "legacy", core.KindOpen)
		c := e.connect(tok, wire.Version20251125, nil)
		activateTemporary(t, c, "temp")
		st.mu.Lock()
		st.hook = func() {
			if st.count() >= 3 {
				st.set(false, false)
			}
		}
		st.mu.Unlock()
		res := callTemporary(t, c, "temp__task", map[string]any{"ms": 2000})
		if !res.IsError {
			t.Fatal("revoked polling completed")
		}
		for _, r := range f.Requests() {
			if r.Method == "tasks/get" {
				t.Fatal("revoked poll reached upstream")
			}
		}
	})
}

func TestTemporaryAccessObsoleteConnection(t *testing.T) {
	e, _, _, p := temporaryEnv(t)
	e.httpFixture("temp", "modern", core.KindOpen)
	srv := temporaryServer(t, e, "temp")
	eng := e.engine()
	old, err := eng.conn(ctxT(t), srv, p.ID, p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if !eng.connectionCurrent(ctxT(t), old) {
		t.Fatal("current connection refused")
	}
	next := srv
	next.Revision++
	e.cat.SetServer(next)
	if eng.connectionCurrent(ctxT(t), old) {
		t.Fatal("old revision callback remained current")
	}
	replacement, err := eng.conn(ctxT(t), next, p.ID, p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if replacement == old || eng.connectionCurrent(ctxT(t), old) || !eng.connectionCurrent(ctxT(t), replacement) {
		t.Fatal("replacement connection identity not enforced")
	}
}
