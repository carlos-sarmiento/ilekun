package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// connectAt is connect against a path of the engine, such as
// /mcp/p/<profile>.
func (e *env) connectAt(path, token, version string, opts *sdk.ClientOptions) *sdk.ClientSession {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "1"}, opts)
	var so *sdk.ClientSessionOptions
	if version != "" {
		so = &sdk.ClientSessionOptions{ProtocolVersion: version}
	}
	hc := &http.Client{Transport: bearer{token, http.DefaultTransport}}
	cs, err := c.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: e.srv.URL + path, HTTPClient: hc}, so)
	if err != nil {
		e.t.Fatalf("connect %s %q: %v", path, version, err)
	}
	e.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// do sends one raw request to a path and returns the status and body.
func (e *env) do(method, path, token string, header map[string]string, msg any) (int, http.Header, []byte) {
	e.t.Helper()
	var body io.Reader = http.NoBody
	if msg != nil {
		b, _ := json.Marshal(msg)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

func toolNames(t *testing.T, cs *sdk.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(ctxT(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tl := range res.Tools {
		out = append(out, tl.Name)
	}
	sort.Strings(out)
	return out
}

func hasPrefixed(names []string, alias string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return len(n) > len(alias)+2 && n[:len(alias)+2] == alias+"__" })
}

// TestProfileCatalog checks that /mcp/p/<profile> serves the profile's own
// assignments in both eras, /mcp the principal's main ones, and that an
// undefined or malformed profile is refused with a JSON-RPC error.
func TestProfileCatalog(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("one", "legacy", core.KindOpen)
	e.httpFixture("two", "modern", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.AddProfile(p.ID, "hooks")
	e.cat.Assign(p.ID, "one")
	e.cat.Assign(core.CatalogKey(p.ID, "hooks"), "two")

	for _, version := range []string{"2025-11-25", "2025-06-18", ""} {
		main := toolNames(t, e.connectAt("/mcp", tok, version, nil))
		if !hasPrefixed(main, "one") || hasPrefixed(main, "two") {
			t.Errorf("%q /mcp tools = %v, want only one__*", version, main)
		}
		prof := toolNames(t, e.connectAt("/mcp/p/hooks", tok, version, nil))
		if !hasPrefixed(prof, "two") || hasPrefixed(prof, "one") {
			t.Errorf("%q /mcp/p/hooks tools = %v, want only two__*", version, prof)
		}
	}
	cs := e.connectAt("/mcp/p/hooks", tok, "2025-11-25", nil)
	res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "two__echo", Arguments: map[string]any{"text": "p"}})
	if err != nil || toolText(t, res) != "p" {
		t.Fatalf("call on the profile: %v %+v", err, res)
	}
	if res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "one__echo", Arguments: map[string]any{"text": "p"}}); err == nil && !res.IsError {
		t.Fatalf("the profile reached a server only the main catalog has")
	}
	var found bool
	for _, a := range e.act.Entries() {
		if a.Alias == "two" && a.Method == "tools/call" {
			found = true
			if a.PrincipalID != p.ID || a.Profile != "hooks" {
				t.Errorf("activity = %+v, want principal %s profile hooks", a, p.ID)
			}
		}
	}
	if !found {
		t.Errorf("no activity recorded for the profile's call")
	}

	initialize := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "raw", "version": "1"}}}
	status, _, body := e.do(http.MethodPost, "/mcp/p/nope", tok, nil, initialize)
	m, derr := wire.Decode(body)
	if status != http.StatusNotFound || derr != nil || m.Error == nil || !bytes.Contains(body, []byte(`nope`)) {
		t.Errorf("undefined profile: %d %s, want 404 with a JSON-RPC error", status, body)
	}
	if string(m.ID) != "1" {
		t.Errorf("undefined profile error id = %s, want the request's", m.ID)
	}
	h, req := modern(2, "tools/list", nil, nil)
	if status, _, body := e.do(http.MethodPost, "/mcp/p/nope", tok, h, req); status != http.StatusNotFound || !bytes.Contains(body, []byte(`"error"`)) {
		t.Errorf("undefined profile, modern: %d %s", status, body)
	}
	// Another principal's profile is not this one's.
	tokB, _ := e.principal("bob")
	if status, _, _ := e.do(http.MethodPost, "/mcp/p/hooks", tokB, nil, initialize); status != http.StatusNotFound {
		t.Errorf("bob on alice's profile: %d, want 404", status)
	}
	for _, path := range []string{"/mcp/p/", "/mcp/p/Hooks", "/mcp/p/hooks/x", "/mcp/p/-x", "/mcp/p/%68ooks"} {
		status, _, body := e.do(http.MethodPost, path, tok, nil, initialize)
		if m, err := wire.Decode(body); status != http.StatusNotFound || err != nil || m.Error == nil {
			t.Errorf("%s: %d %s, want 404 with a JSON-RPC error", path, status, body)
		}
	}
	if status, _, _ := e.do(http.MethodPost, "/mcp/p/hooks", "bad", nil, initialize); status != http.StatusUnauthorized {
		t.Errorf("bad token on a profile: %d, want 401", status)
	}
}

// TestProfileSessionBinding checks that a legacy session answers only on
// the path that created it, for POST, GET and DELETE.
func TestProfileSessionBinding(t *testing.T) {
	e := newEnv(t)
	tok, p := e.principal("alice")
	e.cat.AddProfile(p.ID, "hooks")
	e.cat.AddProfile(p.ID, "other")
	initialize := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "raw", "version": "1"}}}
	ping := map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}
	sids := map[string]string{}
	for _, path := range []string{"/mcp", "/mcp/p/hooks"} {
		status, h, body := e.do(http.MethodPost, path, tok, nil, initialize)
		if status != http.StatusOK || h.Get("Mcp-Session-Id") == "" {
			t.Fatalf("initialize on %s: %d %s", path, status, body)
		}
		sids[path] = h.Get("Mcp-Session-Id")
	}
	if s, _, _ := e.engine().opts.Sessions.GetSession(ctxT(t), sids["/mcp/p/hooks"]); s.Profile != "hooks" || s.PrincipalID != p.ID {
		t.Fatalf("profile session stored as %+v", s)
	}
	cases := []struct {
		sid, path string
		want      int
	}{
		{sids["/mcp"], "/mcp", http.StatusOK},
		{sids["/mcp/p/hooks"], "/mcp/p/hooks", http.StatusOK},
		{sids["/mcp"], "/mcp/p/hooks", http.StatusForbidden},
		{sids["/mcp/p/hooks"], "/mcp", http.StatusForbidden},
		{sids["/mcp/p/hooks"], "/mcp/p/other", http.StatusForbidden},
	}
	for _, c := range cases {
		hdr := map[string]string{"Mcp-Session-Id": c.sid}
		if status, _, body := e.do(http.MethodPost, c.path, tok, hdr, ping); status != c.want {
			t.Errorf("POST session of another path on %s: %d %s, want %d", c.path, status, body, c.want)
		}
		if c.want != http.StatusOK {
			if status, _, _ := e.do(http.MethodGet, c.path, tok, hdr, nil); status != c.want {
				t.Errorf("GET on %s: %d, want %d", c.path, status, c.want)
			}
			if status, _, _ := e.do(http.MethodDelete, c.path, tok, hdr, nil); status != c.want {
				t.Errorf("DELETE on %s: %d, want %d", c.path, status, c.want)
			}
		}
	}
	if status, _, _ := e.do(http.MethodDelete, "/mcp/p/hooks", tok, map[string]string{"Mcp-Session-Id": sids["/mcp/p/hooks"]}, nil); status != http.StatusOK {
		t.Errorf("DELETE on the session's own path: %d", status)
	}
	if _, ok, _ := e.engine().opts.Sessions.GetSession(ctxT(t), sids["/mcp"]); !ok {
		t.Errorf("the refused DELETE removed the /mcp session")
	}
}

// TestProfileListChanges checks that assignment changes of a profile
// notify only that profile's streams, the principal's only its main
// streams, and that a server change reaches everyone who has the server.
func TestProfileListChanges(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("one", "legacy", core.KindOpen)
	e.httpFixture("two", "modern", core.KindOpen)
	e.httpFixture("both", "modern", core.KindOpen)
	tok, p := e.principal("alice")
	key := core.CatalogKey(p.ID, "hooks")
	e.cat.AddProfile(p.ID, "hooks")
	e.cat.Assign(p.ID, "both")
	e.cat.Assign(key, "both")

	chans := map[string]chan struct{}{}
	watch := func(name, path, version string) *sdk.ClientSession {
		ch := make(chan struct{}, 16)
		chans[name] = ch
		return e.connectAt(path, tok, version, &sdk.ClientOptions{ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
			ch <- struct{}{}
		}})
	}
	mainLegacy := watch("main-legacy", "/mcp", "2025-11-25")
	watch("main-modern", "/mcp", "")
	profLegacy := watch("profile-legacy", "/mcp/p/hooks", "2025-11-25")
	watch("profile-modern", "/mcp/p/hooks", "")
	toolNames(t, mainLegacy)
	toolNames(t, profLegacy)
	waitFor(t, "four streams", func() bool {
		ss, ls := e.engine().hub.snapshot(p.ID)
		pss, pls := e.engine().hub.snapshot(key)
		return len(ss) == 1 && len(ls) == 1 && len(pss) == 1 && len(pls) == 1
	})
	expect := func(what string, want ...string) {
		t.Helper()
		for _, name := range want {
			select {
			case <-chans[name]:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: %s got no tools/list_changed", what, name)
			}
		}
		time.Sleep(300 * time.Millisecond)
		for name, ch := range chans {
			select {
			case <-ch:
				t.Errorf("%s: %s got a tools/list_changed it shouldn't", what, name)
			default:
			}
		}
	}
	e.cat.Assign(key, "two")
	expect("profile assignment", "profile-legacy", "profile-modern")
	if names := toolNames(t, profLegacy); !hasPrefixed(names, "two") {
		t.Errorf("profile tools after assignment = %v", names)
	}
	if names := toolNames(t, mainLegacy); hasPrefixed(names, "two") {
		t.Errorf("main tools picked up the profile's assignment: %v", names)
	}
	e.cat.Assign(p.ID, "one")
	expect("main assignment", "main-legacy", "main-modern")
	e.cat.SetServer(core.Server{Alias: "both", DisplayName: "both renamed", Kind: core.KindOpen, Transport: core.TransportHTTP,
		URL: mustServer(t, e, "both").URL, Generation: "auto", Isolation: "shared", Enabled: true})
	expect("server shared by both catalogs", "main-legacy", "main-modern", "profile-legacy", "profile-modern")
	e.cat.SetServer(core.Server{Alias: "two", DisplayName: "two renamed", Kind: core.KindOpen, Transport: core.TransportHTTP,
		URL: mustServer(t, e, "two").URL, Generation: "auto", Isolation: "shared", Enabled: true})
	expect("server only the profile has", "profile-legacy", "profile-modern")

	// Removing the profile ends its streams and leaves the main ones.
	e.cat.RemoveProfile(p.ID, "hooks")
	waitFor(t, "profile streams to end", func() bool {
		pss, pls := e.engine().hub.snapshot(key)
		return len(pss) == 0 && len(pls) == 0
	})
	if ss, ls := e.engine().hub.snapshot(p.ID); len(ss) != 1 || len(ls) != 1 {
		t.Errorf("main streams after removing the profile: %d legacy, %d listen", len(ss), len(ls))
	}
}

func mustServer(t *testing.T, e *env, alias string) core.Server {
	t.Helper()
	s, ok, _ := e.cat.Server(ctxT(t), alias)
	if !ok {
		t.Fatalf("no server %s", alias)
	}
	return s
}

// TestProfileRelay checks that a Nebartva-kind upstream reached from a
// profile is attested for the agent itself, from the inbound request on
// the profile's path.
func TestProfileRelay(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("vault", "modern", core.KindNebartva)
	e.cat.AddProfile("agent-a", "hooks")
	e.cat.Assign(core.CatalogKey("agent-a", "hooks"), "vault")
	h, req := modern(1, "tools/call", map[string]any{"name": "vault__echo", "arguments": map[string]any{"text": "relayed"}}, nil)
	h["Nebartva-Request"] = "agent:agent-a"
	status, _, body := e.do(http.MethodPost, "/mcp/p/hooks", "", h, req)
	if status != http.StatusOK || !bytes.Contains(body, []byte("relayed")) {
		t.Fatalf("relayed call from a profile: %d %s", status, body)
	}
	calls := e.att.Calls()
	if len(calls) == 0 || calls[len(calls)-1].PrincipalID != "agent-a" || calls[len(calls)-1].ServiceID != "svc-vault" {
		t.Fatalf("attestations = %+v, want agent-a for svc-vault", calls)
	}
	// /mcp has no vault: the main catalog is empty.
	h, req = modern(2, "tools/list", nil, nil)
	h["Nebartva-Request"] = "agent:agent-a"
	if _, _, body := e.do(http.MethodPost, "/mcp", "", h, req); bytes.Contains(body, []byte("vault__")) {
		t.Fatalf("agent-a's main catalog lists the profile's server: %s", body)
	}
}

// TestProfilePathRouting checks the parser behind the routes.
func TestProfilePathRouting(t *testing.T) {
	for path, want := range map[string]string{"/mcp": "", "/mcp/p/a": "a", "/mcp/p/nightly-jobs": "nightly-jobs", "/mcp/p/0-x": "0-x"} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if got, ok := profileOf(r); !ok || got != want {
			t.Errorf("profileOf(%s) = %q %v, want %q", path, got, ok, want)
		}
	}
	for _, path := range []string{"/mcp/p/", "/mcp/p/A", "/mcp/p/a/b", "/mcp/p/-a", "/mcp/p/a_b", "/mcp/p/%61", "/mcp/p/" + string(bytes.Repeat([]byte("a"), 33))} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if _, ok := profileOf(r); ok {
			t.Errorf("profileOf(%s) accepted", path)
		}
	}
}
