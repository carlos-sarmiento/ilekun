package mcp

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// An upstream that redirects is not followed: the credential header never
// reaches the redirect target, another origin, and the agent sees the
// redirect as an upstream error. A redirect with a JSON body is no answer
// either.
func TestUpstreamRedirectKeepsCredentials(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
	}{{"plain", ""}, {"json body", "application/json"}} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			hits, leaked := 0, 0
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits++
				if r.Header.Get("X-Api-Key") != "" {
					leaked++
				}
				mu.Unlock()
				http.Error(w, "no", http.StatusNotFound)
			}))
			t.Cleanup(target.Close)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.Header().Set("Location", target.URL+"/elsewhere")
				w.WriteHeader(http.StatusTemporaryRedirect)
				if tc.contentType != "" {
					_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
				}
			}))
			t.Cleanup(up.Close)
			e := newEnv(t)
			e.cat.SetServer(core.Server{Alias: "rd", DisplayName: "rd", Description: "Redirecting.", Kind: core.KindOpen, Transport: core.TransportHTTP, URL: up.URL,
				Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1, CredentialHeaders: map[string]string{"key": "X-Api-Key"}})
			e.cat.SetCredential("rd", "key", "SECRET-VALUE")
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, "rd")
			h, b := modern(2, "tools/call", map[string]any{"name": "rd__echo", "arguments": map[string]any{}}, nil)
			r := e.post(tok, h, b)
			m := r.last()
			if m == nil || m.Error == nil || !strings.Contains(m.Error.Message, "upstream unavailable") || !strings.Contains(m.Error.Message, "307") {
				t.Fatalf("redirect did not surface as an upstream error: %d %s", r.status, r.body)
			}
			mu.Lock()
			defer mu.Unlock()
			if hits != 0 || leaked != 0 {
				t.Fatalf("redirect followed: target got %d requests, %d with the credential", hits, leaked)
			}
		})
	}
}

// A transport error names the server's alias, never the upstream URL and its
// query, to the agent or in the server's health.
func TestUpstreamErrorHidesURL(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	e := newEnv(t)
	e.cat.SetServer(core.Server{Alias: "qq", DisplayName: "qq", Description: "Down.", Kind: core.KindOpen, Transport: core.TransportHTTP,
		URL: "http://" + addr + "/mcp?api_key=SECRETQUERY", Generation: "auto", Isolation: "shared", Enabled: true, Revision: 1})
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "qq")
	h, b := modern(2, "tools/call", map[string]any{"name": "qq__x", "arguments": map[string]any{}}, nil)
	r := e.post(tok, h, b)
	m := r.last()
	if m == nil || m.Error == nil {
		t.Fatalf("expected an error: %d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), "SECRETQUERY") || strings.Contains(string(r.body), addr) {
		t.Fatalf("error leaks the upstream URL: %s", r.body)
	}
	if !strings.Contains(m.Error.Message, "server qq") || !strings.Contains(m.Error.Message, "connection refused") {
		t.Fatalf("error message = %q, want the alias and the failure", m.Error.Message)
	}
	if last := healthFor(t, e.engine(), "qq").LastError; strings.Contains(last, "SECRETQUERY") {
		t.Fatalf("health last error leaks the query: %q", last)
	}
}

// skills/get and resources/directory/read on a granted server need a read
// grant, like resources/read, in both protocol eras.
func TestGrantedSkillsNeedGrant(t *testing.T) {
	for _, era := range []string{"modern", "legacy"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			f := e.httpFixture("gr", era, core.KindGranted)
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, "gr")
			sid := legacyInit(t, e, tok, nil)
			sh := map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
			call := func(id int, method string, params map[string]any) rawResp {
				return e.post(tok, sh, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
			}
			reqs := []struct {
				method string
				params map[string]any
			}{
				{"skills/get", map[string]any{"uri": "skill://gr/acme/hello/SKILL.md"}},
				{"resources/directory/read", map[string]any{"uri": "skill://gr/acme/hello"}},
			}
			f.ResetRequests()
			for i, rq := range reqs {
				e.auth.ResetCalls()
				r := call(10+i, rq.method, rq.params)
				m := r.last()
				if m == nil || m.Error == nil || m.Error.Code != codeGrantRequired {
					t.Fatalf("%s without a grant: %d %s", rq.method, r.status, r.body)
				}
				calls := e.auth.Calls()
				c := calls[len(calls)-1].Capability
				var pl map[string]string
				if c != nil {
					_ = json.Unmarshal(c.Payload, &pl)
				}
				if c == nil || c.Type != "ilekun.server" || pl["server"] != "gr" || pl["access"] != "read" {
					t.Fatalf("%s capability = %+v", rq.method, c)
				}
			}
			for _, req := range f.Requests() {
				if req.Method == "skills/get" || req.Method == "resources/directory/read" {
					t.Fatalf("denied request reached the upstream: %+v", req)
				}
			}
			e.auth.Grant(p.ID, "gr", "read")
			got := resultOf(t, call(20, "skills/get", reqs[0].params))
			if !got.Has("skill") {
				t.Fatalf("skills/get with a read grant: %s", got.Raw())
			}
			d := resultOf(t, call(21, "resources/directory/read", reqs[1].params))
			if len(d.Array("resources")) == 0 {
				t.Fatalf("directory read with a read grant: %s", d.Raw())
			}
		})
	}
}

// Driving a granted server's task is checked against the grant on every
// request: once write access is gone, tasks/update and tasks/cancel are
// refused, and tasks/get needs read.
func TestGrantedTaskOpsRecheckGrant(t *testing.T) {
	e := newEnv(t)
	f := e.httpFixture("gr", "modern", core.KindGranted)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "gr")
	e.auth.Grant(p.ID, "gr", "write")
	h, b := modern(1, "tools/call", map[string]any{"name": "gr__task", "arguments": map[string]any{"ms": 30000}}, modernCaps)
	res := resultOf(t, e.post(tok, h, b))
	id := res.String("taskId")
	if res.String("resultType") != "task" || id == "" {
		t.Fatalf("expected a task: %s", res.Raw())
	}
	op := func(n int, method string) *wire.Message {
		h, b := modern(n, method, map[string]any{"taskId": id}, modernCaps)
		return e.post(tok, h, b).last()
	}
	if m := op(2, "tasks/update"); m == nil || m.Error != nil {
		t.Fatalf("tasks/update with the write grant: %+v", m)
	}

	e.auth.RevokeGrant(p.ID, "gr", "write")
	e.auth.Grant(p.ID, "gr", "read")
	f.ResetRequests()
	for i, method := range []string{"tasks/update", "tasks/cancel"} {
		m := op(3+i, method)
		if m == nil || m.Error == nil || m.Error.Code != codeGrantRequired || !strings.Contains(m.Error.Message, `"access":"write"`) {
			t.Fatalf("%s after the write grant was revoked: %+v", method, m)
		}
	}
	if m := op(5, "tasks/get"); m == nil || m.Error != nil {
		t.Fatalf("tasks/get with a read grant: %+v", m)
	}
	e.auth.RevokeGrant(p.ID, "gr", "read")
	if m := op(6, "tasks/get"); m == nil || m.Error == nil || m.Error.Code != codeGrantRequired {
		t.Fatalf("tasks/get without a grant: %+v", m)
	}
	for _, req := range f.Requests() {
		if req.Method == "tasks/update" || req.Method == "tasks/cancel" {
			t.Fatalf("denied task request reached the upstream: %+v", req)
		}
	}
}
