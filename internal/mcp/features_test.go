package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

func resultOf(t *testing.T, r rawResp) wire.Object {
	t.Helper()
	m := r.last()
	if m == nil || m.Error != nil {
		t.Fatalf("expected a result, got HTTP %d: %s %+v", r.status, r.body, m)
	}
	return wire.MustObject(m.Result)
}

// TestTasks covers Ilekun task IDs, polling, listen notifications, owner
// checks, the missing-extension error, and internal polling for clients
// without the extension.
func TestTasks(t *testing.T) {
	for _, era := range []string{"modern", "legacy"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			e.httpFixture("tk", era, core.KindOpen)
			tok, p := e.principal("alice")
			tokB, pB := e.principal("bob")
			e.cat.Assign(p.ID, "tk")
			e.cat.Assign(pB.ID, "tk")

			h, body := modern(1, "tools/call", map[string]any{"name": "tk__task", "arguments": map[string]any{"ms": 400}}, modernCaps)
			res := resultOf(t, e.post(tok, h, body))
			if res.String("resultType") != "task" {
				t.Fatalf("expected a task, got %s", res.Raw())
			}
			id := res.String("taskId")
			all := e.tasks.All()
			if len(all) != 1 || all[0].ID != id || all[0].UpstreamTaskID == id || all[0].PrincipalID != p.ID {
				t.Fatalf("task mapping wrong: %+v (returned %s)", all, id)
			}

			lh, lbody := modern(9, "subscriptions/listen", map[string]any{"notifications": map[string]any{"taskIds": []string{id, "unknown"}}}, modernCaps)
			ch, _ := e.stream(http.MethodPost, tok, lh, lbody)
			ack := next(t, ch, func(m *wire.Message) bool { return m.Method == "notifications/subscriptions/acknowledged" })
			var acked []string
			_ = json.Unmarshal(wire.MustObject(ack.Params).Obj("notifications")["taskIds"], &acked)
			if !slices.Equal(acked, []string{id}) {
				t.Fatalf("ack taskIds = %v", acked)
			}

			// Another principal can't see the task.
			gh, gbody := modern(2, "tasks/get", map[string]any{"taskId": id}, modernCaps)
			if r := e.post(tokB, gh, gbody); r.last().Error == nil || r.last().Error.Code != wire.CodeInvalidParams {
				t.Fatalf("foreign tasks/get: %d %s", r.status, r.body)
			}
			// A client without the extension gets -32021.
			nh, nbody := modern(3, "tasks/get", map[string]any{"taskId": id}, nil)
			if r := e.post(tok, nh, nbody); r.status != 400 || r.last().Error.Code != wire.CodeMissingCapability {
				t.Fatalf("tasks/get without extension: %d %s", r.status, r.body)
			}

			n := next(t, ch, func(m *wire.Message) bool { return m.Method == "notifications/tasks" })
			np := wire.MustObject(n.Params)
			if np.String("taskId") != id {
				t.Fatalf("notification task id %q, want %q", np.String("taskId"), id)
			}
			if sub := np.Obj("_meta")[wire.MetaSubscriptionID]; string(sub) != "9" {
				t.Fatalf("notification not tagged with the listen id: %s", sub)
			}

			var final wire.Object
			waitFor(t, "task completion", func() bool {
				gh, gbody := modern(4, "tasks/get", map[string]any{"taskId": id}, modernCaps)
				final = resultOf(t, e.post(tok, gh, gbody))
				return final.String("status") == "completed"
			})
			if final.String("taskId") != id || !strings.Contains(string(final["result"]), "task done") {
				t.Fatalf("completed task: %s", final.Raw())
			}

			// A legacy client without the extension gets the final result;
			// for a legacy upstream Ilekun polls the task itself.
			cs := e.connect(tok, "2025-11-25", nil)
			out, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "tk__task", Arguments: map[string]any{"ms": 200}})
			if err != nil || toolText(t, out) != "task done" {
				t.Fatalf("task without extension: %v %+v", err, out)
			}
			if len(e.tasks.All()) != 1 {
				t.Fatalf("internal polling stored a task mapping")
			}
		})
	}
}

// TestSkills checks skill listings with rewritten URIs whose digests still
// verify, skills/get and directory reads, the way an agent runtime uses them.
func TestSkills(t *testing.T) {
	for _, era := range []string{"modern", "legacy"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			e.httpFixture("sk", era, core.KindOpen)
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, "sk")
			sid := legacyInit(t, e, tok, nil)
			sh := map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
			call := func(id int, method string, params map[string]any) wire.Object {
				return resultOf(t, e.post(tok, sh, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
			}
			res := call(2, "skills/list", map[string]any{})
			skills := res.Array("skills")
			if len(skills) != 1 {
				t.Fatalf("skills/list: %s", res.Raw())
			}
			sk := wire.MustObject(skills[0])
			uri := sk.String("uri")
			if uri != "skill://sk/acme/hello/SKILL.md" {
				t.Fatalf("skill uri %q", uri)
			}
			if sk.Obj("frontmatter").String("name") != "hello" {
				t.Fatalf("frontmatter: %s", sk["frontmatter"])
			}
			dir := strings.TrimSuffix(uri, "/SKILL.md")
			if dir[strings.LastIndex(dir, "/")+1:] != "hello" {
				t.Fatalf("last directory of %q is not the skill name", uri)
			}
			for _, raw := range sk.Array("resources") {
				r := wire.MustObject(raw)
				u := r.String("uri")
				if !strings.HasPrefix(u, dir+"/") {
					t.Fatalf("resource %q outside the skill directory", u)
				}
				rr := call(3, "resources/read", map[string]any{"uri": u})
				c := wire.MustObject(rr.Array("contents")[0])
				text := c.String("text")
				sum := sha256.Sum256([]byte(text))
				if "sha256:"+hex.EncodeToString(sum[:]) != r.String("digest") {
					t.Fatalf("digest mismatch for %s", u)
				}
				if size, _ := r.Int("size"); int(size) != len(text) {
					t.Fatalf("size mismatch for %s", u)
				}
				if c.String("uri") != u {
					t.Fatalf("read returned uri %q for %q", c.String("uri"), u)
				}
			}
			got := call(4, "skills/get", map[string]any{"uri": uri})
			if wire.MustObject(got["skill"]).String("uri") != uri {
				t.Fatalf("skills/get: %s", got.Raw())
			}
			d := call(5, "resources/directory/read", map[string]any{"uri": dir})
			var kids []string
			for _, raw := range d.Array("resources") {
				kids = append(kids, wire.MustObject(raw).String("uri"))
			}
			if !slices.Contains(kids, dir+"/SKILL.md") || !slices.Contains(kids, dir+"/ref") {
				t.Fatalf("directory children: %v", kids)
			}
			// Ilekun declares what an agent runtime needs.
			r := e.post(tok, nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
				"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "x", "version": "1"},
			}})
			caps := resultOf(t, r).Obj("capabilities")
			if !caps.Has("resources") || caps.Obj("extensions").Obj(wire.ExtSkills)["directoryRead"] == nil {
				t.Fatalf("capabilities: %s", caps.Raw())
			}
		})
	}
}

// TestGranted checks capability computation, the denial result, and that
// grants open the call.
func TestGranted(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("gr", "modern", core.KindGranted)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "gr")
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	if _, err := cs.ListTools(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.auth.Calls() {
		if c.Capability != nil {
			t.Fatalf("listing asked for a capability: %+v", c)
		}
	}
	lastCap := func() map[string]string {
		calls := e.auth.Calls()
		c := calls[len(calls)-1].Capability
		if c == nil {
			t.Fatalf("no capability computed")
		}
		var payload map[string]string
		_ = json.Unmarshal(c.Payload, &payload)
		if c.Type != "ilekun.server" {
			t.Fatalf("capability type %q", c.Type)
		}
		return payload
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"})
	if err != nil || !res.IsError {
		t.Fatalf("expected a denial result: %v %+v", err, res)
	}
	text := toolText(t, res)
	if !strings.Contains(text, `"type":"ilekun.server"`) || !strings.Contains(text, `"access":"read"`) || !strings.Contains(text, "request_grant") || !strings.Contains(text, `"ilekun"`) {
		t.Fatalf("denial text: %s", text)
	}
	if pl := lastCap(); pl["server"] != "gr" || pl["access"] != "read" {
		t.Fatalf("readonly capability %v", pl)
	}
	e.auth.Grant(p.ID, "gr", "read")
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"})
	if err != nil || res.IsError || toolText(t, res) != "ro" {
		t.Fatalf("read grant: %v %+v", err, res)
	}
	res, _ = cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__echo", Arguments: map[string]any{"text": "x"}})
	if pl := lastCap(); pl["access"] != "write" || !res.IsError {
		t.Fatalf("echo should need write: %v %+v", pl, res)
	}
	e.auth.Grant(p.ID, "gr", "write")
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__echo", Arguments: map[string]any{"text": "x"}})
	if err != nil || res.IsError {
		t.Fatalf("write grant: %v %+v", err, res)
	}
	// Prompts need read. A tool's readOnlyHint alone decides its access:
	// without the write grant, echo is denied again.
	if _, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: "gr__greet", Arguments: map[string]string{"name": "a"}}); err != nil {
		t.Fatal(err)
	}
	if pl := lastCap(); pl["access"] != "read" {
		t.Fatalf("prompt capability %v", pl)
	}
	e.auth.RevokeGrant(p.ID, "gr", "write")
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__echo", Arguments: map[string]any{"text": "x"}})
	if pl := lastCap(); err != nil || pl["access"] != "write" || !res.IsError {
		t.Fatalf("echo after the write grant was revoked: %v %v %+v", err, pl, res)
	}
	e.auth.RevokeGrant(p.ID, "gr", "read")
	if _, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: "gr__greet", Arguments: map[string]string{"name": "a"}}); err == nil || !strings.Contains(err.Error(), "ilekun.server") {
		t.Fatalf("prompt denial: %v", err)
	}
}

// TestGrantedNamedGrants checks that a tool assigned a grant needs exactly
// that grant: read and write don't cover a named grant, and a named grant
// covers nothing else.
func TestGrantedNamedGrants(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("gr", "modern", core.KindGranted)
	srv, _, _ := e.cat.Server(context.Background(), "gr")
	srv.Revision++
	srv.ToolGrants = core.ToolGrants{
		Grants: []core.NamedGrant{{Name: "danger", Description: "Echo anything."}},
		Tools:  map[string]string{"echo": "danger", "readonly": "write"},
	}
	e.cat.SetServer(srv)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "gr")
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	access := func() string {
		calls := e.auth.Calls()
		var payload map[string]string
		_ = json.Unmarshal(calls[len(calls)-1].Capability.Payload, &payload)
		return payload["access"]
	}
	echo := func() *sdk.CallToolResult {
		res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__echo", Arguments: map[string]any{"text": "x"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	e.auth.Grant(p.ID, "gr", "write")
	if res := echo(); !res.IsError || access() != "danger" || !strings.Contains(toolText(t, res), `"access":"danger"`) {
		t.Fatalf("a write grant opened a tool with its own grant: %s %+v", access(), res)
	}
	// readonly is assigned write, so write opens it even though its hint
	// says read-only.
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"})
	if err != nil || res.IsError || access() != "write" {
		t.Fatalf("readonly assigned write: %s %v %+v", access(), err, res)
	}
	e.auth.RevokeGrant(p.ID, "gr", "write")
	e.auth.Grant(p.ID, "gr", "read")
	if res, _ := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"}); !res.IsError {
		t.Fatal("read opened a tool assigned write")
	}

	e.auth.Grant(p.ID, "gr", "danger")
	if res := echo(); res.IsError {
		t.Fatalf("the named grant: %+v", res)
	}
	e.auth.RevokeGrant(p.ID, "gr", "read")
	if res, _ := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"}); !res.IsError {
		t.Fatal("a named grant opened a tool outside it")
	}
}

// TestGrantedUnassignedModes checks the policy for tools no assignment
// names: closed hides and refuses them, and one grant covers them all.
func TestGrantedUnassignedModes(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("gr", "modern", core.KindGranted)
	setPolicy := func(g core.ToolGrants) {
		srv, _, _ := e.cat.Server(context.Background(), "gr")
		srv.Revision++
		srv.ToolGrants = g
		e.cat.SetServer(srv)
	}
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "gr")
	cs := e.connect(tok, "2025-11-25", nil)
	ctx := ctxT(t)
	listed := func() []string {
		res, err := cs.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range res.Tools {
			if strings.HasPrefix(tool.Name, "gr__") {
				names = append(names, tool.Name)
			}
		}
		return names
	}
	call := func(name string) (*sdk.CallToolResult, error) {
		return cs.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: map[string]any{"text": "x"}})
	}
	all := listed()
	if !slices.Contains(all, "gr__echo") || !slices.Contains(all, "gr__readonly") {
		t.Fatalf("by-hint listing %v", all)
	}

	// Closed: only readonly, assigned read, is listed and callable.
	setPolicy(core.ToolGrants{Unassigned: core.GrantClosed, Tools: map[string]string{"readonly": "read"}})
	e.auth.Grant(p.ID, "gr", "read")
	e.auth.Grant(p.ID, "gr", "write")
	if got := listed(); !slices.Equal(got, []string{"gr__readonly"}) {
		t.Fatalf("closed listing %v", got)
	}
	calls := len(e.auth.Calls())
	res, err := call("gr__echo")
	if err == nil && !res.IsError {
		t.Fatal("a closed tool answered")
	}
	if last := e.auth.Calls()[len(e.auth.Calls())-1]; len(e.auth.Calls()) > calls && last.Capability != nil {
		t.Fatalf("a closed tool asked for %s", last.Capability.Payload)
	}
	if res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "gr__readonly"}); err != nil || res.IsError {
		t.Fatalf("assigned tool on a closed server: %v %+v", err, res)
	}

	// One grant: every unassigned tool needs "extra", and only it.
	setPolicy(core.ToolGrants{Unassigned: "extra", Grants: []core.NamedGrant{{Name: "extra", Description: "The rest."}}, Tools: map[string]string{"readonly": "read"}})
	if got := listed(); !slices.Contains(got, "gr__echo") {
		t.Fatalf("one-grant listing %v", got)
	}
	if res, _ := call("gr__echo"); !res.IsError || !strings.Contains(toolText(t, res), `"access":"extra"`) {
		t.Fatalf("write opened a tool that needs extra: %+v", res)
	}
	e.auth.Grant(p.ID, "gr", "extra")
	if res, err := call("gr__echo"); err != nil || res.IsError {
		t.Fatalf("extra: %v %+v", err, res)
	}
}

// TestNebartvaKind checks that every request to a Nebartva-kind upstream
// carries an attestation for the caller, and tool calls an
// Idempotency-Key.
func TestNebartvaKind(t *testing.T) {
	for _, era := range []string{"modern", "legacy"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			f := e.httpFixture("nb", era, core.KindNebartva)
			tok, p := e.principal("alice")
			tokB, pB := e.principal("bob")
			e.cat.Assign(p.ID, "nb")
			e.cat.Assign(pB.ID, "nb")
			ctx := ctxT(t)
			cs := e.connect(tok, "2025-11-25", nil)
			if _, err := cs.ListTools(ctx, nil); err != nil {
				t.Fatal(err)
			}
			res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "nb__echo", Arguments: map[string]any{"text": "x"}})
			if err != nil || toolText(t, res) != "x" {
				t.Fatalf("call: %v %+v", err, res)
			}
			csB := e.connect(tokB, "", nil)
			if _, err := csB.CallTool(ctx, &sdk.CallToolParams{Name: "nb__echo", Arguments: map[string]any{"text": "y"}}); err != nil {
				t.Fatal(err)
			}
			if era == "legacy" {
				waitFor(t, "upstream GET stream", func() bool { return f.StreamCount() > 0 })
			}
			reqs := f.Requests()
			if len(reqs) == 0 {
				t.Fatalf("no upstream requests recorded")
			}
			seen := map[string]bool{}
			for _, r := range reqs {
				v := r.Header.Get("Nebartva-Request")
				if !strings.HasPrefix(v, "attested:ilekun.alice:svc-nb:") && !strings.HasPrefix(v, "attested:ilekun.bob:svc-nb:") {
					t.Fatalf("%s %s lacks a caller attestation: %q", r.HTTPMethod, r.Method, v)
				}
				seen[strings.Split(v, ":")[1]] = true
				if r.Method == "tools/call" && r.Header.Get("Idempotency-Key") == "" {
					t.Fatalf("tools/call without Idempotency-Key")
				}
			}
			if !seen["ilekun.alice"] || !seen["ilekun.bob"] {
				t.Fatalf("attestations not per principal: %v", seen)
			}
			e.engine().mu.Lock()
			n := len(e.engine().conns)
			e.engine().mu.Unlock()
			if n != 2 {
				t.Fatalf("expected one connection per principal, got %d", n)
			}
			if len(e.att.Calls()) < len(reqs) {
				t.Fatalf("attester called %d times for %d requests", len(e.att.Calls()), len(reqs))
			}
		})
	}
}

// TestStdioCrashRestart checks that a crashed stdio child is restarted.
func TestStdioCrashRestart(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			e.stdioFixture("st", era)
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, "st")
			cs := e.connect(tok, "2025-11-25", nil)
			ctx := ctxT(t)
			if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "st__echo", Arguments: map[string]any{"text": "a"}}); err != nil {
				t.Fatal(err)
			}
			res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "st__crash"})
			if err == nil && !res.IsError {
				t.Fatalf("crash call succeeded")
			}
			start := time.Now()
			waitFor(t, "restart", func() bool {
				res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "st__echo", Arguments: map[string]any{"text": "b"}})
				return err == nil && !res.IsError && toolText(t, res) == "b"
			})
			if time.Since(start) < 500*time.Millisecond {
				t.Logf("restart was quicker than the backoff floor")
			}
			h := e.engine().Health()
			if len(h) != 1 || h[0].Alias != "st" || !h[0].Connected || h[0].LastError == "" {
				t.Fatalf("health after restart: %+v", h)
			}
		})
	}
}

// TestResourceSubscriptions checks legacy resources/subscribe and modern
// listen resourceSubscriptions against both upstream eras.
func TestResourceSubscriptions(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		for _, cv := range []string{"2025-11-25", ""} {
			t.Run(era+"/"+cv, func(t *testing.T) {
				e := newEnv(t)
				f := e.httpFixture("rs", era, core.KindOpen)
				tok, p := e.principal("alice")
				e.cat.Assign(p.ID, "rs")
				got := make(chan string, 4)
				cs := e.connect(tok, cv, &sdk.ClientOptions{ResourceUpdatedHandler: func(_ context.Context, r *sdk.ResourceUpdatedNotificationRequest) {
					got <- r.Params.URI
				}})
				ctx := ctxT(t)
				if _, err := cs.ListTools(ctx, nil); err != nil {
					t.Fatal(err)
				}
				if err := cs.Subscribe(ctx, &sdk.SubscribeParams{URI: "rs+fixture://docs/a"}); err != nil {
					t.Fatal(err)
				}
				waitFor(t, "upstream subscription", func() bool { return f.Subscribed("fixture://docs/a") })
				if cv == "2025-11-25" {
					waitFor(t, "client stream", func() bool {
						ss, _ := e.engine().hub.snapshot(p.ID)
						return len(ss) == 1
					})
				}
				f.UpdateResource("fixture://docs/a")
				select {
				case u := <-got:
					if u != "rs+fixture://docs/a" {
						t.Fatalf("updated uri %q", u)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("no resources/updated")
				}
			})
		}
	}
}

// TestProgressAndLogging checks progress token mapping and log filtering
// for both client eras.
func TestProgressAndLogging(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		t.Run(era, func(t *testing.T) {
			e := newEnv(t)
			e.httpFixture("pl", era, core.KindOpen)
			tok, p := e.principal("alice")
			e.cat.Assign(p.ID, "pl")

			// Modern client: progress with its own token, logs at its level.
			h, body := modern(1, "tools/call", map[string]any{"name": "pl__slow", "arguments": map[string]any{"ms": 200}}, nil)
			body["params"].(map[string]any)["_meta"].(map[string]any)["progressToken"] = "tok-1"
			r := e.post(tok, h, body)
			var progress int
			for _, m := range r.msgs {
				if m.Method == "notifications/progress" {
					progress++
					if wire.MustObject(m.Params).String("progressToken") != "tok-1" {
						t.Fatalf("progress token not restored: %s", m.Params)
					}
				}
			}
			if progress == 0 || r.last().Result == nil {
				t.Fatalf("modern progress: %d notifications, %+v", progress, r.last())
			}
			h, body = modern(2, "tools/call", map[string]any{"name": "pl__log", "arguments": map[string]any{}}, nil)
			body["params"].(map[string]any)["_meta"].(map[string]any)[wire.MetaLogLevel] = "info"
			levels := logLevelsIn(e.post(tok, h, body))
			if !slices.Equal(levels, []string{"info", "error"}) {
				t.Fatalf("modern log levels %v", levels)
			}
			h, body = modern(3, "tools/call", map[string]any{"name": "pl__log", "arguments": map[string]any{}}, nil)
			if levels := logLevelsIn(e.post(tok, h, body)); len(levels) != 0 {
				t.Fatalf("modern logs without logLevel: %v", levels)
			}

			// Legacy client: session level.
			sid := legacyInit(t, e, tok, nil)
			sh := map[string]string{"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
			call := func(id int) rawResp {
				return e.post(tok, sh, map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": "pl__log", "arguments": map[string]any{}}})
			}
			if levels := logLevelsIn(call(4)); !slices.Equal(levels, []string{"info", "error"}) {
				t.Fatalf("legacy default levels %v", levels)
			}
			e.post(tok, sh, map[string]any{"jsonrpc": "2.0", "id": 5, "method": "logging/setLevel", "params": map[string]any{"level": "error"}})
			if levels := logLevelsIn(call(6)); !slices.Equal(levels, []string{"error"}) {
				t.Fatalf("legacy error level %v", levels)
			}
		})
	}
}

func logLevelsIn(r rawResp) []string {
	var out []string
	for _, m := range r.msgs {
		if m.Method == "notifications/message" {
			out = append(out, wire.MustObject(m.Params).String("level"))
		}
	}
	return out
}

// TestCancellation checks that a legacy client's notifications/cancelled
// reaches the upstream call.
func TestCancellation(t *testing.T) {
	e := newEnv(t)
	f := e.httpFixture("cn", "legacy", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "cn")
	cs := e.connect(tok, "2025-11-25", nil)
	if _, err := cs.ListTools(ctxT(t), nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = cs.CallTool(ctx, &sdk.CallToolParams{Name: "cn__slow", Arguments: map[string]any{"ms": 8000}})
	}()
	waitFor(t, "call in flight", func() bool { return f.ToolCalls("slow") == 1 })
	cancel()
	wg.Wait()
	waitFor(t, "upstream cancellation", func() bool { return f.Cancelled() == 1 })
}

// TestElicitationDecline checks that clients without elicitation get a
// decline in every era combination.
func TestElicitationDecline(t *testing.T) {
	for _, era := range []string{"legacy", "modern"} {
		for _, cv := range []string{"2025-11-25", ""} {
			t.Run(era+"/"+cv, func(t *testing.T) {
				e := newEnv(t)
				e.httpFixture("el", era, core.KindOpen)
				tok, p := e.principal("alice")
				e.cat.Assign(p.ID, "el")
				cs := e.connect(tok, cv, nil)
				res, err := cs.CallTool(ctxT(t), &sdk.CallToolParams{Name: "el__ask"})
				if era == "modern" {
					// A modern upstream sees the client's own capabilities
					// (no elicitation) and refuses with -32021.
					if err == nil && !res.IsError {
						t.Fatalf("expected an error, got %+v", res)
					}
					return
				}
				if err != nil || toolText(t, res) != "declined" {
					t.Fatalf("decline: %v %+v", err, res)
				}
			})
		}
	}
}

// TestRequestStateTampering checks that a sealed requestState can't be
// replayed by another principal or altered.
func TestRequestStateTampering(t *testing.T) {
	e := newEnv(t)
	e.httpFixture("rq", "modern", core.KindOpen)
	tok, p := e.principal("alice")
	tokB, pB := e.principal("bob")
	e.cat.Assign(p.ID, "rq")
	e.cat.Assign(pB.ID, "rq")
	caps := map[string]any{"elicitation": map[string]any{}}
	h, body := modern(1, "tools/call", map[string]any{"name": "rq__ask", "arguments": map[string]any{}}, caps)
	res := resultOf(t, e.post(tok, h, body))
	if res.String("resultType") != "input_required" {
		t.Fatalf("expected input_required: %s", res.Raw())
	}
	state := res.String("requestState")
	if state == "" || state == "fixture-state" {
		t.Fatalf("upstream requestState not sealed: %q", state)
	}
	retry := func(token, st string) rawResp {
		h, body := modern(2, "tools/call", map[string]any{
			"name": "rq__ask", "arguments": map[string]any{}, "requestState": st,
			"inputResponses": map[string]any{"who": map[string]any{"action": "accept", "content": map[string]any{"name": "z"}}},
		}, caps)
		return e.post(token, h, body)
	}
	if r := retry(tokB, state); r.last().Error == nil || r.last().Error.Code != wire.CodeInvalidParams {
		t.Fatalf("foreign principal replay: %s", r.body)
	}
	if r := retry(tok, state[:len(state)-2]+"AA"); r.last().Error == nil {
		t.Fatalf("tampered state accepted")
	}
	r := retry(tok, state)
	out := resultOf(t, r)
	if !strings.Contains(string(out["content"]), "hello z") {
		t.Fatalf("retry: %s", out.Raw())
	}
}

// TestBuiltins checks that built-in servers are listed, namespaced and
// called with their capability.
func TestBuiltins(t *testing.T) {
	e := newEnv(t)
	b := &testBuiltin{}
	e.mu.Lock()
	e.eng.builtins["ilekun"] = b
	e.mu.Unlock()
	tok, alice := e.principal("alice")
	cs := e.connect(tok, "", nil)
	ctx := ctxT(t)
	tools, err := cs.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 2 || tools.Tools[0].Name != "ilekun__assign_server" {
		t.Fatalf("built-in tools: %v %+v", err, tools)
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "ilekun__list_servers"})
	if err != nil || toolText(t, res) != "servers" {
		t.Fatalf("built-in call: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "ilekun__assign_server", Arguments: map[string]any{"server": "x"}})
	if text := toolText(t, res); err != nil || !res.IsError || !strings.Contains(text, `"type":"ilekun.profile.assign"`) || !strings.Contains(text, `"allow_target_subset":true`) ||
		!strings.Contains(text, "may list more targets") {
		t.Fatalf("built-in denial: %v %+v", err, res)
	}
	e.auth.Grant(alice.ID, "*", "type:ilekun.profile.assign")
	res, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "ilekun__assign_server", Arguments: map[string]any{"server": "x"}})
	if err != nil || res.IsError {
		t.Fatalf("built-in call after the grant: %v %+v", err, res)
	}
}

type testBuiltin struct{}

func (testBuiltin) Alias() string                                { return "ilekun" }
func (testBuiltin) Visible(context.Context, core.Principal) bool { return true }
func (testBuiltin) Tools(context.Context, core.Principal) ([]json.RawMessage, error) {
	return []json.RawMessage{
		json.RawMessage(`{"name":"list_servers","inputSchema":{"type":"object"}}`),
		json.RawMessage(`{"name":"assign_server","inputSchema":{"type":"object"}}`),
	}, nil
}
func (testBuiltin) Call(_ context.Context, _ core.Inbound, name string, _ json.RawMessage) (json.RawMessage, error) {
	return json.RawMessage(`{"content":[{"type":"text","text":"servers"}]}`), nil
}
func (testBuiltin) Capability(name string, _ json.RawMessage) *core.Capability {
	if name == "assign_server" {
		return &core.Capability{Type: "ilekun.profile.assign", Payload: json.RawMessage(`{"identities":["alice"],"servers":["x"]}`), AllowTargetSubset: true}
	}
	return nil
}
