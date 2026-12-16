package mcp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// taskResult handles a CreateTaskResult from an upstream tools/call:
// clients with the Tasks extension get an Ilekun task ID;
// others get the final result, which Ilekun polls for.
func (rc *reqCtx) taskResult(ctx context.Context, t *target, obj wire.Object, o *upstream.CallOptions) (json.RawMessage, *wire.Error) {
	upID := obj.String("taskId")
	if upID == "" {
		return nil, wire.Errorf(wire.CodeInternalError, "upstream returned a task without an id")
	}
	if !rc.hasTasks() {
		return rc.pollTask(t, upID, obj, o)
	}
	task := core.Task{
		ID:             randomID(16),
		PrincipalID:    rc.p.CatalogKey(),
		Alias:          t.alias,
		UpstreamTaskID: upID,
		ExpiresAt:      taskExpiry(obj),
	}
	if err := rc.e.opts.Tasks.PutTask(ctx, task); err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "storing task failed")
	}
	obj.Set("taskId", task.ID)
	return obj.Raw(), nil
}

// taskExpiry keeps a mapping for the task's TTL plus an hour, or 7 days
// without one.
func taskExpiry(obj wire.Object) time.Time {
	if ms, ok := obj.Int("ttlMs"); ok && ms > 0 {
		return time.Now().Add(time.Duration(ms)*time.Millisecond + time.Hour)
	}
	return time.Now().Add(7 * 24 * time.Hour)
}

// pollTask drives an upstream task to completion for a client without the
// Tasks extension.
func (rc *reqCtx) pollTask(t *target, upID string, obj wire.Object, o *upstream.CallOptions) (json.RawMessage, *wire.Error) {
	// The client's own cancellation bounds the task, not the call timeout.
	ctx := rc.ctx
	c := t.conn
	po := *o
	po.OnRequest = nil
	for {
		if err := rc.e.requireServerAccess(ctx, rc.p, t.entry.server); err != nil {
			return nil, temporaryDenied(t.alias, err)
		}
		switch obj.String("status") {
		case "completed":
			return rewriteToolResult(t.alias, obj["result"]), nil
		case "failed":
			var we wire.Error
			if err := json.Unmarshal(obj["error"], &we); err == nil && we.Message != "" {
				return nil, &we
			}
			return nil, wire.Errorf(wire.CodeInternalError, "task failed: %s", obj.String("statusMessage"))
		case "cancelled":
			return nil, wire.Errorf(wire.CodeInternalError, "task was cancelled")
		case "input_required":
			responses, werr := rc.fulfill(ctx, obj.Obj("inputRequests"))
			if werr != nil {
				rc.cancelUpstreamTask(c, upID, &po)
				return nil, werr
			}
			up := wire.Object{}
			up.Set("taskId", upID)
			up.Set("inputResponses", responses)
			if err := rc.e.requireServerAccess(ctx, rc.p, t.entry.server); err != nil {
				return nil, temporaryDenied(t.alias, err)
			}
			if _, err := c.client.Call(ctx, "tasks/update", up.Raw(), &po); err != nil {
				return nil, upstreamErr(t.alias, err)
			}
		}
		interval := 500 * time.Millisecond
		if ms, ok := obj.Int("pollIntervalMs"); ok && ms > 0 {
			interval = min(max(time.Duration(ms)*time.Millisecond, 100*time.Millisecond), 5*time.Second)
		}
		select {
		case <-ctx.Done():
			rc.cancelUpstreamTask(c, upID, &po)
			return nil, wire.Errorf(wire.CodeInternalError, "request cancelled")
		case <-time.After(interval):
		}
		gp := wire.Object{}
		gp.Set("taskId", upID)
		if err := rc.e.requireServerAccess(ctx, rc.p, t.entry.server); err != nil {
			return nil, temporaryDenied(t.alias, err)
		}
		res, err := c.client.Call(ctx, "tasks/get", gp.Raw(), &po)
		if err != nil {
			if ctx.Err() != nil {
				rc.cancelUpstreamTask(c, upID, &po)
			}
			return nil, upstreamErr(t.alias, err)
		}
		obj = wire.MustObject(res)
	}
}

func (rc *reqCtx) cancelUpstreamTask(c *upConn, upID string, o *upstream.CallOptions) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := wire.Object{}
	p.Set("taskId", upID)
	_, _ = c.client.Call(ctx, "tasks/cancel", p.Raw(), o)
}

// lookupTask finds a task the caller owns on this path.
func (rc *reqCtx) lookupTask(id string) (core.Task, bool) {
	t, ok, err := rc.e.opts.Tasks.GetTask(rc.ctx, id)
	if err != nil || !ok || t.PrincipalID != rc.p.CatalogKey() || time.Now().After(t.ExpiresAt) {
		return core.Task{}, false
	}
	return t, true
}

// taskOp routes tasks/get, tasks/update and tasks/cancel by Ilekun task ID.
func (rc *reqCtx) taskOp(method string) (json.RawMessage, *wire.Error) {
	e := rc.e
	if !rc.hasTasks() {
		return nil, wire.Errorf(wire.CodeMissingCapability, "Missing required client capability").
			WithData(map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{wire.ExtTasks: map[string]any{}}}})
	}
	id := rc.params.String("taskId")
	task, ok := rc.lookupTask(id)
	if !ok {
		return nil, wire.Errorf(wire.CodeInvalidParams, "Failed to retrieve task: Task not found")
	}
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable")
	}
	ent, ok := cat[task.Alias]
	if !ok || ent.builtin != nil {
		return nil, wire.Errorf(wire.CodeInvalidParams, "Failed to retrieve task: Task not found")
	}
	// A granted server's task is checked against the grant on every
	// request, not only when the task was started: tasks/get needs read,
	// tasks/update and tasks/cancel write (capabilityFor).
	if rc.capability != nil && !rc.decision.Allowed {
		return rc.denied(method)
	}
	if err := e.requireServerAccess(rc.ctx, rc.p, ent.server); err != nil {
		return nil, temporaryDenied(ent.server.Alias, err)
	}
	c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile)
	if err != nil {
		return nil, upstreamErr(task.Alias, err)
	}
	params := rc.params.Clone()
	params.Set("taskId", task.UpstreamTaskID)
	o := rc.callOptions(c)
	ctx, cancel := context.WithTimeout(rc.ctx, callTimeout)
	defer cancel()
	res, err := c.client.Call(ctx, method, params.Raw(), o)
	if err != nil {
		return nil, upstreamErr(task.Alias, err)
	}
	return rewriteTask(task, res), nil
}

// rewriteTask puts the Ilekun task ID and exposed URIs into a task object.
func rewriteTask(task core.Task, res json.RawMessage) json.RawMessage {
	obj := wire.MustObject(res)
	if obj.Has("taskId") {
		obj.Set("taskId", task.ID)
	}
	if obj.Has("result") {
		obj.Set("result", rewriteToolResult(task.Alias, obj["result"]))
	}
	return obj.Raw()
}

// taskNotification rewrites an upstream notifications/tasks and delivers
// it to the task's owner.
func (e *Engine) taskNotification(c *upConn, params wire.Object) {
	alias := c.key.alias
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	task, ok, err := e.opts.Tasks.TaskByUpstream(ctx, alias, params.String("taskId"))
	if err != nil || !ok {
		return
	}
	if !e.taskOwnerAllowed(ctx, task) || !e.connectionCurrent(ctx, c) || !connServesTask(c.key, task) {
		return
	}
	out := wire.MustObject(rewriteTask(task, params.Raw()))
	meta := out.Obj("_meta")
	delete(meta, wire.MetaSubscriptionID)
	if len(meta) == 0 {
		delete(out, "_meta")
	} else {
		out.Set("_meta", meta)
	}
	e.hub.task(task.PrincipalID, task.ID, out)
}

// watchTasks recomputes the upstream task IDs a modern connection's listen
// stream asks about, from every open listen stream.
func (e *Engine) watchTasks(c *upConn) {
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	e.hub.mu.Lock()
	var ids []string
	for l := range e.hub.listens {
		for id := range l.tasks {
			ids = append(ids, id)
		}
	}
	e.hub.mu.Unlock()
	var up []string
	for _, id := range ids {
		t, ok, err := e.opts.Tasks.GetTask(ctx, id)
		if err == nil && ok && e.taskOwnerAllowed(ctx, t) && t.Alias == c.key.alias && connServesTask(c.key, t) {
			up = append(up, t.UpstreamTaskID)
		}
	}
	c.client.WatchTasks(up)
}

// connServesTask reports whether notifications for a task may arrive on the
// connection a task notification came in. A shared connection carries every
// principal's tasks; a connection keyed to a principal carries that
// principal's, and a per_profile connection carries only its own profile's.
func connServesTask(k connKey, t core.Task) bool {
	if k.principal == "" {
		return true
	}
	id, profile := core.SplitCatalogKey(t.PrincipalID)
	if id != k.principal {
		return false
	}
	return k.profile == "" || k.profile == profile
}

func (e *Engine) taskOwnerAllowed(ctx context.Context, task core.Task) bool {
	for _, p := range e.hub.principals() {
		if p.CatalogKey() == task.PrincipalID {
			return e.principalServerAllowed(ctx, p, task.Alias)
		}
	}
	return false
}
