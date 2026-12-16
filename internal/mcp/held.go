package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// heldCall is a legacy upstream call held open while a modern client
// answers the upstream's elicitation through input_required.
type heldCall struct {
	id        string
	principal string
	t         *target
	method    string
	events    chan heldEvent
	cancel    context.CancelFunc
	out       atomic.Pointer[responder]
	o         *upstream.CallOptions

	mu   sync.Mutex
	cur  *heldRequest
	keyN int
	gen  int
}

type heldRequest struct {
	key   string
	msg   *wire.Message
	reply chan json.RawMessage
}

type heldEvent struct {
	req    *heldRequest
	result json.RawMessage
	err    error
}

// startHeld runs the upstream call detached from this HTTP request, so it
// can outlive an input_required answer.
func (rc *reqCtx) startHeld(t *target, method string, params wire.Object, o *upstream.CallOptions) (json.RawMessage, *wire.Error) {
	e := rc.e
	ctx, cancel := context.WithTimeout(e.ctx, callTimeout)
	hc := &heldCall{
		id:        randomID(16),
		principal: rc.p.CatalogKey(),
		t:         t,
		method:    method,
		events:    make(chan heldEvent, 8),
		cancel:    cancel,
	}
	hc.out.Store(rc.out)
	canElicit := rc.caps.Has("elicitation")
	ho := *o
	ho.OnNotify = func(m *wire.Message) {
		if out := hc.out.Load(); out != nil {
			rc.onNotifyTo(out, m)
		}
	}
	ho.OnRequest = func(ctx context.Context, m *wire.Message) (json.RawMessage, *wire.Error) {
		if m.Method != "elicitation/create" {
			return nil, wire.Errorf(wire.CodeMethodNotFound, "%s does not cross protocol eras", m.Method)
		}
		if !canElicit {
			return json.RawMessage(`{"action":"decline"}`), nil
		}
		hc.mu.Lock()
		hc.keyN++
		hr := &heldRequest{key: fmt.Sprintf("elicit-%d", hc.keyN), msg: m, reply: make(chan json.RawMessage, 1)}
		hc.mu.Unlock()
		select {
		case hc.events <- heldEvent{req: hr}:
		case <-ctx.Done():
			return nil, wire.Errorf(wire.CodeInternalError, "call ended")
		}
		t := time.NewTimer(elicitHoldTimeout)
		defer t.Stop()
		select {
		case r := <-hr.reply:
			return r, nil
		case <-t.C:
			return json.RawMessage(`{"action":"decline"}`), nil
		case <-ctx.Done():
			return nil, wire.Errorf(wire.CodeInternalError, "call ended")
		}
	}
	hc.o = &ho
	go func() {
		res, err := t.conn.client.Call(ctx, method, params.Raw(), &ho)
		select {
		case hc.events <- heldEvent{result: res, err: err}:
		case <-ctx.Done():
		}
	}()
	return rc.awaitHeld(hc)
}

func (rc *reqCtx) onNotifyTo(out *responder, m *wire.Message) {
	if m.Method == "notifications/message" {
		level := wire.MustObject(m.Params).String("level")
		if rc.logLevel == "" || !levelAtLeast(level, rc.logLevel) {
			return
		}
	}
	out.notify(m)
}

// awaitHeld waits for the held call's next event: an elicitation becomes
// an input_required answer, the final result ends the call.
func (rc *reqCtx) awaitHeld(hc *heldCall) (json.RawMessage, *wire.Error) {
	e := rc.e
	hc.out.Store(rc.out)
	select {
	case ev := <-hc.events:
		if ev.req != nil {
			hc.mu.Lock()
			hc.cur = ev.req
			hc.mu.Unlock()
			e.putHeld(hc)
			return rc.heldInputRequired(hc, ev.req), nil
		}
		hc.cancel()
		hc.out.Store(nil)
		if ev.err != nil {
			return nil, upstreamErr(hc.t.alias, ev.err)
		}
		return rc.postProcess(rc.ctx, hc.t, hc.method, ev.result, hc.o)
	case <-rc.ctx.Done():
		hc.cancel()
		return nil, wire.Errorf(wire.CodeInternalError, "request cancelled")
	}
}

func (rc *reqCtx) heldInputRequired(hc *heldCall, hr *heldRequest) json.RawMessage {
	reqs := wire.Object{}
	ir := wire.Object{}
	ir.Set("method", "elicitation/create")
	ir.Set("params", hr.msg.Params)
	reqs.Set(hr.key, ir)
	st := requestState{
		Alias: hc.t.alias, Principal: hc.principal, Method: hc.method, Name: hc.t.exposed,
		Held: hc.id, Expires: time.Now().Add(elicitHoldTimeout).Unix(),
	}
	res := wire.Object{}
	res.Set("resultType", "input_required")
	res.Set("inputRequests", reqs)
	res.Set("requestState", rc.e.seal.seal(st))
	return res.Raw()
}

// resumeHeld answers the held upstream elicitation with the client's
// response and waits for what comes next.
func (rc *reqCtx) resumeHeld(hc *heldCall, responses wire.Object) (json.RawMessage, *wire.Error) {
	if err := rc.e.requireServerAccess(rc.ctx, rc.p, hc.t.entry.server); err != nil {
		hc.cancel()
		return nil, temporaryDenied(hc.t.alias, err)
	}
	hc.mu.Lock()
	cur := hc.cur
	hc.mu.Unlock()
	if cur == nil {
		return nil, wire.Errorf(wire.CodeInvalidParams, "invalid requestState")
	}
	resp, ok := responses[cur.key]
	if !ok {
		rc.e.putHeld(hc)
		return rc.heldInputRequired(hc, cur), nil
	}
	hc.mu.Lock()
	hc.cur = nil
	hc.mu.Unlock()
	cur.reply <- resp
	return rc.awaitHeld(hc)
}

// putHeld parks a held call until the client retries; a call nobody
// resumes is cancelled.
func (e *Engine) putHeld(hc *heldCall) {
	hc.mu.Lock()
	hc.gen++
	gen := hc.gen
	hc.mu.Unlock()
	e.mu.Lock()
	e.held[hc.id] = hc
	e.mu.Unlock()
	time.AfterFunc(elicitHoldTimeout+time.Minute, func() {
		hc.mu.Lock()
		stale := hc.gen == gen
		hc.mu.Unlock()
		e.mu.Lock()
		expire := stale && e.held[hc.id] == hc
		if expire {
			delete(e.held, hc.id)
		}
		e.mu.Unlock()
		if expire {
			hc.cancel()
		}
	})
}

// takeHeld removes and returns a held call owned by principal.
func (e *Engine) takeHeld(id, principal string) *heldCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	hc := e.held[id]
	if hc == nil || hc.principal != principal {
		return nil
	}
	delete(e.held, id)
	return hc
}
