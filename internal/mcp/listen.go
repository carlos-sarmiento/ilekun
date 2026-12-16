package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// serveListen answers a modern subscriptions/listen with a long-lived SSE
// stream.
func (e *Engine) serveListen(rc *reqCtx) {
	filter := rc.params.Obj("notifications")
	var taskIDs, uris []string
	_ = json.Unmarshal(filter["taskIds"], &taskIDs)
	_ = json.Unmarshal(filter["resourceSubscriptions"], &uris)
	if len(taskIDs) > 0 && !rc.hasTasks() {
		rc.reply(nil, wire.Errorf(wire.CodeMissingCapability, "Missing required client capability").
			WithData(map[string]any{"requiredCapabilities": map[string]any{"extensions": map[string]any{wire.ExtTasks: map[string]any{}}}}))
		return
	}
	l := &listenStream{
		principal: rc.p,
		id:        rc.msg.ID,
		kinds:     map[listKind]bool{},
		uris:      map[string]bool{},
		tasks:     map[string]bool{},
		done:      make(chan struct{}),
		graceful:  make(chan struct{}),
	}
	honored := wire.Object{}
	for k, field := range map[listKind]string{kindTools: "toolsListChanged", kindPrompts: "promptsListChanged", kindResources: "resourcesListChanged"} {
		if filter.Bool(field) {
			l.kinds[k] = true
			honored.Set(field, true)
		}
	}
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		rc.reply(nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable"))
		return
	}
	subID := fmt.Sprintf("l:%p", l)
	type sub struct {
		c   *upConn
		uri string
	}
	var subs []sub
	var okURIs []string
	for _, u := range uris {
		alias, up, ok := splitURI(u)
		ent, inCat := cat[alias]
		if !ok || !inCat || ent.builtin != nil {
			continue
		}
		if err := e.requireServerAccess(rc.ctx, rc.p, ent.server); err != nil {
			continue
		}
		c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile)
		if err != nil {
			continue
		}
		if err := e.addSub(rc.ctx, c, up, subID, listenSubscriber{l}, e.callSigner(ent.server, rc.in)); err != nil {
			continue
		}
		subs = append(subs, sub{c, up})
		l.mu.Lock()
		l.uris[u] = true
		l.mu.Unlock()
		okURIs = append(okURIs, u)
	}
	if len(uris) > 0 {
		honored.Set("resourceSubscriptions", nonNil(okURIs))
	}
	var okTasks []string
	watched := map[*upConn]bool{}
	for _, id := range taskIDs {
		t, ok := rc.lookupTask(id)
		if !ok {
			continue
		}
		ent, inCat := cat[t.Alias]
		if !inCat || ent.builtin != nil {
			continue
		}
		if e.requireServerAccess(rc.ctx, rc.p, ent.server) != nil {
			continue
		}
		l.tasks[id] = true
		okTasks = append(okTasks, id)
		if c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile); err == nil {
			watched[c] = true
		}
	}
	if len(taskIDs) > 0 {
		honored.Set("taskIds", nonNil(okTasks))
	}

	w := wire.NewSSEWriter(rc.out.w, http.StatusOK)
	// Nothing may write to the response once the handler returns.
	defer w.Close()
	ack := wire.Object{}
	ack.Set("notifications", honored)
	l.start(w, ack)
	e.hub.addListen(l)
	for c := range watched {
		e.watchTasks(c)
	}
	defer func() {
		e.hub.removeListen(l)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, s := range subs {
			e.removeSub(ctx, s.c, s.uri, subID, nil)
		}
		for c := range watched {
			e.watchTasks(c)
		}
	}()

	tick := time.NewTicker(keepAliveInterval)
	defer tick.Stop()
	for {
		select {
		case <-rc.ctx.Done():
			return
		case <-l.done:
			select {
			case <-l.graceful:
				res := wire.Object{}
				res.Set("resultType", "complete")
				res.Set("_meta", map[string]any{wire.MetaSubscriptionID: l.id})
				_ = l.w.Send(wire.NewResult(l.id, res.Raw()).Encode())
			default:
			}
			l.w.Close()
			return
		case <-tick.C:
			if l.w.Comment() != nil {
				return
			}
		}
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// subKey is one upstream resource subscription on one connection.
type subKey struct {
	conn connKey
	uri  string // upstream URI
}

// subscriber receives resources/updated for an exposed URI.
type subscriber interface {
	updated(exposed string)
}

type listenSubscriber struct{ l *listenStream }

func (s listenSubscriber) updated(exposed string) {
	if s.l.watchesURI(exposed) {
		p := wire.Object{}
		p.Set("uri", exposed)
		s.l.send("notifications/resources/updated", p)
	}
}

type sessionSubscriber struct {
	e   *Engine
	sid string
}

func (s sessionSubscriber) updated(exposed string) {
	if st := s.e.hub.session(s.sid); st != nil {
		p := wire.Object{}
		p.Set("uri", exposed)
		st.send(wire.NewNotification("notifications/resources/updated", p.Raw()))
	}
}

// addSub registers a subscriber and subscribes upstream on the first one
// (once per server connection).
func (e *Engine) addSub(ctx context.Context, c *upConn, uri, id string, s subscriber, sign upstream.SignFunc) error {
	k := subKey{c.key, uri}
	e.mu.Lock()
	set := e.subs[k]
	first := len(set) == 0
	if set == nil {
		set = map[string]subscriber{}
		e.subs[k] = set
	}
	set[id] = s
	e.mu.Unlock()
	if !first {
		return nil
	}
	if err := c.client.Subscribe(ctx, uri, sign); err != nil {
		e.mu.Lock()
		delete(e.subs[k], id)
		if len(e.subs[k]) == 0 {
			delete(e.subs, k)
		}
		e.mu.Unlock()
		return err
	}
	return nil
}

// removeSub drops a subscriber and unsubscribes upstream after the last.
func (e *Engine) removeSub(ctx context.Context, c *upConn, uri, id string, sign upstream.SignFunc) {
	k := subKey{c.key, uri}
	e.mu.Lock()
	set := e.subs[k]
	delete(set, id)
	last := len(set) == 0
	if last {
		delete(e.subs, k)
	}
	cur := e.conns[c.key]
	e.mu.Unlock()
	if last && cur != nil {
		_ = cur.client.Unsubscribe(ctx, uri, sign)
	}
}

// resourceUpdated fans an upstream resources/updated out to subscribers.
func (e *Engine) resourceUpdated(c *upConn, uri string) {
	key := c.key
	e.mu.Lock()
	targets := map[string]subscriber{}
	for id, s := range e.subs[subKey{key, uri}] {
		targets[id] = s
	}
	e.mu.Unlock()
	exposed := exposeURI(key.alias, uri)
	ctx, cancel := context.WithTimeout(e.ctx, listTimeout)
	defer cancel()
	for id, s := range targets {
		allowed := e.subscriberAllowed(ctx, key.alias, s)
		if !e.connectionCurrent(ctx, c) {
			return
		}
		if allowed {
			s.updated(exposed)
		} else {
			e.dropSubscriber(ctx, subKey{key, uri}, id)
		}
	}
}

// resubscribe re-establishes subscriptions on a replaced connection.
func (e *Engine) resubscribe(c *upConn) {
	e.mu.Lock()
	var uris []string
	for k := range e.subs {
		if k.conn == c.key {
			uris = append(uris, k.uri)
		}
	}
	e.mu.Unlock()
	if len(uris) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, 30*time.Second)
		defer cancel()
		for _, u := range uris {
			k := subKey{c.key, u}
			e.mu.Lock()
			targets := map[string]subscriber{}
			for id, s := range e.subs[k] {
				targets[id] = s
			}
			e.mu.Unlock()
			allowed := false
			for id, s := range targets {
				if e.subscriberAllowed(ctx, c.key.alias, s) {
					allowed = true
				} else {
					e.dropSubscriber(ctx, k, id)
				}
			}
			if allowed && e.connectionCurrent(ctx, c) {
				_ = c.client.Subscribe(ctx, u, nil)
			}
		}
	}()
}

// legacySubscribe handles resources/subscribe and resources/unsubscribe on
// a legacy session.
func (rc *reqCtx) legacySubscribe(subscribe bool) (json.RawMessage, *wire.Error) {
	e := rc.e
	exposed := rc.params.String("uri")
	alias, up, ok := splitURI(exposed)
	if !ok {
		return nil, errUnknown("resource", exposed)
	}
	cat, err := e.catalog(rc.ctx, rc.p)
	if err != nil {
		return nil, wire.Errorf(wire.CodeInternalError, "catalog unavailable")
	}
	ent, inCat := cat[alias]
	if !inCat || ent.builtin != nil {
		return nil, errUnknown("resource", exposed)
	}
	if err := e.requireServerAccess(rc.ctx, rc.p, ent.server); err != nil {
		return nil, temporaryDenied(ent.server.Alias, err)
	}
	c, err := e.conn(rc.ctx, ent.server, rc.p.ID, rc.p.Profile)
	if err != nil {
		return nil, upstreamErr(alias, err)
	}
	id := "s:" + rc.sess.ID
	sign := e.callSigner(ent.server, rc.in)
	if subscribe {
		if err := e.addSub(rc.ctx, c, up, id, sessionSubscriber{e, rc.sess.ID}, sign); err != nil {
			return nil, upstreamErr(alias, err)
		}
	} else {
		e.removeSub(rc.ctx, c, up, id, sign)
	}
	return json.RawMessage(`{}`), nil
}

// dropSessionSubs removes a deleted session's subscriptions.
func (e *Engine) dropSessionSubs(sid string) {
	id := "s:" + sid
	e.mu.Lock()
	var keys []subKey
	for k, set := range e.subs {
		if _, ok := set[id]; ok {
			keys = append(keys, k)
		}
	}
	e.mu.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	for _, k := range keys {
		e.mu.Lock()
		c := e.conns[k.conn]
		e.mu.Unlock()
		if c == nil {
			e.mu.Lock()
			delete(e.subs[k], id)
			if len(e.subs[k]) == 0 {
				delete(e.subs, k)
			}
			e.mu.Unlock()
			continue
		}
		e.removeSub(ctx, c, k.uri, id, nil)
	}
}

// Subscriber principals come from authenticated streams, never URI or task data.
func (e *Engine) subscriberAllowed(ctx context.Context, alias string, s subscriber) bool {
	var p core.Principal
	switch s := s.(type) {
	case listenSubscriber:
		p = s.l.principal
	case sessionSubscriber:
		st := e.hub.session(s.sid)
		if st == nil {
			return false
		}
		p = st.principal
	default:
		return false
	}
	return e.principalServerAllowed(ctx, p, alias)
}
func (e *Engine) principalServerAllowed(ctx context.Context, p core.Principal, alias string) bool {
	srv, found, err := e.opts.Catalog.Server(ctx, alias)
	return err == nil && found && e.requireServerAccess(ctx, p, srv) == nil
}
func (e *Engine) dropSubscriber(ctx context.Context, k subKey, id string) {
	e.mu.Lock()
	delete(e.subs[k], id)
	last := len(e.subs[k]) == 0
	if last {
		delete(e.subs, k)
	}
	c := e.conns[k.conn]
	e.mu.Unlock()
	if last && c != nil {
		_ = c.client.Unsubscribe(ctx, k.uri, nil)
	}
}
