package mcp

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/builtin/access"
	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

type temporaryKey struct {
	kind             core.PrincipalKind
	principal, alias string
}
type temporaryActivation struct {
	key       temporaryKey
	revision  int64
	grantID   string
	expiresAt *int64
	timer     *time.Timer
}

// temporaryRegistry contains activation references, never authorization allows.
type temporaryRegistry struct {
	mu      sync.Mutex
	entries map[temporaryKey]*temporaryActivation
	closed  bool
	wg      sync.WaitGroup
	slots   chan struct{}
}

func temporaryID(p core.Principal, alias string) temporaryKey {
	return temporaryKey{p.Kind, p.ID, alias}
}
func (e *Engine) grantReader() core.GrantStatusReader { return e.opts.GrantStatus }
func (e *Engine) TemporaryActive(p core.Principal, srv core.Server) bool {
	e.temporary.mu.Lock()
	defer e.temporary.mu.Unlock()
	a := e.temporary.entries[temporaryID(p, srv.Alias)]
	return srv.TemporaryAccessAllowed() && a != nil && a.revision == srv.Revision
}
func (e *Engine) temporarySnapshot(p core.Principal) []*temporaryActivation {
	e.temporary.mu.Lock()
	defer e.temporary.mu.Unlock()
	var out []*temporaryActivation
	for key, a := range e.temporary.entries {
		if key.kind == p.Kind && key.principal == p.ID {
			out = append(out, a)
		}
	}
	return out
}
func (e *Engine) notifyTemporary(id string) {
	ctx, cancel := context.WithTimeout(e.ctx, listTimeout)
	defer cancel()
	keys, err := e.opts.Catalog.CatalogsAssigned(ctx, id, access.Alias)
	if err != nil {
		return
	}
	for _, key := range keys {
		e.hub.listChangedAll(key, allKinds)
	}
}
func (e *Engine) removeTemporary(a *temporaryActivation) {
	e.temporary.mu.Lock()
	if e.temporary.entries[a.key] != a {
		e.temporary.mu.Unlock()
		return
	}
	delete(e.temporary.entries, a.key)
	if a.timer != nil {
		a.timer.Stop()
	}
	e.temporary.mu.Unlock()
	e.notifyTemporary(a.key.principal)
}
func (e *Engine) clearTemporary(id, alias string) {
	e.temporary.mu.Lock()
	var removed []*temporaryActivation
	for key, a := range e.temporary.entries {
		if (id == "" || key.principal == id) && (alias == "" || key.alias == alias) {
			removed = append(removed, a)
		}
	}
	e.temporary.mu.Unlock()
	for _, a := range removed {
		e.removeTemporary(a)
	}
}
func (e *Engine) temporaryStatus(ctx context.Context, id string) (core.GrantStatus, error) {
	reader := e.grantReader()
	if reader == nil {
		return core.GrantStatus{}, core.ErrNebartvaUnavailable
	}
	select {
	case e.temporary.slots <- struct{}{}:
		defer func() { <-e.temporary.slots }()
	case <-ctx.Done():
		return core.GrantStatus{}, ctx.Err()
	}
	status, err := reader.GrantStatus(ctx, id)
	if err == nil && (status.GrantID != id || (status.Active && status.RevokedAt != nil)) {
		err = core.ErrNebartvaUnavailable
	}
	return status, err
}

// armTemporaryLocked is called with the registry lock held. Timers only run
// at the authority's reported expiry; they do not scan for newly approved grants.
func (e *Engine) armTemporaryLocked(a *temporaryActivation) {
	if a.expiresAt == nil || e.temporary.closed {
		return
	}
	delay := max(time.Until(time.Unix(*a.expiresAt, 0)), time.Second)
	a.timer = time.AfterFunc(delay, func() {
		e.temporary.mu.Lock()
		if e.temporary.closed || e.temporary.entries[a.key] != a {
			e.temporary.mu.Unlock()
			return
		}
		e.temporary.wg.Add(1)
		e.temporary.mu.Unlock()
		defer e.temporary.wg.Done()
		ctx, cancel := context.WithTimeout(e.ctx, listTimeout)
		defer cancel()
		status, err := e.temporaryStatus(ctx, a.grantID)
		if err != nil || !status.Active {
			e.removeTemporary(a)
			return
		}
		// Publish a replacement immutable record. In-flight checks on an old
		// record cannot resurrect it after the timer updates the binding.
		e.temporary.mu.Lock()
		if e.temporary.entries[a.key] == a && !e.temporary.closed {
			next := &temporaryActivation{key: a.key, revision: a.revision, grantID: a.grantID, expiresAt: status.ExpiresAt}
			e.temporary.entries[a.key] = next
			e.armTemporaryLocked(next)
		}
		e.temporary.mu.Unlock()
	})
}
func (e *Engine) ActivateTemporary(ctx context.Context, p core.Principal, srv core.Server, dec core.Decision) (string, error) {
	if (p.Kind != core.PrincipalAgent && p.Kind != core.PrincipalToken) || !dec.Allowed || dec.GrantID == "" || e.grantReader() == nil {
		return "", errors.New("temporary_access_unavailable")
	}
	eligible, err := e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), access.Alias)
	if err != nil || !eligible {
		return "", errors.New("temporary_access_unavailable")
	}
	latest, found, err := e.opts.Catalog.Server(ctx, srv.Alias)
	if err != nil || !found || !latest.Enabled || !latest.TemporaryAccessAllowed() || latest.Revision != srv.Revision {
		return "", errors.New("server_not_available")
	}
	assigned, err := e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), srv.Alias)
	if err != nil {
		return "", err
	}
	if assigned {
		return "already_assigned", nil
	}
	a := &temporaryActivation{key: temporaryID(p, srv.Alias), revision: srv.Revision, grantID: dec.GrantID}
	if dec.ExpiresAt != nil {
		expiry := *dec.ExpiresAt
		a.expiresAt = &expiry
	}
	e.temporary.mu.Lock()
	if e.temporary.closed {
		e.temporary.mu.Unlock()
		return "", errors.New("engine_closed")
	}
	old := e.temporary.entries[a.key]
	if old != nil && old.revision == a.revision && old.grantID == a.grantID {
		e.temporary.mu.Unlock()
		return "already_active", nil
	}
	if old != nil && old.timer != nil {
		old.timer.Stop()
	}
	e.temporary.entries[a.key] = a
	e.armTemporaryLocked(a)
	e.temporary.mu.Unlock()
	e.notifyTemporary(p.ID)
	return "activated", nil
}

// requireServerAccess gates one protected step. An actual assignment always
// retains its existing path; temporary access performs its own fresh lookup.
func (e *Engine) requireServerAccess(ctx context.Context, p core.Principal, srv core.Server) error {
	latest, found, err := e.opts.Catalog.Server(ctx, srv.Alias)
	if err != nil {
		return errors.New("temporary_access_unavailable")
	}
	if !found || !latest.Enabled || latest.Revision != srv.Revision {
		return errors.New("server_not_available")
	}
	assigned, err := e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), srv.Alias)
	if err != nil {
		return errors.New("temporary_access_unavailable")
	}
	if assigned {
		return nil
	}
	if !latest.TemporaryAccessAllowed() {
		return errors.New("temporary_access_disabled")
	}
	eligible, err := e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), access.Alias)
	if err != nil || !eligible {
		return errors.New("temporary_access_not_activated")
	}
	e.temporary.mu.Lock()
	a := e.temporary.entries[temporaryID(p, srv.Alias)]
	e.temporary.mu.Unlock()
	if a == nil || a.revision != srv.Revision {
		return errors.New("temporary_access_not_activated")
	}
	status, err := e.temporaryStatus(ctx, a.grantID)
	if err != nil {
		return errors.New("temporary_access_unavailable")
	}
	if !status.Active {
		e.removeTemporary(a)
		return errors.New("temporary_access_expired_or_revoked")
	}
	// Re-read policy after the network boundary. The record pointer is its
	// local generation; a replacement never inherits this lookup's decision.
	eligible, err = e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), access.Alias)
	if err != nil || !eligible {
		return errors.New("temporary_access_not_activated")
	}
	latest, found, err = e.opts.Catalog.Server(ctx, srv.Alias)
	if err != nil || !found || !latest.Enabled || !latest.TemporaryAccessAllowed() || latest.Revision != srv.Revision {
		return errors.New("server_not_available")
	}
	e.temporary.mu.Lock()
	current := e.temporary.entries[a.key] == a && !e.temporary.closed
	e.temporary.mu.Unlock()
	if !current {
		return errors.New("temporary_access_not_activated")
	}
	return nil
}
func temporaryDenied(alias string, err error) *wire.Error {
	return wire.Errorf(codeGrantRequired, "Temporary MCP access denied: %s", err.Error()).WithData(map[string]any{"service": "ilekun", "type": access.Capability, "payload": map[string]string{"server": alias}, "reason": err.Error()})
}
func (e *Engine) temporaryCatalog(ctx context.Context, p core.Principal, out map[string]catalogEntry) error {
	eligible, err := e.opts.Catalog.IsAssigned(ctx, p.CatalogKey(), access.Alias)
	if err != nil {
		return err
	}
	if !eligible {
		return nil
	}
	for _, a := range e.temporarySnapshot(p) {
		if _, assigned := out[a.key.alias]; assigned {
			continue
		}
		srv, found, err := e.opts.Catalog.Server(ctx, a.key.alias)
		if err != nil {
			return err
		}
		if found && srv.Enabled && srv.TemporaryAccessAllowed() && srv.Revision == a.revision {
			out[srv.Alias] = catalogEntry{server: srv}
		}
	}
	return nil
}
func (e *Engine) closeTemporary() {
	e.temporary.mu.Lock()
	e.temporary.closed = true
	for _, a := range e.temporary.entries {
		if a.timer != nil {
			a.timer.Stop()
		}
	}
	e.temporary.entries = map[temporaryKey]*temporaryActivation{}
	e.temporary.mu.Unlock()
	e.temporary.wg.Wait()
}
func (e *Engine) temporaryChanged(ctx context.Context, ch core.Change) {
	switch ch.Kind {
	case core.ChangeServer:
		srv, found, err := e.opts.Catalog.Server(ctx, ch.Alias)
		if err != nil {
			return
		}
		e.temporary.mu.Lock()
		var stale []*temporaryActivation
		for _, a := range e.temporary.entries {
			if a.key.alias == ch.Alias && (!found || !srv.Enabled || !srv.TemporaryAccessAllowed() || a.revision != srv.Revision) {
				stale = append(stale, a)
			}
		}
		e.temporary.mu.Unlock()
		for _, a := range stale {
			e.removeTemporary(a)
		}
	case core.ChangePrincipal:
		id, profile := core.SplitCatalogKey(ch.PrincipalID)
		if profile != "" {
			keys, err := e.opts.Catalog.CatalogsAssigned(ctx, id, access.Alias)
			if err != nil || len(keys) != 0 {
				return
			}
		}
		e.clearTemporary(id, "")
	case core.ChangeAssignment:
		if ch.Alias != access.Alias {
			return
		}
		id, _ := core.SplitCatalogKey(ch.PrincipalID)
		keys, err := e.opts.Catalog.CatalogsAssigned(ctx, id, access.Alias)
		if err == nil && len(keys) == 0 {
			e.clearTemporary(id, "")
		}
	}
}
