package mcp

import (
	"slices"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Companion HTTP signing. A Nebartva-authorized server advertises
// its companion CLI's routes in its initialize capabilities; Ilekun signs
// exactly those, for the registration URL's own origin. It is always on:
// there is no operator policy. The attestation's audience is the
// registration's Nebartva service, so a server can only have requests to
// itself signed, and the service still checks its domain grants.

// companionEligible reports whether srv can advertise companion routes.
func companionEligible(srv core.Server) bool {
	return srv.Enabled && srv.Kind == core.KindNebartva && srv.Transport == core.TransportHTTP && srv.NebartvaService != "" && core.HTTPSOrigin(srv.URL) != ""
}

// noteCompanion records the companion routes srv advertised in caps, an
// initialize result's capabilities, and returns them. A server that
// advertises none, or a malformed extension, has none.
func (e *Engine) noteCompanion(srv core.Server, caps wire.Object) core.CompanionRoutes {
	if !companionEligible(srv) {
		return core.CompanionRoutes{}
	}
	routes, err := core.ParseCompanionRoutes(caps.Obj("extensions")[core.CompanionExtensionID])
	if err != nil {
		e.log.Warn("ignoring malformed companion-http advertisement", "alias", srv.Alias)
	}
	ad := core.CompanionRoutes{Routes: routes, Origin: core.HTTPSOrigin(srv.URL), SeenAt: time.Now()}
	e.mu.Lock()
	prev, seen := e.companion[srv.Alias]
	if _, tracked := e.health[srv.Alias]; tracked {
		e.companion[srv.Alias] = ad
	}
	e.mu.Unlock()
	// Log a first sighting only when it advertises something, and every
	// change after that.
	if (!seen && len(ad.Routes) > 0) || (seen && (!slices.Equal(prev.Routes, ad.Routes) || prev.Origin != ad.Origin)) {
		e.log.Info("companion routes advertised", "alias", srv.Alias, "origin", ad.Origin, "routes", ad.Routes)
	}
	return ad
}

// CompanionRoutes returns the server's last companion advertisement, if
// Ilekun has seen one since it started or the definition last changed.
func (e *Engine) CompanionRoutes(alias string) (core.CompanionRoutes, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ad, ok := e.companion[alias]
	return ad, ok
}

// callerCompanion reads the companion routes selected advertises on the
// caller's own connection, connecting it if needed. Signing fails closed
// when the server can't be reached.
func (rc *reqCtx) callerCompanion(selected core.Server) (core.CompanionRoutes, bool) {
	if !companionEligible(selected) {
		return core.CompanionRoutes{}, false
	}
	c, err := rc.e.conn(rc.ctx, selected, rc.p.ID, rc.p.Profile)
	if err != nil {
		return core.CompanionRoutes{}, false
	}
	if err := c.client.Connect(rc.ctx, rc.callOptions(c).Sign); err != nil {
		return core.CompanionRoutes{}, false
	}
	_, _, caps := c.client.Info()
	return rc.e.noteCompanion(selected, caps), true
}
