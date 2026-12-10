// Package bearer is the authenticator Ilekun uses when Nebartva is not
// configured: token principals only, checked against the TokenDirectory.
//
// Nebartva agent attestations are rejected as unauthenticated, because only
// Nebartva can verify them. Every capability check is denied with
// core.ErrNebartvaUnavailable, so granted servers and management changes
// fail closed.
package bearer

import (
	"context"
	"net/http"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// UnavailableReason is the Decision.Reason of every capability check.
const UnavailableReason = "Nebartva is not configured on this Ilekun; grant checks are unavailable"

// Authenticator implements core.Authenticator for bearer tokens.
type Authenticator struct {
	tokens core.TokenDirectory
}

var _ core.Authenticator = (*Authenticator)(nil)

// New returns an Authenticator resolving tokens through tokens.
func New(tokens core.TokenDirectory) *Authenticator {
	return &Authenticator{tokens: tokens}
}

// Authenticate implements core.Authenticator.
//
// It returns core.ErrUnauthenticated when the request has no valid bearer
// token. When capability is non-nil and the token is valid, it returns the
// filled Inbound, a denying Decision and core.ErrNebartvaUnavailable.
func (a *Authenticator) Authenticate(ctx context.Context, r *http.Request, body []byte, capability *core.Capability) (core.Inbound, core.Decision, error) {
	token, ok := BearerToken(r.Header)
	if !ok {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	p, found, err := a.tokens.ResolveToken(ctx, token)
	if err != nil {
		return core.Inbound{}, core.Decision{}, err
	}
	if !found {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	in := core.Inbound{
		Principal: p,
		Method:    r.Method,
		PathQuery: r.URL.RequestURI(),
		Header:    r.Header.Clone(),
		Body:      body,
	}
	if capability != nil {
		return in, core.Decision{Allowed: false, Reason: UnavailableReason}, core.ErrNebartvaUnavailable
	}
	return in, core.Decision{}, nil
}

// BearerToken extracts the token of a single "Authorization: Bearer"
// header. Several Authorization headers are refused.
func BearerToken(h http.Header) (string, bool) {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// Unavailable is the core.Attester used without Nebartva: every attestation
// fails with core.ErrNebartvaUnavailable, so nebartva kind upstreams fail
// closed.
type Unavailable struct{}

var _ core.Attester = Unavailable{}

// AttestUpstream implements core.Attester.
func (Unavailable) AttestUpstream(context.Context, core.Inbound, string, *http.Request, []byte) (string, error) {
	return "", core.ErrNebartvaUnavailable
}
