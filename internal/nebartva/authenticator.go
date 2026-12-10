package nebartva

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

const (
	// tokenPrefix starts every Ilekun bearer token.
	tokenPrefix = "ilk_"
	// tokenLength is the prefix and 43 base64url characters (32 bytes).
	tokenLength = len(tokenPrefix) + 43

	capabilityServer = "ilekun.server"
)

// identityReasons are Nebartva deny reasons that mean the attestation
// itself was not accepted, so no principal was verified.
var identityReasons = map[string]bool{
	"request_attestation_invalid": true,
	"request_binding_mismatch":    true,
	"replay_conflict":             true,
	"replay_detected":             true,
}

// Authenticator implements core.Authenticator.
type Authenticator struct {
	client *Client
	tokens core.TokenDirectory
}

var _ core.Authenticator = (*Authenticator)(nil)

// NewAuthenticator authenticates agents through client and token principals
// through tokens.
func NewAuthenticator(client *Client, tokens core.TokenDirectory) *Authenticator {
	return &Authenticator{client: client, tokens: tokens}
}

// Authenticate implements core.Authenticator. A request carries exactly one
// credential: one Authorization header with an ilk_ bearer token, or one
// Nebartva-Request header. Anything else is core.ErrUnauthenticated.
func (a *Authenticator) Authenticate(ctx context.Context, r *http.Request, body []byte, capability *core.Capability) (core.Inbound, core.Decision, error) {
	authorization := headerValues(r.Header, "Authorization")
	attestation := headerValues(r.Header, mint.RequestHeader)
	if len(authorization)+len(attestation) != 1 {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	in := core.Inbound{Method: r.Method, PathQuery: inboundPathQuery(r), Header: r.Header.Clone(), Body: body}
	if len(authorization) == 1 {
		return a.token(ctx, in, authorization[0], capability)
	}
	return a.agent(ctx, in, attestation[0], capability)
}

func (a *Authenticator) token(ctx context.Context, in core.Inbound, header string, capability *core.Capability) (core.Inbound, core.Decision, error) {
	token, ok := bearerToken(header)
	if !ok {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	principal, found, err := a.tokens.ResolveToken(ctx, token)
	if err != nil {
		return core.Inbound{}, core.Decision{}, fmt.Errorf("resolving bearer token: %w", err)
	}
	if !found {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	if err := a.client.checkTokenPrincipal(principal); err != nil {
		return core.Inbound{}, core.Decision{}, err
	}
	in.Principal = principal
	if capability == nil {
		return in, core.Decision{}, nil
	}
	decision, err := a.client.authorizeTokenPrincipal(ctx, in, *capability)
	if err != nil {
		// The same convention as the platform's bearer authenticator: the
		// principal is known, the capability could not be checked.
		return in, core.Decision{Allowed: false}, err
	}
	return in, decision, nil
}

func (a *Authenticator) agent(ctx context.Context, in core.Inbound, attestation string, capability *core.Capability) (core.Inbound, core.Decision, error) {
	if !a.client.Configured() {
		return core.Inbound{}, core.Decision{}, core.ErrNebartvaUnavailable
	}
	facts := nebartvaresource.RequestFacts{Method: in.Method, Target: in.PathQuery, Path: pathOf(in.PathQuery), Header: in.Header, Body: in.Body}
	// Ilekun chooses authenticate or authorize itself, so the mode is stated
	// explicitly and discovery is never classified. Naming the request's own
	// MCP path is what makes the package's refusal of a service identity
	// (403 service_identity_http_only) apply to the profile endpoint too:
	// Authorize and Authenticate always compare against the default paths, and
	// /mcp/p/<profile> is not one of them.
	options := []nebartvaresource.Option{nebartvaresource.WithDiscoveryMode(nebartvaresource.DiscoveryAuthenticate)}
	if capability != nil {
		// Ilekun's registration permits the verified principal on denials
		// (expose_principal_on_denial), so a denied agent stays identified
		// for its profile, session, visible servers and audit.
		options[0] = nebartvaresource.WithDiscoveryMode(nebartvaresource.DiscoveryAuthorize)
		options = append(options, nebartvaresource.WithCapability(resourceCapability(*capability)), nebartvaresource.WithPrincipalOnDenial())
	}
	if path := mcpPathOf(in.PathQuery); path != "" {
		options = append(options, nebartvaresource.WithDiscoveryOptions(nebartvaresource.DiscoveryOptions{Paths: []string{path}}))
	}
	verified, err := a.client.resource.Verify(ctx, facts, options...)
	var principal nebartvaresource.Principal
	var decision core.Decision
	if capability == nil {
		if err != nil {
			return core.Inbound{}, core.Decision{}, verifyError(err)
		}
		principal = verified.Authentication.Principal
	} else {
		denial, denied := nebartvaresource.AsError(err)
		switch {
		case err == nil:
			authorization := verified.Authorization
			principal = authorization.Principal
			decision = core.Decision{Allowed: true, GrantID: authorization.GrantID, ExpiresAt: unixSeconds(authorization.ExpiresAt)}
		case denied && denial.Category == nebartvaresource.CategoryGrantRequired && !identityReasons[denial.Reason] && denial.Principal != nil:
			// Nebartva verified the attestation, consumed its jti for Ilekun
			// and named the caller, then denied the grant. The denial comes
			// back before the package's own service-identity refusal, which
			// only guards an allow, so a verified service identity has to be
			// turned away here: otherwise it would proceed into profile,
			// session and server handling as an agent.
			if nebartvaresource.IsServiceIdentityID(denial.Principal.AgentID) {
				return core.Inbound{}, core.Decision{}, core.ErrServiceIdentityHTTPOnly
			}
			principal = *denial.Principal
			decision = core.Decision{Allowed: false, Reason: safeReason(denial.Reason)}
		default:
			// An identity refusal, or a denial without a principal, leaves the
			// caller unidentified.
			return core.Inbound{}, core.Decision{}, verifyError(err)
		}
	}
	// The identity is the principal Nebartva verified, never the attestation's
	// own claims. Token principals are resolved only through their bearer
	// token, so a revoked token or disabled principal can never authenticate
	// another way; relayed attestations are refused on this path.
	if strings.HasPrefix(principal.AgentID, a.client.cfg.AgentIDPrefix) || principal.RuntimeID == a.client.cfg.RuntimeID || principal.RelayID != "" {
		return core.Inbound{}, core.Decision{}, core.ErrUnauthenticated
	}
	in.Principal = core.Principal{Kind: core.PrincipalAgent, ID: principal.AgentID, RuntimeID: principal.RuntimeID}
	in.Attestation = attestation
	// Nebartva accepted the attestation and consumed its jti for Ilekun, so
	// it may be relayed while it is valid; the relay checks its expiry.
	a.client.verified.add(attestation, a.client.now().Unix()+maximumAttestationLifetime, a.client.now())
	return in, decision, nil
}

// maximumAttestationLifetime is the longest a request attestation lives
// (Nebartva's limit, in seconds).
const maximumAttestationLifetime = 60

// verifyError maps a resource package failure: an attestation Nebartva did
// not accept is core.ErrUnauthenticated, everything else (outage, malformed
// answer, refused binding) core.ErrNebartvaUnavailable or unauthenticated.
func verifyError(err error) error {
	resourceErr, ok := nebartvaresource.AsError(err)
	if !ok {
		return fmt.Errorf("%w: %v", core.ErrNebartvaUnavailable, err)
	}
	switch resourceErr.Category {
	case nebartvaresource.CategoryAttestationRequired, nebartvaresource.CategoryHeadersInvalid, nebartvaresource.CategoryIdentityInvalid, nebartvaresource.CategoryReplayDetected, nebartvaresource.CategoryRequestInvalid:
		return fmt.Errorf("%w: %s", core.ErrUnauthenticated, resourceErr.Category)
	case nebartvaresource.CategoryGrantRequired:
		return fmt.Errorf("%w: %s", core.ErrUnauthenticated, safeReason(resourceErr.Reason))
	case nebartvaresource.CategoryServiceIdentityHTTPOnly:
		// A Nebartva service identity on an MCP path: no grant makes it right,
		// so it is an unauthenticated caller rather than an unavailable
		// authority, and the caller cannot fix it by retrying.
		return core.ErrServiceIdentityHTTPOnly
	}
	return fmt.Errorf("%w: %s", core.ErrNebartvaUnavailable, resourceErr.Category)
}

func resourceCapability(capability core.Capability) nebartvaresource.Capability {
	return nebartvaresource.Capability{Type: capability.Type, Payload: capability.Payload, AllowTargetSubset: capability.AllowTargetSubset}
}

func unixSeconds(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	seconds := t.Unix()
	return &seconds
}

// pathOf is the path of a request target, for the resource package's
// routing field (Ilekun always chooses authenticate or authorize itself).
func pathOf(target string) string {
	path, _, _ := strings.Cut(target, "?")
	return path
}

// mcpPathOf is the path to name in the resource package's discovery options
// when a request target is served as MCP, and "" when it is not. Ilekun
// serves the MCP endpoint at /mcp and one profile at /mcp/p/<profile>; the
// package matches paths exactly, so the request's own path is what applies.
func mcpPathOf(target string) string {
	path := pathOf(target)
	if path == "/mcp" {
		return path
	}
	if profile, ok := strings.CutPrefix(path, core.ProfilePathPrefix); ok && core.ValidProfileName(profile) {
		return path
	}
	return ""
}

// safeReason keeps a Nebartva reason only when it is a plain code that can be
// shown to a caller: lower-case letters, digits and underscores.
func safeReason(value string) string {
	if len(value) > 128 {
		return "denied"
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' {
			return "denied"
		}
	}
	return value
}

// bearerToken extracts an ilk_ token from an Authorization header value.
func bearerToken(header string) (string, bool) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || len(token) != tokenLength || !strings.HasPrefix(token, tokenPrefix) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[len(tokenPrefix):])
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return token, true
}

// checkTokenPrincipal rejects a token principal the directory should never
// have returned, including one claiming the gateway's reserved ID.
func (c *Client) checkTokenPrincipal(p core.Principal) error {
	if p.Kind != core.PrincipalToken || !c.IsTokenPrincipalID(p.ID) || p.ID == c.GatewayPrincipal().ID || p.TokenID == "" || len(p.TokenID) > 512 || (p.RuntimeID != "" && p.RuntimeID != c.cfg.RuntimeID) {
		return errors.New("nebartva: token directory returned an invalid principal")
	}
	return nil
}

// authorizeTokenPrincipal asks Nebartva whether a token principal holds
// capability, with an attestation of the inbound request that Ilekun signs
// for itself. A read on a granted server is also allowed by a write grant,
// so a denied read is asked again as a write.
func (c *Client) authorizeTokenPrincipal(ctx context.Context, in core.Inbound, capability core.Capability) (core.Decision, error) {
	binding, err := requestBinding(in.Method, in.PathQuery, in.Header, in.Body)
	if err != nil {
		return core.Decision{Reason: "request_binding_invalid"}, nil
	}
	decision, err := c.authorizeTokenOnce(ctx, in, binding, capability)
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" {
		return decision, err
	}
	write, ok := writeCapability(capability)
	if !ok {
		return decision, nil
	}
	second, err := c.authorizeTokenOnce(ctx, in, binding, write)
	if err != nil || !second.Allowed {
		return decision, err
	}
	return second, nil
}

// authorizeTokenOnce asks with an attestation Ilekun mints for the token
// principal over the exact inbound request. The ask is by session, which
// the token principal's agent-scoped grants cover.
func (c *Client) authorizeTokenOnce(ctx context.Context, in core.Inbound, binding mint.RequestBinding, capability core.Capability) (core.Decision, error) {
	if !c.Configured() {
		return core.Decision{}, core.ErrNebartvaUnavailable
	}
	attestation, err := c.tokenAttestation(in.Principal, c.cfg.ServiceID, binding)
	if err != nil {
		return core.Decision{}, err
	}
	facts := nebartvaresource.RequestFacts{Method: in.Method, Target: in.PathQuery, Path: pathOf(in.PathQuery), Header: in.Header, Body: in.Body}
	authorization, err := c.resource.Authorize(ctx, facts, nebartvaresource.WithAttestation(attestation), nebartvaresource.WithCapability(resourceCapability(capability)))
	if denial, ok := nebartvaresource.AsError(err); ok && denial.Category == nebartvaresource.CategoryGrantRequired {
		return core.Decision{Allowed: false, Reason: safeReason(denial.Reason)}, nil
	}
	if err != nil {
		return core.Decision{}, verifyError(err)
	}
	if authorization.Principal.AgentID != in.Principal.ID {
		return core.Decision{}, fmt.Errorf("%w: principal mismatch", core.ErrNebartvaUnavailable)
	}
	return core.Decision{Allowed: true, GrantID: authorization.GrantID, ExpiresAt: unixSeconds(authorization.ExpiresAt)}, nil
}

// writeCapability returns the write form of an ilekun.server read
// capability.
func writeCapability(capability core.Capability) (core.Capability, bool) {
	if capability.Type != capabilityServer {
		return core.Capability{}, false
	}
	var payload serverPayload
	if decodeStrict(capability.Payload, 4096, &payload) != nil || payload.Access != "read" {
		return core.Capability{}, false
	}
	payload.Access = "write"
	return core.Capability{Type: capabilityServer, Payload: json.RawMessage(marshalPayload(payload))}, true
}
