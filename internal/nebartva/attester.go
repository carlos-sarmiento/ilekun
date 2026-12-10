package nebartva

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

// ErrInboundExpired means an agent's inbound attestation, or its nested
// session assertion, is no longer valid, so Ilekun can no longer relay on
// its behalf. The agent has to send a new request.
var ErrInboundExpired = errors.New("nebartva: inbound attestation expired")

// ErrInboundUnverified means AttestUpstream was given an inbound
// attestation that this Client's Authenticator did not have Nebartva accept
// for Ilekun. Ilekun never relays an unverified attestation.
var ErrInboundUnverified = errors.New("nebartva: inbound attestation not verified by Ilekun")

var (
	_ core.Attester       = (*Client)(nil)
	_ core.AuthorityProxy = (*Client)(nil)
)

// AttestUpstream implements core.Attester. For an agent it
// mints a relayed attestation nesting in.Attestation; for a token principal,
// and for the gateway principal on a discovery request, a
// request attestation signed by Ilekun's signer nesting an issuer-signed
// session assertion. All bind req and body exactly and have audience
// serviceID.
func (c *Client) AttestUpstream(_ context.Context, in core.Inbound, serviceID string, req *http.Request, body []byte) (string, error) {
	if !c.Configured() {
		return "", core.ErrNebartvaUnavailable
	}
	if !idPattern.MatchString(serviceID) || serviceID == c.cfg.ServiceID {
		return "", errors.New("nebartva: invalid upstream service ID")
	}
	if req == nil || req.URL == nil {
		return "", errors.New("nebartva: no upstream request")
	}
	binding, err := requestBinding(req.Method, req.URL.RequestURI(), req.Header, body)
	if err != nil {
		return "", err
	}
	switch in.Principal.Kind {
	case core.PrincipalAgent:
		return c.relayedAttestation(in, serviceID, binding)
	case core.PrincipalToken:
		if err := c.checkTokenPrincipal(in.Principal); err != nil {
			return "", err
		}
		return c.tokenAttestation(in.Principal, serviceID, binding)
	case core.PrincipalGateway:
		if in.Principal != c.GatewayPrincipal() {
			return "", errors.New("nebartva: not Ilekun's gateway principal")
		}
		// The engine refuses these first; this keeps any other path from
		// getting a gateway attestation for more than discovery.
		if err := core.CheckDiscovery(req.Method, body); err != nil {
			return "", err
		}
		return c.tokenAttestation(in.Principal, serviceID, binding)
	default:
		return "", errors.New("nebartva: unknown principal kind")
	}
}

func (c *Client) relayedAttestation(in core.Inbound, serviceID string, binding mint.RequestBinding) (string, error) {
	inbound, err := parseInbound(in.Attestation)
	if err != nil || inbound.ServiceID != c.cfg.ServiceID || inbound.Local.AgentID != in.Principal.ID || inbound.Local.RuntimeID != in.Principal.RuntimeID {
		return "", errors.New("nebartva: inbound attestation does not match the principal")
	}
	now := c.now().Unix()
	// Nebartva evaluates the inbound token and its assertion as of the
	// relayed token's iat, which therefore has to fall inside both.
	if now >= inbound.ExpiresAt || now >= inbound.Local.ExpiresAt {
		return "", ErrInboundExpired
	}
	// Relay only what Nebartva accepted, and consumed, for Ilekun itself.
	if !c.verified.has(in.Attestation, c.now()) {
		return "", ErrInboundUnverified
	}
	jti, err := mint.NewJTI()
	if err != nil {
		return "", err
	}
	token, err := mint.RelayedAttestation(c.key, mint.RelayedAttestationClaims{
		RelayID:   c.cfg.RelayID,
		ServiceID: serviceID,
		Inbound:   in.Attestation,
		Request:   binding,
		JTI:       jti,
		IssuedAt:  now,
		ExpiresAt: now + attestationLifetime,
	})
	if err != nil {
		return "", fmt.Errorf("minting relayed attestation: %w", err)
	}
	return token, nil
}

// tokenAttestation mints a request attestation for a token principal or
// the gateway principal: Ilekun's issuer key signs the session assertion
// (session = token ID, or core.GatewaySessionID) and its signer key
// signs the attestation.
func (c *Client) tokenAttestation(p core.Principal, serviceID string, binding mint.RequestBinding) (string, error) {
	now := c.now().Unix()
	assertion, err := mint.LocalSession(c.key, mint.LocalSessionClaims{
		AgentID:   p.ID,
		SessionID: p.TokenID,
		RuntimeID: c.cfg.RuntimeID,
		IssuedAt:  now,
		ExpiresAt: now + assertionLifetime,
	})
	if err != nil {
		return "", fmt.Errorf("minting session assertion: %w", err)
	}
	jti, err := mint.NewJTI()
	if err != nil {
		return "", err
	}
	token, err := mint.RequestAttestation(c.key, mint.RequestAttestationClaims{
		SignerID:  c.cfg.SignerID,
		Assertion: assertion,
		ServiceID: serviceID,
		Request:   binding,
		JTI:       jti,
		IssuedAt:  now,
		ExpiresAt: now + attestationLifetime,
	})
	if err != nil {
		return "", fmt.Errorf("minting request attestation: %w", err)
	}
	return token, nil
}

// AuthorityURL implements core.AuthorityProxy: Nebartva's authority MCP.
func (c *Client) AuthorityURL() string {
	if c.cfg.URL == "" {
		return ""
	}
	return c.cfg.URL + "/mcp"
}

// AuthorityAttestation implements core.AuthorityProxy for an agent: the
// relayed attestation AttestUpstream mints, with Nebartva's authority as
// the audience. The agent's approval channel is Nebartva's to read
// from the nested session assertion; Ilekun adds nothing about it.
func (c *Client) AuthorityAttestation(ctx context.Context, in core.Inbound, req *http.Request, body []byte) (string, error) {
	if in.Principal.Kind != core.PrincipalAgent {
		return "", errors.New("nebartva: authority relay is for agents only")
	}
	return c.AttestUpstream(ctx, in, core.AuthorityServiceID, req, body)
}

// AuthorityHeaders implements core.AuthorityProxy. It returns an
// issuer-signed legacy Agent-Session token and an approval proof naming the
// operator channel (N2), both for token principal p.
func (c *Client) AuthorityHeaders(_ context.Context, p core.Principal) (http.Header, error) {
	if !c.Configured() {
		return nil, core.ErrNebartvaUnavailable
	}
	if err := c.checkTokenPrincipal(p); err != nil {
		return nil, err
	}
	now := c.now().Unix()
	session, err := mint.AgentSession(c.key, mint.AgentSessionClaims{AgentID: p.ID, SessionID: p.TokenID, IssuedAt: now})
	if err != nil {
		return nil, fmt.Errorf("minting agent session: %w", err)
	}
	channel := mint.OperatorChannel
	proof, err := mint.ApprovalSession(c.key, mint.ApprovalSessionClaims{
		AgentID:         p.ID,
		SessionID:       p.TokenID,
		RuntimeID:       c.cfg.RuntimeID,
		IssuedAt:        now,
		ExpiresAt:       now + assertionLifetime,
		ApprovalChannel: &channel,
	})
	if err != nil {
		return nil, fmt.Errorf("minting approval proof: %w", err)
	}
	header := http.Header{}
	header.Set(mint.AgentSessionHeader, session)
	header.Set(mint.ApprovalProofHeader, proof)
	return header, nil
}
