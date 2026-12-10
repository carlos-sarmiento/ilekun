package nebartva

import (
	"context"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

var _ core.HTTPTransferSigner = (*Client)(nil)

// SignHTTPTransfer signs a digest-bound transfer request without receiving file
// bytes. Registration, assignment, profile and access policy are the engine's
// responsibility; the receiving service still authorizes the bound domain grant.
func (c *Client) SignHTTPTransfer(_ context.Context, in core.Inbound, serviceID, method, pathQuery, contentType, bodySHA256, idempotencyKey string) (string, int64, error) {
	if !c.Configured() {
		return "", 0, core.ErrNebartvaUnavailable
	}
	if !idPattern.MatchString(serviceID) || serviceID == c.cfg.ServiceID {
		return "", 0, filetransfers.ErrInvalid
	}
	input := filetransfers.SignRequest{Server: "resource", Method: method, PathQuery: pathQuery,
		ContentType: contentType, BodySHA256: bodySHA256, IdempotencyKey: idempotencyKey}
	if input.Validate("read_write") != nil && (!core.ValidHTTPRoute(method+" "+pathQuery) || filetransfers.ValidateDigest(bodySHA256) != nil || contentType != "application/json" || idempotencyKey == "") {
		return "", 0, filetransfers.ErrInvalid
	}
	binding := mint.RequestBinding{Method: method, PathQuery: pathQuery,
		Headers: map[string]string{}, BodySHA256: bodySHA256,
		IdempotencyKey: idempotencyKey}
	if contentType != "" {
		binding.Headers["content-type"] = contentType
	}
	if idempotencyKey != "" {
		binding.Headers["idempotency-key"] = idempotencyKey
	}
	if !validBinding(binding) {
		return "", 0, filetransfers.ErrInvalid
	}
	expires := c.now().Unix() + attestationLifetime
	var token string
	var err error
	switch in.Principal.Kind {
	case core.PrincipalToken:
		if err = c.checkTokenPrincipal(in.Principal); err == nil {
			token, err = c.tokenAttestation(in.Principal, serviceID, binding)
		}
	case core.PrincipalAgent:
		token, err = c.relayedAttestation(in, serviceID, binding)
	default:
		return "", 0, core.ErrUnauthenticated
	}
	if err != nil {
		return "", 0, err
	}
	return token, expires, nil
}
