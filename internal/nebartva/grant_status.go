package nebartva

import (
	"context"
	"errors"
	"fmt"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// GrantStatus checks the bound grant with its owning service credential
// through the shared resource package. It never consumes the caller's
// attestation or caches a status response. A grant the authority does not
// know for Ilekun is reported inactive.
func (c *Client) GrantStatus(ctx context.Context, id string) (core.GrantStatus, error) {
	if !c.Configured() {
		return core.GrantStatus{}, core.ErrNebartvaUnavailable
	}
	if id == "" || len(id) > 128 {
		return core.GrantStatus{}, fmt.Errorf("invalid grant ID")
	}
	status, err := c.resource.GrantStatus(ctx, id)
	if errors.Is(err, nebartvaresource.ErrGrantNotFound) {
		return core.GrantStatus{GrantID: id}, nil
	}
	if err != nil {
		return core.GrantStatus{}, core.ErrNebartvaUnavailable
	}
	if status.Active && status.RevokedAt != nil {
		return core.GrantStatus{}, core.ErrNebartvaUnavailable
	}
	return core.GrantStatus{GrantID: id, Active: status.Active, ExpiresAt: unixSeconds(status.ExpiresAt), RevokedAt: unixSeconds(status.RevokedAt)}, nil
}
