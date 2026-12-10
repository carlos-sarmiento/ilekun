package nebartva

import (
	"context"
	"fmt"

	"github.com/carlos-sarmiento/ilekun/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

const capabilityMCPAccess = "ilekun.mcp.access"

type mcpAccessPayload struct {
	Server string `json:"server"`
}

func (c *Client) validateMCPAccess(ctx context.Context, cat Directory, request validationRequest) (validationResponse, error) {
	var p mcpAccessPayload
	if filetransfers.DecodeStrict(request.Payload, &p) != nil || !store.ValidAlias(p.Server) || store.ReservedAlias(p.Server) {
		return reject(rejection{code: "capability_invalid"}), nil
	}
	srv, found, err := cat.Server(ctx, p.Server)
	if err != nil {
		return validationResponse{}, err
	}
	if !found || !srv.Enabled || !srv.TemporaryAccessAllowed() {
		return reject(rejection{code: "capability_invalid"}), nil
	}
	o := request.Requested
	if o.Scope != "agent" {
		return reject(rejection{code: "scope_unsupported"}), nil
	}
	if o.Standing {
		return reject(rejection{code: "standing_unsupported"}), nil
	}
	if o.TTLSeconds == nil || *o.TTLSeconds < 1 || *o.TTLSeconds > manageMaxTTL {
		return reject(rejection{code: "ttl_out_of_range", maxTTL: manageMaxTTL}), nil
	}
	o.Label = ""
	options := []option{}
	for _, seconds := range []int64{hour, 8 * hour, manageMaxTTL} {
		if seconds != *o.TTLSeconds {
			ttl := seconds
			options = append(options, option{Label: fmt.Sprintf("Agent, %d hours", seconds/hour), Scope: "agent", TTLSeconds: &ttl})
		}
	}
	return validationResponse{Valid: true, CanonicalType: capabilityMCPAccess, CanonicalPayload: marshalPayload(p), RequestedOption: &o, ApprovalOptions: options,
		AdditionalData: marshalPayload(struct {
			Server      string `json:"server"`
			Description string `json:"description"`
		}{srv.Alias, srv.Description}),
		Display: &display{Title: bounded(fmt.Sprintf("Temporary MCP access: %s", srv.DisplayName), 160), Summary: fmt.Sprintf("Lets %s activate the MCP server %q across its eligible Ilekun sessions for the approved duration (maximum 24 hours). The MCP's operation permissions are still required.", request.AgentID, srv.Alias)}}, nil
}
