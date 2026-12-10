package nebartva

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// The agent registry. Ilekun keeps no list of agents of its own:
// it reads Nebartva's, so an agent identity cannot exist in Ilekun without
// existing in Nebartva. The operator enables that read per service with the
// list_agents capability.

// agentListTimeout bounds one GET /v1/agents, as the shared resource package
// bounds its own service calls.
const agentListTimeout = 10 * time.Second

// maxAgentListBytes bounds the answer. Only ordinary agents are listed, at
// most 64 characters of ID each, so a megabyte is thousands of them.
const maxAgentListBytes = 1 << 20

// agentIDPattern matches what Nebartva registers as an agent ID. An answer
// naming anything else is malformed and denies.
var agentIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// Agent is one agent Nebartva registers: core.Agent as GET /v1/agents
// reports it. Enabled is false for a registered agent its operator disabled,
// which still exists but cannot call anything.
type Agent = core.Agent

var _ core.AgentDirectory = (*Client)(nil)

// ErrAgentListNotPermitted is core's sentinel for a refused agent list; the
// errors ListAgents returns for that case wrap it.
var ErrAgentListNotPermitted = core.ErrAgentListNotPermitted

// agentListAnswer is GET /v1/agents' body: the ordinary agents, sorted,
// including the disabled ones.
type agentListAnswer struct {
	// Agents is a pointer so an answer without the list is malformed
	// rather than read as "no agents".
	Agents *[]struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	} `json:"agents"`
}

// ListAgents reads GET /v1/agents with Ilekun's service credential: the
// agents Nebartva registers, enabled and disabled alike. It is the answer to
// which agent identities exist.
//
// Every failure denies, with an error that says why: core.ErrNebartvaUnavailable
// when Nebartva is not configured, unreachable, answers 401, 503 or anything
// else unexpected, and an error wrapping ErrAgentListNotPermitted when the
// operator has not enabled list_agents for Ilekun's service. Callers fail
// closed; nothing here ever reads as "the agent does not exist".
func (c *Client) ListAgents(ctx context.Context) ([]core.Agent, error) {
	if !c.Configured() {
		return nil, core.ErrNebartvaUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, agentListTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+"/v1/agents", nil)
	if err != nil {
		return nil, fmt.Errorf("nebartva: the agent list request could not be built: %w", core.ErrNebartvaUnavailable)
	}
	request.Header.Set("Authorization", "Bearer "+c.cfg.ServiceToken)
	request.Header.Set("Accept", "application/json")
	transport := c.cfg.Transport
	if transport == nil {
		transport = authorityTransport(c.resourceConfig.CAPEM)
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       agentListTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("nebartva: %w", core.ErrNebartvaUnavailable)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAgentListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("nebartva: the agent list could not be read: %w", core.ErrNebartvaUnavailable)
	}
	if len(data) > maxAgentListBytes {
		return nil, fmt.Errorf("nebartva: the agent list exceeds %d bytes: %w", maxAgentListBytes, core.ErrNebartvaUnavailable)
	}
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, fmt.Errorf("nebartva: enable the list_agents capability for service %q in Nebartva's operator console to let Ilekun read its agents: %w", c.cfg.ServiceID, ErrAgentListNotPermitted)
	case http.StatusUnauthorized, http.StatusServiceUnavailable:
		return nil, fmt.Errorf("nebartva: %s: %w", agentListRefusal(data), core.ErrNebartvaUnavailable)
	default:
		return nil, fmt.Errorf("nebartva: the agent list answered %d: %w", response.StatusCode, core.ErrNebartvaUnavailable)
	}
	var answer agentListAnswer
	if err := decodeStrict(data, maxAgentListBytes, &answer); err != nil {
		return nil, fmt.Errorf("nebartva: the agent list is not valid: %w", core.ErrNebartvaUnavailable)
	}
	if answer.Agents == nil {
		return nil, fmt.Errorf("nebartva: the agent list answer has no agents: %w", core.ErrNebartvaUnavailable)
	}
	agents := make([]core.Agent, 0, len(*answer.Agents))
	for _, a := range *answer.Agents {
		if !agentIDPattern.MatchString(a.ID) {
			return nil, fmt.Errorf("nebartva: the agent list names an invalid agent ID: %w", core.ErrNebartvaUnavailable)
		}
		agents = append(agents, core.Agent{ID: a.ID, Enabled: a.Enabled})
	}
	slices.SortFunc(agents, func(x, y core.Agent) int { return strings.Compare(x.ID, y.ID) })
	return agents, nil
}

// agentListRefusal is Nebartva's error code in a refused answer's body
// ({"error":{"code":...,"message":...}}, the service listener's usual
// shape), or a bare description when the body carries none. Only the code is
// repeated: it is a short identifier, while the message is Nebartva's prose.
func agentListRefusal(data []byte) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &body) == nil && idPattern.MatchString(body.Error.Code) {
		return "the agent list was refused with " + body.Error.Code
	}
	return "the agent list was refused"
}
