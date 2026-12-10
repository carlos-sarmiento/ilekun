package core

import (
	"context"
	"errors"
	"fmt"
)

// Ilekun has no agent list of its own: the agents that exist are
// exactly the ones Nebartva registers. internal/nebartva reads them from
// Nebartva's GET /v1/agents with Ilekun's service credential; the operator
// enables that read per service with the list_agents capability.
//
// Everything that needs to know whether an agent exists asks an
// AgentDirectory, and every failure denies: an unreachable Nebartva, a
// refused list or a missing configuration never degrades into accepting an
// arbitrary agent ID. Request-time authentication is separate and unchanged:
// Nebartva still verifies each agent's signature per request.

// Agent is one agent Nebartva registers. Enabled is false for a registered
// agent its operator disabled: it still exists, and keeps its profiles and
// assignments, but Nebartva refuses its calls.
type Agent struct {
	ID      string
	Enabled bool
}

// AgentDirectory answers which agents Nebartva registers. Implementations
// return ErrNebartvaUnavailable when Nebartva is not configured or cannot be
// reached, and a distinct error when Nebartva refuses the list; a nil
// directory means the same. Every caller fails closed on an error instead of
// guessing, so nobody can create an identity Nebartva does not know.
type AgentDirectory interface {
	ListAgents(ctx context.Context) ([]Agent, error)
}

// ErrUnknownAgent means Nebartva does not register that agent ID.
var ErrUnknownAgent = errors.New("agent is not registered in Nebartva")

// ErrAgentListNotPermitted means Nebartva refused Ilekun's read of its agent
// registry because the operator has not enabled the list_agents capability
// for Ilekun's service. It is distinct from ErrNebartvaUnavailable so the
// operator is told what to change rather than that the authority is down.
var ErrAgentListNotPermitted = errors.New("the agent list is not permitted for this service")

// ListAgents reads the whole registry, failing closed: a nil directory, an
// unreachable Nebartva or a refused list is an error, never an empty list a
// caller could misread as "these agents exist".
func ListAgents(ctx context.Context, dir AgentDirectory) ([]Agent, error) {
	if dir == nil {
		return nil, fmt.Errorf("Nebartva is not configured, so Ilekun cannot tell which agents exist: %w", ErrNebartvaUnavailable)
	}
	agents, err := dir.ListAgents(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read the agent registry from Nebartva: %w", err)
	}
	return agents, nil
}

// RequireAgent denies unless Nebartva registers the agent ID id, enabled or
// not. It is the one reading of "does this agent exist" that every creation
// and assignment path shares.
func RequireAgent(ctx context.Context, dir AgentDirectory, id string) error {
	agents, err := ListAgents(ctx, dir)
	if err != nil {
		return fmt.Errorf("%s: %w", id, err)
	}
	if !ContainsAgent(agents, id) {
		return fmt.Errorf("%s is not registered in Nebartva: agents are registered in Nebartva's operator console, and appear in Ilekun on their own: %w", id, ErrUnknownAgent)
	}
	return nil
}

// ContainsAgent reports whether the registry lists id.
func ContainsAgent(agents []Agent, id string) bool {
	for _, a := range agents {
		if a.ID == id {
			return true
		}
	}
	return false
}
