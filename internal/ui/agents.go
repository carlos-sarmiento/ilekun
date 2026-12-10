package ui

import (
	"context"
	"fmt"
	"slices"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// The agent panel. Ilekun keeps no list of agents of its own: the
// agents there are the ones Nebartva registers, read from it each time a page
// shows them. What Ilekun holds for an agent it can still see, so an agent
// Nebartva has dropped, or one an earlier Ilekun listed by hand, can be
// cleaned up instead of lingering unseen.
//
// A read that fails is shown as an error, never as an empty list: "no agents"
// and "Ilekun could not ask" must not look the same. Anything that would give
// an agent state of its own asks Nebartva again and denies on any failure.

// agentRow is one agent on the Principals page.
type agentRow struct {
	ID      string
	Enabled bool
	// State names what Ilekun holds for the agent, and is empty when it
	// holds nothing. Only then is there anything to remove.
	State string
}

// agentPanel is a page's view of the authority's agents and of Ilekun's own
// state for agents.
type agentPanel struct {
	// Agents are Nebartva's, sorted by ID. Empty with Error set.
	Agents []agentRow
	// IDs is Agents as plain IDs, for the profile form's picker.
	IDs []string
	// Error says why Agents is empty: Nebartva unreachable, or list_agents
	// not enabled for Ilekun's service.
	Error string
	// Strays are agents Ilekun holds state for that Nebartva does not list.
	// Empty with Error set: when the list could not be read, no agent is
	// known to be missing from it, so none is offered for removal.
	Strays []agentRow
}

// agentPanelData reads Nebartva's agents beside what the store holds for
// agents. The returned error is a store or read failure that should fail the
// page; a Nebartva refusal is not an error here but the panel's Error, which
// the page shows in the panel's place.
func (u *UI) agentPanelData(ctx context.Context) (agentPanel, error) {
	var panel agentPanel
	footprints, err := u.store.AgentFootprints(ctx)
	if err != nil {
		return panel, err
	}
	profiles, err := u.store.ListProfiles(ctx, "")
	if err != nil {
		return panel, err
	}
	assignments, err := u.store.ListAssignments(ctx, "")
	if err != nil {
		return panel, err
	}
	state := func(id string) string {
		profileCount, assignmentCount := 0, 0
		for _, pf := range profiles {
			if pf.PrincipalID == id {
				profileCount++
			}
		}
		for _, a := range assignments {
			if owner, _ := core.SplitCatalogKey(a.PrincipalID); owner == id {
				assignmentCount++
			}
		}
		switch {
		case profileCount > 0 && assignmentCount > 0:
			return fmt.Sprintf("%s, %s", count(profileCount, "profile"), count(assignmentCount, "assignment"))
		case profileCount > 0:
			return count(profileCount, "profile")
		case assignmentCount > 0:
			return count(assignmentCount, "assignment")
		default:
			// AgentFootprints also counts sessions, which have no page of
			// their own to name here.
			return "a session"
		}
	}
	agents, derr := core.ListAgents(ctx, u.agents)
	if derr != nil {
		panel.Error = derr.Error()
		return panel, nil
	}
	for _, a := range agents {
		row := agentRow{ID: a.ID, Enabled: a.Enabled}
		if slices.Contains(footprints, a.ID) {
			row.State = state(a.ID)
		}
		panel.Agents = append(panel.Agents, row)
		panel.IDs = append(panel.IDs, a.ID)
	}
	for _, id := range footprints {
		if core.ContainsAgent(agents, id) {
			continue
		}
		panel.Strays = append(panel.Strays, agentRow{ID: id, State: state(id)})
	}
	return panel, nil
}

// count is "3 profiles" or "1 profile".
func count(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// requireKnownAgent denies an operation that would give an agent state when
// Nebartva does not register it. principalID is a catalog key: an agent ID or
// a token principal, either with an optional "@profile". A malformed ID is
// left to the store, which refuses it with its own, sharper message.
func (u *UI) requireKnownAgent(ctx context.Context, principalID string) error {
	owner, _ := core.SplitCatalogKey(principalID)
	if _, ok := u.store.TokenPrincipalName(owner); ok {
		return nil
	}
	if err := store.ValidateAgentID(owner); err != nil {
		return nil
	}
	return core.RequireAgent(ctx, u.agents, owner)
}
