package manage

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// The identity tools create and delete token principals and
// profiles with the store functions the operator UI uses, so they validate
// and emit change events the same way. A token is returned once, in the
// result of the call that issued it, and never logged.
//
// Agents are not among what these tools can create: the agents that
// exist are exactly the ones Nebartva registers, read live from its
// GET /v1/agents. Every call that would give an agent identity state of its
// own asks the directory first and fails closed when it cannot answer, so an
// agent Nebartva does not know can never gain a profile, an assignment or a
// catalog. Deleting an agent stays allowed either way: it only clears what
// Ilekun itself holds.

const (
	createPrincipalSchema = `{"type":"object","properties":{"kind":{"type":"string","enum":["token","agent"],"description":"token: a new token principal, whose bearer token is returned once. agent: refused, because Nebartva registers agents in its operator console and they appear in Ilekun on their own."},"principal":{"type":"string","description":"For kind token, \"ilekun.<name>\" (name ^[a-z0-9-]{1,64}$)."}},"required":["kind","principal"],"additionalProperties":false}`
	createProfileSchema   = `{"type":"object","properties":{"profile":{"type":"string","description":"\"<id>@<profile>\": an agent ID or token principal, and the profile name (^[a-z0-9][a-z0-9-]{0,31}$). The agent must be one Nebartva registers."},"note":{"type":"string","description":"A note shown with the profile, at most 200 characters."}},"required":["profile"],"additionalProperties":false}`
	principalOnlySchema   = `{"type":"object","properties":{"principal":{"type":"string","description":"An agent ID, or \"ilekun.<name>\" for a token principal."}},"required":["principal"],"additionalProperties":false}`
	profileOnlySchema     = `{"type":"object","properties":{"profile":{"type":"string","description":"\"<id>@<profile>\"."}},"required":["profile"],"additionalProperties":false}`
)

// agentRefusal is what create_principal answers for kind agent. It needs no
// grant, because no grant could allow it: the identity is Nebartva's to
// create.
const agentRefusal = "Ilekun keeps no list of agents: Nebartva's operator console registers them, and they appear in Ilekun on their own, so there is nothing to create here. create_principal creates token principals (\"ilekun.<name>\") only. To stop an agent, disable or deregister it in Nebartva; to drop what Ilekun holds for one, use delete_principal."

type principalArgs struct {
	Kind      store.IdentityKind `json:"kind"`
	Principal string             `json:"principal"`
}

type profileArgs struct {
	Profile string `json:"profile"`
	Note    string `json:"note"`
}

// identity reads an identity argument against the store.
func (s *Server) identity(ctx context.Context, id string) (store.Identity, json.RawMessage, error) {
	if id == "" {
		res, err := toolError("an identity is required")
		return store.Identity{}, res, err
	}
	ident, err := s.store.LookupIdentity(ctx, id)
	if err != nil {
		res, err := storeError(err)
		return store.Identity{}, res, err
	}
	return ident, nil, nil
}

// agentOf is the agent ID behind a parsed identity when it names an agent or
// one of an agent's profiles, which is exactly when Nebartva has to know it.
// A profile's Name is set only when its owner is a token
// principal, so an unnamed owner is an agent ID.
func agentOf(ident store.Identity) (string, bool) {
	switch ident.Kind {
	case store.IdentityAgent:
		return ident.ID, true
	case store.IdentityProfile:
		if ident.Name == "" {
			return ident.Principal, true
		}
	}
	return "", false
}

// requireAgent denies unless Nebartva registers the agent behind an identity
// argument, which may be the agent itself or one of its profiles. The store
// cannot answer whether an agent exists, so this is the one gate every
// creation and assignment path shares; a Nebartva that cannot answer denies.
func (s *Server) requireAgent(ctx context.Context, id string) (json.RawMessage, error) {
	ident, err := s.store.ParseIdentity(id)
	if err != nil {
		return nil, nil
	}
	agent, ok := agentOf(ident)
	if !ok {
		return nil, nil
	}
	if err := core.RequireAgent(ctx, s.agents, agent); err != nil {
		return toolError("%s", err.Error())
	}
	return nil, nil
}

func (s *Server) createPrincipal(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args principalArgs
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	if args.Kind != store.IdentityToken {
		return toolError("kind must be token: agents are registered in Nebartva's operator console and appear in Ilekun on their own")
	}
	ident, res, err := s.identity(ctx, args.Principal)
	if res != nil || err != nil {
		return res, err
	}
	if ident.Kind != store.IdentityToken {
		return toolError("%s", notTokenPrincipal(ident))
	}
	if ident.Exists {
		return toolError("%s already exists", ident.ID)
	}
	p, token, err := s.store.CreateTokenPrincipal(ctx, ident.Name)
	if err != nil {
		return storeError(err)
	}
	return result(map[string]any{"principal": p.ID, "kind": ident.Kind, "created": true, "token": token, "token_id": p.ActiveToken.ID,
		"note": "This is the only time the token is shown. Send it as \"Authorization: Bearer <token>\" to Ilekun's /mcp."})
}

func (s *Server) createProfile(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args profileArgs
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	ident, res, err := s.identity(ctx, args.Profile)
	if res != nil || err != nil {
		return res, err
	}
	switch {
	case ident.Exists:
		return toolError("profile %s already exists", ident.ID)
	case !ident.OwnerExists:
		return toolError("token principal %s does not exist", ident.Principal)
	}
	// The profile is new, so its owner has to exist: Nebartva's for an
	// agent, the store's for a token principal.
	if res, err := s.requireAgent(ctx, args.Profile); res != nil || err != nil {
		return res, err
	}
	if _, err := s.store.AddProfile(ctx, ident.Principal, ident.Profile, args.Note); err != nil {
		return storeError(err)
	}
	return result(map[string]any{"profile": ident.ID, "principal": ident.Principal, "name": ident.Profile, "created": true,
		"path": fmt.Sprintf("/mcp/p/%s", ident.Profile)})
}

func (s *Server) rotateToken(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args struct {
		Principal string `json:"principal"`
	}
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	ident, res, err := s.identity(ctx, args.Principal)
	if res != nil || err != nil {
		return res, err
	}
	if !ident.Exists {
		return toolError("token principal %s does not exist", ident.ID)
	}
	token, info, err := s.store.RotateToken(ctx, ident.Name)
	if err != nil {
		return storeError(err)
	}
	return result(map[string]any{"principal": ident.ID, "token": token, "token_id": info.ID,
		"note": "The old token is revoked and its sessions ended. This is the only time the new token is shown."})
}

func (s *Server) deleteProfile(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args struct {
		Profile string `json:"profile"`
	}
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	ident, res, err := s.identity(ctx, args.Profile)
	if res != nil || err != nil {
		return res, err
	}
	removed, err := s.store.RemoveProfile(ctx, ident.Principal, ident.Profile)
	if err != nil {
		return storeError(err)
	}
	if !removed {
		return toolError("profile %s does not exist", ident.ID)
	}
	return result(map[string]any{"profile": ident.ID, "deleted": true})
}

// deletePrincipal clears Ilekun's state for a token principal or an agent.
// For an agent it is allowed whatever Nebartva answers: the point is
// to drop what Ilekun holds for an identity that may already be gone from
// the authority. Deregistering an agent is Nebartva's, never Ilekun's.
func (s *Server) deletePrincipal(ctx context.Context, arguments json.RawMessage) (json.RawMessage, error) {
	var args struct {
		Principal string `json:"principal"`
	}
	if err := decodeArgs(arguments, &args); err != nil {
		return toolError("%v", err)
	}
	ident, res, err := s.identity(ctx, args.Principal)
	if res != nil || err != nil {
		return res, err
	}
	deleted, err := s.store.DeletePrincipal(ctx, ident.ID)
	if err != nil {
		return storeError(err)
	}
	if !deleted {
		if ident.Kind == store.IdentityAgent {
			return toolError("%s has no profiles, assignments or sessions in Ilekun, so there was nothing to delete; deregistering an agent itself is done in Nebartva", ident.ID)
		}
		return toolError("%s does not exist", ident.ID)
	}
	return result(map[string]any{"principal": ident.ID, "kind": ident.Kind, "deleted": true})
}

// notTokenPrincipal explains a create_principal whose principal is not a
// token principal ID.
func notTokenPrincipal(ident store.Identity) string {
	return fmt.Sprintf("%q is not a token principal ID: a token principal is \"ilekun.<name>\"", ident.ID)
}
