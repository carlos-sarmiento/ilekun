package nebartva

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/store"
)

// Management capability types. The management built-in asks for
// them with one target per list and allow_target_subset, so a grant may
// list several targets.
const (
	typeRead          = "ilekun.read"
	typeServerInstall = "ilekun.server.install"
	typeServerManage  = "ilekun.server.manage"
	typeProfileAssign = "ilekun.profile.assign"
	typeProfileCreate = "ilekun.profile.create"
	typeProfileManage = "ilekun.profile.manage"

	readResource = "ilekun"

	// maximumTargets bounds each list of a management grant.
	maximumTargets = 16
	// maximumManagePayloadBytes bounds a management payload: 16 install
	// targets with 512-byte URLs fit.
	maximumManagePayloadBytes = 16 * 1024

	// Nebartva's display limits. A management grant whose display would
	// not fit is refused, so the approver always sees every target.
	maximumTitleBytes   = 160
	maximumSummaryBytes = 1000
)

type readPayload struct {
	Resource string `json:"resource"`
}

type installTarget struct {
	Server string `json:"server"`
	URL    string `json:"url"`
}

// managementPayload is any identity change payload. Which lists a type takes
// is checked after decoding: install takes servers of installTarget, manage
// takes server aliases, assign takes identities and aliases, and the
// identity types take identities.
type managementPayload struct {
	Servers    json.RawMessage `json:"servers,omitempty"`
	Identities []string        `json:"identities,omitempty"`
}

// identityView is one identity as shown to the approver.
type identityView struct {
	ID   string `json:"identity"`
	Kind string `json:"kind"`
	// Exists is set for profile.assign, where an agent ID may be one
	// nobody listed yet.
	Exists *bool `json:"exists,omitempty"`
}

// managementDetails is the additional data of a management grant.
type managementDetails struct {
	Servers    []target       `json:"servers,omitempty"`
	Identities []identityView `json:"identities,omitempty"`
}

type managementAnswer struct {
	capType   string
	canonical json.RawMessage
	details   managementDetails
}

// validateManagement validates an identity change capability. ok is false
// for a capability no call could use: a list that is empty, too long or
// repeats a target, or a target that is invalid for the type. An install
// names free aliases at valid URLs; every other server target must be
// installed (or, for assign, the ilekun built-in). Identities must exist
// for assign and manage, and must not for create. err means the store
// could not be read.
func validateManagement(ctx context.Context, dir Directory, capType string, raw json.RawMessage) (managementAnswer, bool, error) {
	var payload managementPayload
	if decodeStrict(raw, maximumManagePayloadBytes, &payload) != nil {
		return managementAnswer{}, false, nil
	}
	answer := managementAnswer{capType: capType}
	wantServers := capType == typeServerInstall || capType == typeServerManage || capType == typeProfileAssign
	wantIdentities := capType == typeProfileAssign || capType == typeProfileCreate || capType == typeProfileManage
	if wantServers != (payload.Servers != nil) || wantIdentities != (payload.Identities != nil) {
		return managementAnswer{}, false, nil
	}
	if wantIdentities {
		if !validList(payload.Identities) {
			return managementAnswer{}, false, nil
		}
		listed := map[string]bool{}
		for _, id := range payload.Identities {
			listed[id] = true
		}
		for _, id := range payload.Identities {
			view, ok, err := validIdentity(ctx, dir, capType, id, listed)
			if err != nil || !ok {
				return managementAnswer{}, false, err
			}
			answer.details.Identities = append(answer.details.Identities, view)
		}
	}
	var canonicalServers any
	switch capType {
	case typeServerInstall:
		var targets []installTarget
		if decodeStrict(payload.Servers, maximumManagePayloadBytes, &targets) != nil {
			return managementAnswer{}, false, nil
		}
		aliases := make([]string, len(targets))
		for i, t := range targets {
			aliases[i] = t.Server
		}
		if !validList(aliases) {
			return managementAnswer{}, false, nil
		}
		for _, t := range targets {
			if !store.ValidAlias(t.Server) || store.ReservedAlias(t.Server) || !validUpstreamURL(t.URL) {
				return managementAnswer{}, false, nil
			}
			// The alias must be free; the management tool checks the rest
			// of the definition.
			if _, found, err := dir.Server(ctx, t.Server); err != nil || found {
				return managementAnswer{}, false, err
			}
			answer.details.Servers = append(answer.details.Servers, target{Alias: t.Server, DisplayName: t.Server, Kind: "new", URL: t.URL})
		}
		canonicalServers = targets
	case typeServerManage, typeProfileAssign:
		var aliases []string
		if decodeStrict(payload.Servers, maximumManagePayloadBytes, &aliases) != nil || !validList(aliases) {
			return managementAnswer{}, false, nil
		}
		for _, alias := range aliases {
			switch {
			case alias == grantToolsAlias:
				// The grant tools are always on and can't be changed.
				//
				return managementAnswer{}, false, nil
			case (alias == managementAlias || alias == store.BuiltinAccess) && capType == typeProfileAssign:
				// Assigning the management server is allowed.
				name := "Ilekun management"
				if alias == store.BuiltinAccess {
					name = "Temporary MCP access"
				}
				answer.details.Servers = append(answer.details.Servers, target{Alias: alias, DisplayName: name, Kind: "builtin", Enabled: true})
				continue
			case !validAlias(alias) || store.ReservedAlias(alias):
				// Built-ins can't be changed.
				return managementAnswer{}, false, nil
			}
			server, found, err := dir.Server(ctx, alias)
			if err != nil || !found {
				return managementAnswer{}, false, err
			}
			answer.details.Servers = append(answer.details.Servers, describe(server))
		}
		canonicalServers = aliases
	}
	answer.canonical = marshalPayload(struct {
		Identities []string `json:"identities,omitempty"`
		Servers    any      `json:"servers,omitempty"`
	}{payload.Identities, canonicalServers})
	return answer, true, nil
}

// validList checks one list of a management payload: 1 to maximumTargets
// entries, none repeated.
func validList(list []string) bool {
	if len(list) == 0 || len(list) > maximumTargets {
		return false
	}
	seen := map[string]bool{}
	for _, item := range list {
		if seen[item] {
			return false
		}
		seen[item] = true
	}
	return true
}

// validIdentity checks one identity of a management payload against what
// the grant type does with it. listed are the payload's identities: a
// create grant may name a new token principal and profiles of it together.
func validIdentity(ctx context.Context, dir Directory, capType, id string, listed map[string]bool) (identityView, bool, error) {
	if len(id) > 2*maximumAliasBytes+1 {
		return identityView{}, false, nil
	}
	ident, err := dir.LookupIdentity(ctx, id)
	if err != nil {
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			return identityView{}, false, nil
		}
		return identityView{}, false, err
	}
	view := identityView{ID: ident.ID, Kind: string(ident.Kind)}
	var ok bool
	switch capType {
	case typeProfileAssign:
		// Any well-formed agent ID can be assigned servers; a token
		// principal or profile must exist.
		ok = ident.Exists || ident.Kind == store.IdentityAgent
		exists := ident.Exists || ident.Footprint
		view.Exists = &exists
	case typeProfileCreate:
		ok = !ident.Exists && (ident.Kind != store.IdentityProfile || ident.OwnerExists || listed[ident.Principal])
	case typeProfileManage:
		ok = ident.Exists || (ident.Kind == store.IdentityAgent && ident.Footprint)
	}
	return view, ok, nil
}

func readDisplay(agentID string) display {
	return display{
		Title: "Read Ilekun's configuration",
		Summary: fmt.Sprintf("Lets %s use Ilekun's read-only management tools: list servers with their health and which credentials are set (never the values), show one server and its tools, check a server's health now, and list token principals, known agents, profiles and assignments. It can't change anything.",
			agentID),
	}
}

// display describes a management grant, naming every target.
func (a managementAnswer) display(agentID string) display {
	servers := make([]string, len(a.details.Servers))
	for i, s := range a.details.Servers {
		switch {
		case a.capType == typeServerInstall:
			servers[i] = fmt.Sprintf("%q at %s", s.Alias, s.URL)
		case s.DisplayName != s.Alias:
			servers[i] = fmt.Sprintf("%q (%s)", s.Alias, s.DisplayName)
		default:
			servers[i] = fmt.Sprintf("%q", s.Alias)
		}
	}
	identities := make([]string, len(a.details.Identities))
	for i, id := range a.details.Identities {
		identities[i] = describeIdentity(id)
	}
	list := func(items []string) string { return strings.Join(items, "; ") }
	switch a.capType {
	case typeServerInstall:
		return display{
			Title: countTitle("Install %s on Ilekun", a.details.Servers, func(t target) string { return t.Alias }),
			Summary: fmt.Sprintf("Lets %s install new HTTP MCP servers on Ilekun, each only at its URL, with a kind, credential headers, credential values and settings of its choice: %s. They are assigned to no one until someone with an assign grant does so.",
				agentID, list(servers)),
		}
	case typeServerManage:
		return display{
			Title: countTitle("Change or remove %s on Ilekun", a.details.Servers, func(t target) string { return t.DisplayName }),
			Summary: fmt.Sprintf("Lets %s change, turn on or off, or remove these Ilekun servers: %s. A change may move a server to another URL or set its credentials, which changes which account it acts as; moving it to another origin clears the credentials not set again. Removing deletes its credentials and assignments.",
				agentID, list(servers)),
		}
	case typeProfileAssign:
		return display{
			Title: "Change who can use servers on Ilekun",
			Summary: fmt.Sprintf("Lets %s assign and unassign, in any pairing, the Ilekun servers %s to and from %s. An assigned server appears in that catalog; granted servers still need their own grants.",
				agentID, list(servers), list(identities)),
		}
	case typeProfileCreate:
		return display{
			Title: "Create identities on Ilekun",
			Summary: fmt.Sprintf("Lets %s create these Ilekun identities: %s. A new token principal's bearer token is returned to %s once. New identities have no servers until someone with an assign grant assigns them.",
				agentID, list(identities), agentID),
		}
	}
	return display{
		Title: "Rotate tokens or delete identities on Ilekun",
		Summary: fmt.Sprintf("Lets %s change these Ilekun identities: %s. Rotating a token principal's token revokes the old one, ends its sessions and returns the new one to %s once; deleting removes the identity with its profiles, assignments and sessions.",
			agentID, list(identities), agentID),
	}
}

// countTitle names a single server, or counts several.
func countTitle(format string, servers []target, name func(target) string) string {
	if len(servers) == 1 {
		return fmt.Sprintf(format, name(servers[0]))
	}
	return fmt.Sprintf(format, fmt.Sprintf("%d servers", len(servers)))
}

func describeIdentity(id identityView) string {
	switch store.IdentityKind(id.Kind) {
	case store.IdentityToken:
		return "token principal " + id.ID
	case store.IdentityProfile:
		return "profile " + id.ID
	}
	if id.Exists != nil && !*id.Exists {
		return "agent " + id.ID + " (not yet known to Ilekun)"
	}
	return "agent " + id.ID
}
