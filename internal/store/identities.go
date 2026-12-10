package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// IdentityKind is what an identity string names.
type IdentityKind string

const (
	// IdentityToken is a token principal, "<prefix><name>".
	IdentityToken IdentityKind = "token"
	// IdentityAgent is a Nebartva agent ID.
	IdentityAgent IdentityKind = "agent"
	// IdentityProfile is a profile of either, "<id>@<profile>".
	IdentityProfile IdentityKind = "profile"
)

// Identity is one identity string read against the store: an agent ID, a
// token principal ID, or a profile "<id>@<profile>" of either.
type Identity struct {
	ID   string
	Kind IdentityKind
	// Principal is the principal ID: the identity itself, or a profile's
	// owner. Name is the token principal name of a token principal or of a
	// profile's owner. Profile is the profile name.
	Principal string
	Name      string
	Profile   string
	// Exists: the token principal exists, or the profile is defined. The
	// store cannot answer it for an agent ID, which it never held a row for
	// once the known-agents table went away: whether an agent
	// exists is Nebartva's answer, through core.AgentDirectory. Callers that
	// care about an agent ask the directory and fail closed on an error.
	Exists bool
	// OwnerExists is, for a profile, whether its principal could hold one:
	// for a token principal, that it exists; for an agent, only that the ID
	// is well-formed, so an agent profile's caller must also ask the
	// directory.
	OwnerExists bool
	// Footprint is, for an agent ID, whether anything in the store names
	// it: a profile, or an assignment of it or of one of its profiles.
	Footprint bool
}

// ParseIdentity checks the form of an identity without reading the store.
// The discovery identity and its profiles are refused: it is never
// assigned, created or managed.
func (s *Store) ParseIdentity(id string) (Identity, error) {
	ident := Identity{ID: id}
	principal, profile := core.SplitCatalogKey(id)
	ident.Principal = principal
	if strings.Contains(id, core.ProfileSeparator) {
		ident.Kind = IdentityProfile
		if err := ValidateProfileName(profile); err != nil {
			return Identity{}, err
		}
		ident.Profile = profile
	}
	if name, ok := s.TokenPrincipalName(principal); ok {
		if ident.Kind == "" {
			ident.Kind = IdentityToken
		}
		if name == core.GatewayName {
			return Identity{}, invalid(principal + " is Ilekun's discovery identity; it has no assignments or profiles and can't be changed")
		}
		if err := s.ValidatePrincipalName(name); err != nil {
			return Identity{}, err
		}
		ident.Name = name
		return ident, nil
	}
	if ident.Kind == "" {
		ident.Kind = IdentityAgent
	}
	if err := ValidateAgentID(principal); err != nil {
		return Identity{}, invalid(fmt.Sprintf("%q is not an identity: give an agent ID (^[a-z0-9_-]{1,64}$), a token principal %s<name>, or a profile <id>@<profile>", id, s.prefix))
	}
	return ident, nil
}

// LookupIdentity parses an identity and reads whether it exists.
func (s *Store) LookupIdentity(ctx context.Context, id string) (Identity, error) {
	ident, err := s.ParseIdentity(id)
	if err != nil {
		return Identity{}, err
	}
	count := func(query string, args ...any) (bool, error) {
		var n int
		err := s.db.QueryRowContext(ctx, query, args...).Scan(&n)
		return n > 0, err
	}
	switch ident.Kind {
	case IdentityToken:
		ident.Exists, err = count(`SELECT COUNT(*) FROM principals WHERE name = ?`, ident.Name)
	case IdentityAgent:
		// Existence is Nebartva's to answer; the store reports only
		// whether it holds state for the agent itself.
		ident.Footprint, err = count(`SELECT (SELECT COUNT(*) FROM profiles WHERE principal_id = ?) + (SELECT COUNT(*) FROM assignments WHERE principal_id = ? OR principal_id LIKE ? ESCAPE '\')`,
			ident.ID, ident.ID, likePrefix(ident.ID+core.ProfileSeparator))
	case IdentityProfile:
		if ident.Exists, err = count(`SELECT COUNT(*) FROM profiles WHERE principal_id = ? AND name = ?`, ident.Principal, ident.Profile); err != nil {
			return Identity{}, err
		}
		ident.OwnerExists = true
		if ident.Name != "" {
			ident.OwnerExists, err = count(`SELECT COUNT(*) FROM principals WHERE name = ?`, ident.Name)
		}
	}
	if err != nil {
		return Identity{}, err
	}
	return ident, nil
}

// likePrefix is a LIKE pattern matching strings that start with prefix.
func likePrefix(prefix string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(prefix) + "%"
}

// DeletePrincipal deletes a token principal or an agent ID with its
// profiles, their assignments, sessions and task records, and its own
// assignments, sessions and task records. The activity log keeps
// its rows: it is the history of what the identity did. A token principal's
// tokens go with it. Deleting an agent clears Ilekun's state for it and
// touches nothing in Nebartva, where agents are registered and deregistered,
// so it works whether or not Nebartva still lists the agent. It
// reports whether anything was deleted: an agent Nebartva lists but Ilekun
// holds no state for reports false, because there was nothing here to
// delete.
// Profiles are deleted with it, never through it: a profile key is
// refused.
func (s *Store) DeletePrincipal(ctx context.Context, principalID string) (bool, error) {
	ident, err := s.ParseIdentity(principalID)
	if err != nil {
		return false, err
	}
	if ident.Kind == IdentityProfile {
		return false, invalid(principalID + " is a profile; delete it as a profile")
	}
	var (
		revoked  []string
		profiles []string
		deleted  bool
	)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		n := int64(0)
		add := func(res sql.Result, err error) error {
			if err != nil {
				return err
			}
			c, _ := res.RowsAffected()
			n += c
			return nil
		}
		if ident.Kind == IdentityToken {
			ids, err := s.revokeActive(ctx, tx, ident.Name, s.now())
			if err != nil {
				return err
			}
			revoked = ids
			if err := add(tx.ExecContext(ctx, `DELETE FROM principals WHERE name = ?`, ident.Name)); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `DELETE FROM profiles WHERE principal_id = ? RETURNING name`, principalID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			profiles = append(profiles, core.CatalogKey(principalID, name))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		n += int64(len(profiles))
		if err := add(tx.ExecContext(ctx, `DELETE FROM assignments WHERE principal_id = ? OR principal_id LIKE ? ESCAPE '\'`, principalID, likePrefix(principalID+core.ProfileSeparator))); err != nil {
			return err
		}
		if err := add(tx.ExecContext(ctx, `DELETE FROM sessions WHERE principal_id = ?`, principalID)); err != nil {
			return err
		}
		// Task records are keyed by the calling identity: the principal or
		// one of its profiles. They are references, not things that exist
		// on their own, so they don't count toward deleted.
		if _, err := tx.ExecContext(ctx, `DELETE FROM tasks WHERE principal_id = ? OR principal_id LIKE ? ESCAPE '\'`, principalID, likePrefix(principalID+core.ProfileSeparator)); err != nil {
			return err
		}
		deleted = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	var changes []core.Change
	if ident.Kind == IdentityToken {
		changes = append(changes, s.revocationChanges(ident.Name, revoked)...)
	}
	changes = append(changes, core.Change{Kind: core.ChangeAssignment, PrincipalID: principalID}, core.Change{Kind: core.ChangePrincipal, PrincipalID: principalID})
	for _, key := range profiles {
		changes = append(changes, core.Change{Kind: core.ChangeAssignment, PrincipalID: key}, core.Change{Kind: core.ChangePrincipal, PrincipalID: key})
	}
	if deleted {
		s.emit(changes...)
	}
	return deleted, nil
}
