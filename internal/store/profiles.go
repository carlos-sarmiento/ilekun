package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// Profile is a named catalog of a principal, selected
// by the path /mcp/p/<name>. It has assignments of its own, keyed by
// "<principal ID>@<name>", and inherits none of the principal's.
type Profile struct {
	PrincipalID string
	Name        string
	Note        string
	CreatedAt   time.Time
}

// Key is the profile's catalog key, "<principal ID>@<name>".
func (p Profile) Key() string { return core.CatalogKey(p.PrincipalID, p.Name) }

// ValidateProfileName checks a profile name.
func ValidateProfileName(name string) error {
	if !core.ValidProfileName(name) {
		return invalid("profile name must match ^[a-z0-9][a-z0-9-]{0,31}$")
	}
	return nil
}

// checkPrincipal validates a principal ID (without a profile) inside tx:
// an existing token principal other than the gateway identity, or a
// well-formed Nebartva agent ID.
func (s *Store) checkPrincipal(ctx context.Context, tx *sql.Tx, principalID string) error {
	if name, ok := s.TokenPrincipalName(principalID); ok {
		if name == core.GatewayName {
			return invalid(principalID + " is Ilekun's discovery identity and can't be assigned servers")
		}
		return principalExists(ctx, tx, name)
	}
	return ValidateAgentID(principalID)
}

func profileExists(ctx context.Context, tx *sql.Tx, principalID, name string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM profiles WHERE principal_id = ? AND name = ?`, principalID, name).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("profile %q: %w", core.CatalogKey(principalID, name), ErrNotFound)
	}
	return nil
}

// AddProfile defines a profile for a principal, or updates the note of an
// existing one. It reports whether the profile is new.
func (s *Store) AddProfile(ctx context.Context, principalID, name, note string) (bool, error) {
	var problems []string
	if strings.Contains(principalID, core.ProfileSeparator) {
		problems = append(problems, "principal ID must not contain "+core.ProfileSeparator)
	}
	if err := ValidateProfileName(name); err != nil {
		problems = append(problems, err.(*ValidationError).Problems...)
	}
	note = strings.TrimSpace(note)
	if len(note) > 200 {
		problems = append(problems, "note must be at most 200 characters")
	}
	if len(problems) > 0 {
		return false, invalid(problems...)
	}
	var added bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkPrincipal(ctx, tx, principalID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO profiles (principal_id, name, note, created_at) VALUES (?, ?, ?, ?)
ON CONFLICT (principal_id, name) DO NOTHING`, principalID, name, note, ms(s.now()))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		added = n > 0
		if !added {
			_, err = tx.ExecContext(ctx, `UPDATE profiles SET note = ? WHERE principal_id = ? AND name = ?`, note, principalID, name)
		}
		return err
	})
	return added, err
}

// RemoveProfile deletes a profile with its assignments and sessions, and
// ends its open streams. It reports whether the profile existed.
func (s *Store) RemoveProfile(ctx context.Context, principalID, name string) (bool, error) {
	var removed bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM profiles WHERE principal_id = ? AND name = ?`, principalID, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		removed = n > 0
		if _, err := tx.ExecContext(ctx, `DELETE FROM assignments WHERE principal_id = ?`, core.CatalogKey(principalID, name)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE principal_id = ? AND profile = ?`, principalID, name); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM tasks WHERE principal_id = ?`, core.CatalogKey(principalID, name))
		return err
	})
	if err != nil {
		return false, err
	}
	if removed {
		key := core.CatalogKey(principalID, name)
		s.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: key}, core.Change{Kind: core.ChangePrincipal, PrincipalID: key})
	}
	return removed, nil
}

// HasProfile implements core.Catalog.
func (s *Store) HasProfile(ctx context.Context, principalID, name string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM profiles WHERE principal_id = ? AND name = ?`, principalID, name).Scan(&n)
	return n > 0, err
}

// ListProfiles returns profiles ordered by principal and name, all of them
// when principalID is empty.
func (s *Store) ListProfiles(ctx context.Context, principalID string) ([]Profile, error) {
	query := `SELECT principal_id, name, note, created_at FROM profiles`
	var args []any
	if principalID != "" {
		query += ` WHERE principal_id = ?`
		args = append(args, principalID)
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY principal_id, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Profile
	for rows.Next() {
		var p Profile
		var at int64
		if err := rows.Scan(&p.PrincipalID, &p.Name, &p.Note, &at); err != nil {
			return nil, err
		}
		p.CreatedAt = fromMS(at)
		out = append(out, p)
	}
	return out, rows.Err()
}
