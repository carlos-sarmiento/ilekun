package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// Assignment gives a principal, or one of its profiles, a server (design
// 3). PrincipalID is a catalog key: a principal ID, or "<id>@<profile>".
type Assignment struct {
	PrincipalID string
	Alias       string
	CreatedAt   time.Time
}

// checkAssignable validates both ends of an assignment inside tx. A
// profile's key needs the profile to exist.
func (s *Store) checkAssignable(ctx context.Context, tx *sql.Tx, key, alias string) error {
	principalID, profile := core.SplitCatalogKey(key)
	if err := s.checkPrincipal(ctx, tx, principalID); err != nil {
		return err
	}
	if strings.Contains(key, core.ProfileSeparator) {
		if err := ValidateProfileName(profile); err != nil {
			return err
		}
		if err := profileExists(ctx, tx, principalID, profile); err != nil {
			return err
		}
	}
	switch alias {
	case BuiltinManage, BuiltinAccess:
		return nil
	case BuiltinNebartva:
		return errNebartvaLocked
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE alias = ?`, alias).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("server %q: %w", alias, ErrNotFound)
	}
	return nil
}

// Assign assigns alias (an installed server or the ilekun built-in) to a
// principal or profile, by catalog key. It reports whether the assignment
// is new.
func (s *Store) Assign(ctx context.Context, principalID, alias string) (bool, error) {
	var added bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkAssignable(ctx, tx, principalID, alias); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO assignments (principal_id, alias, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, principalID, alias, ms(s.now()))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		added = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	if added {
		s.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: principalID, Alias: alias})
	}
	return added, nil
}

// errNebartvaLocked refuses assigning or unassigning the nebartva built-in.
var errNebartvaLocked = invalid("the nebartva built-in (grant tools) is always on for every agent, token principal and profile; it can't be assigned or unassigned")

// Unassign removes an assignment. It reports whether one existed. The
// nebartva built-in can't be unassigned.
func (s *Store) Unassign(ctx context.Context, principalID, alias string) (bool, error) {
	if alias == BuiltinNebartva {
		return false, errNebartvaLocked
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM assignments WHERE principal_id = ? AND alias = ?`, principalID, alias)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.emit(core.Change{Kind: core.ChangeAssignment, PrincipalID: principalID, Alias: alias})
	}
	return n > 0, nil
}

// IsAssigned reports whether alias is assigned to a catalog key.
func (s *Store) IsAssigned(ctx context.Context, principalID, alias string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM assignments WHERE principal_id = ? AND alias = ?`, principalID, alias).Scan(&n)
	return n > 0, err
}

// ListAssignments returns assignments ordered by catalog key and alias, all
// of them when principalID is empty. A principal ID matches only its main
// catalog; "<id>@<profile>" matches the profile's.
func (s *Store) ListAssignments(ctx context.Context, principalID string) ([]Assignment, error) {
	query := `SELECT principal_id, alias, created_at FROM assignments`
	var args []any
	if principalID != "" {
		query += ` WHERE principal_id = ?`
		args = append(args, principalID)
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY principal_id, alias`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Assignment
	for rows.Next() {
		var a Assignment
		var at int64
		if err := rows.Scan(&a.PrincipalID, &a.Alias, &at); err != nil {
			return nil, err
		}
		a.CreatedAt = fromMS(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// CatalogsAssigned returns the exact catalogs of one principal assigned alias.
func (s *Store) CatalogsAssigned(ctx context.Context, principalID, alias string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT principal_id FROM assignments WHERE alias = ? ORDER BY principal_id`, alias)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		id, _ := core.SplitCatalogKey(key)
		if id == principalID {
			keys = append(keys, key)
		}
	}
	return keys, rows.Err()
}
