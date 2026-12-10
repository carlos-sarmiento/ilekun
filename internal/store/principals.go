package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// Token format: "ilk_" and 43 base64url characters encoding 32
// random bytes.
const (
	TokenPrefix = "ilk_"
	tokenLength = len(TokenPrefix) + 43
	// TokenRuntimeID is the runtime Ilekun asserts for token principals.
	TokenRuntimeID = "ilekun"
	// maxPrincipalIDLength is Nebartva's agent ID limit.
	maxPrincipalIDLength = 64
)

var (
	principalNamePattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	agentIDPattern       = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

// TokenPrincipal is a bearer-token principal. It never carries a token
// value or hash.
type TokenPrincipal struct {
	Name      string
	ID        string
	Enabled   bool
	CreatedAt time.Time
	// ActiveToken is the unrevoked token, if any.
	ActiveToken *TokenInfo
}

// TokenInfo describes one issued token.
type TokenInfo struct {
	ID        string
	CreatedAt time.Time
	RevokedAt time.Time
}

// PrincipalID is the principal ID of a token principal name.
func (s *Store) PrincipalID(name string) string { return s.prefix + name }

// TokenPrincipalName returns the name part of a token principal ID.
func (s *Store) TokenPrincipalName(principalID string) (string, bool) {
	return strings.CutPrefix(principalID, s.prefix)
}

// ValidatePrincipalName checks a token principal name. The full principal
// ID must also fit Nebartva's 64-character agent ID limit, and the name
// core.GatewayName is reserved for Ilekun's discovery identity.
func (s *Store) ValidatePrincipalName(name string) error {
	if !principalNamePattern.MatchString(name) {
		return invalid("principal name must match ^[a-z0-9-]{1,64}$")
	}
	if name == core.GatewayName {
		return invalid(fmt.Sprintf("principal name %q is reserved: %s is Ilekun's own discovery identity", name, s.prefix+name))
	}
	if len(s.prefix)+len(name) > maxPrincipalIDLength {
		return invalid(fmt.Sprintf("principal name must be at most %d characters so %q fits Nebartva's agent ID limit", maxPrincipalIDLength-len(s.prefix), s.prefix+name))
	}
	return nil
}

// ValidateAgentID checks a Nebartva agent ID that is not a token principal.
func ValidateAgentID(id string) error {
	if !agentIDPattern.MatchString(id) {
		return invalid("agent ID must match ^[a-z0-9_-]{1,64}$")
	}
	return nil
}

func newToken() (token, id string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return
	}
	idRaw := make([]byte, 16)
	if _, err = rand.Read(idRaw); err != nil {
		return
	}
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	id = "tok_" + base64.RawURLEncoding.EncodeToString(idRaw)
	sum := sha256.Sum256([]byte(token))
	return token, id, sum[:], nil
}

// wellFormedToken rejects anything that cannot be an Ilekun token without
// touching the database.
func wellFormedToken(token string) bool {
	if len(token) != tokenLength || !strings.HasPrefix(token, TokenPrefix) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token[len(TokenPrefix):])
	return err == nil && len(raw) == 32
}

// CreateTokenPrincipal creates an enabled principal and its first token.
// The token is returned once and never stored.
func (s *Store) CreateTokenPrincipal(ctx context.Context, name string) (TokenPrincipal, string, error) {
	if err := s.ValidatePrincipalName(name); err != nil {
		return TokenPrincipal{}, "", err
	}
	token, tokenID, hash, err := newToken()
	if err != nil {
		return TokenPrincipal{}, "", err
	}
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM principals WHERE name = ?`, name).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return fmt.Errorf("principal %q: %w", name, ErrConflict)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO principals (name, enabled, created_at, updated_at) VALUES (?, 1, ?, ?)`, name, ms(now), ms(now)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO tokens (id, principal, hash, created_at) VALUES (?, ?, ?, ?)`, tokenID, name, hash, ms(now))
		return err
	})
	if err != nil {
		return TokenPrincipal{}, "", err
	}
	p := TokenPrincipal{Name: name, ID: s.PrincipalID(name), Enabled: true, CreatedAt: fromMS(ms(now)), ActiveToken: &TokenInfo{ID: tokenID, CreatedAt: fromMS(ms(now))}}
	return p, token, nil
}

// ListTokenPrincipals returns every token principal by name.
func (s *Store) ListTokenPrincipals(ctx context.Context) ([]TokenPrincipal, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.name, p.enabled, p.created_at, t.id, t.created_at
FROM principals p LEFT JOIN tokens t ON t.principal = p.name AND t.revoked_at IS NULL
ORDER BY p.name, t.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TokenPrincipal
	for rows.Next() {
		var (
			name           string
			enabled        int
			created        int64
			tokenID        sql.NullString
			tokenCreatedAt sql.NullInt64
		)
		if err := rows.Scan(&name, &enabled, &created, &tokenID, &tokenCreatedAt); err != nil {
			return nil, err
		}
		if len(out) > 0 && out[len(out)-1].Name == name {
			continue // older active token; rotation keeps at most one
		}
		p := TokenPrincipal{Name: name, ID: s.PrincipalID(name), Enabled: enabled == 1, CreatedAt: fromMS(created)}
		if tokenID.Valid {
			p.ActiveToken = &TokenInfo{ID: tokenID.String, CreatedAt: fromNullMS(tokenCreatedAt)}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetTokenPrincipal returns one token principal by name.
func (s *Store) GetTokenPrincipal(ctx context.Context, name string) (TokenPrincipal, bool, error) {
	all, err := s.ListTokenPrincipals(ctx)
	if err != nil {
		return TokenPrincipal{}, false, err
	}
	for _, p := range all {
		if p.Name == name {
			return p, true, nil
		}
	}
	return TokenPrincipal{}, false, nil
}

// revokeActive revokes every active token of name inside tx, deletes their
// sessions, and returns their IDs.
func (s *Store) revokeActive(ctx context.Context, tx *sql.Tx, name string, at time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE principal = ? AND revoked_at IS NULL RETURNING id`, ms(at), name)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_id = ?`, id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

func principalExists(ctx context.Context, tx *sql.Tx, name string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM principals WHERE name = ?`, name).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("principal %q: %w", name, ErrNotFound)
	}
	return nil
}

func (s *Store) revocationChanges(name string, ids []string) []core.Change {
	var changes []core.Change
	for _, id := range ids {
		changes = append(changes, core.Change{Kind: core.ChangePrincipal, PrincipalID: s.PrincipalID(name), TokenID: id})
	}
	return changes
}

// RotateToken revokes the principal's active token and issues a new one,
// returned once.
func (s *Store) RotateToken(ctx context.Context, name string) (string, TokenInfo, error) {
	token, tokenID, hash, err := newToken()
	if err != nil {
		return "", TokenInfo{}, err
	}
	now := s.now()
	var revoked []string
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if err := principalExists(ctx, tx, name); err != nil {
			return err
		}
		ids, err := s.revokeActive(ctx, tx, name, now)
		if err != nil {
			return err
		}
		revoked = ids
		_, err = tx.ExecContext(ctx, `INSERT INTO tokens (id, principal, hash, created_at) VALUES (?, ?, ?, ?)`, tokenID, name, hash, ms(now))
		return err
	})
	if err != nil {
		return "", TokenInfo{}, err
	}
	s.emit(s.revocationChanges(name, revoked)...)
	return token, TokenInfo{ID: tokenID, CreatedAt: fromMS(ms(now))}, nil
}

// RevokeToken revokes the principal's active token without issuing a new
// one. It reports whether a token was revoked.
func (s *Store) RevokeToken(ctx context.Context, name string) (bool, error) {
	var revoked []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := principalExists(ctx, tx, name); err != nil {
			return err
		}
		ids, err := s.revokeActive(ctx, tx, name, s.now())
		revoked = ids
		return err
	})
	if err != nil {
		return false, err
	}
	s.emit(s.revocationChanges(name, revoked)...)
	return len(revoked) > 0, nil
}

// SetPrincipalEnabled enables or disables a token principal. Disabling ends
// its sessions and emits ChangePrincipal.
func (s *Store) SetPrincipalEnabled(ctx context.Context, name string, enabled bool) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := principalExists(ctx, tx, name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE principals SET enabled = ?, updated_at = ? WHERE name = ?`, boolInt(enabled), ms(s.now()), name); err != nil {
			return err
		}
		if enabled {
			return nil
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE principal_id = ?`, s.PrincipalID(name))
		return err
	})
	if err != nil {
		return err
	}
	if !enabled {
		s.emit(core.Change{Kind: core.ChangePrincipal, PrincipalID: s.PrincipalID(name)})
	}
	return nil
}

// ResolveToken implements core.TokenDirectory. The token is looked up by
// its SHA-256; the stored hash is compared in constant time.
func (s *Store) ResolveToken(ctx context.Context, token string) (core.Principal, bool, error) {
	if !wellFormedToken(token) {
		return core.Principal{}, false, nil
	}
	sum := sha256.Sum256([]byte(token))
	var (
		id, name string
		stored   []byte
	)
	err := s.db.QueryRowContext(ctx, `SELECT t.id, t.hash, p.name FROM tokens t JOIN principals p ON p.name = t.principal
WHERE t.hash = ? AND t.revoked_at IS NULL AND p.enabled = 1`, sum[:]).Scan(&id, &stored, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Principal{}, false, nil
	}
	if err != nil {
		return core.Principal{}, false, err
	}
	if subtle.ConstantTimeCompare(stored, sum[:]) != 1 || name == core.GatewayName {
		return core.Principal{}, false, nil
	}
	return core.Principal{Kind: core.PrincipalToken, ID: s.PrincipalID(name), RuntimeID: TokenRuntimeID, TokenID: id}, true, nil
}

// AgentFootprints returns the agent IDs Ilekun holds state for: every agent
// ID a profile, an assignment (of the agent or of one of its profiles) or a
// session names, other than a token principal's. Ilekun keeps no agent list
// of its own, so this is how the operator UI finds agents Nebartva
// no longer registers and can still offer to clean up. Sorted, deduplicated.
func (s *Store) AgentFootprints(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT principal_id FROM profiles
UNION SELECT principal_id FROM assignments
UNION SELECT principal_id FROM sessions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		id, _ := core.SplitCatalogKey(key)
		if _, ok := s.TokenPrincipalName(id); ok {
			continue
		}
		if ValidateAgentID(id) != nil {
			continue
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}
