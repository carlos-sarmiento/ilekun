package store

import (
	"context"
	"encoding/json"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// PutListing implements core.ListingStore: it keeps the server's newest
// tool listing. A listing for a server that no longer exists is dropped.
func (s *Store) PutListing(ctx context.Context, l core.ToolListing) error {
	tools := l.Tools
	if tools == nil {
		tools = []json.RawMessage{}
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO tool_listings (server_id, principal_id, listed_at, tools)
SELECT id, ?, ?, ? FROM servers WHERE alias = ?
ON CONFLICT (server_id) DO UPDATE SET principal_id = excluded.principal_id, listed_at = excluded.listed_at, tools = excluded.tools`,
		l.PrincipalID, ms(l.At), string(raw), l.Alias)
	return err
}

// Listings implements core.ListingStore.
func (s *Store) Listings(ctx context.Context) ([]core.ToolListing, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.alias, l.principal_id, l.listed_at, l.tools
FROM tool_listings l JOIN servers s ON s.id = l.server_id ORDER BY s.alias`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.ToolListing
	for rows.Next() {
		var l core.ToolListing
		var at int64
		var tools string
		if err := rows.Scan(&l.Alias, &l.PrincipalID, &at, &tools); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tools), &l.Tools); err != nil {
			return nil, err
		}
		l.At = fromMS(at)
		out = append(out, l)
	}
	return out, rows.Err()
}

var _ core.ListingStore = (*Store)(nil)
