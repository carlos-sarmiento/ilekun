package store

import (
	"context"
	"database/sql"
	"fmt"
)

// migrations are applied in order; entry i brings the schema to version i+1.
// Never edit an applied migration; append a new one.
var migrations = []string{
	// 1: initial schema.
	`
CREATE TABLE counters (
	name  TEXT PRIMARY KEY,
	value INTEGER NOT NULL
) STRICT;
INSERT INTO counters (name, value) VALUES ('server_revision', 0);

CREATE TABLE servers (
	id                 TEXT PRIMARY KEY,
	alias              TEXT NOT NULL UNIQUE,
	display_name       TEXT NOT NULL,
	kind               TEXT NOT NULL CHECK (kind IN ('nebartva', 'granted', 'open')),
	transport          TEXT NOT NULL CHECK (transport IN ('http', 'stdio')),
	url                TEXT NOT NULL,
	command            TEXT NOT NULL,
	env                TEXT NOT NULL,
	credential_headers TEXT NOT NULL,
	credential_env     TEXT NOT NULL,
	nebartva_service   TEXT NOT NULL,
	generation         TEXT NOT NULL,
	isolation          TEXT NOT NULL,
	tool_access        TEXT NOT NULL,
	enabled            INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	revision           INTEGER NOT NULL,
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
) STRICT;

CREATE TABLE credentials (
	server_id  TEXT NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	ciphertext BLOB NOT NULL,
	set_at     INTEGER NOT NULL,
	PRIMARY KEY (server_id, name)
) STRICT;

CREATE TABLE principals (
	name       TEXT PRIMARY KEY,
	enabled    INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE tokens (
	id         TEXT PRIMARY KEY,
	principal  TEXT NOT NULL REFERENCES principals (name) ON DELETE CASCADE,
	hash       BLOB NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
) STRICT;
CREATE INDEX tokens_principal ON tokens (principal);

CREATE TABLE known_agents (
	id       TEXT PRIMARY KEY,
	note     TEXT NOT NULL,
	added_at INTEGER NOT NULL
) STRICT;

CREATE TABLE assignments (
	principal_id TEXT NOT NULL,
	alias        TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	PRIMARY KEY (principal_id, alias)
) STRICT;
CREATE INDEX assignments_alias ON assignments (alias);

CREATE TABLE sessions (
	id           TEXT PRIMARY KEY,
	principal_id TEXT NOT NULL,
	token_id     TEXT NOT NULL,
	version      TEXT NOT NULL,
	client_info  TEXT NOT NULL,
	capabilities TEXT NOT NULL,
	log_level    TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_principal ON sessions (principal_id);
CREATE INDEX sessions_token ON sessions (token_id);
CREATE INDEX sessions_last_used ON sessions (last_used_at);

CREATE TABLE tasks (
	id               TEXT PRIMARY KEY,
	principal_id     TEXT NOT NULL,
	alias            TEXT NOT NULL,
	upstream_task_id TEXT NOT NULL,
	expires_at       INTEGER NOT NULL,
	created_at       INTEGER NOT NULL
) STRICT;
CREATE INDEX tasks_upstream ON tasks (alias, upstream_task_id);
CREATE INDEX tasks_expires ON tasks (expires_at);

CREATE TABLE activity (
	id           INTEGER PRIMARY KEY,
	at           INTEGER NOT NULL,
	principal_id TEXT NOT NULL,
	alias        TEXT NOT NULL,
	method       TEXT NOT NULL,
	name         TEXT NOT NULL,
	outcome      TEXT NOT NULL,
	latency_us   INTEGER NOT NULL
) STRICT;
CREATE INDEX activity_at ON activity (at);
`,
	// 2: last tool listing per server.
	`
CREATE TABLE tool_listings (
	server_id    TEXT PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
	principal_id TEXT NOT NULL,
	listed_at    INTEGER NOT NULL,
	tools        TEXT NOT NULL
) STRICT;
CREATE INDEX activity_outcome ON activity (outcome, at);
`,
	// 3: profiles. Assignments of a profile key on
	// "<principal_id>@<name>"; sessions and activity record the profile.
	`
CREATE TABLE profiles (
	principal_id TEXT NOT NULL,
	name         TEXT NOT NULL,
	note         TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	PRIMARY KEY (principal_id, name)
) STRICT;
ALTER TABLE sessions ADD COLUMN profile TEXT NOT NULL DEFAULT '';
ALTER TABLE activity ADD COLUMN profile TEXT NOT NULL DEFAULT '';
`,
	// 4: per-tool access overrides are gone: a granted server's
	// tools need the access their readOnlyHint says.
	`
ALTER TABLE servers DROP COLUMN tool_access;
`,
	// 5: explicit, disabled-by-default signed file-transfer policy.
	`ALTER TABLE servers ADD COLUMN http_transfers TEXT NOT NULL DEFAULT '{"enabled":false,"origin":"","access":""}';`,
	// 6: operator-authored public catalog descriptions.
	`ALTER TABLE servers ADD COLUMN description TEXT NOT NULL DEFAULT '';`,
	// 7: existing and new registrations allow temporary access by default.
	`ALTER TABLE servers ADD COLUMN allow_temporary_access INTEGER NOT NULL DEFAULT 1 CHECK (allow_temporary_access IN (0, 1));`,
	// 8: opt-in exact companion HTTP routes.
	`ALTER TABLE servers ADD COLUMN http_requests TEXT NOT NULL DEFAULT '{"enabled":false,"origin":"","routes":[]}';`,
	// 9: companion routes come from the server's own advertisement, signed
	// for its registration origin, with no operator policy.
	`ALTER TABLE servers DROP COLUMN http_requests;`,
	// 10: the known-agents list is gone: the agents that exist are
	// the ones Nebartva registers, read from GET /v1/agents. Whatever the
	// operator listed here was only ever offered in the assignment UI.
	`DROP TABLE IF EXISTS known_agents;`,
	// 11: a granted server's named grants and the grant each tool needs.
	`ALTER TABLE servers ADD COLUMN tool_grants TEXT NOT NULL DEFAULT '{"grants":[],"tools":{}}';`,
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	applied_at INTEGER NOT NULL
) STRICT`); err != nil {
		return fmt.Errorf("store: create migration table: %w", err)
	}
	current, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if current > len(migrations) {
		return fmt.Errorf("store: database schema version %d is newer than this binary supports (%d)", current, len(migrations))
	}
	for v := current + 1; v <= len(migrations); v++ {
		err := s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, migrations[v-1]); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, v, ms(s.now()))
			return err
		})
		if err != nil {
			return fmt.Errorf("store: apply migration %d: %w", v, err)
		}
		s.log.Info("applied database migration", "version", v)
	}
	return nil
}

// SchemaVersion is the highest applied migration.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, fmt.Errorf("store: read schema version: %w", err)
	}
	return int(v.Int64), nil
}
