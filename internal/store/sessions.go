package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

// CreateSession implements core.SessionStore.
func (s *Store) CreateSession(ctx context.Context, sess core.Session) error {
	if sess.ID == "" || sess.PrincipalID == "" {
		return invalid("session ID and principal are required")
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = s.now()
	}
	if sess.LastUsedAt.IsZero() {
		sess.LastUsedAt = sess.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id, principal_id, profile, token_id, version, client_info, capabilities, log_level, created_at, last_used_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sess.ID, sess.PrincipalID, sess.Profile, sess.TokenID, sess.Version, string(sess.ClientInfo), string(sess.Capabilities), sess.LogLevel, ms(sess.CreatedAt), ms(sess.LastUsedAt))
	return err
}

// GetSession implements core.SessionStore. Sessions idle longer than
// SessionIdleLimit are not returned.
func (s *Store) GetSession(ctx context.Context, id string) (core.Session, bool, error) {
	var (
		sess                core.Session
		clientInfo, caps    string
		created, lastUsedAt int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, principal_id, profile, token_id, version, client_info, capabilities, log_level, created_at, last_used_at
FROM sessions WHERE id = ? AND last_used_at >= ?`, id, ms(s.now().Add(-SessionIdleLimit))).
		Scan(&sess.ID, &sess.PrincipalID, &sess.Profile, &sess.TokenID, &sess.Version, &clientInfo, &caps, &sess.LogLevel, &created, &lastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Session{}, false, nil
	}
	if err != nil {
		return core.Session{}, false, err
	}
	if clientInfo != "" {
		sess.ClientInfo = json.RawMessage(clientInfo)
	}
	if caps != "" {
		sess.Capabilities = json.RawMessage(caps)
	}
	sess.CreatedAt, sess.LastUsedAt = fromMS(created), fromMS(lastUsedAt)
	return sess, true, nil
}

// TouchSession implements core.SessionStore. It writes only when the stored
// time is more than a minute older than at.
func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_used_at = ? WHERE id = ? AND last_used_at < ?`, ms(at), id, ms(at.Add(-touchInterval)))
	return err
}

// SetSessionLogLevel implements core.SessionStore.
func (s *Store) SetSessionLogLevel(ctx context.Context, id, level string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET log_level = ? WHERE id = ?`, level, id)
	return err
}

// DeleteSession implements core.SessionStore.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

// PutTask implements core.TaskStore. A zero ExpiresAt means DefaultTaskTTL
// from now.
func (s *Store) PutTask(ctx context.Context, t core.Task) error {
	if t.ID == "" || t.PrincipalID == "" || t.Alias == "" || t.UpstreamTaskID == "" {
		return invalid("task ID, principal, alias and upstream task ID are required")
	}
	now := s.now()
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = now.Add(DefaultTaskTTL)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tasks (id, principal_id, alias, upstream_task_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET principal_id = excluded.principal_id, alias = excluded.alias,
upstream_task_id = excluded.upstream_task_id, expires_at = excluded.expires_at`,
		t.ID, t.PrincipalID, t.Alias, t.UpstreamTaskID, ms(t.ExpiresAt), ms(now))
	return err
}

func (s *Store) scanTask(row *sql.Row) (core.Task, bool, error) {
	var t core.Task
	var exp int64
	err := row.Scan(&t.ID, &t.PrincipalID, &t.Alias, &t.UpstreamTaskID, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Task{}, false, nil
	}
	if err != nil {
		return core.Task{}, false, err
	}
	t.ExpiresAt = fromMS(exp)
	return t, true, nil
}

// GetTask implements core.TaskStore. Expired tasks are not returned.
func (s *Store) GetTask(ctx context.Context, id string) (core.Task, bool, error) {
	return s.scanTask(s.db.QueryRowContext(ctx, `SELECT id, principal_id, alias, upstream_task_id, expires_at FROM tasks WHERE id = ? AND expires_at > ?`, id, ms(s.now())))
}

// TaskByUpstream implements core.TaskStore, returning the newest match.
func (s *Store) TaskByUpstream(ctx context.Context, alias, upstreamTaskID string) (core.Task, bool, error) {
	return s.scanTask(s.db.QueryRowContext(ctx, `SELECT id, principal_id, alias, upstream_task_id, expires_at FROM tasks
WHERE alias = ? AND upstream_task_id = ? AND expires_at > ? ORDER BY created_at DESC, rowid DESC LIMIT 1`, alias, upstreamTaskID, ms(s.now())))
}
