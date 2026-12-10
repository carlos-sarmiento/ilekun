package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
)

const activityBatch = 256

// Record implements core.ActivityLog. It never blocks: when the queue is
// full or the store is closed the record is dropped and counted.
func (s *Store) Record(a core.Activity) {
	if a.At.IsZero() {
		a.At = s.now()
	}
	s.actMu.RLock()
	defer s.actMu.RUnlock()
	if s.actClosed {
		s.actDropped.Add(1)
		return
	}
	select {
	case s.activity <- a:
	default:
		s.actDropped.Add(1)
	}
}

// DroppedActivity is the number of activity records dropped so far.
func (s *Store) DroppedActivity() int64 { return s.actDropped.Load() }

func (s *Store) activityWriter() {
	defer close(s.actDone)
	batch := make([]core.Activity, 0, activityBatch)
	for a := range s.activity {
		batch = append(batch[:0], a)
	drain:
		for len(batch) < activityBatch {
			select {
			case next, ok := <-s.activity:
				if !ok {
					break drain
				}
				batch = append(batch, next)
			default:
				break drain
			}
		}
		if err := s.writeActivity(batch); err != nil {
			s.actDropped.Add(int64(len(batch)))
			s.log.Warn("could not record activity", "error", err, "records", len(batch))
		}
	}
}

func (s *Store) writeActivity(batch []core.Activity) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO activity (at, principal_id, profile, alias, method, name, outcome, latency_us) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, a := range batch {
			if _, err := stmt.ExecContext(ctx, ms(a.At), a.PrincipalID, a.Profile, a.Alias, a.Method, a.Name, a.Outcome, a.Latency.Microseconds()); err != nil {
				return err
			}
		}
		return nil
	})
}

// ActivityFilter narrows RecentActivity.
type ActivityFilter struct {
	PrincipalID string
	Alias       string
	// Outcome is "ok", "error" or "denied"; empty means all.
	Outcome string
	// Limit defaults to 100 and is capped at 1000.
	Limit int
}

// RecentActivity returns the newest records first.
func (s *Store) RecentActivity(ctx context.Context, f ActivityFilter) ([]core.Activity, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	query := `SELECT at, principal_id, profile, alias, method, name, outcome, latency_us FROM activity WHERE 1 = 1`
	var args []any
	if f.PrincipalID != "" {
		query += ` AND principal_id = ?`
		args = append(args, f.PrincipalID)
	}
	if f.Alias != "" {
		query += ` AND alias = ?`
		args = append(args, f.Alias)
	}
	if f.Outcome != "" {
		query += ` AND outcome = ?`
		args = append(args, f.Outcome)
	}
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Activity
	for rows.Next() {
		var a core.Activity
		var at, latency int64
		if err := rows.Scan(&at, &a.PrincipalID, &a.Profile, &a.Alias, &a.Method, &a.Name, &a.Outcome, &latency); err != nil {
			return nil, err
		}
		a.At = fromMS(at)
		a.Latency = time.Duration(latency) * time.Microsecond
		out = append(out, a)
	}
	return out, rows.Err()
}

// ActivitySummary counts recorded calls by outcome.
type ActivitySummary struct {
	Total, OK, Error, Denied int
}

// SummarizeActivity counts the calls recorded since the given time.
func (s *Store) SummarizeActivity(ctx context.Context, since time.Time) (ActivitySummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT outcome, COUNT(*) FROM activity WHERE at >= ? GROUP BY outcome`, ms(since))
	if err != nil {
		return ActivitySummary{}, err
	}
	defer rows.Close()
	var sum ActivitySummary
	for rows.Next() {
		var outcome string
		var n int
		if err := rows.Scan(&outcome, &n); err != nil {
			return ActivitySummary{}, err
		}
		sum.Total += n
		switch outcome {
		case "ok":
			sum.OK += n
		case "error":
			sum.Error += n
		case "denied":
			sum.Denied += n
		}
	}
	return sum, rows.Err()
}

// ActivityFacets are the principals and servers that appear in the
// recorded activity, for filter choices.
func (s *Store) ActivityFacets(ctx context.Context) (principals, aliases []string, err error) {
	for _, q := range []struct {
		query string
		into  *[]string
	}{
		{`SELECT DISTINCT principal_id FROM activity ORDER BY principal_id`, &principals},
		{`SELECT DISTINCT alias FROM activity ORDER BY alias`, &aliases},
	} {
		rows, err := s.db.QueryContext(ctx, q.query)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, nil, err
			}
			*q.into = append(*q.into, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
	}
	return principals, aliases, nil
}

// PruneResult counts rows removed by Prune.
type PruneResult struct {
	Activity, Sessions, Tasks int64
}

// Prune deletes activity older than ActivityRetention, sessions idle longer
// than SessionIdleLimit, and expired tasks.
func (s *Store) Prune(ctx context.Context) (PruneResult, error) {
	now := s.now()
	var r PruneResult
	for _, step := range []struct {
		query string
		arg   int64
		into  *int64
	}{
		{`DELETE FROM activity WHERE at < ?`, ms(now.Add(-ActivityRetention)), &r.Activity},
		{`DELETE FROM sessions WHERE last_used_at < ?`, ms(now.Add(-SessionIdleLimit)), &r.Sessions},
		{`DELETE FROM tasks WHERE expires_at <= ?`, ms(now), &r.Tasks},
	} {
		res, err := s.db.ExecContext(ctx, step.query, step.arg)
		if err != nil {
			return r, err
		}
		*step.into, _ = res.RowsAffected()
	}
	return r, nil
}

// RunMaintenance prunes every interval until ctx ends.
func (s *Store) RunMaintenance(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if r, err := s.Prune(ctx); err != nil {
			if ctx.Err() == nil {
				s.log.Warn("database pruning failed", "error", err)
			}
		} else if r.Activity+r.Sessions+r.Tasks > 0 {
			s.log.Info("pruned database", "activity", r.Activity, "sessions", r.Sessions, "tasks", r.Tasks)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
