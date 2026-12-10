// Package store is Ilekun's SQLite persistence.
//
// It implements core.Catalog, core.SessionStore, core.TaskStore,
// core.ActivityLog and core.TokenDirectory, plus the operator-facing
// repositories the UI and the management built-in use. Every catalog
// mutation emits core.Change events to subscribers after its transaction
// commits.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/secrets"

	_ "modernc.org/sqlite"
)

// Built-in server aliases. Neither may be used by an installed server.
const (
	// BuiltinManage is the management server. It is assigned
	// like an installed server.
	BuiltinManage = "ilekun"
	BuiltinAccess = "access"
	// BuiltinNebartva is the grant-tools server. Every agent
	// and token principal has it in every catalog; it can't be assigned or
	// unassigned.
	BuiltinNebartva = "nebartva"
)

// Retention periods.
const (
	ActivityRetention = 30 * 24 * time.Hour
	SessionIdleLimit  = 30 * 24 * time.Hour
	DefaultTaskTTL    = 7 * 24 * time.Hour
	touchInterval     = time.Minute
)

// Errors returned by store methods. Validation failures are *ValidationError.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// ValidationError lists every problem with an input.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid input: " + strings.Join(e.Problems, "; ")
}

func invalid(problems ...string) error { return &ValidationError{Problems: problems} }

// Options configures Open.
type Options struct {
	// Sealer encrypts credentials. Required.
	Sealer *secrets.Sealer
	// AgentIDPrefix prefixes token principal names to form principal IDs.
	// Defaults to "ilekun.".
	AgentIDPrefix string
	Logger        *slog.Logger
	// Now is the clock; defaults to time.Now.
	Now func() time.Time
	// ActivityBuffer is the number of activity records queued before new
	// ones are dropped. Defaults to 4096.
	ActivityBuffer int
}

// Store is the SQLite-backed store.
type Store struct {
	db     *sql.DB
	sealer *secrets.Sealer
	prefix string
	log    *slog.Logger
	now    func() time.Time

	subMu   sync.Mutex
	subs    map[int]func(core.Change)
	nextSub int

	actMu      sync.RWMutex
	actClosed  bool
	activity   chan core.Activity
	actDone    chan struct{}
	actDropped atomic.Int64

	closeOnce sync.Once
	closeErr  error
}

var (
	_ core.Catalog        = (*Store)(nil)
	_ core.SessionStore   = (*Store)(nil)
	_ core.TaskStore      = (*Store)(nil)
	_ core.ActivityLog    = (*Store)(nil)
	_ core.TokenDirectory = (*Store)(nil)
)

// Open opens (creating when absent) the database at path and applies
// pending migrations.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	if opts.Sealer == nil {
		return nil, errors.New("store: a credential sealer is required")
	}
	if opts.AgentIDPrefix == "" {
		opts.AgentIDPrefix = "ilekun."
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.ActivityBuffer <= 0 {
		opts.ActivityBuffer = 4096
	}
	// Create the file 0600 first; SQLite gives -wal and -shm the same mode.
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, fmt.Errorf("store: create database: %w", err)
	} else {
		f.Close()
	}
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open database: %w", err)
	}
	db.SetMaxOpenConns(8)
	s := &Store{
		db:       db,
		sealer:   opts.Sealer,
		prefix:   opts.AgentIDPrefix,
		log:      opts.Logger,
		now:      opts.Now,
		subs:     map[int]func(core.Change){},
		activity: make(chan core.Activity, opts.ActivityBuffer),
		actDone:  make(chan struct{}),
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	go s.activityWriter()
	return s, nil
}

// Close flushes queued activity and closes the database.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.actMu.Lock()
		s.actClosed = true
		close(s.activity)
		s.actMu.Unlock()
		<-s.actDone
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// AgentIDPrefix is the principal ID prefix of token principals.
func (s *Store) AgentIDPrefix() string { return s.prefix }

// Subscribe registers fn for every change. fn runs synchronously after the
// change commits and must not block.
func (s *Store) Subscribe(fn func(core.Change)) func() {
	s.subMu.Lock()
	id := s.nextSub
	s.nextSub++
	s.subs[id] = fn
	s.subMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.subMu.Lock()
			delete(s.subs, id)
			s.subMu.Unlock()
		})
	}
}

func (s *Store) emit(changes ...core.Change) {
	if len(changes) == 0 {
		return
	}
	s.subMu.Lock()
	fns := make([]func(core.Change), 0, len(s.subs))
	for _, fn := range s.subs {
		fns = append(fns, fn)
	}
	s.subMu.Unlock()
	for _, c := range changes {
		for _, fn := range fns {
			fn(c)
		}
	}
}

// tx runs fn in an immediate transaction and commits it.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func fromNullMS(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromMS(v.Int64)
}
