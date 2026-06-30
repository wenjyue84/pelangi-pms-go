// Package db holds the shared Postgres pool. The Go gateway connects to the
// SAME database as the Node PMS2 app (DATABASE_URL), so ported Go endpoints
// read/write the same tables and share auth sessions with Node during the
// strangler migration.
package db

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	once sync.Once
	pool *pgxpool.Pool
	err  error
)

// Pool returns the lazily-initialized pgx pool.
func Pool(ctx context.Context) (*pgxpool.Pool, error) {
	once.Do(func() {
		dsn := os.Getenv("DATABASE_URL")
		if dsn == "" {
			err = errors.New("DATABASE_URL not set")
			return
		}
		var cfg *pgxpool.Config
		cfg, err = pgxpool.ParseConfig(dsn)
		if err != nil {
			return
		}
		cfg.MaxConns = 8
		// Supabase uses PgBouncer in transaction mode (port 6543). pgx's default
		// extended query protocol creates named prepared statements that persist on
		// the backend connection. In transaction mode, different transactions may
		// land on different backends — or the same backend may receive a duplicate
		// prepare, causing SQLSTATE 42P05 "already exists". Simple protocol sends
		// every query as a plain text query with no server-side caching, which is
		// fully compatible with PgBouncer transaction mode.
		cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
	})
	return pool, err
}

// Configured reports whether DATABASE_URL is set.
func Configured() bool { return os.Getenv("DATABASE_URL") != "" }
