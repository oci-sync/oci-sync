// SPDX-License-Identifier: Apache-2.0

// Package db owns the connection pool, transactions and migrations.
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"ocisync/internal/db/gen"
	"ocisync/internal/tlsroots"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Store struct {
	Pool *pgxpool.Pool
	*gen.Queries
}

// poolConfig parses a connection URL. TLS trusts the CAs of tlsroots, unless
// the URL names its own with sslrootcert.
func poolConfig(url string) (*pgxpool.Config, error) {
	c, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	trust(&c.ConnConfig.Config)
	return c, nil
}

func trust(c *pgconn.Config) {
	tlsroots.Apply(c.TLSConfig)
	for _, f := range c.Fallbacks {
		tlsroots.Apply(f.TLSConfig)
	}
}

func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := poolConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return &Store{Pool: pool, Queries: gen.New(pool)}, nil
}

// InTxRaw also exposes the transaction, for inserting jobs atomically.
func (s *Store) InTxRaw(ctx context.Context, fn func(pgx.Tx, *gen.Queries) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return fn(tx, s.Queries.WithTx(tx)) })
}

func (s *Store) InTx(ctx context.Context, fn func(*gen.Queries) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return fn(s.Queries.WithTx(tx)) })
}

// IsNotFound and IsConflict classify errors so callers need no pgx import.
func IsNotFound(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

func IsConflict(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// IsInUse reports a delete refused because other rows depend on the target.
func IsInUse(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "23503" || pg.Code == "23001")
}

// Migrate applies every migration. When appRole is set it is granted only what
// the running service needs: no DDL, and no UPDATE or DELETE on audit_log.
func Migrate(ctx context.Context, url, appRole, appPassword string) error {
	conn, p, err := provider(url)
	if err != nil {
		return err
	}
	defer conn.Close()
	if appPassword != "" {
		if err := ensureRole(ctx, conn, appRole, appPassword); err != nil {
			return fmt.Errorf("app role: %w", err)
		}
	}
	if _, err := p.Up(ctx); err != nil {
		return err
	}
	if err := migrateRiver(ctx, url); err != nil {
		return fmt.Errorf("river: %w", err)
	}
	if appRole == "" {
		return nil
	}
	role := pgx.Identifier{appRole}.Sanitize()
	for _, stmt := range []string{
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
		"REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM " + role,
		"REVOKE INSERT, DELETE, TRUNCATE ON platform_settings FROM " + role,
		"REVOKE UPDATE ON rule_versions FROM " + role,
		"REVOKE UPDATE, DELETE, TRUNCATE ON risk_assessments, risk_decisions FROM " + role,
		"REVOKE DELETE, TRUNCATE ON risk_entries FROM " + role,
		"REVOKE UPDATE, DELETE, TRUNCATE ON push_history FROM " + role,
		"REVOKE DELETE, TRUNCATE ON attestations FROM " + role,
		"REVOKE UPDATE, DELETE, TRUNCATE ON malware_override_decisions FROM " + role,
		"REVOKE DELETE, TRUNCATE ON malware_overrides FROM " + role,
		"REVOKE INSERT, DELETE, TRUNCATE ON malware_engine FROM " + role,
		"REVOKE INSERT, UPDATE, DELETE ON goose_db_version, river_migration FROM " + role,
	} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("grant: %w", err)
		}
	}
	return nil
}

// ensureRole creates the app role, or sets its password: where the database is
// made for OCI Sync alone, as in deploy/compose, nobody need create it by hand.
func ensureRole(ctx context.Context, conn *sql.DB, role, password string) error {
	if strings.ContainsRune(password, 0) {
		return errors.New("the password is not usable")
	}
	// Statements about roles take no parameters: the password is a quoted literal.
	lit := "'" + strings.ReplaceAll(password, "'", "''") + "'"
	var exists bool
	if err := conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = $1)", role).Scan(&exists); err != nil {
		return err
	}
	verb := "CREATE ROLE "
	if exists {
		verb = "ALTER ROLE "
	}
	_, err := conn.ExecContext(ctx, verb+pgx.Identifier{role}.Sanitize()+" WITH LOGIN PASSWORD "+lit)
	return err
}

func provider(url string) (*sql.DB, *goose.Provider, error) {
	cc, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, nil, err
	}
	trust(&cc.Config)
	conn := stdlib.OpenDB(*cc)
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, nil, errors.Join(err, conn.Close())
	}
	p, err := goose.NewProvider(goose.DialectPostgres, conn, dir)
	if err != nil {
		return nil, nil, errors.Join(err, conn.Close())
	}
	return conn, p, nil
}

func migrateRiver(ctx context.Context, url string) error {
	cfg, err := poolConfig(url)
	if err != nil {
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	m, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	_, err = m.Migrate(ctx, rivermigrate.DirectionUp, nil)
	return err
}
