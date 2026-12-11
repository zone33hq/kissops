// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package storage picks a persistence backend and hands back the domain
// interfaces the rest of the app is written against.
//
// It is the only package that imports a concrete engine. Everything upstream —
// internal/app, every handler, every worker — sees domain.MetaStore,
// domain.EventStore, domain.StatusStore and domain.BackupStore and cannot tell
// which engine is underneath. That is what lets a second backend be added
// without touching a call site, and what makes both backends compile-checked
// against one contract.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/postgres"
	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// Backend names a persistence engine.
type Backend string

const (
	// BackendSQLite is the self-hosted single-binary default: one file, no
	// server, no external dependency.
	BackendSQLite Backend = "sqlite"
	// BackendPostgres is the SaaS and paid-on-prem backend. Not implemented yet
	// — Open rejects it with a clear error rather than silently falling back to
	// SQLite, which would look like it worked.
	BackendPostgres Backend = "postgres"
)

// Config is the storage half of app.Config, narrowed so this package does not
// depend on the app's whole configuration surface.
type Config struct {
	Backend     Backend
	SQLitePath  string
	PostgresURL string
	// PostgresAdminURL is the same database reached as the privileged,
	// BYPASSRLS role: migrations, pre-auth credential lookups, instance-wide
	// maintenance. Empty means "use PostgresURL for both", which is only
	// appropriate for a single-tenant install.
	PostgresAdminURL string
	// Instrument routes statements through the debug-bar recording driver.
	// The wrapper is registered per driver name, for both engines.
	Instrument bool
	// NoMigrate skips ApplyMigrations at Open. For read-only diagnostics
	// only (a support bundle): a diagnostic command must not mutate the
	// schema of a database that may already be struggling. It assumes the
	// database has already been migrated by a normal boot.
	NoMigrate bool
}

// Worker is background upkeep an engine needs. Kept as a bare Run so
// internal/app can start it without knowing which engine it belongs to.
type Worker interface {
	Run(ctx context.Context)
}

// QueryExplainer returns a statement's plan for the debug bar. nil on a
// Stores means the engine cannot explain in this configuration.
type QueryExplainer interface {
	ExplainQueryPlan(ctx context.Context, query string) ([]string, error)
}

// Stores is the set of persistence ports, plus whatever handle has to be
// closed to release them.
type Stores struct {
	Meta    domain.MetaStore
	Events  domain.EventStore
	Status  domain.StatusStore
	Backups domain.BackupStore
	// Profilers is empty when the engine cannot profile itself in this
	// configuration — SQLite's dbstat profiler needs a real file, so it is
	// absent for ":memory:".
	Profilers []domain.StorageProfiler

	// Explainer backs the debug bar's EXPLAIN button. nil means the engine
	// cannot explain in this configuration (SQLite's profiler is absent for
	// ":memory:", same as Profilers above).
	Explainer QueryExplainer

	// Maintenance is engine upkeep that has to run as a worker: on Postgres,
	// provisioning day partitions ahead of ingest. Nil when the engine has
	// none, which is the SQLite case.
	Maintenance []Worker

	// DB is the engine handle, for diagnostics that are deliberately below the
	// domain ports: migration state, pragmas, pool statistics. Nothing that
	// serves a request may use this.
	DB *sqlstore.DB

	closer io.Closer
}

func (s *Stores) Close() error {
	if s == nil || s.closer == nil {
		return nil
	}
	return s.closer.Close()
}

// Open resolves cfg.Backend to a live set of stores, running migrations on the
// way.
func Open(ctx context.Context, cfg Config) (*Stores, error) {
	switch cfg.Backend {
	case "", BackendSQLite:
		return openSQLite(ctx, cfg)
	case BackendPostgres:
		return openPostgres(ctx, cfg)
	default:
		return nil, fmt.Errorf("storage: unknown backend %q (want %q or %q)",
			cfg.Backend, BackendSQLite, BackendPostgres)
	}
}

func openPostgres(ctx context.Context, cfg Config) (*Stores, error) {
	pg, err := postgres.Open(ctx, cfg.PostgresURL, cfg.PostgresAdminURL, cfg.NoMigrate, cfg.Instrument)
	if err != nil {
		return nil, err
	}
	// Stores run on the tenant pool; Sys() routes the pre-auth and
	// instance-wide statements to the privileged one.
	db := pg.App().WithAdmin(pg.Admin().Raw())
	return &Stores{
		DB:   db,
		Meta: sqlstore.NewMetaStore(db),
		// The Postgres EventStore embeds the shared one and overrides only
		// what partitioning changes — chiefly Prune, where a ctid-bounded
		// delete against a partitioned parent would delete the wrong rows.
		Events:  postgres.NewEventStore(db),
		Status:  sqlstore.NewStatusStore(db),
		Backups: sqlstore.NewBackupStore(db),
		// Catalog sizes, partitions folded into their parent: milliseconds per
		// scan, so the same scanner cadence as SQLite costs nothing here.
		Profilers: []domain.StorageProfiler{postgres.NewStorageProfiler(db)},
		Explainer: postgres.NewExplainer(pg.App().Raw()),
		closer:    pg,
		// Partitions must exist before the rows that go in them. Hourly, a week
		// ahead: an unnecessary empty partition costs nothing, running out
		// means telemetry piles into the default partition that retention
		// cannot drop cheaply.
		Maintenance: []Worker{postgres.NewPartitionMaintainer(db, time.Hour)},
	}, nil
}

func openSQLite(ctx context.Context, cfg Config) (*Stores, error) {
	var opts []sqlstore.Option
	if cfg.Instrument {
		opts = append(opts, sqlstore.WithQueryRecorder())
	}
	if cfg.NoMigrate {
		opts = append(opts, sqlstore.WithoutMigrations())
	}
	db, err := sqlstore.Open(ctx, cfg.SQLitePath, opts...)
	if err != nil {
		return nil, err
	}

	s := &Stores{
		DB:      db,
		Meta:    sqlstore.NewMetaStore(db),
		Events:  sqlstore.NewEventStore(db),
		Status:  sqlstore.NewStatusStore(db),
		Backups: sqlstore.NewBackupStore(db),
		closer:  db,
	}

	// Storage profiling needs a second, read-only connection to the same file,
	// which is meaningless against ":memory:" — profiling is simply off there,
	// and that is not worth a log line. Anything else is.
	if p, err := sqlstore.NewDBStatProfiler(cfg.SQLitePath); err == nil {
		s.Profilers = append(s.Profilers, p)
		s.Explainer = p
	} else if !errors.Is(err, sqlstore.ErrProfilerUnavailable) {
		slog.Warn("profiling: storage profiler unavailable, profiling disabled", "err", err)
	}
	return s, nil
}
