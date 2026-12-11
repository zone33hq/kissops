// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"log"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/alerting/notifiers"
	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/bus"
	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/firehose"
	"github.com/zone33hq/kissops/internal/grouping"
	"github.com/zone33hq/kissops/internal/metrics"
	"github.com/zone33hq/kissops/internal/notify"
	"github.com/zone33hq/kissops/internal/selfreport"
	"github.com/zone33hq/kissops/internal/storage"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type Container struct {
	Cfg Config
	// The stores are domain interfaces, not concrete types. Nothing above this
	// package may know which engine is underneath — that is what keeps a second
	// backend from rippling into 60 call sites, and what makes both backends
	// compile-checked against one contract.
	Stores       *storage.Stores
	Meta         domain.MetaStore
	Events       domain.EventStore
	Status       domain.StatusStore
	Backups      domain.BackupStore
	Bus          *bus.InMemory
	Hash         *grouping.Hasher
	Signer       *auth.Signer
	Throttle     *auth.Throttle
	SMTP         *notify.SMTP
	Metrics      *metrics.Registry
	Firehose     *firehose.Buffers
	TxAggregator *metrics.TransactionAggregator
	// Notifiers is the shared alerting registry. The escalator consumes it via
	// StartWorkers; the channels handler reuses it to deliver "Send test"
	// notifications without rebuilding the constructor wiring.
	Notifiers  *alerting.Registry
	RouteTimer *metrics.RouteTimer
	Profilers  []domain.StorageProfiler
	// Explainer backs the debug bar's EXPLAIN button; nil when the storage
	// backend cannot explain in this configuration. See storage.Stores.Explainer.
	Explainer storage.QueryExplainer
	Scanner   *ProfileScanner
	// DebugRing holds recent request captures. nil when Cfg.DebugBar is false.
	DebugRing *debugbar.Ring
	// Archive is nil when the storage backend does not implement the archive
	// stores; every archive surface checks for nil and renders "unavailable".
	Archive *ArchiveStores
	// ArchiveHealth is nil alongside Archive. Built once in StartWorkers and
	// shared between the alerting trigger and the status handlers.
	ArchiveHealth domain.ArchiveHealthSource
	// SelfReport forwards this server's own Error records and recovered
	// panics to KISSOPS_SELF_DSN (spec I12-I14). Nil when the env var is
	// unset or unusable — built here so the Instance page can show its
	// stats; started by StartWorkers.
	SelfReport *selfreport.Forwarder
}

// ArchiveStores bundles what the archive worker, settings page and search
// need. Meta is asserted from the concrete store because the archive methods
// are not part of domain.MetaStore.
type ArchiveStores struct {
	Dests    domain.ArchiveDestStore
	Manifest domain.ArchiveManifest
	Lease    domain.ArchiveLease
	Source   domain.LogArchiveSource
	Resolver *archive.Resolver
	Sealer   *archive.Sealer
}

type archiveMeta interface {
	domain.ArchiveDestStore
	domain.ArchiveManifest
	domain.ArchiveLease
}

func buildArchive(cfg Config, meta domain.MetaStore, events domain.EventStore) (*ArchiveStores, error) {
	am, ok1 := meta.(archiveMeta)
	src, ok2 := events.(domain.LogArchiveSource)
	if !ok1 || !ok2 {
		slog.Warn("archive: storage backend lacks archive support, archive disabled")
		return nil, nil
	}
	var sealer *archive.Sealer
	if cfg.ArchiveSecretKey != "" {
		s, err := archive.NewSealer(cfg.ArchiveSecretKey)
		if err != nil {
			return nil, err
		}
		sealer = s
	}
	return &ArchiveStores{
		Dests: am, Manifest: am, Lease: am, Source: src,
		Resolver: archive.NewResolver(am, archive.DestFromEnv(cfg.ArchiveEnv), sealer),
		Sealer:   sealer,
	}, nil
}

func Build(ctx context.Context, cfg Config) (*Container, error) {
	stores, err := storage.Open(ctx, storage.Config{
		Backend:          storage.Backend(cfg.Backend),
		SQLitePath:       cfg.SQLitePath,
		PostgresURL:      cfg.PostgresURL,
		PostgresAdminURL: cfg.PostgresAdminURL,
		Instrument:       cfg.DebugBar,
		NoMigrate:        cfg.NoMigrate,
	})
	if err != nil {
		return nil, err
	}
	meta, events := stores.Meta, stores.Events
	if err := SelfHostedBootstrap(ctx, meta, cfg); err != nil {
		stores.Close()
		return nil, err
	}
	warnDebugBar(ctx, cfg.DebugBar, meta, log.Printf)
	// Endpoint-perf throttle: wrap the raw EventStore with an in-process
	// aggregator. The bus subscriber writes here instead of straight to SQLite,
	// and the aggregator flushes one summary row per (org, project, endpoint,
	// method) every cfg.EndpointPerfFlushInterval. See internal/metrics/aggregator.go.
	txAgg := metrics.NewTransactionAggregator(events, cfg.EndpointPerfFlushInterval)

	routeTimer := metrics.NewRouteTimer(metrics.DefaultRouteCap)

	profilers := stores.Profilers
	scanner := NewProfileScanner(profilers, meta, 15*time.Minute)

	smtp := notify.New(notify.SMTPConfig{
		Host: cfg.SMTPHost, Port: cfg.SMTPPort,
		User: cfg.SMTPUser, Pass: cfg.SMTPPass, From: cfg.SMTPFrom,
	})
	notifierReg := buildNotifierRegistry(cfg, smtp)

	var debugRing *debugbar.Ring
	if cfg.DebugBar {
		debugRing = debugbar.NewRing(0)
	}

	archiveStores, err := buildArchive(cfg, meta, events)
	if err != nil {
		stores.Close()
		return nil, err
	}

	signer := auth.NewSigner(cfg.CookieSecret)
	signer.Secure = strings.HasPrefix(cfg.BaseURL, "https://")

	c := &Container{
		Cfg:     cfg,
		Stores:  stores,
		Meta:    meta,
		Events:  events,
		Status:  stores.Status,
		Backups: stores.Backups,
		Bus: bus.NewInMemory(events).
			WithLogStore(events).
			WithPingStore(events).
			WithTransactionStore(txAgg).
			WithMetricStore(events).
			WithHardwareStore(events).
			WithInventoryStore(meta),
		Hash:         grouping.NewHasher(),
		Signer:       signer,
		Throttle:     auth.NewThrottle(mustCIDRs(cfg.TrustedProxies)),
		SMTP:         smtp,
		Metrics:      metrics.NewRegistry(),
		Firehose:     firehose.NewBuffers(200),
		TxAggregator: txAgg,
		Notifiers:    notifierReg,
		RouteTimer:   routeTimer,
		Profilers:    profilers,
		Explainer:    stores.Explainer,
		Scanner:      scanner,
		DebugRing:    debugRing,
		Archive:      archiveStores,
	}

	// Self-report (I12–I14). Built here so the Instance page can show its
	// stats; started by StartWorkers. A bad DSN warns once and disables
	// forwarding; it never fails the build.
	if cfg.SelfDSN != "" {
		fwd, err := selfreport.New(cfg.SelfDSN, selfreport.Options{Release: Version, ServerName: baseURLHost(cfg.BaseURL), Transport: cfg.OutboundPolicy().FixedTransport()})
		if err != nil {
			slog.Warn("self-report: KISSOPS_SELF_DSN unusable, errors will not be forwarded", "err", err)
		} else {
			c.SelfReport = fwd
		}
	}

	return c, nil
}

// baseURLHost is the host part of BASE_URL, used as the event's server_name.
func baseURLHost(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return ""
}

// warnDebugBar logs once at boot, always, when the debug bar is on: it is a
// diagnostic that captures per-request SQL and exposes /debug to every org's
// owners and admins, and the operator is told so every time it is enabled —
// not only when it happens to span more than one org. When the instance also
// holds more than one org, a second line adds that captures are
// process-global (debug-bar spec D9), so every org's statement shapes are
// visible to every org's owners and admins. A failure to count orgs is
// logged as a third kind of line and otherwise ignored — a debug feature
// must never stop boot.
//
// Unscoped by design — instance-wide: counting every org on the instance is
// the whole point of the check, so it runs before any single org is in scope.
func warnDebugBar(ctx context.Context, on bool, orgs interface {
	ListOrgIDs(context.Context) ([]domain.OrgID, error)
}, logf func(string, ...any)) {
	if !on || orgs == nil {
		return
	}
	logf("debug bar ON: per-request SQL capture and /debug pages are enabled for owners and admins; this is a diagnostic — turn KISSOPS_DEBUG_BAR off when done")
	ids, err := orgs.ListOrgIDs(tenant.AsSystem(ctx))
	if err != nil {
		logf("debug bar ON: could not count orgs to check multi-org visibility: %v", err)
		return
	}
	if len(ids) > 1 {
		logf("debug bar ON: captured SQL from every org is visible to the owners and admins of every org (%d orgs on this instance)", len(ids))
	}
}

// buildNotifierRegistry assembles the alerting.Registry from config. Email +
// Webhook are always present; SMS and Voice register only when their managed-
// service credentials are configured. Shared by the escalator (workers.go)
// and the channels handler (Send test) via Container.Notifiers.
func buildNotifierRegistry(cfg Config, smtp *notify.SMTP) *alerting.Registry {
	notifList := []alerting.Notifier{
		notifiers.NewEmail(smtp),
		notifiers.NewWebhook().WithTransport(cfg.OutboundPolicy().Transport()),
	}
	if sms := notifiers.NewSMSOVH(notifiers.OVHConfig{
		Endpoint:       cfg.OVHEndpoint,
		ApplicationKey: cfg.OVHApplicationKey,
		AppSecret:      cfg.OVHAppSecret,
		ConsumerKey:    cfg.OVHConsumerKey,
		ServiceName:    cfg.OVHSMSServiceName,
		Sender:         cfg.OVHSMSSender,
		Transport:      cfg.OutboundPolicy().FixedTransport(),
	}); sms != nil {
		notifList = append(notifList, sms)
	}
	if voice := notifiers.NewVoice46elks(notifiers.ElksConfig{
		APIUsername:    cfg.ElksAPIUsername,
		APIPassword:    cfg.ElksAPIPassword,
		FromNumber:     cfg.ElksFromNumber,
		CallbackBase:   cfg.ElksCallbackBase,
		CallbackSecret: cfg.ElksCallbackSecret,
		Transport:      cfg.OutboundPolicy().FixedTransport(),
	}); voice != nil {
		notifList = append(notifList, voice)
	}
	return alerting.NewRegistry(notifList...)
}

func (c *Container) Close() error { return c.Stores.Close() }

// mustCIDRs re-parses what LoadConfig already validated.
func mustCIDRs(s string) []*net.IPNet {
	nets, err := auth.ParseCIDRs(s)
	if err != nil {
		panic(err)
	}
	return nets
}
