// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package apptest is the shared in-process fixture every journey test drives.
// It boots the real app.Container and the real http.Server NewHTTPServer
// builds — on either storage dialect — and drives it entirely in-process
// through httptest, with a fake Clock standing in for wall-clock time and a
// RecordingNotifier standing in for outbound alert delivery. No worker
// goroutine is ever started; Tick* methods drive the evaluator, escalator and
// pruner directly, so nothing in a journey test ever waits on a timer.
package apptest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/probes"
	"github.com/zone33hq/kissops/internal/retention"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// Dialect selects which storage engine App.New boots the server against.
type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
)

// Dialects lists every dialect a journey test should run against.
func Dialects() []Dialect { return []Dialect{SQLite, Postgres} }

// seedClockStart is when every App's Clock starts, and what Seed stamps as
// CreatedAt on every row it creates.
var seedClockStart = time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC)

type options struct {
	dialect   Dialect
	configMut func(*app.Config)
}

// Option configures New.
type Option func(*options)

// WithDialect selects the storage dialect. Default SQLite.
func WithDialect(d Dialect) Option {
	return func(o *options) { o.dialect = d }
}

// WithConfig mutates the assembled app.Config immediately before app.Build —
// applied after every dialect-specific default, so it can override any of
// them.
func WithConfig(mut func(*app.Config)) Option {
	return func(o *options) { o.configMut = mut }
}

// App is the fixture: a real Container and http.Server, a fake Clock, and the
// recording notifier every seeded channel of kind webhook delivers to.
type App struct {
	T       *testing.T
	C       *app.Container
	Srv     *http.Server
	Clock   *Clock
	Notify  *RecordingNotifier
	Dialect Dialect

	evaluator *alerting.Evaluator
	escalator *alerting.Escalator
	pruner    *retention.Pruner
	uptime    *probes.Uptime

	mu    sync.Mutex
	admin *Session
	seed  *Seed
}

// New boots a Container + http.Server for the requested dialect (SQLite by
// default) and wires an evaluator, escalator and pruner against it — none of
// them started as a worker; tests drive them via Tick*.
//
// Requesting Postgres when KISSOPS_TEST_PG_URL is unset skips the test rather
// than failing it.
func New(t *testing.T, opts ...Option) *App {
	t.Helper()
	o := &options{dialect: SQLite}
	for _, opt := range opts {
		opt(o)
	}

	a := &App{T: t, Dialect: o.dialect}
	a.Clock = NewClock(seedClockStart)
	a.Notify = &RecordingNotifier{clock: a.Clock}

	ctx := context.Background()
	switch o.dialect {
	case Postgres:
		a.C, a.Srv = newPostgresApp(t, o.configMut)
	case SQLite, "":
		cfg := app.Config{
			DeployMode:                "self_hosted",
			HTTPAddr:                  ":0",
			SQLitePath:                ":memory:",
			CookieSecret:              []byte("01234567890123456789012345678901"),
			InitAdminEmail:            "admin@example.com",
			InitAdminPass:             "test-pass-12345",
			SessionDays:               1,
			EndpointPerfFlushInterval: 30 * time.Second,
			OutboundAllowPrivate:      true,
		}
		if o.configMut != nil {
			o.configMut(&cfg)
		}
		c, err := app.Build(ctx, cfg)
		if err != nil {
			t.Fatalf("apptest: Build: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		srv, err := app.NewHTTPServer(ctx, c)
		if err != nil {
			t.Fatalf("apptest: NewHTTPServer: %v", err)
		}
		a.C, a.Srv = c, srv
	default:
		t.Fatalf("apptest: unknown dialect %q", o.dialect)
	}

	// The recorder is registered under both kinds it needs to intercept:
	// domain.NotifyWebhook for the seeded channel (and any test-created
	// channel), and domain.NotifyEmail for the escalator's per-user delivery
	// path (deliverToUser in internal/alerting/escalator.go routes UserIDs
	// and OnCallTargets through a stack-local Kind: NotifyEmail channel —
	// see notifier.go's emailNotifier). Registry keys one Notifier per kind,
	// so both registrations must point at the same recording sink.
	reg := alerting.NewRegistry(a.Notify, emailNotifier{a.Notify})
	a.evaluator = alerting.NewEvaluator(a.C.Meta, app.TriggerDepsFor(a.C), 0)
	a.escalator = alerting.NewEscalator(a.C.Meta, reg, 0, "http://test")
	a.pruner = retention.New(a.C.Events, a.C.Meta, a.C.Meta, time.Hour).WithSessions(a.C.Meta)
	// Wired exactly like production's own runner (internal/app/workers.go:
	// probes.NewUptime(c.Meta, c.Bus, 60*time.Second, 4).WithPolicy(cfg.OutboundPolicy())),
	// against this fixture's own stores — WithPolicy so OutboundAllowPrivate
	// (set true above and in newPostgresApp) lets a monitor dial the loopback
	// listeners a journey test spins up, exactly as self-hosted mode allows
	// in production. Interval is irrelevant: tests only ever call
	// TickUptime, never Run.
	// WithClock: the prober now schedules each monitor on its own interval, so
	// a journey that advances a.Clock between TickUptime calls must advance the
	// schedule's clock too — otherwise only the first tick of a run probes
	// anything and every later one finds nothing due.
	a.uptime = probes.NewUptime(a.C.Meta, a.C.Bus, time.Minute, 4).
		WithPolicy(a.C.Cfg.OutboundPolicy()).
		WithClock(a.Clock.Now)

	return a
}

// Ctx returns a context for pre-auth / instance-wide store calls: session and
// token lookups, magic links, enumerating orgs. Never use it for a write to
// tenant data — use OrgCtx.
//
// Unscoped by design — this fixture's callers use it exactly like the
// production pre-auth paths it stands in for: looking up a user by email,
// creating a magic link, resolving a token. None of those can know an org
// ahead of time, the same reason internal/auth/magic.go and the ingest
// handlers reach for tenant.AsSystem.
func (a *App) Ctx() context.Context {
	return tenant.AsSystem(context.Background())
}

// OrgCtx returns a context bound to org — required for any write (and, under
// Postgres, any read) of that org's tenant data.
func (a *App) OrgCtx(org domain.OrgID) context.Context {
	return tenant.With(context.Background(), org)
}

// Admin returns a Session logged in as the bootstrap admin
// (Config.InitAdminEmail/InitAdminPass), logging in once and caching the
// session thereafter.
func (a *App) Admin() *Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.admin == nil {
		a.admin = a.login(a.C.Cfg.InitAdminEmail, a.C.Cfg.InitAdminPass)
	}
	return a.admin
}

// Login authenticates through POST /api/v1/auth/login and returns a Session
// carrying the signed cookie the response hands back in its body (this app's
// JSON login does not use Set-Cookie).
func (a *App) Login(email, pass string) *Session {
	return a.login(email, pass)
}

func (a *App) login(email, pass string) *Session {
	a.T.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "password": pass})
	if err != nil {
		a.T.Fatalf("apptest: marshal login body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.Srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		a.T.Fatalf("apptest: login %s: status = %d, body = %s", email, rec.Code, rec.Body.String())
	}
	var resp struct {
		SignedCookie string `json:"signed_cookie"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		a.T.Fatalf("apptest: decode login response: %v", err)
	}
	return &Session{app: a, cookie: resp.SignedCookie}
}

// SessionFromCookie wraps an already-signed "sess" cookie value (e.g. one
// scraped from a Set-Cookie header, such as the magic-link consume redirect)
// in a Session bound to this App.
func (a *App) SessionFromCookie(v string) *Session {
	return &Session{app: a, cookie: v}
}

// Anon returns an unauthenticated Session.
func (a *App) Anon() *Session {
	return &Session{app: a}
}

// Ingest returns a helper for the token-authenticated ingest endpoints.
func (a *App) Ingest() *Ingest {
	return &Ingest{app: a}
}

// Seed returns the fixture's standard org, creating it on first call and
// caching it thereafter — idempotent per App.
func (a *App) Seed() *Seed {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seed == nil {
		a.seed = a.buildSeed()
	}
	return a.seed
}

// TickEvaluator runs one evaluator pass at Clock.Now(). Deliberately passes a
// plain context, not a.Ctx() — see the rationale on FlushIngest below.
func (a *App) TickEvaluator() { a.evaluator.Tick(context.Background(), a.Clock.Now()) }

// TickEscalator runs one escalator pass at Clock.Now(). Deliberately passes a
// plain context, not a.Ctx() — see the rationale on FlushIngest below.
func (a *App) TickEscalator() { a.escalator.Tick(context.Background(), a.Clock.Now()) }

// TickPruner runs one retention pass at Clock.Now(). Deliberately passes a
// plain context, not a.Ctx() — see the rationale on FlushIngest below.
func (a *App) TickPruner() { a.pruner.Tick(context.Background(), a.Clock.Now()) }

// TickUptime runs one probe pass over every org's active monitors,
// synchronously: probes.Uptime.Tick fans probes out to a worker pool but
// blocks until every worker has drained and its PingEvent is recorded (a
// plain synchronous store write on this fixture's InMemory bus — see
// internal/bus/inmemory.go), so a journey never needs to poll or sleep after
// calling this. Unlike TickEvaluator/TickEscalator/TickPruner, Uptime.Tick
// takes no `now` — probe results are timestamped with the real wall clock
// (matching production and MonitorsHandler.List's own time.Now().UTC()), not
// a.Clock, which only governs the evaluator/escalator/pruner's own lateness
// math.
func (a *App) TickUptime() { a.uptime.Tick(context.Background()) }

// FlushIngest drains the in-memory endpoint-perf aggregator into storage.
// Ingest's helpers already call this after every request; exported so a
// journey that writes transactions some other way (directly through c.Bus,
// say) can still force them visible before reading them back.
//
// Tick and Flush each bind their own per-org tenant scope internally
// (enumerating orgs under tenant.AsSystem, then rebinding per org) — that
// rebinding only works starting from a plain context. Passing a.Ctx() here
// would pre-mark the context as system-wide, and tenant.IsSystem short-
// circuits tenant.From in the RLS driver, so every per-org query downstream
// would silently scope to no org instead of the one Tick/Flush intended.
func (a *App) FlushIngest() {
	a.C.TxAggregator.Flush(context.Background())
}

// CreateMagicLink creates a domain.MagicLink for email at Clock.Now() and
// returns its token. If email already belongs to a user, the link resolves to
// that user (matching MagicHandler.Request) so GET /login/magic/{token} signs
// them in; otherwise the link is left unresolved, as it would be for a
// not-yet-registered address.
func (a *App) CreateMagicLink(email string) string {
	a.T.Helper()
	tok, err := newRandomToken()
	if err != nil {
		a.T.Fatalf("apptest: CreateMagicLink: %v", err)
	}
	now := a.Clock.Now()
	link := &domain.MagicLink{
		Token:     tok,
		Email:     email,
		CreatedAt: now,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if u, err := a.C.Meta.GetUserByEmail(a.Ctx(), email); err == nil {
		link.UserID = &u.ID
	}
	if err := a.C.Meta.CreateMagicLink(a.Ctx(), link); err != nil {
		a.T.Fatalf("apptest: CreateMagicLink: %v", err)
	}
	return tok
}

// CreateUser creates a user with a bcrypt-hashed password and an org "self"
// membership at role (one of domain.RoleOwner/RoleAdmin/RoleResponder/
// RoleViewer — Membership.Role is a plain string, so role is too), returning
// the new user's ID.
func (a *App) CreateUser(email, pass, role string) domain.UserID {
	a.T.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.MinCost)
	if err != nil {
		a.T.Fatalf("apptest: CreateUser: bcrypt: %v", err)
	}
	id, err := newRandomToken()
	if err != nil {
		a.T.Fatalf("apptest: CreateUser: %v", err)
	}
	uid := domain.UserID("u_" + id)
	now := a.Clock.Now()
	if err := a.C.Meta.CreateUser(a.Ctx(), &domain.User{
		ID: uid, Email: email, PasswordHash: hash, CreatedAt: now,
	}); err != nil {
		a.T.Fatalf("apptest: CreateUser: %v", err)
	}
	// Memberships are tenant data: the insert needs the org bound on the
	// context, unlike CreateUser above which writes the org-less identity
	// table on the system pool.
	if err := a.C.Meta.AddMembership(a.OrgCtx(seedOrgID), &domain.Membership{
		OrgID: seedOrgID, UserID: uid, Role: role, JoinedAt: now, Source: "manual",
	}); err != nil {
		a.T.Fatalf("apptest: CreateUser: AddMembership: %v", err)
	}
	return uid
}

// CreateOrgDirect creates an org straight through the store — for
// org-switcher journeys that need a second org the caller is NOT a member
// of, to prove a non-member switch target is refused. Skips the HTTP
// self-serve path entirely, unlike a real org created through POST /orgs.
func (a *App) CreateOrgDirect(t *testing.T, id domain.OrgID, name string) domain.OrgID {
	t.Helper()
	if err := a.C.Meta.CreateOrg(a.Ctx(), &domain.Org{
		ID: id, Name: name, Plan: "saas_starter", CreatedAt: a.Clock.Now(),
	}); err != nil {
		t.Fatalf("apptest: CreateOrgDirect: %v", err)
	}
	return id
}

// OnlyChannelID returns the ID of the fixture org's one notification
// channel, failing the test unless there is exactly one. POST /channels
// redirects to /channels?created=<id> on success, but Session.Do never
// follows redirects (see session.go), so a journey that creates a channel
// through the HTML form and then needs its generated ID back (to POST
// /channels/{id}/test, say) reads the store directly instead of scraping
// the redirect Location or the rendered page.
func (a *App) OnlyChannelID(t *testing.T) domain.NotificationChannelID {
	t.Helper()
	chs, err := a.C.Meta.ListNotificationChannels(a.OrgCtx(seedOrgID), seedOrgID)
	if err != nil {
		t.Fatalf("apptest: OnlyChannelID: ListNotificationChannels: %v", err)
	}
	if len(chs) != 1 {
		t.Fatalf("apptest: OnlyChannelID: got %d channels, want exactly 1", len(chs))
	}
	return chs[0].ID
}

// OnlyMonitorID returns the ID of the fixture org's one ping monitor, failing
// the test unless there is exactly one — the same reason OnlyChannelID exists:
// POST /monitors redirects, and Session.Do does not follow redirects.
func (a *App) OnlyMonitorID(t *testing.T) domain.PingMonitorID {
	t.Helper()
	mons, err := a.C.Meta.ListPingMonitors(a.OrgCtx(seedOrgID), seedOrgID)
	if err != nil {
		t.Fatalf("apptest: OnlyMonitorID: ListPingMonitors: %v", err)
	}
	if len(mons) != 1 {
		t.Fatalf("apptest: OnlyMonitorID: got %d monitors, want exactly 1", len(mons))
	}
	return mons[0].ID
}

// newRandomToken returns a 32-byte URL-safe random token, used for magic
// links and generated user IDs alike.
func newRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
