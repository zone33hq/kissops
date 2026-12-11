// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// Fixtures: one project "shop", and monitors and routing keys built the way
// the server stores them.

const planProjectID = "prj_shop"

var planT0 = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

func minutesAfterT0(n int) time.Time { return planT0.Add(time.Duration(n) * time.Minute) }

func strPtr(s string) *string { return &s }

var (
	defaultPolicy = apiclient.Policy{ID: "pol_default", Name: "Default", IsDefault: true}
	backendPolicy = apiclient.Policy{ID: "pol_backend", Name: "Backend"}
	otherPolicy   = apiclient.Policy{ID: "pol_other", Name: "Other"}
)

// shopNoop opens every plan against the existing project.
var shopNoop = Change{Op: OpNoop, Kind: KindProject, Name: "shop", ID: planProjectID}

func shopProject(policyID *string) *apiclient.Project {
	return &apiclient.Project{ID: planProjectID, DSNID: 42, Slug: "shop", Name: "Shop", PolicyID: policyID}
}

// serverUptime is an uptime monitor as the server stores one created with
// only a URL.
func serverUptime(id, name, url string, created time.Time) apiclient.Monitor {
	return apiclient.Monitor{
		ID: id, ProjectID: planProjectID, Name: name, Kind: "uptime", Token: "ping-" + id,
		URL: url, ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second,
		ExpectedStatus: 200, TimeoutSeconds: 10, Method: "GET", CreatedAt: created,
	}
}

// serverCron is a cron monitor as the server stores it: the probe settings a
// cron monitor does not use still hold the server defaults.
func serverCron(id, name string, every, grace time.Duration, created time.Time) apiclient.Monitor {
	return apiclient.Monitor{
		ID: id, ProjectID: planProjectID, Name: name, Kind: "cron", Token: "ping-" + id,
		ExpectedEvery: every, GraceWindow: grace,
		ExpectedStatus: 200, TimeoutSeconds: 10, Method: "GET", CreatedAt: created,
	}
}

func modified(m apiclient.Monitor, edit func(*apiclient.Monitor)) apiclient.Monitor {
	edit(&m)
	return m
}

func activeKey(id, name string, created time.Time) apiclient.RoutingKey {
	return apiclient.RoutingKey{ID: id, ProjectID: planProjectID, Name: name, Token: "rk_" + id, CreatedAt: created}
}

func revokedKey(id, name string, created time.Time) apiclient.RoutingKey {
	k := activeKey(id, name, created)
	at := created.Add(time.Hour)
	k.RevokedAt = &at
	return k
}

// activePublicKey is a public key as the server stores one: origins is the
// comma-separated list it normalises and stores.
func activePublicKey(id, name, origins string, created time.Time) apiclient.PublicKey {
	return apiclient.PublicKey{ID: id, ProjectID: planProjectID, Kind: "public", Name: name,
		Token: "pub_" + id, AllowedOrigins: origins, CreatedAt: created}
}

func revokedPublicKey(id, name, origins string, created time.Time) apiclient.PublicKey {
	k := activePublicKey(id, name, origins, created)
	at := created.Add(time.Hour)
	k.RevokedAt = &at
	return k
}

// uptimeReq is the full request for an uptime monitor declared with only a URL.
func uptimeReq(projectID, name, url string) *apiclient.MonitorReq {
	return &apiclient.MonitorReq{
		ProjectID: projectID, Name: name, Kind: "uptime",
		ExpectedEverySeconds: 60, GraceWindowSeconds: 30,
		URL: url, ExpectedStatus: 200, TimeoutSeconds: 10, Method: "GET",
	}
}

// serverGeneric is a tcp/dns/... monitor as the server stores one: the probe
// settings it never uses still hold the server's own defaults, same as
// serverCron.
func serverGeneric(id, name, kind string, cfg map[string]string, created time.Time) apiclient.Monitor {
	return apiclient.Monitor{
		ID: id, ProjectID: planProjectID, Name: name, Kind: kind, Token: "ping-" + id,
		ExpectedEvery: time.Minute, GraceWindow: 30 * time.Second,
		ExpectedStatus: 200, TimeoutSeconds: 10, Method: "GET",
		Config: cfg, CreatedAt: created,
	}
}

// genericReq is the full request for a generic-kind monitor declared with
// only its own Config: every and grace at the 60s/30s default, the
// HTTP-probe fields left zero (normaliseMonitor does not give a generic kind
// those).
func genericReq(projectID, name, kind string, cfg map[string]string) *apiclient.MonitorReq {
	return &apiclient.MonitorReq{
		ProjectID: projectID, Name: name, Kind: kind,
		ExpectedEverySeconds: 60, GraceWindowSeconds: 30,
		Config: cfg,
	}
}

// genericOnly declares one monitors.<kind> list; zero entries still manages
// the kind (an empty declared list, like uptimeOnly() with no arguments).
func genericOnly(kind string, g ...GenericMonitor) *Config {
	return &Config{Project: "shop", Monitors: &Monitors{Kinds: map[string][]GenericMonitor{kind: g}}}
}

// monitorReqs extracts the MonitorReq of every monitor change, in plan order.
func monitorReqs(changes []Change) []apiclient.MonitorReq {
	var reqs []apiclient.MonitorReq
	for _, c := range changes {
		if c.Kind == KindMonitor && c.Monitor != nil {
			reqs = append(reqs, *c.Monitor)
		}
	}
	return reqs
}

func cronReq(projectID, name string, everySeconds, graceSeconds int) *apiclient.MonitorReq {
	return &apiclient.MonitorReq{
		ProjectID: projectID, Name: name, Kind: "cron",
		ExpectedEverySeconds: everySeconds, GraceWindowSeconds: graceSeconds,
		ExpectedStatus: 200, TimeoutSeconds: 10, Method: "GET",
	}
}

func uptimeOnly(u ...Uptime) *Config {
	return &Config{Project: "shop", Monitors: &Monitors{Uptime: &u}}
}

func cronOnly(c ...Cron) *Config { return &Config{Project: "shop", Monitors: &Monitors{Cron: &c}} }

func backupsOnly(b ...Backup) *Config { return &Config{Project: "shop", Backups: &b} }

func routingKeysOnly(names ...string) *Config {
	return &Config{Project: "shop", Alerts: &Alerts{RoutingKeys: &names}}
}

func policyOnly(name string) *Config { return &Config{Project: "shop", Alerts: &Alerts{Policy: name}} }

// fullConfig declares one of everything; "web" sets every uptime option.
func fullConfig() *Config {
	return &Config{
		Project: "shop",
		Name:    "Shop: prod",
		Monitors: &Monitors{
			Uptime: &[]Uptime{
				{Name: "web", URL: "https://shop.example.com/health", Timeout: dur(15 * time.Second), ExpectedStatus: 204, Method: "HEAD", BodyContains: "ok"},
				{Name: "api", URL: "https://api.shop.example.com"},
			},
			Cron: &[]Cron{{Name: "nightly", Every: dur(24 * time.Hour), Grace: dur(90 * time.Minute)}},
		},
		Backups: &[]Backup{
			{Source: "postgres", Every: dur(24 * time.Hour)},
			{Source: "files", Every: dur(4 * time.Hour), Grace: dur(30 * time.Minute)},
		},
		Alerts: &Alerts{Policy: "Backend", RoutingKeys: &[]string{"ci", "deploy"}},
	}
}

func webReq(projectID string) *apiclient.MonitorReq {
	return &apiclient.MonitorReq{
		ProjectID: projectID, Name: "web", Kind: "uptime",
		ExpectedEverySeconds: 60, GraceWindowSeconds: 30,
		URL: "https://shop.example.com/health", ExpectedStatus: 204, TimeoutSeconds: 15, Method: "HEAD", BodyContains: "ok",
	}
}

// matchingObserved is the server state an apply of fullConfig leaves.
func matchingObserved() Observed {
	web := modified(serverUptime("mon_web", "web", "https://shop.example.com/health", minutesAfterT0(1)), func(m *apiclient.Monitor) {
		m.ExpectedStatus, m.TimeoutSeconds, m.Method, m.BodyContains = 204, 15, "HEAD", "ok"
	})
	return Observed{
		Project: shopProject(strPtr("pol_backend")),
		Monitors: []apiclient.Monitor{
			web,
			serverUptime("mon_api", "api", "https://api.shop.example.com", minutesAfterT0(2)),
			serverCron("mon_nightly", "nightly", 24*time.Hour, 90*time.Minute, minutesAfterT0(3)),
		},
		Schedules: []apiclient.BackupSchedule{
			{Source: "files", ExpectedEverySeconds: 14400, GraceWindowSeconds: 1800},
			{Source: "postgres", ExpectedEverySeconds: 86400},
		},
		RoutingKeys: []apiclient.RoutingKey{
			activeKey("rk_ci", "ci", minutesAfterT0(4)),
			activeKey("rk_deploy", "deploy", minutesAfterT0(5)),
			revokedKey("rk_old", "old", planT0),
		},
		Policies: []apiclient.Policy{defaultPolicy, backendPolicy, otherPolicy},
	}
}

// everythingObserved has one object of each kind and a policy override. Its
// tcp and dns monitors are never declared by any cfg in this file's tables
// (no monitors.tcp or monitors.dns key): every test that plans against this
// fixture must leave them out of its want list entirely — no noop, no
// undeclared, no delete — proving an absent monitors.<kind> section (kind
// not even mentioned, so not in Monitors.Kinds) leaves existing monitors of
// that kind alone, the same as an absent uptime or cron section does.
func everythingObserved() Observed {
	return Observed{
		Project: shopProject(strPtr("pol_other")),
		Monitors: []apiclient.Monitor{
			serverUptime("mon_web", "web", "https://shop.example.com", planT0),
			serverCron("mon_nightly", "nightly", time.Hour, time.Minute, planT0),
			serverGeneric("mon_db", "db", "tcp", map[string]string{"host": "db.internal:5432"}, planT0),
			serverGeneric("mon_apex", "apex", "dns", map[string]string{"record": "example.org"}, planT0),
		},
		Schedules:   []apiclient.BackupSchedule{{Source: "postgres", ExpectedEverySeconds: 86400}},
		RoutingKeys: []apiclient.RoutingKey{activeKey("rk_ci", "ci", planT0)},
		Policies:    []apiclient.Policy{defaultPolicy, backendPolicy, otherPolicy},
	}
}

// reversed returns obs with every list in the opposite order, to show the
// plan does not depend on the order the server lists objects in.
func reversed(obs Observed) Observed {
	obs.Monitors = slices.Clone(obs.Monitors)
	slices.Reverse(obs.Monitors)
	obs.Schedules = slices.Clone(obs.Schedules)
	slices.Reverse(obs.Schedules)
	obs.RoutingKeys = slices.Clone(obs.RoutingKeys)
	slices.Reverse(obs.RoutingKeys)
	obs.Policies = slices.Clone(obs.Policies)
	slices.Reverse(obs.Policies)
	obs.Channels = slices.Clone(obs.Channels)
	slices.Reverse(obs.Channels)
	obs.Rotations = slices.Clone(obs.Rotations)
	slices.Reverse(obs.Rotations)
	return obs
}

// mustPlan checks Plan's precondition — a valid config — then plans.
func mustPlan(t *testing.T, cfg *Config, obs Observed, prune bool) []Change {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("fixture config does not validate: %v", err)
	}
	changes, err := Plan(cfg, obs, prune)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return changes
}

// planError plans a valid config that must fail and returns the error.
func planError(t *testing.T, cfg *Config, obs Observed, prune bool) error {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("fixture config does not validate: %v", err)
	}
	changes, err := Plan(cfg, obs, prune)
	if err == nil {
		t.Fatalf("Plan =\n%s\nwant an error", describeChanges(changes))
	}
	if changes != nil {
		t.Errorf("Plan returned changes with its error:\n%s", describeChanges(changes))
	}
	return err
}

func describeChange(c Change) string {
	s := fmt.Sprintf("%s %s %q id=%q detail=%q", c.Op, c.Kind, c.Name, c.ID, c.Detail)
	if c.Monitor != nil {
		s += fmt.Sprintf(" monitor=%+v", *c.Monitor)
	}
	if c.Backup != nil {
		s += fmt.Sprintf(" backup=%+v", *c.Backup)
	}
	if c.PolicyID != nil {
		s += fmt.Sprintf(" policy_id=%q", *c.PolicyID)
	}
	if c.Channel != nil {
		s += fmt.Sprintf(" channel=%+v", *c.Channel)
	}
	if c.Stage != nil {
		s += fmt.Sprintf(" stage=%+v", *c.Stage)
	}
	return s
}

func describeChanges(changes []Change) string {
	lines := make([]string, len(changes))
	for i, c := range changes {
		lines[i] = "  " + describeChange(c)
	}
	return strings.Join(lines, "\n")
}

func assertChanges(t *testing.T, got, want []Change) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("plan:\n%s\nwant:\n%s", describeChanges(got), describeChanges(want))
	}
}

func TestPlan_NewProjectCreatesEverything(t *testing.T) {
	unnamed := fullConfig()
	unnamed.Name = ""
	obs := Observed{Policies: []apiclient.Policy{defaultPolicy, backendPolicy, otherPolicy}}

	tests := []struct {
		name          string
		cfg           *Config
		prune         bool
		projectDetail string
	}{
		{"name from kissops.yaml", fullConfig(), false, `name "Shop: prod"`},
		{"name defaults to the slug", unnamed, false, `name "shop"`},
		{"prune has nothing to delete", fullConfig(), true, `name "Shop: prod"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, tt.cfg, obs, tt.prune), []Change{
				{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: tt.projectDetail},
				{Op: OpCreate, Kind: KindMonitor, Name: "web", Monitor: webReq(""),
					Detail: `url https://shop.example.com/health, expected_status 204, timeout 15s, method HEAD, body_contains "ok"`},
				{Op: OpCreate, Kind: KindMonitor, Name: "api", Monitor: uptimeReq("", "api", "https://api.shop.example.com"),
					Detail: "url https://api.shop.example.com, expected_status 200, timeout 10s, method GET"},
				{Op: OpCreate, Kind: KindMonitor, Name: "nightly", Monitor: cronReq("", "nightly", 86400, 5400),
					Detail: "every 24h, grace 1h30m"},
				{Op: OpCreate, Kind: KindBackup, Name: "postgres", Detail: "every 24h, grace 0s",
					Backup: &apiclient.BackupSchedule{Source: "postgres", ExpectedEverySeconds: 86400}},
				{Op: OpCreate, Kind: KindBackup, Name: "files", Detail: "every 4h, grace 30m",
					Backup: &apiclient.BackupSchedule{Source: "files", ExpectedEverySeconds: 14400, GraceWindowSeconds: 1800}},
				{Op: OpCreate, Kind: KindRoutingKey, Name: "ci"},
				{Op: OpCreate, Kind: KindRoutingKey, Name: "deploy"},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: none → Backend", PolicyID: strPtr("pol_backend")},
			})
		})
	}
}

func TestPlan_MatchingStateIsAllNoop(t *testing.T) {
	want := []Change{
		shopNoop,
		{Op: OpNoop, Kind: KindMonitor, Name: "web", ID: "mon_web"},
		{Op: OpNoop, Kind: KindMonitor, Name: "api", ID: "mon_api"},
		{Op: OpNoop, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"},
		{Op: OpNoop, Kind: KindBackup, Name: "postgres"},
		{Op: OpNoop, Kind: KindBackup, Name: "files"},
		{Op: OpNoop, Kind: KindRoutingKey, Name: "ci", ID: "rk_ci"},
		{Op: OpNoop, Kind: KindRoutingKey, Name: "deploy", ID: "rk_deploy"},
		{Op: OpNoop, Kind: KindPolicyLink, Name: "Backend", PolicyID: strPtr("pol_backend")},
	}
	tests := []struct {
		name  string
		obs   Observed
		prune bool
	}{
		{"as listed", matchingObserved(), false},
		{"listed in reverse order", reversed(matchingObserved()), false},
		{"with prune", matchingObserved(), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, fullConfig(), tt.obs, tt.prune), want)
		})
	}
}

func TestPlan_ServerDefaultsDoNotDiff(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		obs  Observed
		want Change
	}{
		{
			name: "uptime with every option omitted",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://shop.example.com"}),
			obs:  Observed{Monitors: []apiclient.Monitor{serverUptime("mon_web", "web", "https://shop.example.com", planT0)}},
			want: Change{Op: OpNoop, Kind: KindMonitor, Name: "web", ID: "mon_web"},
		},
		{
			name: "uptime with the defaults written out",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://shop.example.com", Timeout: dur(10 * time.Second), ExpectedStatus: 200, Method: "GET"}),
			obs:  Observed{Monitors: []apiclient.Monitor{serverUptime("mon_web", "web", "https://shop.example.com", planT0)}},
			want: Change{Op: OpNoop, Kind: KindMonitor, Name: "web", ID: "mon_web"},
		},
		{
			name: "cron holding the probe defaults it does not use",
			cfg:  cronOnly(Cron{Name: "nightly", Every: dur(time.Hour), Grace: dur(5 * time.Minute)}),
			obs:  Observed{Monitors: []apiclient.Monitor{serverCron("mon_nightly", "nightly", time.Hour, 5*time.Minute, planT0)}},
			want: Change{Op: OpNoop, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"},
		},
		{
			name: "backup without grace, stored as 0",
			cfg:  backupsOnly(Backup{Source: "postgres", Every: dur(24 * time.Hour)}),
			obs:  Observed{Schedules: []apiclient.BackupSchedule{{Source: "postgres", ExpectedEverySeconds: 86400}}},
			want: Change{Op: OpNoop, Kind: KindBackup, Name: "postgres"},
		},
	}
	for _, tt := range tests {
		for _, prune := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prune=%v", tt.name, prune), func(t *testing.T) {
				tt.obs.Project = shopProject(nil)
				assertChanges(t, mustPlan(t, tt.cfg, tt.obs, prune), []Change{shopNoop, tt.want})
			})
		}
	}
}

func TestPlan_ChangedFieldsAreUpdateWithDetail(t *testing.T) {
	web := func(url string) apiclient.Monitor { return serverUptime("mon_web", "web", url, planT0) }
	policies := []apiclient.Policy{defaultPolicy, backendPolicy, otherPolicy}

	tests := []struct {
		name string
		cfg  *Config
		obs  Observed
		want Change
	}{
		{
			name: "uptime url, and a grace changed in the UI",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://b.example.com"}),
			obs: Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
				modified(web("https://a.example.com"), func(m *apiclient.Monitor) { m.GraceWindow = time.Minute }),
			}},
			want: Change{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  "url: https://a.example.com → https://b.example.com, grace: 1m → 30s",
				Monitor: uptimeReq(planProjectID, "web", "https://b.example.com")},
		},
		{
			name: "uptime every changed in the UI",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://a.example.com"}),
			obs: Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
				modified(web("https://a.example.com"), func(m *apiclient.Monitor) { m.ExpectedEvery = 5 * time.Minute }),
			}},
			want: Change{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  "every: 5m → 1m",
				Monitor: uptimeReq(planProjectID, "web", "https://a.example.com")},
		},
		{
			name: "uptime probe options",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://a.example.com", Timeout: dur(30 * time.Second), ExpectedStatus: 204, Method: "POST", BodyContains: "pong"}),
			obs:  Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{web("https://a.example.com")}},
			want: Change{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail: `expected_status: 200 → 204, timeout: 10s → 30s, method: GET → POST, body_contains: "" → "pong"`,
				Monitor: &apiclient.MonitorReq{
					ProjectID: planProjectID, Name: "web", Kind: "uptime", ExpectedEverySeconds: 60, GraceWindowSeconds: 30,
					URL: "https://a.example.com", ExpectedStatus: 204, TimeoutSeconds: 30, Method: "POST", BodyContains: "pong",
				}},
		},
		{
			name: "uptime body_contains removed",
			cfg:  uptimeOnly(Uptime{Name: "web", URL: "https://a.example.com"}),
			obs: Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
				modified(web("https://a.example.com"), func(m *apiclient.Monitor) { m.BodyContains = "ok" }),
			}},
			want: Change{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  `body_contains: "ok" → ""`,
				Monitor: uptimeReq(planProjectID, "web", "https://a.example.com")},
		},
		{
			name: "cron every and grace",
			cfg:  cronOnly(Cron{Name: "nightly", Every: dur(24 * time.Hour), Grace: dur(30 * time.Minute)}),
			obs: Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
				serverCron("mon_nightly", "nightly", time.Hour, 5*time.Minute, planT0),
			}},
			want: Change{Op: OpUpdate, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly",
				Detail:  "every: 1h → 24h, grace: 5m → 30m",
				Monitor: cronReq(planProjectID, "nightly", 86400, 1800)},
		},
		{
			name: "backup every and grace",
			cfg:  backupsOnly(Backup{Source: "postgres", Every: dur(24 * time.Hour), Grace: dur(time.Hour)}),
			obs: Observed{Project: shopProject(nil), Schedules: []apiclient.BackupSchedule{
				{Source: "postgres", ExpectedEverySeconds: 43200},
			}},
			want: Change{Op: OpUpdate, Kind: KindBackup, Name: "postgres",
				Detail: "every: 12h → 24h, grace: 0s → 1h",
				Backup: &apiclient.BackupSchedule{Source: "postgres", ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600}},
		},
		{
			name: "policy linked to another policy",
			cfg:  policyOnly("Backend"),
			obs:  Observed{Project: shopProject(strPtr("pol_other")), Policies: policies},
			want: Change{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: Other → Backend", PolicyID: strPtr("pol_backend")},
		},
		{
			name: "project without a policy override",
			cfg:  policyOnly("Backend"),
			obs:  Observed{Project: shopProject(nil), Policies: policies},
			want: Change{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: none → Backend", PolicyID: strPtr("pol_backend")},
		},
		{
			name: "project linked to a policy no longer listed",
			cfg:  policyOnly("Backend"),
			obs:  Observed{Project: shopProject(strPtr("pol_gone")), Policies: policies},
			want: Change{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: pol_gone → Backend", PolicyID: strPtr("pol_backend")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, tt.cfg, tt.obs, false), []Change{shopNoop, tt.want})
		})
	}
}

func TestPlan_KindMismatchIsError(t *testing.T) {
	const xIsCron = `monitor "x" is a cron monitor on the server but uptime in kissops.yaml — rename it or delete it first`
	uptimeX := Uptime{Name: "x", URL: "https://x.example.com"}

	tests := []struct {
		name     string
		cfg      *Config
		monitors []apiclient.Monitor
		wantErr  string
	}{
		{
			name:     "uptime declared, cron on the server",
			cfg:      &Config{Project: "shop", Monitors: &Monitors{Uptime: &[]Uptime{uptimeX}, Cron: &[]Cron{}}},
			monitors: []apiclient.Monitor{serverCron("mon_x", "x", time.Hour, time.Minute, planT0)},
			wantErr:  xIsCron,
		},
		{
			name:     "cron declared, uptime on the server",
			cfg:      cronOnly(Cron{Name: "x", Every: dur(time.Hour), Grace: dur(time.Minute)}),
			monitors: []apiclient.Monitor{serverUptime("mon_x", "x", "https://x.example.com", planT0)},
			wantErr:  `monitor "x" is an uptime monitor on the server but cron in kissops.yaml — rename it or delete it first`,
		},
		{
			name:     "the server's kind is not managed",
			cfg:      uptimeOnly(uptimeX),
			monitors: []apiclient.Monitor{serverCron("mon_x", "x", time.Hour, time.Minute, planT0)},
			wantErr:  xIsCron,
		},
		{
			name: "a newer duplicate has the other kind",
			cfg:  uptimeOnly(uptimeX),
			monitors: []apiclient.Monitor{
				serverUptime("mon_x", "x", "https://x.example.com", planT0),
				serverCron("mon_x2", "x", time.Hour, time.Minute, minutesAfterT0(1)),
			},
			wantErr: xIsCron,
		},
		{
			name: "every mismatch is reported",
			cfg: &Config{Project: "shop", Monitors: &Monitors{
				Uptime: &[]Uptime{{Name: "a", URL: "https://a.example.com"}},
				Cron:   &[]Cron{{Name: "b", Every: dur(time.Hour), Grace: dur(time.Minute)}},
			}},
			monitors: []apiclient.Monitor{
				serverCron("mon_a", "a", time.Hour, time.Minute, planT0),
				serverUptime("mon_b", "b", "https://b.example.com", planT0),
			},
			wantErr: `monitor "a" is a cron monitor on the server but uptime in kissops.yaml — rename it or delete it first` + "\n" +
				`monitor "b" is an uptime monitor on the server but cron in kissops.yaml — rename it or delete it first`,
		},
	}
	for _, tt := range tests {
		for _, prune := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prune=%v", tt.name, prune), func(t *testing.T) {
				obs := Observed{Project: shopProject(nil), Monitors: tt.monitors}
				if err := planError(t, tt.cfg, obs, prune); err.Error() != tt.wantErr {
					t.Errorf("error = %q\nwant %q", err, tt.wantErr)
				}
			})
		}
	}
}

// undeclaredScenario manages every kind and finds undeclared objects of each
// on the server, including one name shared by all three kinds.
func undeclaredScenario() (*Config, Observed) {
	cfg := &Config{
		Project: "shop",
		Monitors: &Monitors{
			Uptime: &[]Uptime{{Name: "web", URL: "https://shop.example.com"}},
			Cron:   &[]Cron{{Name: "nightly", Every: dur(24 * time.Hour), Grace: dur(time.Hour)}},
		},
		Backups: &[]Backup{{Source: "postgres", Every: dur(24 * time.Hour)}},
		Alerts:  &Alerts{RoutingKeys: &[]string{"ci"}},
	}
	obs := Observed{
		Project: shopProject(nil),
		Monitors: []apiclient.Monitor{
			serverCron("mon_zeta", "zeta", time.Hour, time.Minute, planT0),
			serverUptime("mon_web", "web", "https://shop.example.com", planT0),
			serverCron("mon_nightly", "nightly", 24*time.Hour, time.Hour, planT0),
			serverUptime("mon_alpha", "alpha", "https://alpha.example.com", planT0),
			serverCron("mon_legacy", "legacy", time.Hour, time.Minute, planT0),
		},
		Schedules: []apiclient.BackupSchedule{
			{Source: "legacy", ExpectedEverySeconds: 3600},
			{Source: "mysql", ExpectedEverySeconds: 3600},
			{Source: "postgres", ExpectedEverySeconds: 86400},
		},
		RoutingKeys: []apiclient.RoutingKey{
			activeKey("rk_legacy", "legacy", planT0),
			activeKey("rk_beta", "beta", planT0),
			activeKey("rk_ci", "ci", planT0),
			revokedKey("rk_gone", "gone", planT0),
		},
	}
	return cfg, obs
}

// undeclaredScenarioWant: the declared objects are noop; the others follow
// by name, then kind.
func undeclaredScenarioWant(extra Op) []Change {
	return []Change{
		shopNoop,
		{Op: OpNoop, Kind: KindMonitor, Name: "web", ID: "mon_web"},
		{Op: OpNoop, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"},
		{Op: OpNoop, Kind: KindBackup, Name: "postgres"},
		{Op: OpNoop, Kind: KindRoutingKey, Name: "ci", ID: "rk_ci"},
		{Op: extra, Kind: KindMonitor, Name: "alpha", ID: "mon_alpha"},
		{Op: extra, Kind: KindRoutingKey, Name: "beta", ID: "rk_beta"},
		{Op: extra, Kind: KindBackup, Name: "legacy"},
		{Op: extra, Kind: KindMonitor, Name: "legacy", ID: "mon_legacy"},
		{Op: extra, Kind: KindRoutingKey, Name: "legacy", ID: "rk_legacy"},
		{Op: extra, Kind: KindBackup, Name: "mysql"},
		{Op: extra, Kind: KindMonitor, Name: "zeta", ID: "mon_zeta"},
	}
}

func TestPlan_UndeclaredWithoutPrune(t *testing.T) {
	cfg, obs := undeclaredScenario()
	tests := []struct {
		name string
		obs  Observed
	}{
		{"as listed", obs},
		{"listed in reverse order", reversed(obs)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, cfg, tt.obs, false), undeclaredScenarioWant(OpUndeclared))
		})
	}
}

func TestPlan_UndeclaredDeletedWithPrune(t *testing.T) {
	cfg, obs := undeclaredScenario()
	tests := []struct {
		name string
		obs  Observed
	}{
		{"as listed", obs},
		{"listed in reverse order", reversed(obs)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, cfg, tt.obs, true), undeclaredScenarioWant(OpDelete))
		})
	}
}

func TestPlan_AbsentSectionIsUnmanaged(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want []Change
	}{
		{
			name: "no section",
			cfg:  &Config{Project: "shop"},
			want: []Change{shopNoop},
		},
		{
			name: "monitors with cron only",
			cfg:  cronOnly(),
			want: []Change{shopNoop, {Op: OpDelete, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"}},
		},
		{
			name: "monitors with uptime only",
			cfg:  uptimeOnly(),
			want: []Change{shopNoop, {Op: OpDelete, Kind: KindMonitor, Name: "web", ID: "mon_web"}},
		},
		{
			name: "backups only",
			cfg:  backupsOnly(),
			want: []Change{shopNoop, {Op: OpDelete, Kind: KindBackup, Name: "postgres"}},
		},
		{
			name: "alerts with a policy and no routing_keys",
			cfg:  policyOnly("Backend"),
			want: []Change{shopNoop, {Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: Other → Backend", PolicyID: strPtr("pol_backend")}},
		},
		{
			name: "alerts with routing_keys only",
			cfg:  routingKeysOnly(),
			want: []Change{shopNoop, {Op: OpDelete, Kind: KindRoutingKey, Name: "ci", ID: "rk_ci"}},
		},
		{
			name: "section keys without a value",
			cfg:  mustLoad(t, "project: shop\nmonitors:\n  uptime:\n  cron:\nbackups:\nalerts:\n", nil),
			want: []Change{shopNoop},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, tt.cfg, everythingObserved(), true), tt.want)
		})
	}
}

func TestPlan_EmptySectionManagesAndPrunesAll(t *testing.T) {
	cfg := &Config{
		Project:  "shop",
		Monitors: &Monitors{Uptime: &[]Uptime{}, Cron: &[]Cron{}},
		Backups:  &[]Backup{},
		Alerts:   &Alerts{RoutingKeys: &[]string{}},
	}
	tests := []struct {
		prune bool
		extra Op
	}{
		{false, OpUndeclared},
		{true, OpDelete},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("prune=%v", tt.prune), func(t *testing.T) {
			assertChanges(t, mustPlan(t, cfg, everythingObserved(), tt.prune), []Change{
				shopNoop,
				{Op: tt.extra, Kind: KindRoutingKey, Name: "ci", ID: "rk_ci"},
				{Op: tt.extra, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"},
				{Op: tt.extra, Kind: KindBackup, Name: "postgres"},
				{Op: tt.extra, Kind: KindMonitor, Name: "web", ID: "mon_web"},
			})
		})
	}
}

func TestPlan_DuplicateNamesAdoptOldest(t *testing.T) {
	cfg := &Config{
		Project:  "shop",
		Monitors: &Monitors{Cron: &[]Cron{{Name: "nightly", Every: dur(24 * time.Hour), Grace: dur(30 * time.Minute)}}},
		Alerts:   &Alerts{RoutingKeys: &[]string{"ci"}},
	}
	// The oldest "nightly" differs from kissops.yaml and the newer ones match
	// it: only the oldest is compared. rk_b and rk_c share a creation time.
	obs := Observed{
		Project: shopProject(nil),
		Monitors: []apiclient.Monitor{
			serverCron("mon_c", "nightly", 24*time.Hour, 30*time.Minute, minutesAfterT0(2)),
			serverCron("mon_a", "nightly", time.Hour, 5*time.Minute, planT0),
			serverCron("mon_b", "nightly", 24*time.Hour, 30*time.Minute, minutesAfterT0(1)),
		},
		RoutingKeys: []apiclient.RoutingKey{
			activeKey("rk_c", "ci", minutesAfterT0(5)),
			activeKey("rk_a", "ci", minutesAfterT0(1)),
			activeKey("rk_b", "ci", minutesAfterT0(5)),
		},
	}
	tests := []struct {
		name  string
		obs   Observed
		prune bool
		extra Op
	}{
		{"as listed", obs, false, OpUndeclared},
		{"listed in reverse order", reversed(obs), false, OpUndeclared},
		{"with prune", obs, true, OpDelete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlan(t, cfg, tt.obs, tt.prune), []Change{
				shopNoop,
				{Op: OpUpdate, Kind: KindMonitor, Name: "nightly", ID: "mon_a",
					Detail: "every: 1h → 24h, grace: 5m → 30m", Monitor: cronReq(planProjectID, "nightly", 86400, 1800)},
				{Op: OpNoop, Kind: KindRoutingKey, Name: "ci", ID: "rk_a"},
				{Op: tt.extra, Kind: KindRoutingKey, Name: "ci", ID: "rk_b"},
				{Op: tt.extra, Kind: KindRoutingKey, Name: "ci", ID: "rk_c"},
				{Op: tt.extra, Kind: KindMonitor, Name: "nightly", ID: "mon_b"},
				{Op: tt.extra, Kind: KindMonitor, Name: "nightly", ID: "mon_c"},
			})
		})
	}
}

func TestPlan_RevokedRoutingKeysIgnored(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		keys []apiclient.RoutingKey
		want []Change
	}{
		{
			name: "only a revoked key has the declared name",
			cfg:  routingKeysOnly("ci"),
			keys: []apiclient.RoutingKey{revokedKey("rk_old", "ci", planT0)},
			want: []Change{shopNoop, {Op: OpCreate, Kind: KindRoutingKey, Name: "ci"}},
		},
		{
			name: "revoked keys are never undeclared",
			cfg:  routingKeysOnly(),
			keys: []apiclient.RoutingKey{revokedKey("rk_gone", "gone", planT0)},
			want: []Change{shopNoop},
		},
		{
			name: "an older revoked key does not shadow the active one",
			cfg:  routingKeysOnly("ci"),
			keys: []apiclient.RoutingKey{revokedKey("rk_old", "ci", planT0), activeKey("rk_new", "ci", minutesAfterT0(1))},
			want: []Change{shopNoop, {Op: OpNoop, Kind: KindRoutingKey, Name: "ci", ID: "rk_new"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := Observed{Project: shopProject(nil), RoutingKeys: tt.keys}
			assertChanges(t, mustPlan(t, tt.cfg, obs, true), tt.want)
		})
	}
}

func TestPlan_PolicyNotFoundOrAmbiguous(t *testing.T) {
	const notFound = `policy "Backend" not found`
	tests := []struct {
		name     string
		project  *apiclient.Project
		policies []apiclient.Policy
		wantErr  string
	}{
		{"no policy has the name", shopProject(nil), []apiclient.Policy{defaultPolicy, otherPolicy}, notFound},
		{"no policy at all", shopProject(nil), nil, notFound},
		{
			name:    "the name must match exactly",
			project: shopProject(nil),
			policies: []apiclient.Policy{
				{ID: "pol_lower", Name: "backend"},
				{ID: "pol_space", Name: "Backend "},
			},
			wantErr: notFound,
		},
		{"the project is not created yet", nil, []apiclient.Policy{otherPolicy}, notFound},
		{
			name:     "two policies share the name",
			project:  shopProject(nil),
			policies: []apiclient.Policy{backendPolicy, otherPolicy, {ID: "pol_backend_2", Name: "Backend"}},
			wantErr:  `policy name "Backend" is ambiguous (2 policies)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := Observed{Project: tt.project, Policies: tt.policies}
			if err := planError(t, fullConfig(), obs, false); err.Error() != tt.wantErr {
				t.Errorf("error = %q\nwant %q", err, tt.wantErr)
			}
		})
	}
}

func TestPlan_PolicyOmittedIsUntouched(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		obs  Observed
		want []Change
	}{
		{
			name: "no alerts section",
			cfg:  &Config{Project: "shop"},
			obs:  Observed{Project: shopProject(strPtr("pol_other"))},
			want: []Change{shopNoop},
		},
		{
			name: "alerts with routing keys only",
			cfg:  routingKeysOnly("ci"),
			obs:  Observed{Project: shopProject(strPtr("pol_other")), RoutingKeys: []apiclient.RoutingKey{activeKey("rk_ci", "ci", planT0)}},
			want: []Change{shopNoop, {Op: OpNoop, Kind: KindRoutingKey, Name: "ci", ID: "rk_ci"}},
		},
		{
			name: "new project",
			cfg:  routingKeysOnly(),
			obs:  Observed{},
			want: []Change{{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`}},
		},
	}
	for _, tt := range tests {
		for _, prune := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prune=%v", tt.name, prune), func(t *testing.T) {
				assertChanges(t, mustPlan(t, tt.cfg, tt.obs, prune), tt.want)
			})
		}
	}
}

func TestPlan_DeletesComeLast(t *testing.T) {
	cfg := &Config{
		Project: "shop",
		Monitors: &Monitors{
			Uptime: &[]Uptime{{Name: "web", URL: "https://new.example.com"}},
			Cron:   &[]Cron{{Name: "nightly", Every: dur(time.Hour), Grace: dur(5 * time.Minute)}},
		},
		Backups: &[]Backup{{Source: "postgres", Every: dur(24 * time.Hour)}},
		Alerts:  &Alerts{Policy: "Backend", RoutingKeys: &[]string{"ci"}},
	}
	// Every undeclared name sorts before the declared ones.
	obs := Observed{
		Project: shopProject(nil),
		Monitors: []apiclient.Monitor{
			serverUptime("mon_a_legacy", "a-legacy", "https://legacy.example.com", planT0),
			serverUptime("mon_web", "web", "https://old.example.com", planT0),
		},
		Schedules:   []apiclient.BackupSchedule{{Source: "a-old", ExpectedEverySeconds: 3600}},
		RoutingKeys: []apiclient.RoutingKey{activeKey("rk_a_key", "a-key", planT0)},
		Policies:    []apiclient.Policy{backendPolicy},
	}
	tests := []struct {
		prune bool
		extra Op
	}{
		{true, OpDelete},
		{false, OpUndeclared},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("prune=%v", tt.prune), func(t *testing.T) {
			got := mustPlan(t, cfg, obs, tt.prune)
			assertChanges(t, got, []Change{
				shopNoop,
				{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
					Detail: "url: https://old.example.com → https://new.example.com", Monitor: uptimeReq(planProjectID, "web", "https://new.example.com")},
				{Op: OpCreate, Kind: KindMonitor, Name: "nightly", Detail: "every 1h, grace 5m", Monitor: cronReq(planProjectID, "nightly", 3600, 300)},
				{Op: OpCreate, Kind: KindBackup, Name: "postgres", Detail: "every 24h, grace 0s",
					Backup: &apiclient.BackupSchedule{Source: "postgres", ExpectedEverySeconds: 86400}},
				{Op: OpCreate, Kind: KindRoutingKey, Name: "ci"},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: none → Backend", PolicyID: strPtr("pol_backend")},
				{Op: tt.extra, Kind: KindRoutingKey, Name: "a-key", ID: "rk_a_key"},
				{Op: tt.extra, Kind: KindMonitor, Name: "a-legacy", ID: "mon_a_legacy"},
				{Op: tt.extra, Kind: KindBackup, Name: "a-old"},
			})
			if first := slices.IndexFunc(got, func(c Change) bool { return c.Op == OpDelete }); first >= 0 {
				for _, c := range got[first:] {
					if c.Op != OpDelete {
						t.Errorf("%s comes after a delete", describeChange(c))
					}
				}
			}
		})
	}
}

func TestPlan_DetailNeverContainsTokens(t *testing.T) {
	secretPing := func(m apiclient.Monitor) apiclient.Monitor { m.Token = "SECRET-PING-" + m.ID; return m }
	secretKey := func(k apiclient.RoutingKey) apiclient.RoutingKey { k.Token = "rk_SECRET-" + k.ID; return k }
	obs := Observed{
		Project: shopProject(nil),
		Monitors: []apiclient.Monitor{
			secretPing(serverUptime("mon_web", "web", "https://old.example.com", planT0)),
			secretPing(serverCron("mon_nightly", "nightly", time.Hour, time.Minute, planT0)),
			secretPing(serverCron("mon_nightly_dup", "nightly", time.Hour, time.Minute, minutesAfterT0(1))),
			secretPing(serverCron("mon_stale", "stale", time.Hour, time.Minute, planT0)),
		},
		RoutingKeys: []apiclient.RoutingKey{
			secretKey(activeKey("rk_ci", "ci", planT0)),
			secretKey(activeKey("rk_ci_dup", "ci", minutesAfterT0(1))),
			secretKey(activeKey("rk_stale", "stale-key", planT0)),
			secretKey(revokedKey("rk_revoked", "revoked", planT0)),
		},
	}
	var tokens []string
	for _, m := range obs.Monitors {
		tokens = append(tokens, m.Token)
	}
	for _, k := range obs.RoutingKeys {
		tokens = append(tokens, k.Token)
	}

	tests := []struct {
		name  string
		cfg   *Config
		prune bool
		// wantOps are the "<op> <kind>" pairs the plan must hold, so the
		// token check is not vacuous.
		wantOps []string
	}{
		{
			name: "noop and undeclared",
			cfg: &Config{
				Project: "shop",
				Monitors: &Monitors{
					Uptime: &[]Uptime{{Name: "web", URL: "https://old.example.com"}},
					Cron:   &[]Cron{{Name: "nightly", Every: dur(time.Hour), Grace: dur(time.Minute)}},
				},
				Alerts: &Alerts{RoutingKeys: &[]string{"ci"}},
			},
			wantOps: []string{"noop monitor", "noop routing_key", "undeclared monitor", "undeclared routing_key"},
		},
		{
			name:  "create, update and delete",
			prune: true,
			cfg: &Config{
				Project: "shop",
				Monitors: &Monitors{
					Uptime: &[]Uptime{{Name: "web", URL: "https://new.example.com"}, {Name: "api", URL: "https://api.example.com"}},
					Cron:   &[]Cron{{Name: "nightly", Every: dur(2 * time.Hour), Grace: dur(time.Minute)}},
				},
				Alerts: &Alerts{RoutingKeys: &[]string{"ci", "deploy"}},
			},
			wantOps: []string{"create monitor", "update monitor", "delete monitor", "noop routing_key", "create routing_key", "delete routing_key"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changes := mustPlan(t, tt.cfg, obs, tt.prune)
			seen := map[string]bool{}
			for _, c := range changes {
				seen[fmt.Sprintf("%s %s", c.Op, c.Kind)] = true
				for _, token := range tokens {
					if strings.Contains(describeChange(c), token) {
						t.Errorf("change holds token %q: %s", token, describeChange(c))
					}
				}
			}
			for _, op := range tt.wantOps {
				if !seen[op] {
					t.Errorf("plan has no %q change:\n%s", op, describeChanges(changes))
				}
			}
		})
	}

	t.Run("url credentials are hidden from Detail, not from the request", func(t *testing.T) {
		cfg := uptimeOnly(
			Uptime{Name: "web", URL: "https://SECRETUSER:hunter2@shop.example.com/health"},
			Uptime{Name: "admin", URL: "https://SECRETKEY@admin.example.com?x=1"},
			Uptime{Name: "broken", URL: "https://SECRETUSER:bad%zz@broken.example.com#top"},
		)
		obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
			serverUptime("mon_web", "web", "https://SECRETUSER:swordfish@shop.example.com/health", planT0),
		}}
		assertChanges(t, mustPlan(t, cfg, obs, false), []Change{
			shopNoop,
			{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  "url: (credentials or query changed)",
				Monitor: uptimeReq(planProjectID, "web", "https://SECRETUSER:hunter2@shop.example.com/health")},
			{Op: OpCreate, Kind: KindMonitor, Name: "admin",
				Detail:  "url https://xxxxx@admin.example.com?…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "admin", "https://SECRETKEY@admin.example.com?x=1")},
			{Op: OpCreate, Kind: KindMonitor, Name: "broken",
				Detail:  "url https://xxxxx@broken.example.com#…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "broken", "https://SECRETUSER:bad%zz@broken.example.com#top")},
		})
	})

	// Tokens go in queries too (?token=…), and an '@' can sit in a query or a
	// fragment as easily as in a password. An authority that is not a plain
	// host — a password holding a '?' ends it early — shows nothing past the
	// scheme, since what follows could be either.
	t.Run("url queries and fragments are hidden from Detail, not from the request", func(t *testing.T) {
		cfg := uptimeOnly(
			Uptime{Name: "web", URL: "https://shop.example.com/health?token=SECRET-QUERY-NEW#SECRET-FRAGMENT"},
			Uptime{Name: "moved", URL: "https://new.example.com/?token=SECRET-QUERY-MOVED"},
			Uptime{Name: "hop", URL: "https://new.example.com#a@SECRET-HOP-NEW"},
			Uptime{Name: "api", URL: "https://api.example.com/v1#SECRET-FRAGMENT-API"},
			Uptime{Name: "odd", URL: "https://ci:p?SECRET-PASS@odd.example.com/health"},
			Uptime{Name: "mail", URL: "https://api.example.com?email=ops@example.com&token=SECRET-MAIL"},
			Uptime{Name: "hash", URL: "https://api.example.com#a@SECRET-HASH"},
			Uptime{Name: "at", URL: "https://ci:p@SECRET-AT@at.example.com/health"},
			Uptime{Name: "v6", URL: "https://ci:SECRET-V6@[fd00::5]:8443/health"},
		)
		obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
			serverUptime("mon_web", "web", "https://shop.example.com/health?token=SECRET-QUERY-OLD", planT0),
			serverUptime("mon_moved", "moved", "https://old.example.com/?token=SECRET-QUERY-MOVED", planT0),
			serverUptime("mon_hop", "hop", "https://old.example.com?email=ops@example.com&token=SECRET-HOP-OLD", planT0),
		}}
		changes := mustPlan(t, cfg, obs, false)
		assertChanges(t, changes, []Change{
			shopNoop,
			{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  "url: (credentials or query changed)",
				Monitor: uptimeReq(planProjectID, "web", "https://shop.example.com/health?token=SECRET-QUERY-NEW#SECRET-FRAGMENT")},
			{Op: OpUpdate, Kind: KindMonitor, Name: "moved", ID: "mon_moved",
				Detail:  "url: https://old.example.com/?… → https://new.example.com/?…",
				Monitor: uptimeReq(planProjectID, "moved", "https://new.example.com/?token=SECRET-QUERY-MOVED")},
			{Op: OpUpdate, Kind: KindMonitor, Name: "hop", ID: "mon_hop",
				Detail:  "url: https://old.example.com?… → https://new.example.com#…",
				Monitor: uptimeReq(planProjectID, "hop", "https://new.example.com#a@SECRET-HOP-NEW")},
			{Op: OpCreate, Kind: KindMonitor, Name: "api",
				Detail:  "url https://api.example.com/v1#…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "api", "https://api.example.com/v1#SECRET-FRAGMENT-API")},
			{Op: OpCreate, Kind: KindMonitor, Name: "odd",
				Detail:  "url https://…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "odd", "https://ci:p?SECRET-PASS@odd.example.com/health")},
			{Op: OpCreate, Kind: KindMonitor, Name: "mail",
				Detail:  "url https://api.example.com?…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "mail", "https://api.example.com?email=ops@example.com&token=SECRET-MAIL")},
			{Op: OpCreate, Kind: KindMonitor, Name: "hash",
				Detail:  "url https://api.example.com#…, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "hash", "https://api.example.com#a@SECRET-HASH")},
			{Op: OpCreate, Kind: KindMonitor, Name: "at",
				Detail:  "url https://xxxxx@at.example.com/health, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "at", "https://ci:p@SECRET-AT@at.example.com/health")},
			{Op: OpCreate, Kind: KindMonitor, Name: "v6",
				Detail:  "url https://xxxxx@[fd00::5]:8443/health, expected_status 200, timeout 10s, method GET",
				Monitor: uptimeReq(planProjectID, "v6", "https://ci:SECRET-V6@[fd00::5]:8443/health")},
		})
		for _, c := range changes {
			if strings.Contains(c.Detail, "SECRET") {
				t.Errorf("Detail shows a secret: %s", describeChange(c))
			}
		}
	})
}

// The server trims routing-key names and backup sources: declared with
// surrounding spaces they would never match what it stores, so every apply
// would create them again, and --prune delete what the previous one created.
func TestPlan_NamesTheServerTrimsAreError(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{
			name:    "backup source",
			cfg:     backupsOnly(Backup{Source: " postgres", Every: dur(time.Hour)}),
			wantErr: `backup source " postgres" has leading or trailing spaces, which the server strips — remove them`,
		},
		{
			name:    "routing key",
			cfg:     routingKeysOnly("ci\t"),
			wantErr: `routing key "ci\t" has leading or trailing spaces, which the server strips — remove them`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := planError(t, tt.cfg, Observed{Project: shopProject(nil)}, true); err.Error() != tt.wantErr {
				t.Errorf("error = %q\nwant %q", err, tt.wantErr)
			}
		})
	}
}

// GET /api/v1/monitors lists the whole org. Plan must never adopt, report or
// delete a monitor of another project, even one older than the project's own
// monitor of the same name.
func TestPlan_IgnoresMonitorsOfOtherProjects(t *testing.T) {
	ofOtherProject := func(m apiclient.Monitor) apiclient.Monitor {
		return modified(m, func(m *apiclient.Monitor) { m.ProjectID = "prj_other" })
	}
	cfg := &Config{Project: "shop", Monitors: &Monitors{
		Uptime: &[]Uptime{},
		Cron:   &[]Cron{{Name: "nightly", Every: dur(time.Hour), Grace: dur(5 * time.Minute)}},
	}}
	others := []apiclient.Monitor{
		ofOtherProject(serverCron("mon_other_nightly", "nightly", 2*time.Hour, time.Minute, planT0)),
		ofOtherProject(serverCron("mon_other_legacy", "legacy", time.Hour, time.Minute, planT0)),
		ofOtherProject(serverUptime("mon_other_web", "web", "https://other.example.com", planT0)),
	}
	shopNightly := serverCron("mon_nightly", "nightly", time.Hour, 5*time.Minute, minutesAfterT0(1))

	for _, prune := range []bool{false, true} {
		t.Run(fmt.Sprintf("project exists/prune=%v", prune), func(t *testing.T) {
			obs := Observed{Project: shopProject(nil), Monitors: append(slices.Clone(others), shopNightly)}
			assertChanges(t, mustPlan(t, cfg, obs, prune), []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindMonitor, Name: "nightly", ID: "mon_nightly"},
			})
		})
		t.Run(fmt.Sprintf("project to create/prune=%v", prune), func(t *testing.T) {
			obs := Observed{Monitors: slices.Clone(others)}
			assertChanges(t, mustPlan(t, cfg, obs, prune), []Change{
				{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`},
				{Op: OpCreate, Kind: KindMonitor, Name: "nightly", Detail: "every 1h, grace 5m", Monitor: cronReq("", "nightly", 3600, 300)},
			})
		})
	}
}

func TestPlan_Browser(t *testing.T) {
	existing := func(origins string, created time.Time, id string) apiclient.PublicKey {
		return activePublicKey(id, managedPublicKeyName, origins, created)
	}
	cfg := &Config{Project: "shop", Browser: &Browser{Origins: []string{"https://app.example.com"}}}
	obs := Observed{Project: shopProject(nil)}

	changes, err := Plan(cfg, obs, false)
	if err != nil {
		t.Fatal(err)
	}
	if c := find(changes, KindPublicKey); c == nil || c.Op != OpCreate || c.Name != "kissops:browser" || c.Origins != "https://app.example.com" {
		t.Fatalf("no key yet: want create, got %+v", c)
	}

	// A revoked managed key, and an active one made in the UI under another
	// name, are neither the managed key nor extras.
	obs.PublicKeys = []apiclient.PublicKey{
		revokedPublicKey("k0", managedPublicKeyName, "", planT0),
		activePublicKey("k_ui", "web", "", planT0),
	}
	changes, _ = Plan(cfg, obs, true)
	if c := find(changes, KindPublicKey); c == nil || c.Op != OpCreate || count(changes, func(c Change) bool { return c.Kind == KindPublicKey }) != 1 {
		t.Fatalf("revoked and UI keys: want one create, got %s", describeChanges(changes))
	}

	obs.PublicKeys = []apiclient.PublicKey{existing("https://app.example.com", planT0, "k1")}
	changes, _ = Plan(cfg, obs, false)
	if c := find(changes, KindPublicKey); c == nil || c.Op != OpNoop || c.ID != "k1" {
		t.Fatalf("same origins: want noop, got %+v", c)
	}

	obs.PublicKeys[0].AllowedOrigins = "https://old.example.com"
	changes, _ = Plan(cfg, obs, false)
	if c := find(changes, KindPublicKey); c == nil || c.Op != OpUpdate || c.ID != "k1" || !strings.Contains(c.Detail, "origins") {
		t.Fatalf("changed origins: want update, got %+v", c)
	}

	// Two active managed keys: the oldest is the declared one, the other an extra.
	obs.PublicKeys = []apiclient.PublicKey{
		existing("https://app.example.com", minutesAfterT0(5), "k2"),
		existing("https://app.example.com", planT0, "k1"),
	}
	changes, _ = Plan(cfg, obs, true)
	var ops []string
	for _, c := range changes {
		if c.Kind == KindPublicKey {
			ops = append(ops, string(c.Op)+":"+c.ID)
		}
	}
	if !reflect.DeepEqual(ops, []string{"noop:k1", "delete:k2"}) {
		t.Fatalf("duplicates: %v", ops)
	}

	// No browser section: public keys are not managed at all.
	changes, _ = Plan(&Config{Project: "shop"}, obs, true)
	if c := find(changes, KindPublicKey); c != nil {
		t.Fatalf("unmanaged: want no public_key change, got %+v", c)
	}
}

func find(changes []Change, kind Kind) *Change {
	for i := range changes {
		if changes[i].Kind == kind {
			return &changes[i]
		}
	}
	return nil
}

// TestPlan_GenericKindMonitors is the brief's own example: a tcp and a dns
// monitor, each with only their own fields set, plan into one MonitorReq
// each, its Kind the registry key and its Config the fields kissops.yaml
// gave it verbatim.
func TestPlan_GenericKindMonitors(t *testing.T) {
	src := "project: shop\nmonitors:\n  tcp:\n    - name: db\n      host: db.internal:5432\n  dns:\n    - name: apex\n      record: example.org\n      expect: 93.184.\n"
	cfg := mustLoad(t, src, nil)
	changes := mustPlan(t, cfg, Observed{}, false)
	reqs := monitorReqs(changes)
	if len(reqs) != 2 {
		t.Fatalf("plan = %+v, want 2 monitor changes", describeChanges(changes))
	}
	byKind := map[string]apiclient.MonitorReq{}
	for _, r := range reqs {
		byKind[r.Kind] = r
	}
	if got := byKind["tcp"].Config["host"]; got != "db.internal:5432" {
		t.Errorf(`tcp Config["host"] = %q, want "db.internal:5432"`, got)
	}
	if got := byKind["dns"].Config["record"]; got != "example.org" {
		t.Errorf(`dns Config["record"] = %q, want "example.org"`, got)
	}
	if got := byKind["dns"].Config["expect"]; got != "93.184." {
		t.Errorf(`dns Config["expect"] = %q, want "93.184."`, got)
	}
}

// TestPlan_GenericKindCreate checks the full MonitorReq and Detail of a
// generic-kind monitor create, every and grace included.
func TestPlan_GenericKindCreate(t *testing.T) {
	cfg := genericOnly("dns", GenericMonitor{Name: "apex", Every: dur(5 * time.Minute), Config: map[string]string{"record": "example.org"}})
	want := genericReq(planProjectID, "apex", "dns", map[string]string{"record": "example.org"})
	want.ExpectedEverySeconds = 300
	assertChanges(t, mustPlan(t, cfg, Observed{Project: shopProject(nil)}, false), []Change{
		shopNoop,
		{Op: OpCreate, Kind: KindMonitor, Name: "apex", Detail: `every 5m, grace 30s, record "example.org"`, Monitor: want},
	})
}

// TestPlan_GenericKindServerDefaultsAreNoop: a generic-kind monitor whose
// Config matches the server's is a noop — the HTTP-probe fields the server
// gives it regardless of kind (expected_status 200, timeout 10s, method GET)
// must never be compared, or this would report an update forever.
func TestPlan_GenericKindServerDefaultsAreNoop(t *testing.T) {
	cfg := genericOnly("tcp", GenericMonitor{Name: "db", Config: map[string]string{"host": "db.internal:5432"}})
	obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
		serverGeneric("mon_db", "db", "tcp", map[string]string{"host": "db.internal:5432"}, planT0),
	}}
	assertChanges(t, mustPlan(t, cfg, obs, false), []Change{
		shopNoop,
		{Op: OpNoop, Kind: KindMonitor, Name: "db", ID: "mon_db"},
	})
}

// TestPlan_GenericKindChangedConfigIsUpdate: a changed field (host) is an
// update that carries the full new Config.
func TestPlan_GenericKindChangedConfigIsUpdate(t *testing.T) {
	cfg := genericOnly("tcp", GenericMonitor{Name: "db", Config: map[string]string{"host": "db.internal:5433"}})
	obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
		serverGeneric("mon_db", "db", "tcp", map[string]string{"host": "db.internal:5432"}, planT0),
	}}
	want := genericReq(planProjectID, "db", "tcp", map[string]string{"host": "db.internal:5433"})
	assertChanges(t, mustPlan(t, cfg, obs, false), []Change{
		shopNoop,
		{Op: OpUpdate, Kind: KindMonitor, Name: "db", ID: "mon_db",
			Detail: `host: "db.internal:5432" → "db.internal:5433"`, Monitor: want},
	})
}

// TestPlan_GenericKindEmptyListPrunesAll: monitors.tcp: [] declares and
// manages the kind even with nothing in it, the same as monitors.uptime: [].
func TestPlan_GenericKindEmptyListPrunesAll(t *testing.T) {
	cfg := genericOnly("tcp")
	obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
		serverGeneric("mon_db", "db", "tcp", map[string]string{"host": "db.internal:5432"}, planT0),
	}}
	assertChanges(t, mustPlan(t, cfg, obs, false), []Change{shopNoop, {Op: OpUndeclared, Kind: KindMonitor, Name: "db", ID: "mon_db"}})
	assertChanges(t, mustPlan(t, cfg, obs, true), []Change{shopNoop, {Op: OpDelete, Kind: KindMonitor, Name: "db", ID: "mon_db"}})
}

// TestPlan_AbsentGenericKindSectionIsUnmanaged: a tcp and a dns monitor the
// server has, but kissops.yaml never declares monitors.tcp or monitors.dns
// for, are left completely alone by a plan of an unrelated section — no
// noop, no undeclared, no delete — even with --prune. Mirrors
// TestPlan_AbsentSectionIsUnmanaged's uptime/cron cases for a generic kind.
func TestPlan_AbsentGenericKindSectionIsUnmanaged(t *testing.T) {
	cfg := cronOnly(Cron{Name: "nightly", Every: dur(time.Hour), Grace: dur(time.Minute)})
	obs := everythingObserved()
	for _, prune := range []bool{false, true} {
		t.Run(fmt.Sprintf("prune=%v", prune), func(t *testing.T) {
			for _, c := range mustPlan(t, cfg, obs, prune) {
				if c.Kind == KindMonitor && (c.Name == "db" || c.Name == "apex") {
					t.Errorf("plan touched monitor %q of an undeclared kind: %+v", c.Name, c)
				}
			}
		})
	}
}
