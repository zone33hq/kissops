// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/app"
	"github.com/zone33hq/kissops/internal/apply"
	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
)

// forEachDialect runs fn as a subtest per storage dialect: SQLite always,
// Postgres only when KISSOPS_TEST_PG_URL is set (apptest.New skips it
// otherwise). The same loop as internal/e2e's, whose test helpers cannot be
// imported.
func forEachDialect(t *testing.T, fn func(t *testing.T, a *apptest.App)) {
	t.Helper()
	for _, d := range apptest.Dialects() {
		t.Run(string(d), func(t *testing.T) {
			fn(t, apptest.New(t, apptest.WithDialect(d)))
		})
	}
}

// journey is a real server on a real listener, the way kissops-cli apply reaches
// one, and an API client holding a fresh API key of org "self".
type journey struct {
	t    *testing.T
	a    *apptest.App
	srv  *httptest.Server
	cl   *apiclient.Client
	vars map[string]string // the variables config resolves besides APP_URL
}

func newJourney(t *testing.T, a *apptest.App) *journey {
	t.Helper()
	srv := httptest.NewServer(a.Srv.Handler)
	t.Cleanup(srv.Close)
	key, err := app.CreateAPIKey(a.OrgCtx("self"), a.C.Meta, "self", "ci")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	return &journey{t: t, a: a, srv: srv, cl: apiclient.New(srv.URL, key), vars: map[string]string{}}
}

// config loads and validates a kissops.yaml; ${APP_URL} is the test server,
// so uptime monitors point at the server itself, and j.vars holds the others.
func (j *journey) config(yaml string) *apply.Config {
	j.t.Helper()
	lookup := func(name string) (string, bool) {
		if name == "APP_URL" {
			return j.srv.URL, true
		}
		v, ok := j.vars[name]
		return v, ok
	}
	cfg, _, err := apply.Load([]byte(yaml), lookup, false)
	if err != nil {
		j.t.Fatalf("Load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		j.t.Fatalf("Validate: %v", err)
	}
	return cfg
}

// apply runs apply.Run, fails the test on an error and returns the result
// with its plan log, which it checks holds none of the result's secrets.
func (j *journey) apply(cfg *apply.Config, opt apply.Options) (*apply.Result, string) {
	j.t.Helper()
	var log bytes.Buffer
	opt.Log = &log
	res, err := apply.Run(context.Background(), j.cl, cfg, opt)
	if err != nil {
		j.t.Fatalf("Run: %v\nplan:\n%s", err, log.String())
	}
	for _, secret := range secrets(res) {
		if strings.Contains(log.String(), secret) {
			j.t.Errorf("the plan log holds a secret of the result:\n%s", log.String())
		}
	}
	return res, log.String()
}

// secrets lists the secrets a result carries: the ingest token and the DSN,
// the routing-key tokens and the tokens of the legacy ping URLs.
func secrets(res *apply.Result) []string {
	var s []string
	for _, v := range res.Env {
		s = append(s, v)
	}
	for k, v := range res.Extra {
		switch {
		case k == "KISSOPS_INGEST_TOKEN":
			s = append(s, v)
		case strings.HasPrefix(k, "KISSOPS_PING_URL_"):
			s = append(s, v[strings.LastIndex(v, "/")+1:])
		}
	}
	return s
}

// ops describes changes as "op kind name", in plan order.
func ops(changes []apply.Change) []string {
	out := make([]string, len(changes))
	for i, c := range changes {
		out[i] = fmt.Sprintf("%s %s %s", c.Op, c.Kind, c.Name)
	}
	return out
}

func assertOps(t *testing.T, changes []apply.Change, want ...string) {
	t.Helper()
	if got := ops(changes); !slices.Equal(got, want) {
		t.Errorf("changes =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func assertNoop(t *testing.T, res *apply.Result, log string) {
	t.Helper()
	if res.Pending {
		t.Errorf("Pending = true, want false; changes:\n  %s", strings.Join(ops(res.Changes), "\n  "))
	}
	for _, c := range res.Changes {
		if c.Op != apply.OpNoop {
			t.Errorf("change %s %s %q is %s, want noop (detail %q)", c.Kind, c.Name, c.Op, c.Op, c.Detail)
		}
	}
	if log != "No changes.\n" {
		t.Errorf("plan log = %q, want %q", log, "No changes.\n")
	}
}

func refuseConfirm(t *testing.T) func([]apply.Change) bool {
	return func(changes []apply.Change) bool {
		t.Errorf("Confirm called with %v", ops(changes))
		return false
	}
}

// monitors lists the monitors of project id by name.
func (j *journey) monitors(projectID string) map[string]apiclient.Monitor {
	j.t.Helper()
	all, err := j.cl.ListMonitors(context.Background())
	if err != nil {
		j.t.Fatalf("ListMonitors: %v", err)
	}
	out := map[string]apiclient.Monitor{}
	for _, m := range all {
		if m.ProjectID == projectID {
			out[m.Name] = m
		}
	}
	return out
}

// post sends body to rawURL and returns the status code.
func (j *journey) post(rawURL string, auth func(*http.Request), body string) int {
	j.t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(body))
	if err != nil {
		j.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if auth != nil {
		auth(req)
	}
	resp, err := j.srv.Client().Do(req)
	if err != nil {
		j.t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

// dsnParts splits KISSOPS_DSN the way an application does: the ingest token
// is the user, and dropping the last path segment, the DSN id, leaves the
// base URL.
func dsnParts(t *testing.T, dsn string) (base, token, dsnID string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		t.Fatalf("KISSOPS_DSN is not a URL with a user")
	}
	i := strings.LastIndex(u.Path, "/")
	return u.Scheme + "://" + u.Host + u.Path[:i], u.User.Username(), u.Path[i+1:]
}

func alertBody(dedupKey string) string {
	return fmt.Sprintf(`{"event_action":"trigger","dedup_key":%q,"title":"Deploy failed","severity":"error"}`, dedupKey)
}

func createPolicy(t *testing.T, a *apptest.App, id, name string) {
	t.Helper()
	pol := &domain.EscalationPolicy{
		ID: domain.EscalationPolicyID(id), OrgID: "self", Name: name,
		Stages: []domain.EscalationStage{{DelaySeconds: 0}}, CreatedAt: a.Clock.Now(),
	}
	if err := a.C.Meta.UpsertEscalationPolicy(a.OrgCtx("self"), pol); err != nil {
		t.Fatalf("UpsertEscalationPolicy: %v", err)
	}
}

const fullYAML = `project: shop
name: Shop (production)
monitors:
  uptime:
    - name: storefront
      url: ${APP_URL}/favicon.ico
      timeout: 15s
      expected_status: 204
      method: HEAD
      body_contains: Add to cart
    - name: api
      url: ${APP_URL}/schema/kissops.json
  cron:
    - name: nightly-invoices
      every: 24h
      grace: 30m
backups:
  - source: postgres-nightly
    every: 24h
    grace: 2h
  - source: uploads-hourly
    every: 1h
alerts:
  policy: Backend
  routing_keys: [ci, deploy-bot]
`

func TestApplyJourney_CreateThenReapplyIsNoop(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		createPolicy(t, a, "pol_backend", "Backend")
		cfg := j.config(fullYAML)

		first, _ := j.apply(cfg, apply.Options{})
		if !first.Pending {
			t.Error("first apply: Pending = false")
		}
		assertOps(t, first.Changes,
			"create project shop",
			"create monitor storefront",
			"create monitor api",
			"create monitor nightly-invoices",
			"create backup postgres-nightly",
			"create backup uploads-hourly",
			"create routing_key ci",
			"create routing_key deploy-bot",
			"update policy_link Backend",
		)
		for _, key := range []string{"KISSOPS_DSN", "KISSOPS_ALERT_ROUTING_KEY_CI", "KISSOPS_ALERT_ROUTING_KEY_DEPLOY_BOT"} {
			if first.Env[key] == "" {
				t.Errorf("Env has no %s: %v", key, slices.Sorted(maps.Keys(first.Env)))
			}
		}
		if len(first.Env) != 3 {
			t.Errorf("Env keys = %v, want the DSN and 2 routing keys", slices.Sorted(maps.Keys(first.Env)))
		}
		if first.Extra["KISSOPS_INGEST_BASE_URL"] != j.srv.URL || first.Extra["KISSOPS_PING_URL_NIGHTLY_INVOICES"] == "" {
			t.Errorf("Extra = %v", slices.Sorted(maps.Keys(first.Extra)))
		}
		projects, err := j.cl.ListProjects(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(projects, func(p apiclient.Project) bool { return p.ID == first.ProjectID }); i < 0 ||
			projects[i].Slug != "shop" || projects[i].Name != "Shop (production)" {
			t.Errorf("project %s not created as shop, named Shop (production): %+v", first.ProjectID, projects)
		}

		second, log := j.apply(cfg, apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, second, log)
		if second.ProjectID != first.ProjectID {
			t.Errorf("second apply ProjectID = %q, want %q", second.ProjectID, first.ProjectID)
		}
		if !reflect.DeepEqual(second.Env, first.Env) {
			t.Error("the second apply changed Env")
		}
		if !reflect.DeepEqual(second.Extra, first.Extra) {
			t.Error("the second apply changed Extra")
		}
	})
}

func TestApplyJourney_UpdateKeepsPingWorking(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		first, _ := j.apply(j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 5m\n"), apply.Options{})
		before := j.monitors(first.ProjectID)["nightly"]

		second, log := j.apply(j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 15m\n"), apply.Options{})
		assertOps(t, second.Changes, "noop project shop", "update monitor nightly")
		if d := second.Changes[1].Detail; d != "grace: 5m → 15m" {
			t.Errorf("update detail = %q, want %q", d, "grace: 5m → 15m")
		}
		if !strings.Contains(log, `~ monitor cron "nightly": grace: 5m → 15m`) {
			t.Errorf("plan log misses the update:\n%s", log)
		}
		if !reflect.DeepEqual(second.Env, first.Env) {
			t.Error("the update changed Env")
		}

		after := j.monitors(first.ProjectID)["nightly"]
		if after.ID != before.ID || after.Token != before.Token || after.GraceWindow != 15*time.Minute {
			t.Errorf("monitor after update: id %s token changed %v grace %s; want id %s, same token, grace 15m",
				after.ID, after.Token != before.Token, after.GraceWindow, before.ID)
		}
		base, token, _ := dsnParts(t, second.Env["KISSOPS_DSN"])
		basic := func(r *http.Request) { r.SetBasicAuth(token, "") }
		if status := j.post(base+"/v1/ping/nightly", basic, ""); status != http.StatusOK {
			t.Errorf("ping by name after the update: status %d, want 200", status)
		}
	})
}

func TestApplyJourney_PruneRemovesUndeclared(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		// Another project's monitor of the same name as the one pruned below.
		other, _ := j.apply(j.config("project: other\nmonitors:\n  cron:\n    - name: legacy\n      every: 1h\n      grace: 5m\n"), apply.Options{})

		j.apply(j.config(`project: shop
monitors:
  uptime:
    - name: web
      url: ${APP_URL}/favicon.ico
  cron:
    - name: nightly
      every: 1h
      grace: 5m
    - name: legacy
      every: 1h
      grace: 5m
backups:
  - source: postgres
    every: 24h
  - source: mysql
    every: 24h
alerts:
  routing_keys: [ci, old]
`), apply.Options{})
		trimmed := j.config(`project: shop
monitors:
  uptime:
    - name: web
      url: ${APP_URL}/favicon.ico
  cron:
    - name: nightly
      every: 1h
      grace: 5m
backups:
  - source: postgres
    every: 24h
alerts:
  routing_keys: [ci]
`)

		report, log := j.apply(trimmed, apply.Options{})
		assertOps(t, report.Changes,
			"noop project shop", "noop monitor web", "noop monitor nightly", "noop backup postgres", "noop routing_key ci",
			"undeclared monitor legacy", "undeclared backup mysql", "undeclared routing_key old")
		for _, line := range []string{
			`! monitor "legacy" is not in kissops.yaml (--prune deletes it)`,
			`! backup "mysql" is not in kissops.yaml (--prune deletes it)`,
			`! routing key "old" is not in kissops.yaml (--prune revokes it)`,
			"Plan: 0 to create, 0 to update, 0 to delete, 3 undeclared.",
		} {
			if !strings.Contains(log, line) {
				t.Errorf("plan log misses %q:\n%s", line, log)
			}
		}
		if _, ok := j.monitors(report.ProjectID)["legacy"]; !ok {
			t.Error("without --prune, the undeclared monitor was deleted")
		}

		pruned, _ := j.apply(trimmed, apply.Options{Prune: true})
		assertOps(t, pruned.Changes,
			"noop project shop", "noop monitor web", "noop monitor nightly", "noop backup postgres", "noop routing_key ci",
			"delete monitor legacy", "delete backup mysql", "delete routing_key old")
		if _, ok := pruned.Env["KISSOPS_ALERT_ROUTING_KEY_OLD"]; ok {
			t.Error("Env still has the revoked routing key")
		}

		ctx := context.Background()
		if got := slices.Sorted(maps.Keys(j.monitors(pruned.ProjectID))); !slices.Equal(got, []string{"nightly", "web"}) {
			t.Errorf("shop monitors after prune = %v, want [nightly web]", got)
		}
		if _, ok := j.monitors(other.ProjectID)["legacy"]; !ok {
			t.Error("--prune deleted another project's monitor")
		}
		schedules, err := j.cl.ListBackupSchedules(ctx, pruned.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(schedules) != 1 || schedules[0].Source != "postgres" {
			t.Errorf("backup schedules after prune = %+v, want postgres only", schedules)
		}
		keys, err := j.cl.ListRoutingKeys(ctx, pruned.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		var active []string
		for _, k := range keys {
			if k.RevokedAt == nil {
				active = append(active, k.Name)
			}
		}
		if !slices.Equal(active, []string{"ci"}) {
			t.Errorf("active routing keys after prune = %v, want [ci]", active)
		}

		again, log := j.apply(trimmed, apply.Options{Prune: true, Confirm: refuseConfirm(t)})
		assertNoop(t, again, log)
	})
}

func TestApplyJourney_DryRunWritesNothing(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		ctx := context.Background()
		cfg := j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 5m\nbackups:\n  - source: postgres\n    every: 24h\nalerts:\n  routing_keys: [ci]\n")

		dry, _ := j.apply(cfg, apply.Options{DryRun: true, Confirm: refuseConfirm(t)})
		assertOps(t, dry.Changes, "create project shop", "create monitor nightly", "create backup postgres", "create routing_key ci")
		if !dry.Pending || dry.ProjectID != "" || len(dry.Env) > 0 || len(dry.Extra) > 0 {
			t.Errorf("dry run of a new project: Pending %v, ProjectID %q, Env %d keys, Extra %d keys; want pending, no id, no env",
				dry.Pending, dry.ProjectID, len(dry.Env), len(dry.Extra))
		}
		projects, err := j.cl.ListProjects(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(projects, func(p apiclient.Project) bool { return p.Slug == "shop" }) {
			t.Fatal("a dry run created the project")
		}

		applied, _ := j.apply(cfg, apply.Options{})

		changed := j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 15m\nbackups: []\nalerts:\n  routing_keys: [ci, deploy]\n")
		dry, log := j.apply(changed, apply.Options{DryRun: true, Prune: true, Rotate: true, Confirm: refuseConfirm(t)})
		assertOps(t, dry.Changes,
			"noop project shop", "update ingest_token shop", "update monitor nightly", "noop routing_key ci", "create routing_key deploy", "delete backup postgres")
		if !strings.Contains(log, `~ ingest token "shop": rotate — KISSOPS_DSN will change`) {
			t.Errorf("the dry run's plan does not show the rotation:\n%s", log)
		}
		if !reflect.DeepEqual(dry.Env, applied.Env) || !reflect.DeepEqual(dry.Extra, applied.Extra) {
			t.Error("a dry run of an existing project must report the env of the server as it is")
		}

		// Planned against the untouched server, the applied config is still all noop.
		unchanged, log := j.apply(cfg, apply.Options{DryRun: true})
		assertNoop(t, unchanged, log)
		if !reflect.DeepEqual(unchanged.Env, applied.Env) {
			t.Error("a dry run with --rotate rotated the ingest token")
		}
	})
}

func TestApplyJourney_ArtifactsWorkWithOnlyTheDSN(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		res, _ := j.apply(j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 5m\n"), apply.Options{})
		dsn := res.Env["KISSOPS_DSN"]
		base, token, dsnID := dsnParts(t, dsn)

		project, _, err := j.cl.GetProject(context.Background(), res.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if dsnID != strconv.FormatInt(project.DSNID, 10) {
			t.Errorf("KISSOPS_DSN ends in %q, want the project's dsn_id %d", dsnID, project.DSNID)
		}

		// curl "${KISSOPS_DSN%/*}/v1/ping/nightly": the URL's user info is sent as Basic auth.
		if status := j.post(dsn[:strings.LastIndex(dsn, "/")]+"/v1/ping/nightly", nil, ""); status != http.StatusOK {
			t.Errorf("ping by name with the DSN's user info: status %d, want 200", status)
		}
		basic := func(r *http.Request) { r.SetBasicAuth(token, "") }
		if status := j.post(base+"/v1/ping/nightly", basic, ""); status != http.StatusOK {
			t.Errorf("ping by name with Basic auth: status %d, want 200", status)
		}
		if status := j.post(base+"/v1/alerts", bearer(token), alertBody("apply-journey")); status/100 != 2 {
			t.Errorf("alert with the ingest token: status %d, want 2xx", status)
		}
		logs := `{"events":[{"level":"info","source":"apply-journey","raw":"deployed"}]}`
		if status := j.post(base+"/v1/logs/app", bearer(token), logs); status/100 != 2 {
			t.Errorf("logs with the ingest token: status %d, want 2xx", status)
		}
		if status := j.post(res.Extra["KISSOPS_PING_URL_NIGHTLY"], nil, ""); status != http.StatusOK {
			t.Errorf("legacy ping URL: status %d, want 200", status)
		}
	})
}

func TestApplyJourney_RoutingKeyEnvThenPruneRevokes(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		declared, _ := j.apply(j.config("project: shop\nalerts:\n  routing_keys: [ci]\n"), apply.Options{})
		key := declared.Env["KISSOPS_ALERT_ROUTING_KEY_CI"]
		if key == "" {
			t.Fatalf("Env has no KISSOPS_ALERT_ROUTING_KEY_CI: %v", slices.Sorted(maps.Keys(declared.Env)))
		}
		base, token, _ := dsnParts(t, declared.Env["KISSOPS_DSN"])
		if status := j.post(base+"/v1/alerts", bearer(key), alertBody("ci-1")); status/100 != 2 {
			t.Errorf("alert with the declared routing key: status %d, want 2xx", status)
		}

		removed, _ := j.apply(j.config("project: shop\nalerts:\n  routing_keys: []\n"), apply.Options{Prune: true})
		assertOps(t, removed.Changes, "noop project shop", "delete routing_key ci")
		if _, ok := removed.Env["KISSOPS_ALERT_ROUTING_KEY_CI"]; ok || removed.Env["KISSOPS_DSN"] != declared.Env["KISSOPS_DSN"] {
			t.Errorf("Env after the revocation = %v, want the same DSN and no routing key", slices.Sorted(maps.Keys(removed.Env)))
		}
		if status := j.post(base+"/v1/alerts", bearer(key), alertBody("ci-2")); status != http.StatusUnauthorized {
			t.Errorf("alert with the revoked routing key: status %d, want 401", status)
		}
		if status := j.post(base+"/v1/alerts", bearer(token), alertBody("ci-3")); status/100 != 2 {
			t.Errorf("alert with the ingest token after the revocation: status %d, want 2xx", status)
		}
	})
}

func TestApplyJourney_PolicyLink(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		createPolicy(t, a, "pol_backend", "Backend")
		cfg := j.config("project: shop\nalerts:\n  policy: Backend\n")

		linked, log := j.apply(cfg, apply.Options{})
		assertOps(t, linked.Changes, "create project shop", "update policy_link Backend")
		if !strings.Contains(log, `~ policy link "Backend": policy: none → Backend`) {
			t.Errorf("plan log misses the policy link:\n%s", log)
		}
		project, _, err := j.cl.GetProject(context.Background(), linked.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if project.PolicyID == nil || *project.PolicyID != "pol_backend" {
			t.Errorf("project policy_id = %v, want pol_backend", project.PolicyID)
		}

		again, log := j.apply(cfg, apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, again, log)
	})
}

// pingByName pings cron monitor name with the ingest token of dsn, by HTTP
// Basic auth as curl sends the DSN's user info, and returns the status.
func (j *journey) pingByName(dsn, name string) int {
	j.t.Helper()
	base, token, _ := dsnParts(j.t, dsn)
	return j.post(base+"/v1/ping/"+name, func(r *http.Request) { r.SetBasicAuth(token, "") }, "")
}

// revokeIngestTokens revokes every active ingest token of the project through
// the store, behind apply's back.
func (j *journey) revokeIngestTokens(projectID string) {
	j.t.Helper()
	_, tokens, err := j.cl.GetProject(context.Background(), projectID)
	if err != nil {
		j.t.Fatal(err)
	}
	for _, tok := range tokens {
		if tok.RevokedAt == nil {
			if err := j.a.C.Meta.RevokeIngestToken(j.a.OrgCtx("self"), "self", domain.IngestTokenID(tok.ID)); err != nil {
				j.t.Fatalf("RevokeIngestToken: %v", err)
			}
		}
	}
}

func TestApplyJourney_RotateAndMintChangeTheDSN(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		cfg := j.config("project: shop\nmonitors:\n  cron:\n    - name: nightly\n      every: 1h\n      grace: 5m\n")
		first, _ := j.apply(cfg, apply.Options{})

		var asked []apply.Change
		rotated, log := j.apply(cfg, apply.Options{Rotate: true, Confirm: func(changes []apply.Change) bool {
			asked = changes
			return true
		}})
		assertOps(t, asked, "noop project shop", "update ingest_token shop", "noop monitor nightly")
		assertOps(t, rotated.Changes, "noop project shop", "update ingest_token shop", "noop monitor nightly")
		if !rotated.Pending || !strings.Contains(log, `~ ingest token "shop": rotate — KISSOPS_DSN will change`) {
			t.Errorf("rotation: Pending %v, plan:\n%s", rotated.Pending, log)
		}
		if rotated.Env["KISSOPS_DSN"] == first.Env["KISSOPS_DSN"] {
			t.Error("--rotate kept KISSOPS_DSN")
		}
		if status := j.pingByName(first.Env["KISSOPS_DSN"], "nightly"); status != http.StatusUnauthorized {
			t.Errorf("ping with the rotated-out DSN: status %d, want 401", status)
		}
		if status := j.pingByName(rotated.Env["KISSOPS_DSN"], "nightly"); status != http.StatusOK {
			t.Errorf("ping with the new DSN: status %d, want 200", status)
		}

		j.revokeIngestTokens(rotated.ProjectID)
		minted, log := j.apply(cfg, apply.Options{})
		assertOps(t, minted.Changes, "noop project shop", "update ingest_token shop", "noop monitor nightly")
		if !strings.Contains(log, `~ ingest token "shop": mint — KISSOPS_DSN will change`) {
			t.Errorf("the plan does not show the mint:\n%s", log)
		}
		if minted.Env["KISSOPS_DSN"] == rotated.Env["KISSOPS_DSN"] {
			t.Error("the minted token did not change KISSOPS_DSN")
		}
		if status := j.pingByName(minted.Env["KISSOPS_DSN"], "nightly"); status != http.StatusOK {
			t.Errorf("ping with the minted DSN: status %d, want 200", status)
		}

		again, log := j.apply(cfg, apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, again, log)
		if !reflect.DeepEqual(again.Env, minted.Env) {
			t.Error("the apply after the mint changed Env")
		}
	})
}

// notifyChannelName is the channel kissops-cli apply manages for a notify target
// of project shop, computed apart from the code under test.
func notifyChannelName(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return "kissops:shop:" + kind + ":" + hex.EncodeToString(sum[:])[:8]
}

// assertHidden checks that value, a webhook URL, shows neither in the plan
// log, nor in the JSON result, nor in the GitHub job summary of res.
func (j *journey) assertHidden(res *apply.Result, log, value string) {
	j.t.Helper()
	var js bytes.Buffer
	if err := apply.WriteJSON(&js, res); err != nil {
		j.t.Fatal(err)
	}
	summaryFile := filepath.Join(j.t.TempDir(), "summary.md")
	if err := apply.WriteGitHubSummary(summaryFile, res); err != nil {
		j.t.Fatal(err)
	}
	summary, err := os.ReadFile(summaryFile)
	if err != nil {
		j.t.Fatal(err)
	}
	for what, out := range map[string]string{"plan log": log, "JSON result": js.String(), "job summary": string(summary)} {
		if strings.Contains(out, value) {
			j.t.Errorf("the %s shows a webhook URL:\n%s", what, out)
		}
	}
}

// createRotation creates a rotation on which the bootstrap admin is always on
// call, and returns the admin's email address.
func createRotation(t *testing.T, a *apptest.App, id, name string) string {
	t.Helper()
	admin, err := a.C.Meta.GetUserByEmail(a.Ctx(), a.C.Cfg.InitAdminEmail)
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	rotation := &domain.Rotation{
		ID: domain.RotationID(id), OrgID: "self", Name: name,
		Cadence: domain.RotationCadenceWeekly, HandoffDay: "monday", HandoffTime: "09:00", Timezone: "UTC",
		AnchorAt: time.Now().UTC().Add(-7 * 24 * time.Hour), UserIDs: []domain.UserID{admin.ID}, CreatedAt: a.Clock.Now(),
	}
	if err := a.C.Meta.CreateRotation(a.OrgCtx("self"), rotation); err != nil {
		t.Fatalf("CreateRotation: %v", err)
	}
	return admin.Email
}

// alertAndEscalate sends an alert with the ingest token of dsn and runs the
// escalator twice, at the moment the alert opened — the server stamps alerts
// with the wall clock, the escalator runs on the fixture's — then returns
// what the escalator dispatched.
func (j *journey) alertAndEscalate(dsn, dedupKey string) []apptest.Sent {
	j.t.Helper()
	before := len(j.a.Notify.Sent())
	base, token, _ := dsnParts(j.t, dsn)
	if status := j.post(base+"/v1/alerts", bearer(token), alertBody(dedupKey)); status/100 != 2 {
		j.t.Fatalf("alert %s: status %d, want 2xx", dedupKey, status)
	}
	tok, err := j.a.C.Meta.LookupIngestToken(j.a.Ctx(), token)
	if err != nil {
		j.t.Fatalf("LookupIngestToken: %v", err)
	}
	alert, err := j.a.C.Meta.LookupOpenAlertByDedup(j.a.OrgCtx("self"), "self", tok.ProjectID, dedupKey)
	if err != nil || alert == nil {
		j.t.Fatalf("LookupOpenAlertByDedup(%s): %v", dedupKey, err)
	}
	j.a.Clock.Set(alert.OpenedAt)
	j.a.TickEscalator()
	j.a.TickEscalator()
	return j.a.Notify.Sent()[before:]
}

// assertDelivered checks that the alert went once to the webhook channel
// name, whose URL is url, and once by email to whoever is on call.
func assertDelivered(t *testing.T, sent []apptest.Sent, name, url, oncallEmail string) {
	t.Helper()
	var webhooks, emails []apptest.Sent
	for _, s := range sent {
		switch s.Channel.Kind {
		case domain.NotifyWebhook:
			webhooks = append(webhooks, s)
		case domain.NotifyEmail:
			emails = append(emails, s)
		}
	}
	if len(webhooks) != 1 || webhooks[0].Channel.Name != name || webhooks[0].Channel.Config["url_template"] != url || webhooks[0].N.Title != "Deploy failed" {
		t.Errorf("webhook deliveries = %+v\nwant the alert once, to %s at %s", webhooks, name, url)
	}
	if len(emails) != 1 || emails[0].N.OverrideRecipient != oncallEmail {
		t.Errorf("email deliveries = %+v\nwant the alert once, to %s on call", emails, oncallEmail)
	}
}

// managedChannels maps the channels named kissops:shop:… to their ids.
func (j *journey) managedChannels() map[string]string {
	j.t.Helper()
	channels, err := j.cl.ListChannels(context.Background())
	if err != nil {
		j.t.Fatalf("ListChannels: %v", err)
	}
	out := map[string]string{}
	for _, ch := range channels {
		if strings.HasPrefix(ch.Name, "kissops:shop:") {
			out[ch.Name] = ch.ID
		}
	}
	return out
}

// managedPolicy is the one policy named kissops:shop.
func (j *journey) managedPolicy() apiclient.Policy {
	j.t.Helper()
	policies, err := j.cl.ListPolicies(context.Background())
	if err != nil {
		j.t.Fatalf("ListPolicies: %v", err)
	}
	var managed []apiclient.Policy
	for _, p := range policies {
		if p.Name == "kissops:shop" {
			managed = append(managed, p)
		}
	}
	if len(managed) != 1 {
		j.t.Fatalf("policies named kissops:shop = %+v, want one", managed)
	}
	return managed[0]
}

// TestApplyJourney_NotifyWebhookReceivesAlert notifies a webhook, read from a
// variable, and an on-call rotation; an alert sent with the DSN reaches both,
// and pointing the variable at another webhook replaces the channel.
//
// apptest records deliveries instead of making them (internal/apptest/
// notifier.go): the recorded dispatch holds the channel, and so the URL, the
// real webhook sender would call, and the sinks must never be called.
func TestApplyJourney_NotifyWebhookReceivesAlert(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		var sinkCalls atomic.Int32
		newSink := func() *httptest.Server {
			srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sinkCalls.Add(1) }))
			t.Cleanup(srv.Close)
			return srv
		}
		first, second := newSink(), newSink()
		oncallEmail := createRotation(t, a, "rot_backend", "Backend Team")
		const notifyYAML = "project: shop\nalerts:\n  notify:\n    - webhook: ${WEBHOOK_URL}\n    - oncall: Backend Team\n"

		j.vars["WEBHOOK_URL"] = first.URL
		cfg := j.config(notifyYAML)
		firstName := notifyChannelName("webhook", first.URL)
		created, log := j.apply(cfg, apply.Options{})
		assertOps(t, created.Changes,
			"create project shop",
			"create channel "+firstName,
			"create policy kissops:shop",
			"update policy_link kissops:shop",
		)
		j.assertHidden(created, log, first.URL)

		channels, policy := j.managedChannels(), j.managedPolicy()
		wantStages := []apiclient.PolicyStage{{
			ChannelIDs: []string{channels[firstName]}, UserIDs: []string{},
			OnCallTargets: []apiclient.OnCallTarget{{RotationID: "rot_backend"}},
		}}
		if len(channels) != 1 || channels[firstName] == "" || !reflect.DeepEqual(policy.Stages, wantStages) {
			t.Errorf("managed channels %v, policy stages %+v; want %s alone, in one immediate stage with rot_backend", channels, policy.Stages, firstName)
		}
		project, _, err := j.cl.GetProject(context.Background(), created.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if project.PolicyID == nil || *project.PolicyID != policy.ID {
			t.Errorf("project policy_id = %v, want the managed policy %s", project.PolicyID, policy.ID)
		}

		sent := j.alertAndEscalate(created.Env["KISSOPS_DSN"], "notify-1")
		assertDelivered(t, sent, firstName, first.URL, oncallEmail)

		again, log := j.apply(cfg, apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, again, log)

		j.vars["WEBHOOK_URL"] = second.URL
		secondName := notifyChannelName("webhook", second.URL)
		moved, log := j.apply(j.config(notifyYAML), apply.Options{})
		assertOps(t, moved.Changes,
			"noop project shop",
			"create channel "+secondName,
			"update policy kissops:shop",
			"noop policy_link kissops:shop",
			"delete channel "+firstName,
		)
		j.assertHidden(moved, log, first.URL)
		j.assertHidden(moved, log, second.URL)
		channels = j.managedChannels()
		if len(channels) != 1 || channels[secondName] == "" {
			t.Errorf("managed channels after the change = %v, want %s alone", channels, secondName)
		}
		if got := j.managedPolicy(); got.ID != policy.ID || len(got.Stages) != 1 || !slices.Equal(got.Stages[0].ChannelIDs, []string{channels[secondName]}) {
			t.Errorf("managed policy after the change = %+v, want %s naming %s", got, policy.ID, secondName)
		}

		sent = j.alertAndEscalate(moved.Env["KISSOPS_DSN"], "notify-2")
		assertDelivered(t, sent, secondName, second.URL, oncallEmail)

		again, log = j.apply(j.config(notifyYAML), apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, again, log)
		if n := sinkCalls.Load(); n != 0 {
			t.Errorf("the sinks were called %d times: apptest records deliveries, it does not make them", n)
		}
	})
}

// exportYAML sets project shop up with every section kissops-cli export writes:
// both monitor kinds with non-default settings, an uptime URL holding
// credentials and a query, backups, routing keys, and notify with an email
// address, a Slack webhook and an on-call rotation.
const exportYAML = `project: shop
name: Shop (production)
monitors:
  uptime:
    - name: storefront
      url: ${APP_URL}/favicon.ico
      timeout: 15s
      expected_status: 204
      method: HEAD
      body_contains: Add to cart
    - name: api
      url: ${APP_URL}/schema/kissops.json
    - name: staging
      url: ${STAGING_URL}
  cron:
    - name: nightly-invoices
      every: 24h
      grace: 30m
    - name: sync
      every: 1m30s
      grace: 1h30m
backups:
  - source: postgres-nightly
    every: 24h
    grace: 2h
  - source: uploads-hourly
    every: 1h
alerts:
  notify:
    - email: oncall@example.com
    - slack: ${SLACK_URL}
    - oncall: Backend Team
  routing_keys: [ci, deploy-bot]
`

// TestApplyJourney_ExportRoundTripIsNoop adopts a project: kissops-cli export
// writes its kissops.yaml, and applying that file, its variables set to the
// email address and the URLs the project was set up with, changes nothing,
// even with --prune.
func TestApplyJourney_ExportRoundTripIsNoop(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		createRotation(t, a, "rot_backend", "Backend Team")
		const slackURL = "https://hooks.slack.com/services/T0/B0/EXPORT-JOURNEY-SECRET"
		const email = "oncall@example.com" // exportYAML's
		stagingURL := "http://ci-bot:STAGING-PASS@" + strings.TrimPrefix(j.srv.URL, "http://") + "/staging-health?token=STAGING-TOKEN"
		j.vars["SLACK_URL"], j.vars["STAGING_URL"] = slackURL, stagingURL
		setUp, _ := j.apply(j.config(exportYAML), apply.Options{})

		var notes bytes.Buffer
		file, vars, err := apply.Export(context.Background(), j.cl, "shop", j.srv.URL+"/schema/kissops.json", &notes)
		if err != nil {
			t.Fatalf("Export: %v\nnotes:\n%s", err, notes.String())
		}
		if want := []string{"KISSOPS_UPTIME_1", "KISSOPS_NOTIFY_EMAIL_1", "KISSOPS_SLACK_1"}; !slices.Equal(vars, want) {
			t.Errorf("vars = %q, want %q", vars, want)
		}
		wantNotes := "Set before applying:\n" +
			"  KISSOPS_UPTIME_1 — URL of uptime monitor \"staging\" (contains credentials or query parameters)\n" +
			"  KISSOPS_NOTIFY_EMAIL_1 — email address for channel " + notifyChannelName("email", email) + "\n" +
			"  KISSOPS_SLACK_1 — Slack incoming webhook URL (channel " + notifyChannelName("slack", slackURL) + ")\n"
		if notes.String() != wantNotes {
			t.Errorf("notes = %q, want %q", notes.String(), wantNotes)
		}
		for _, secret := range append(secrets(setUp), slackURL, stagingURL, "STAGING-PASS", "STAGING-TOKEN", "ci-bot", "staging-health", email) {
			if strings.Contains(string(file), secret) || strings.Contains(notes.String(), secret) {
				t.Errorf("the export or its notes show a secret:\n%s\nnotes:\n%s", file, notes.String())
			}
		}
		// Lines, not the whole file: objects created by one apply may share a
		// creation time, and so be listed in either order.
		for _, want := range []string{
			"# yaml-language-server: $schema=" + j.srv.URL + "/schema/kissops.json\n",
			"\nproject: shop\nname: Shop (production)\n",
			"      url: " + j.srv.URL + "/favicon.ico\n      timeout: 15s\n      expected_status: 204\n      method: HEAD\n      body_contains: Add to cart\n",
			"      url: " + j.srv.URL + "/schema/kissops.json\n",
			"    - name: staging\n      url: ${KISSOPS_UPTIME_1}\n",
			"      every: 24h\n      grace: 30m\n",
			"      every: 1m30s\n      grace: 1h30m\n",
			"  - source: postgres-nightly\n    every: 24h\n    grace: 2h\n",
			"  - source: uploads-hourly\n    every: 1h\n",
			"\n    - email: ${KISSOPS_NOTIFY_EMAIL_1}\n",
			"\n    - slack: ${KISSOPS_SLACK_1}\n",
			"\n    - oncall: Backend Team\n",
			"\n    - ci\n",
			"\n    - deploy-bot\n",
		} {
			if !strings.Contains(string(file), want) {
				t.Errorf("the export lacks %q:\n%s", want, file)
			}
		}

		j.vars = map[string]string{"KISSOPS_SLACK_1": slackURL, "KISSOPS_UPTIME_1": stagingURL, "KISSOPS_NOTIFY_EMAIL_1": email}
		adopted, log := j.apply(j.config(string(file)), apply.Options{Prune: true, Confirm: refuseConfirm(t)})
		assertNoop(t, adopted, log)
		if !reflect.DeepEqual(adopted.Env, setUp.Env) {
			t.Error("applying the export changed Env")
		}
	})
}

// TestApplyJourney_BrowserPublicDSN declares browser.origins: the apply mints
// the one public key named kissops:browser and hands it on as
// KISSOPS_PUBLIC_DSN — the ingest URL of KISSOPS_DSN with the public token —
// then changing the origins updates that key in place, token unchanged, and
// the export writes the section back.
func TestApplyJourney_BrowserPublicDSN(t *testing.T) {
	forEachDialect(t, func(t *testing.T, a *apptest.App) {
		j := newJourney(t, a)
		first, _ := j.apply(j.config("project: shop\nbrowser:\n  origins: [https://app.example.com]\n"), apply.Options{})
		assertOps(t, first.Changes, "create project shop", "create public_key kissops:browser")

		base, token, dsnID := dsnParts(t, first.Env["KISSOPS_DSN"])
		publicDSN := first.Env["KISSOPS_PUBLIC_DSN"]
		pubBase, pubToken, pubDSNID := dsnParts(t, publicDSN)
		if pubBase != base || pubDSNID != dsnID || pubToken == token || !strings.HasPrefix(pubToken, "pub_") {
			t.Fatalf("KISSOPS_PUBLIC_DSN = %q, want %s/%s with a pub_ token of its own", publicDSN, base, dsnID)
		}

		// The minted key really ingests: a browser envelope from a declared
		// origin is accepted with CORS, one from an undeclared origin is not,
		// and the key is refused on the log route — D8's apply-minted key is
		// D1's public DSN, not a second kind of credential.
		accepted := browserEnvelope(t, j.a, pubToken, "https://app.example.com").MustStatus(http.StatusAccepted)
		if accepted.Header.Get("Access-Control-Allow-Origin") == "" {
			t.Errorf("the public key answered without CORS headers: %v", accepted.Header)
		}
		browserEnvelope(t, j.a, pubToken, "https://evil.example").MustStatus(http.StatusForbidden)
		j.a.Ingest().Logs(pubToken, "app", []byte(`{"events":[{"ts":"2026-09-13T10:00:00Z","level":"info","raw":"x"}]}`)).
			MustStatus(http.StatusUnauthorized)

		// A dry run reports the public DSN the server already has, unchanged.
		dry, _ := j.apply(j.config("project: shop\nbrowser:\n  origins: [https://app.example.com]\n"),
			apply.Options{DryRun: true})
		if dry.Env["KISSOPS_PUBLIC_DSN"] != publicDSN {
			t.Errorf("the dry run reports KISSOPS_PUBLIC_DSN = %q, want the applied %q", dry.Env["KISSOPS_PUBLIC_DSN"], publicDSN)
		}

		second, log := j.apply(j.config("project: shop\nbrowser:\n  origins: [https://app.example.com]\n"),
			apply.Options{Confirm: refuseConfirm(t)})
		assertNoop(t, second, log)
		if second.Env["KISSOPS_PUBLIC_DSN"] != publicDSN {
			t.Errorf("the second apply changed KISSOPS_PUBLIC_DSN to %q", second.Env["KISSOPS_PUBLIC_DSN"])
		}

		third, _ := j.apply(j.config("project: shop\nbrowser:\n  origins: [https://app.example.com, \"*.example.com\"]\n"), apply.Options{})
		assertOps(t, third.Changes, "noop project shop", "update public_key kissops:browser")
		if third.Env["KISSOPS_PUBLIC_DSN"] != publicDSN {
			t.Errorf("the origins update changed KISSOPS_PUBLIC_DSN to %q: it must keep the key", third.Env["KISSOPS_PUBLIC_DSN"])
		}
		keys, err := j.cl.ListPublicKeys(context.Background(), third.ProjectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 || keys[0].AllowedOrigins != "https://app.example.com,*.example.com" {
			t.Fatalf("public keys after the update: %+v", keys)
		}

		var notes bytes.Buffer
		file, _, err := apply.Export(context.Background(), j.cl, "shop", j.srv.URL+"/schema/kissops.json", &notes)
		if err != nil {
			t.Fatalf("Export: %v\nnotes:\n%s", err, notes.String())
		}
		exported := j.config(string(file))
		if exported.Browser == nil || !slices.Equal(exported.Browser.Origins, []string{"https://app.example.com", "*.example.com"}) {
			t.Errorf("the export lacks the browser section:\n%s", file)
		}
		adopted, log := j.apply(exported, apply.Options{Prune: true, Confirm: refuseConfirm(t)})
		assertNoop(t, adopted, log)
		if !reflect.DeepEqual(adopted.Env, third.Env) {
			t.Error("applying the export changed Env")
		}

		// The application's ingest URL is private — a compose service name a
		// visitor's browser can neither resolve nor reach over https — so the
		// public DSN does not inherit it: it stays on the host the CLI was
		// pointed at. Same project, same dsn id, different base.
		cfg := exported // the file the server already matches: these runs change nothing
		private, _ := j.apply(cfg, apply.Options{IngestURL: "http://kissops:8080", Confirm: refuseConfirm(t)})
		if got, want := private.Env["KISSOPS_DSN"], "http://"+token+"@kissops:8080/"+dsnID; got != want {
			t.Errorf("KISSOPS_DSN = %q, want %q", got, want)
		}
		if got, want := private.Env["KISSOPS_PUBLIC_DSN"], publicDSN; got != want {
			t.Errorf("KISSOPS_PUBLIC_DSN = %q, want the public host's %q", got, want)
		}

		// --public-ingest-url wins when the public address is neither.
		custom, _ := j.apply(cfg, apply.Options{
			IngestURL:       "http://kissops:8080",
			PublicIngestURL: "https://errors.example.com/kissops",
			Confirm:         refuseConfirm(t),
		})
		if got, want := custom.Env["KISSOPS_PUBLIC_DSN"], "https://"+pubToken+"@errors.example.com/kissops/"+dsnID; got != want {
			t.Errorf("KISSOPS_PUBLIC_DSN = %q, want %q", got, want)
		}
		if _, err := apply.Run(context.Background(), j.cl, cfg, apply.Options{PublicIngestURL: "errors.example.com"}); err == nil {
			t.Error("a public ingest URL with no scheme was accepted")
		}
	})
}

// browserEnvelope posts the browser SDK corpus envelope the way
// @sentry/browser does — key in the query string, text/plain body, an Origin
// header — through the real ingest handler. internal/e2e's corpusEnvelope
// helper lives in a test package this one cannot import, so the fixture is
// read here directly.
func browserEnvelope(t *testing.T, a *apptest.App, key, origin string) *apptest.Resp {
	t.Helper()
	raw, err := os.ReadFile("../ingest/testdata/sdk/browser_error.envelope")
	if err != nil {
		t.Fatalf("browser corpus envelope: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/1/envelope/?sentry_key="+key+"&sentry_version=7", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	req.Header.Set("Origin", origin)
	return a.Anon().Do(req)
}
