// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

func TestBuildEnv_KeepsIngestPathPrefix(t *testing.T) {
	tests := []struct {
		ingestURL, wantDSN, wantBase string
	}{
		{"https://kissops.example.com", "https://tok@kissops.example.com/42", "https://kissops.example.com"},
		{"https://kissops.example.com/", "https://tok@kissops.example.com/42", "https://kissops.example.com"},
		{"https://example.com/kissops", "https://tok@example.com/kissops/42", "https://example.com/kissops"},
		{"http://example.com:8080/tools/kissops/", "http://tok@example.com:8080/tools/kissops/42", "http://example.com:8080/tools/kissops"},
	}
	for _, tt := range tests {
		t.Run(tt.ingestURL, func(t *testing.T) {
			env, extra, err := BuildEnv(tt.ingestURL, "tok", 42, tt.ingestURL, "", nil, map[string]string{"nightly-invoices": "crontok"})
			if err != nil {
				t.Fatalf("BuildEnv: %v", err)
			}
			if want := map[string]string{"KISSOPS_DSN": tt.wantDSN}; !reflect.DeepEqual(env, want) {
				t.Errorf("env = %v, want %v", env, want)
			}
			wantExtra := map[string]string{
				"KISSOPS_INGEST_TOKEN":              "tok",
				"KISSOPS_INGEST_BASE_URL":           tt.wantBase,
				"KISSOPS_PING_URL_NIGHTLY_INVOICES": tt.wantBase + "/ping/crontok",
			}
			if !reflect.DeepEqual(extra, wantExtra) {
				t.Errorf("extra = %v, want %v", extra, wantExtra)
			}
		})
	}
}

// The two DSNs are built from two bases: the application's ingest URL is
// routinely private (a compose service name), while the browser's must be the
// public host. Only the base and the token differ — the DSN id is the same
// project's.
func TestBuildEnv_PublicDSNUsesItsOwnBase(t *testing.T) {
	env, _, err := BuildEnv("http://kissops:8080", "tok", 42, "https://kissops.example.com", "pub_tok", nil, nil)
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	want := map[string]string{
		"KISSOPS_DSN":        "http://tok@kissops:8080/42",
		"KISSOPS_PUBLIC_DSN": "https://pub_tok@kissops.example.com/42",
	}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("env = %v, want %v", env, want)
	}

	// The public base keeps its path prefix too, the same way the ingest one does.
	env, _, err = BuildEnv("http://kissops:8080", "tok", 7, "https://example.com/kissops/", "pub_tok", nil, nil)
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	if got := env["KISSOPS_PUBLIC_DSN"]; got != "https://pub_tok@example.com/kissops/7" {
		t.Errorf("KISSOPS_PUBLIC_DSN = %q", got)
	}

	// Without a public token there is no public DSN, and no public base to read.
	env, _, err = BuildEnv("http://kissops:8080", "tok", 7, "", "", nil, nil)
	if err != nil {
		t.Fatalf("BuildEnv without a public token: %v", err)
	}
	if _, ok := env["KISSOPS_PUBLIC_DSN"]; ok {
		t.Errorf("env carries a public DSN without a public token: %v", env)
	}

	// An unusable public base is an error, not a broken DSN.
	if _, _, err := BuildEnv("http://kissops:8080", "tok", 7, "kissops:8080", "pub_tok", nil, nil); err == nil {
		t.Error("BuildEnv accepted a public ingest URL with no scheme")
	}
}

func TestBuildEnv_RejectsUnusableIngestURL(t *testing.T) {
	for _, ingestURL := range []string{
		"",
		"kissops.example.com",
		"ftp://kissops.example.com",
		"https://",
		"https://user:hunter2@kissops.example.com",
		"https://kissops.example.com/?token=SECRET-QUERY",
		"https://kissops.example.com/#SECRET-FRAGMENT",
		"https://api.example.com?email=ops@example.com&token=SECRET",
		"https://api.example.com#a@SECRET",
	} {
		t.Run(ingestURL, func(t *testing.T) {
			_, _, err := BuildEnv(ingestURL, "tok", 42, ingestURL, "", nil, nil)
			if err == nil {
				t.Fatal("BuildEnv accepted it")
			}
			if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("the error shows the URL's password, query or fragment: %v", err)
			}
		})
	}
	if _, _, err := BuildEnv("https://kissops.example.com", "", 42, "https://kissops.example.com", "", nil, nil); err == nil {
		t.Error("BuildEnv accepted an empty ingest token")
	}
}

func TestBuildEnv_RoutingKeyEnvNames(t *testing.T) {
	env, extra, err := BuildEnv("https://kissops.example.com", "tok", 7, "https://kissops.example.com", "",
		map[string]string{"ci": "rk_ci", "deploy-bot": "rk_deploy", "Nightly.Build": "rk_nightly"}, nil)
	if err != nil {
		t.Fatalf("BuildEnv: %v", err)
	}
	wantEnv := map[string]string{
		"KISSOPS_DSN":                             "https://tok@kissops.example.com/7",
		"KISSOPS_ALERT_ROUTING_KEY_CI":            "rk_ci",
		"KISSOPS_ALERT_ROUTING_KEY_DEPLOY_BOT":    "rk_deploy",
		"KISSOPS_ALERT_ROUTING_KEY_NIGHTLY_BUILD": "rk_nightly",
	}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Errorf("env = %v, want %v", env, wantEnv)
	}
	wantExtra := map[string]string{"KISSOPS_INGEST_TOKEN": "tok", "KISSOPS_INGEST_BASE_URL": "https://kissops.example.com"}
	if !reflect.DeepEqual(extra, wantExtra) {
		t.Errorf("extra = %v, want %v", extra, wantExtra)
	}

	_, _, err = BuildEnv("https://kissops.example.com", "tok", 7, "https://kissops.example.com", "", map[string]string{"deploy-bot": "rk_one", "deploy_bot": "rk_two"}, nil)
	if err == nil {
		t.Fatal("BuildEnv accepted two routing keys that make the same variable")
	}
	if strings.Contains(err.Error(), "rk_one") || strings.Contains(err.Error(), "rk_two") {
		t.Errorf("the error shows a routing-key token: %v", err)
	}
}

func TestWritePlan_Lines(t *testing.T) {
	changes := []Change{
		{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "Shop"`},
		{Op: OpUpdate, Kind: KindIngestToken, Name: "shop", Detail: "rotate — KISSOPS_DSN will change"},
		{Op: OpNoop, Kind: KindMonitor, Name: "api", ID: "mon_api"},
		{Op: OpCreate, Kind: KindMonitor, Name: "x", Detail: "every 1m, grace 30s", Monitor: cronReq("", "x", 60, 30)},
		{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web", Detail: "url: https://a.example.com → https://b.example.com",
			Monitor: uptimeReq("p_1", "web", "https://b.example.com")},
		{Op: OpUpdate, Kind: KindBackup, Name: "postgres", Detail: "grace: 0s → 1h", Backup: &apiclient.BackupSchedule{Source: "postgres", ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600}},
		{Op: OpCreate, Kind: KindRoutingKey, Name: "ci"},
		{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: none → Backend", PolicyID: strPtr("pol_backend")},
		{Op: OpDelete, Kind: KindBackup, Name: "y"},
		{Op: OpDelete, Kind: KindMonitor, Name: "old", ID: "mon_old"},
		{Op: OpUndeclared, Kind: KindMonitor, Name: "legacy", ID: "mon_legacy"},
		{Op: OpUndeclared, Kind: KindRoutingKey, Name: "z", ID: "rk_z"},
	}
	var out bytes.Buffer
	if err := writePlan(&out, changes); err != nil {
		t.Fatal(err)
	}
	want := `+ project "shop" (name "Shop")
~ ingest token "shop": rotate — KISSOPS_DSN will change
+ monitor cron "x" (every 1m, grace 30s)
~ monitor uptime "web": url: https://a.example.com → https://b.example.com
~ backup "postgres": grace: 0s → 1h
+ routing key "ci"
~ policy link "Backend": policy: none → Backend
- backup "y"
- monitor "old"
! monitor "legacy" is not in kissops.yaml (--prune deletes it)
! routing key "z" is not in kissops.yaml (--prune revokes it)
Plan: 3 to create, 4 to update, 2 to delete, 2 undeclared.
`
	if out.String() != want {
		t.Errorf("plan =\n%s\nwant\n%s", out.String(), want)
	}

	out.Reset()
	if err := writePlan(&out, []Change{{Op: OpNoop, Kind: KindProject, Name: "shop", ID: "p_1"}}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "No changes.\n" {
		t.Errorf("plan = %q, want %q", out.String(), "No changes.\n")
	}
}

// fakeAPI is a server with one policy, "Backend", and, when tokens is set,
// project "shop" (id p_shop, dsn_id 42) holding those ingest tokens and no
// objects. It answers the calls Run makes of it, creates the project and
// rotates its token as "newtoken", creates channel ch_new and policy pol_new,
// and records every write and its body.
type fakeAPI struct {
	tokens   string // JSON list of the project's ingest tokens; "": no project
	fail     string // "METHOD /path" to answer with a 500
	channels string // JSON list of the org's channels; "": none
	policies string // JSON list of the org's policies; "": the Backend policy

	mu     sync.Mutex
	writes []string
	bodies map[string]string // the last body sent with each "METHOD /path"
}

const (
	activeTokens  = `[{"id":"tok_old","token":"oldtoken"}]`
	revokedTokens = `[{"id":"tok_old","token":"oldtoken","revoked_at":"2026-09-01T12:00:00Z"}]`
	fakeProject   = `{"id":"p_shop","dsn_id":42,"slug":"shop","name":"Shop","policy_id":null}`
)

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.Path
	if r.Method != http.MethodGet {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		f.mu.Lock()
		f.writes = append(f.writes, call)
		if f.bodies == nil {
			f.bodies = map[string]string{}
		}
		f.bodies[call] = body.String()
		f.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case call == f.fail:
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":"boom"}`)
	case call == "GET /api/v1/projects" && f.tokens == "":
		fmt.Fprint(w, `{"projects":[]}`)
	case call == "GET /api/v1/projects":
		fmt.Fprint(w, `{"projects":[`+fakeProject+`]}`)
	case call == "GET /api/v1/projects/p_shop":
		fmt.Fprint(w, `{"project":`+fakeProject+`,"tokens":`+f.tokens+`}`)
	case call == "GET /api/v1/monitors":
		fmt.Fprint(w, `{"monitors":[]}`)
	case call == "GET /api/v1/projects/p_shop/backup-schedules":
		fmt.Fprint(w, `{"schedules":[]}`)
	case call == "GET /api/v1/projects/p_shop/routing-keys":
		fmt.Fprint(w, `{"routing_keys":[]}`)
	case call == "GET /api/v1/policies" && f.policies != "":
		fmt.Fprint(w, `{"policies":`+f.policies+`}`)
	case call == "GET /api/v1/policies":
		fmt.Fprint(w, `{"policies":[{"id":"pol_backend","name":"Backend","is_default":false}]}`)
	case call == "GET /api/v1/channels" && f.channels != "":
		fmt.Fprint(w, `{"channels":`+f.channels+`}`)
	case call == "GET /api/v1/channels":
		fmt.Fprint(w, `{"channels":[]}`)
	case call == "GET /api/v1/rotations":
		fmt.Fprint(w, `{"rotations":[]}`)
	case call == "POST /api/v1/projects":
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"project":`+fakeProject+`,"token":{"id":"tok_new","token":"newtoken"}}`)
	case call == "POST /api/v1/projects/p_shop/tokens/rotate":
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"token":{"id":"tok_new","token":"newtoken"}}`)
	case call == "POST /api/v1/channels":
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"channel":{"ID":"ch_new"}}`)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/channels/"):
		w.WriteHeader(http.StatusNoContent)
	case call == "POST /api/v1/policies":
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"policy":{"id":"pol_new","name":"kissops:shop"}}`)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/policies/"):
		fmt.Fprint(w, `{"policy":{"id":"`+strings.TrimPrefix(r.URL.Path, "/api/v1/policies/")+`","name":"kissops:shop"}}`)
	case call == "PUT /api/v1/projects/p_shop/policy":
		fmt.Fprint(w, `{"project":`+fakeProject+`}`)
	default:
		w.WriteHeader(http.StatusTeapot)
		fmt.Fprint(w, `{"error":"unexpected call"}`)
	}
}

func (f *fakeAPI) recordedWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.writes)
}

// runFake runs Run against api and returns its result, plan log and error.
func runFake(t *testing.T, api *fakeAPI, cfg *Config, opt Options) (*Result, string, error) {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	var log bytes.Buffer
	opt.Log = &log
	res, err := Run(context.Background(), apiclient.New(srv.URL, "kops_test"), cfg, opt)
	return res, log.String(), err
}

var (
	fakeShopNoop = Change{Op: OpNoop, Kind: KindProject, Name: "shop", ID: "p_shop"}
	rotateToken  = Change{Op: OpUpdate, Kind: KindIngestToken, Name: "shop", Detail: "rotate — KISSOPS_DSN will change"}
	mintToken    = Change{Op: OpUpdate, Kind: KindIngestToken, Name: "shop", Detail: "mint — KISSOPS_DSN will change"}
)

func fakeAPIConfig() *Config {
	return &Config{
		Project:  "shop",
		Monitors: &Monitors{Cron: &[]Cron{{Name: "nightly", Every: dur(time.Hour), Grace: dur(5 * time.Minute)}}},
		Alerts:   &Alerts{Policy: "Backend", RoutingKeys: &[]string{"ci"}},
	}
}

func TestRun_ConfirmFalseAborts(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()

	var log bytes.Buffer
	var asked []Change
	res, err := Run(context.Background(), apiclient.New(srv.URL, "kops_test"), fakeAPIConfig(), Options{
		Log:     &log,
		Confirm: func(changes []Change) bool { asked = changes; return false },
	})
	if !errors.Is(err, ErrAborted) || err.Error() != "aborted" || res != nil {
		t.Fatalf("Run = %v, %v; want nil, aborted", res, err)
	}
	wantAsked := []Change{
		{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`},
		{Op: OpCreate, Kind: KindMonitor, Name: "nightly", Detail: "every 1h, grace 5m", Monitor: cronReq("", "nightly", 3600, 300)},
		{Op: OpCreate, Kind: KindRoutingKey, Name: "ci"},
		{Op: OpUpdate, Kind: KindPolicyLink, Name: "Backend", Detail: "policy: none → Backend", PolicyID: strPtr("pol_backend")},
	}
	assertChanges(t, asked, wantAsked)
	if writes := api.recordedWrites(); len(writes) > 0 {
		t.Errorf("Run wrote to the server after Confirm declined: %v", writes)
	}
	wantLog := `+ project "shop" (name "shop")
+ monitor cron "nightly" (every 1h, grace 5m)
+ routing key "ci"
~ policy link "Backend": policy: none → Backend
Plan: 3 to create, 1 to update, 0 to delete, 0 undeclared.
`
	if log.String() != wantLog {
		t.Errorf("log =\n%s\nwant\n%s", log.String(), wantLog)
	}
}

func TestRun_DryRunNeitherConfirmsNorWrites(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()

	res, err := Run(context.Background(), apiclient.New(srv.URL, "kops_test"), fakeAPIConfig(), Options{
		DryRun:  true,
		Rotate:  true,
		Confirm: func([]Change) bool { t.Error("Confirm called on a dry run"); return false },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Pending || res.ProjectID != "" || res.ProjectSlug != "shop" || len(res.Changes) != 4 {
		t.Errorf("Result = %+v, want the 4 pending changes of project shop, without an id", res)
	}
	if res.Env == nil || len(res.Env) > 0 || res.Extra == nil || len(res.Extra) > 0 {
		t.Errorf("Env = %v, Extra = %v; want both empty, not nil", res.Env, res.Extra)
	}
	if writes := api.recordedWrites(); len(writes) > 0 {
		t.Errorf("a dry run wrote to the server: %v", writes)
	}
}

func TestRun_RotateOnANoopPlanIsPending(t *testing.T) {
	api := &fakeAPI{tokens: activeTokens}
	res, log, err := runFake(t, api, &Config{Project: "shop"}, Options{
		DryRun:  true,
		Rotate:  true,
		Confirm: func([]Change) bool { t.Error("Confirm called on a dry run"); return false },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	assertChanges(t, res.Changes, []Change{fakeShopNoop, rotateToken})
	if !res.Pending {
		t.Error("Pending = false with a rotation planned")
	}
	wantLog := "~ ingest token \"shop\": rotate — KISSOPS_DSN will change\n" +
		"Plan: 0 to create, 1 to update, 0 to delete, 0 undeclared.\n"
	if log != wantLog {
		t.Errorf("log =\n%s\nwant\n%s", log, wantLog)
	}
	if !strings.Contains(res.Env["KISSOPS_DSN"], "://oldtoken@") {
		t.Error("a dry run must report the DSN of the current token")
	}
	if writes := api.recordedWrites(); len(writes) > 0 {
		t.Errorf("a dry run wrote to the server: %v", writes)
	}
}

func TestRun_ConfirmFalseWithOnlyARotationSendsNothing(t *testing.T) {
	api := &fakeAPI{tokens: activeTokens}
	var asked []Change
	res, _, err := runFake(t, api, &Config{Project: "shop"}, Options{
		Rotate:  true,
		Confirm: func(changes []Change) bool { asked = changes; return false },
	})
	if !errors.Is(err, ErrAborted) || res != nil {
		t.Fatalf("Run = %v, %v; want nil, aborted", res, err)
	}
	assertChanges(t, asked, []Change{fakeShopNoop, rotateToken})
	if writes := api.recordedWrites(); len(writes) > 0 {
		t.Errorf("Run wrote to the server after Confirm declined: %v", writes)
	}
}

func TestRun_NoActiveTokenPlansAMint(t *testing.T) {
	api := &fakeAPI{tokens: revokedTokens}
	dry, log, err := runFake(t, api, &Config{Project: "shop"}, Options{DryRun: true})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	assertChanges(t, dry.Changes, []Change{fakeShopNoop, mintToken})
	if !dry.Pending || len(dry.Env) > 0 {
		t.Errorf("dry run: Pending %v, %d env keys; want pending, and no env without an active token", dry.Pending, len(dry.Env))
	}
	if !strings.Contains(log, `~ ingest token "shop": mint — KISSOPS_DSN will change`) {
		t.Errorf("plan log misses the mint:\n%s", log)
	}

	applied, _, err := runFake(t, api, &Config{Project: "shop"}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if writes := api.recordedWrites(); !slices.Equal(writes, []string{"POST /api/v1/projects/p_shop/tokens/rotate"}) {
		t.Errorf("writes = %v, want the one rotation", writes)
	}
	if dsn := applied.Env["KISSOPS_DSN"]; !strings.Contains(dsn, "://newtoken@") || !strings.HasSuffix(dsn, "/42") {
		t.Error("KISSOPS_DSN does not carry the minted token and the project's dsn_id")
	}
}

func TestRun_FailureAfterRotationReturnsTheNewEnv(t *testing.T) {
	cfg := &Config{Project: "shop", Monitors: &Monitors{Cron: &[]Cron{{Name: "nightly", Every: dur(time.Hour), Grace: dur(5 * time.Minute)}}}}

	t.Run("rotated", func(t *testing.T) {
		api := &fakeAPI{tokens: activeTokens, fail: "POST /api/v1/monitors"}
		res, _, err := runFake(t, api, cfg, Options{Rotate: true})
		if err == nil || !strings.Contains(err.Error(), `create monitor cron "nightly"`) {
			t.Fatalf("err = %v, want the failed monitor create", err)
		}
		if res == nil {
			t.Fatal("no result: the new DSN is lost, and the old token is already revoked")
		}
		if !strings.Contains(res.Env["KISSOPS_DSN"], "://newtoken@") || res.ProjectID != "p_shop" {
			t.Errorf("partial result: ProjectID %q, DSN with the new token %v; want p_shop, true",
				res.ProjectID, strings.Contains(res.Env["KISSOPS_DSN"], "://newtoken@"))
		}
		want := []string{"POST /api/v1/projects/p_shop/tokens/rotate", "POST /api/v1/monitors"}
		if writes := api.recordedWrites(); !slices.Equal(writes, want) {
			t.Errorf("writes = %v, want the rotation, then the monitor", writes)
		}
	})
	t.Run("minted with the project", func(t *testing.T) {
		api := &fakeAPI{fail: "POST /api/v1/monitors"}
		res, _, err := runFake(t, api, cfg, Options{})
		if err == nil || res == nil || !strings.Contains(res.Env["KISSOPS_DSN"], "://newtoken@") {
			t.Fatalf("Run = %v, %v; want the error and the new project's DSN", res, err)
		}
	})
	t.Run("token unchanged", func(t *testing.T) {
		api := &fakeAPI{tokens: activeTokens, fail: "POST /api/v1/monitors"}
		if res, _, err := runFake(t, api, cfg, Options{}); err == nil || res != nil {
			t.Errorf("Run = %v, %v; want nil and the error: the caller already has this env", res, err)
		}
	})
}

// opList describes changes as "op kind name", in plan order.
func opList(changes []Change) []string {
	out := make([]string, len(changes))
	for i, c := range changes {
		out[i] = fmt.Sprintf("%s %s %s", c.Op, c.Kind, c.Name)
	}
	return out
}

// assertJSONBody checks that api received want, as JSON, with call.
func assertJSONBody(t *testing.T, api *fakeAPI, call, want string) {
	t.Helper()
	api.mu.Lock()
	body, ok := api.bodies[call]
	api.mu.Unlock()
	var got, wantValue any
	if err := json.Unmarshal([]byte(body), &got); !ok || err != nil {
		t.Errorf("%s: body %q (sent %v): %v", call, body, ok, err)
		return
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, wantValue) {
		t.Errorf("%s body = %s\nwant %s", call, body, want)
	}
}

const (
	oldHook = "https://hooks.example.com/old-SECRET"
	newHook = "https://hooks.example.com/new-SECRET"
)

// notifyAPI is fakeAPI with project "shop" already notifying a webhook: the
// managed policy pol_managed names its channel ch_old. The project is not
// linked to it.
func notifyAPI() *fakeAPI {
	return &fakeAPI{
		tokens:   activeTokens,
		channels: `[{"ID":"ch_old","Name":"` + managedChannelName("shop", "webhook", oldHook, nil) + `","Kind":"webhook","CreatedAt":"2026-09-01T12:00:00Z"}]`,
		policies: `[{"id":"pol_managed","name":"kissops:shop","is_default":false,"stages":[{"delay_seconds":0,"channel_ids":["ch_old"],"user_ids":[],"on_call_targets":[]}]}]`,
	}
}

func notifyHookConfig() *Config {
	return &Config{Project: "shop", Alerts: &Alerts{Notify: &[]NotifyTarget{{Kind: "webhook", Value: newHook}}}}
}

func TestRun_NotifyReplacesAChannelInOrder(t *testing.T) {
	api := notifyAPI()
	var asked []Change
	res, log, err := runFake(t, api, notifyHookConfig(), Options{Confirm: func(changes []Change) bool { asked = changes; return true }})
	if err != nil {
		t.Fatalf("Run: %v\n%s", err, log)
	}
	newName, oldName := managedChannelName("shop", "webhook", newHook, nil), managedChannelName("shop", "webhook", oldHook, nil)
	wantOps := []string{"noop project shop", "create channel " + newName, "update policy kissops:shop", "update policy_link kissops:shop", "delete channel " + oldName}
	if got := opList(res.Changes); !slices.Equal(got, wantOps) {
		t.Errorf("changes = %v\nwant %v", got, wantOps)
	}
	if got := opList(asked); !slices.Equal(got, wantOps) {
		t.Errorf("Confirm was asked about %v, want %v", got, wantOps)
	}
	wantWrites := []string{"POST /api/v1/channels", "PUT /api/v1/policies/pol_managed", "PUT /api/v1/projects/p_shop/policy", "DELETE /api/v1/channels/ch_old"}
	if writes := api.recordedWrites(); !slices.Equal(writes, wantWrites) {
		t.Errorf("writes = %v\nwant the new channel, the policy naming it, the link, then the old channel's deletion: %v", writes, wantWrites)
	}
	assertJSONBody(t, api, "POST /api/v1/channels", `{"name":"`+newName+`","kind":"webhook","preset":"custom","url":"`+newHook+`"}`)
	assertJSONBody(t, api, "PUT /api/v1/policies/pol_managed",
		`{"name":"kissops:shop","stages":[{"delay_seconds":0,"channel_ids":["ch_new"],"user_ids":[],"on_call_targets":[]}]}`)
	assertJSONBody(t, api, "PUT /api/v1/projects/p_shop/policy", `{"policy_id":"pol_managed"}`)
	if strings.Contains(log, "SECRET") {
		t.Errorf("the plan log shows a webhook URL:\n%s", log)
	}
}

func TestRun_NotifyLinksThePolicyItCreates(t *testing.T) {
	api := &fakeAPI{}
	if _, log, err := runFake(t, api, notifyHookConfig(), Options{}); err != nil {
		t.Fatalf("Run: %v\n%s", err, log)
	}
	wantWrites := []string{"POST /api/v1/projects", "POST /api/v1/channels", "POST /api/v1/policies", "PUT /api/v1/projects/p_shop/policy"}
	if writes := api.recordedWrites(); !slices.Equal(writes, wantWrites) {
		t.Errorf("writes = %v\nwant %v", writes, wantWrites)
	}
	assertJSONBody(t, api, "POST /api/v1/policies",
		`{"name":"kissops:shop","stages":[{"delay_seconds":0,"channel_ids":["ch_new"],"user_ids":[],"on_call_targets":[]}]}`)
	assertJSONBody(t, api, "PUT /api/v1/projects/p_shop/policy", `{"policy_id":"pol_new"}`)
}

func TestRun_NotifyPolicyFailureKeepsTheOldChannel(t *testing.T) {
	api := notifyAPI()
	api.fail = "PUT /api/v1/policies/pol_managed"
	res, log, err := runFake(t, api, notifyHookConfig(), Options{})
	if err == nil || !strings.Contains(err.Error(), `update policy "kissops:shop": HTTP 500: boom`) || res != nil {
		t.Fatalf("Run = %v, %v; want nil and the failed policy update", res, err)
	}
	if writes := api.recordedWrites(); !slices.Equal(writes, []string{"POST /api/v1/channels", "PUT /api/v1/policies/pol_managed"}) {
		t.Errorf("writes = %v, want the new channel and the failed update: the old channel is still named by the policy", writes)
	}
	if strings.Contains(err.Error()+log, "SECRET") {
		t.Errorf("the error or plan log shows a webhook URL: %v\n%s", err, log)
	}
}
