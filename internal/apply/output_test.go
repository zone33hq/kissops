// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/apiclient"
)

func TestWriteDotenv_SortedLines(t *testing.T) {
	var out bytes.Buffer
	err := WriteDotenv(&out, map[string]string{
		"KISSOPS_DSN":                  "https://tok@kissops.example.com/42",
		"KISSOPS_ALERT_ROUTING_KEY_CI": "rk_ci",
	})
	if err != nil {
		t.Fatalf("WriteDotenv: %v", err)
	}
	want := "KISSOPS_ALERT_ROUTING_KEY_CI=rk_ci\nKISSOPS_DSN=https://tok@kissops.example.com/42\n"
	if out.String() != want {
		t.Errorf("WriteDotenv wrote\n%s\nwant\n%s", out.String(), want)
	}
}

func TestWriteDotenv_RejectsLineBreaks(t *testing.T) {
	if err := WriteDotenv(new(bytes.Buffer), map[string]string{"KISSOPS_DSN": "a\nINJECTED=1"}); err == nil {
		t.Error("WriteDotenv accepted a value with a line break")
	}
}

// readFileMode returns a file's content and permission bits.
func readFileMode(t *testing.T, path string) (string, os.FileMode) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), info.Mode().Perm()
}

func TestUpsertDotenv_PreservesOtherLinesAndSets0600(t *testing.T) {
	env := map[string]string{
		"KISSOPS_DSN":                      "https://new@kissops.example.com/42",
		"KISSOPS_ALERT_ROUTING_KEY_DEPLOY": "rk_deploy",
		"KISSOPS_ALERT_ROUTING_KEY_CI":     "rk_ci",
	}
	tests := []struct {
		name     string
		existing *string // nil: no file yet
		want     string
	}{
		{
			name: "existing file",
			existing: strPtr("# app settings\n" +
				"DEBUG=1\n" +
				"\n" +
				"# KISSOPS_DSN=https://commented@kissops.example.com/1\n" +
				"KISSOPS_DSN=https://old@kissops.example.com/42\n" +
				"  SECRET_KEY='abc=def' # keep me\n" +
				"not a variable\n"),
			want: "# app settings\n" +
				"DEBUG=1\n" +
				"\n" +
				"# KISSOPS_DSN=https://commented@kissops.example.com/1\n" +
				"KISSOPS_DSN=https://new@kissops.example.com/42\n" +
				"  SECRET_KEY='abc=def' # keep me\n" +
				"not a variable\n" +
				"KISSOPS_ALERT_ROUTING_KEY_CI=rk_ci\n" +
				"KISSOPS_ALERT_ROUTING_KEY_DEPLOY=rk_deploy\n",
		},
		{
			name:     "existing file without a final newline",
			existing: strPtr("DEBUG=1"),
			want: "DEBUG=1\n" +
				"KISSOPS_ALERT_ROUTING_KEY_CI=rk_ci\n" +
				"KISSOPS_ALERT_ROUTING_KEY_DEPLOY=rk_deploy\n" +
				"KISSOPS_DSN=https://new@kissops.example.com/42\n",
		},
		{
			name: "new file",
			want: "KISSOPS_ALERT_ROUTING_KEY_CI=rk_ci\n" +
				"KISSOPS_ALERT_ROUTING_KEY_DEPLOY=rk_deploy\n" +
				"KISSOPS_DSN=https://new@kissops.example.com/42\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".env")
			if tt.existing != nil {
				if err := os.WriteFile(path, []byte(*tt.existing), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := UpsertDotenv(path, env); err != nil {
				t.Fatalf("UpsertDotenv: %v", err)
			}
			got, mode := readFileMode(t, path)
			if got != tt.want {
				t.Errorf("file =\n%s\nwant\n%s", got, tt.want)
			}
			if mode != 0o600 {
				t.Errorf("mode = %o, want 600", mode)
			}
			assertNoTempFiles(t, filepath.Dir(path))
		})
	}
}

func TestUpsertDotenv_ReplacesExportForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	existing := "export KISSOPS_DSN=\"https://old@kissops.example.com/42\"\r\n" +
		"export OTHER=1\n" +
		"KISSOPS_ALERT_ROUTING_KEY_CI = rk_old\n" +
		"export KISSOPS_DSN=https://older@kissops.example.com/42\n"
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"KISSOPS_DSN": "https://new@kissops.example.com/42", "KISSOPS_ALERT_ROUTING_KEY_CI": "rk_new"}
	if err := UpsertDotenv(path, env); err != nil {
		t.Fatalf("UpsertDotenv: %v", err)
	}
	want := "export KISSOPS_DSN=https://new@kissops.example.com/42\r\n" +
		"export OTHER=1\n" +
		"KISSOPS_ALERT_ROUTING_KEY_CI=rk_new\n" +
		"export KISSOPS_DSN=https://new@kissops.example.com/42\n"
	if got, _ := readFileMode(t, path); got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
	lookup, err := DotenvLookup(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range env {
		if got, _ := lookup(k); got != v {
			t.Errorf("DotenvLookup(%s) = %q, want %q", k, got, v)
		}
	}
}

// secretResult is an apply result whose secrets are easy to search for.
func secretResult() *Result {
	return &Result{
		ProjectID:   "p_1",
		ProjectSlug: "shop",
		Changes: []Change{
			{Op: OpNoop, Kind: KindProject, Name: "shop", ID: "p_1"},
			{Op: OpUpdate, Kind: KindIngestToken, Name: "shop", Detail: "rotate — KISSOPS_DSN will change"},
			{Op: OpCreate, Kind: KindMonitor, Name: "nightly", Detail: "every 1h, grace 5m", Monitor: cronReq("p_1", "nightly", 3600, 300)},
			{Op: OpUpdate, Kind: KindMonitor, Name: "web", ID: "mon_web",
				Detail:  `url: https://xxxxx@a.example.com → https://xxxxx@b.example.com, body_contains: "" → "a|b"`,
				Monitor: &apiclient.MonitorReq{ProjectID: "p_1", Name: "web", Kind: "uptime", URL: "https://user:hunter2@b.example.com", BodyContains: "a|b"}},
			{Op: OpNoop, Kind: KindMonitor, Name: "api", ID: "mon_api"},
			{Op: OpCreate, Kind: KindRoutingKey, Name: "ci"},
			{Op: OpDelete, Kind: KindBackup, Name: "mysql"},
			{Op: OpUndeclared, Kind: KindRoutingKey, Name: "old", ID: "rk_old"},
		},
		Pending: true,
		Env: map[string]string{
			"KISSOPS_DSN":                  "https://ingest-secret@kissops.example.com/kissops/42",
			"KISSOPS_ALERT_ROUTING_KEY_CI": "rk_secret_ci",
		},
		Extra: map[string]string{
			"KISSOPS_INGEST_TOKEN":     "ingest-secret",
			"KISSOPS_INGEST_BASE_URL":  "https://kissops.example.com/kissops",
			"KISSOPS_PING_URL_NIGHTLY": "https://kissops.example.com/kissops/ping/ping-secret",
		},
	}
}

func TestWriteGitHub_MasksSecretsAndKeepsSummaryClean(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "github_env")
	summaryFile := filepath.Join(dir, "step_summary")
	if err := os.WriteFile(envFile, []byte("EARLIER_STEP=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(summaryFile, []byte("## Build\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	if err := WriteGitHub(&stdout, envFile, summaryFile, secretResult()); err != nil {
		t.Fatalf("WriteGitHub: %v", err)
	}

	wantStdout := "::add-mask::https://ingest-secret@kissops.example.com/kissops/42\n" +
		"::add-mask::ingest-secret\n" +
		"::add-mask::rk_secret_ci\n"
	if stdout.String() != wantStdout {
		t.Errorf("stdout =\n%s\nwant\n%s", stdout.String(), wantStdout)
	}

	wantEnv := "EARLIER_STEP=1\n" +
		"KISSOPS_ALERT_ROUTING_KEY_CI=rk_secret_ci\n" +
		"KISSOPS_DSN=https://ingest-secret@kissops.example.com/kissops/42\n"
	if got, _ := readFileMode(t, envFile); got != wantEnv {
		t.Errorf("GITHUB_ENV =\n%s\nwant\n%s", got, wantEnv)
	}

	wantSummary := "## Build\n" +
		"### kissops-cli apply — shop\n" +
		"\n" +
		"| | Kind | Name | Detail |\n" +
		"|---|---|---|---|\n" +
		"| ~ | ingest token | shop | rotate — KISSOPS_DSN will change |\n" +
		"| + | monitor cron | nightly | every 1h, grace 5m |\n" +
		`| ~ | monitor uptime | web | url: https://xxxxx@a.example.com → https://xxxxx@b.example.com, body_contains: "" → "a\|b" |` + "\n" +
		"| + | routing key | ci |  |\n" +
		"| - | backup | mysql |  |\n" +
		"| ! | routing key | old | not in kissops.yaml (--prune revokes it) |\n" +
		"\n" +
		"Plan: 2 to create, 2 to update, 1 to delete, 1 undeclared.\n"
	summary, _ := readFileMode(t, summaryFile)
	if summary != wantSummary {
		t.Errorf("summary =\n%s\nwant\n%s", summary, wantSummary)
	}
	for _, secret := range []string{"ingest-secret", "rk_secret_ci", "ping-secret", "hunter2"} {
		if strings.Contains(summary, secret) {
			t.Errorf("summary contains the secret %q", secret)
		}
	}
}

func TestWriteGitHub_NoChangesAndOptionalSummary(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "github_env")
	res := secretResult()
	res.Changes = []Change{{Op: OpNoop, Kind: KindProject, Name: "shop", ID: "p_1"}}
	res.Pending = false

	if err := WriteGitHub(new(bytes.Buffer), envFile, "", res); err != nil {
		t.Fatalf("WriteGitHub without a summary file: %v", err)
	}
	summaryFile := filepath.Join(dir, "step_summary")
	if err := WriteGitHub(new(bytes.Buffer), envFile, summaryFile, res); err != nil {
		t.Fatalf("WriteGitHub: %v", err)
	}
	if got, _ := readFileMode(t, summaryFile); got != "### kissops-cli apply — shop\n\nNo changes.\n" {
		t.Errorf("summary = %q", got)
	}
	if err := WriteGitHub(new(bytes.Buffer), "", summaryFile, res); err == nil {
		t.Error("WriteGitHub without GITHUB_ENV succeeded")
	}
}

// TestWriteGitHubSummary_OnlyThePlan checks the summary-only writer: the
// markdown WriteGitHub appends, with no secret, for a result with or without
// an environment, and nothing at all without a summary file.
func TestWriteGitHubSummary_OnlyThePlan(t *testing.T) {
	dir := t.TempDir()
	res := secretResult()

	viaGitHub := filepath.Join(dir, "via_github")
	if err := WriteGitHub(new(bytes.Buffer), filepath.Join(dir, "github_env"), viaGitHub, res); err != nil {
		t.Fatalf("WriteGitHub: %v", err)
	}
	summaryFile := filepath.Join(dir, "step_summary")
	if err := os.WriteFile(summaryFile, []byte("## Build\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteGitHubSummary(summaryFile, res); err != nil {
		t.Fatalf("WriteGitHubSummary: %v", err)
	}
	want, _ := readFileMode(t, viaGitHub)
	summary, _ := readFileMode(t, summaryFile)
	if summary != "## Build\n"+want {
		t.Errorf("summary =\n%s\nwant the earlier content, then what WriteGitHub appends:\n%s", summary, want)
	}
	for _, secret := range []string{"ingest-secret", "rk_secret_ci", "ping-secret", "hunter2"} {
		if strings.Contains(summary, secret) {
			t.Errorf("summary contains the secret %q", secret)
		}
	}

	// A dry run of a project still to be created has a plan and no environment.
	newProject := &Result{
		ProjectSlug: "shop",
		Changes:     []Change{{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`}},
		Pending:     true,
		Env:         map[string]string{},
		Extra:       map[string]string{},
	}
	newSummary := filepath.Join(dir, "new_project")
	if err := WriteGitHubSummary(newSummary, newProject); err != nil {
		t.Fatalf("WriteGitHubSummary without an environment: %v", err)
	}
	wantNew := "### kissops-cli apply — shop\n\n| | Kind | Name | Detail |\n|---|---|---|---|\n" +
		`| + | project | shop | name "shop" |` + "\n\nPlan: 1 to create, 0 to update, 0 to delete, 0 undeclared.\n"
	if got, _ := readFileMode(t, newSummary); got != wantNew {
		t.Errorf("summary =\n%s\nwant\n%s", got, wantNew)
	}

	// Without a summary file, nothing is written.
	cwd := t.TempDir()
	t.Chdir(cwd)
	if err := WriteGitHubSummary("", res); err != nil {
		t.Errorf("WriteGitHubSummary without a file: %v", err)
	}
	if entries, err := os.ReadDir(cwd); err != nil || len(entries) != 0 {
		t.Errorf("WriteGitHubSummary without a file wrote %d entries (%v)", len(entries), err)
	}
}

// TestWriteGitHubSummary_HidesURLQueryAndFragment plans uptime URLs whose
// query and fragment hold a token: neither the job summary, nor the JSON, nor
// the plan shows it.
func TestWriteGitHubSummary_HidesURLQueryAndFragment(t *testing.T) {
	const token = "SECRET-QUERY-TOKEN"
	cfg := uptimeOnly(
		Uptime{Name: "web", URL: "https://shop.example.com/health?token=" + token + "-NEW"},
		Uptime{Name: "api", URL: "https://api.example.com/v1?key=" + token + "#" + token + "-FRAGMENT"},
		Uptime{Name: "mail", URL: "https://api.example.com?email=ops@example.com&token=" + token},
		Uptime{Name: "hash", URL: "https://api.example.com#a@" + token},
	)
	obs := Observed{Project: shopProject(nil), Monitors: []apiclient.Monitor{
		serverUptime("mon_web", "web", "https://shop.example.com/health?token="+token+"-OLD", planT0),
	}}
	res := &Result{
		ProjectID: planProjectID, ProjectSlug: "shop", Changes: mustPlan(t, cfg, obs, false), Pending: true,
		Env: map[string]string{}, Extra: map[string]string{},
	}

	summaryFile := filepath.Join(t.TempDir(), "step_summary")
	if err := WriteGitHubSummary(summaryFile, res); err != nil {
		t.Fatalf("WriteGitHubSummary: %v", err)
	}
	summary, _ := readFileMode(t, summaryFile)
	for _, row := range []string{
		"| ~ | monitor uptime | web | url: (credentials or query changed) |\n",
		"| + | monitor uptime | api | url https://api.example.com/v1?…, expected_status 200, timeout 10s, method GET |\n",
	} {
		if !strings.Contains(summary, row) {
			t.Errorf("summary lacks %q:\n%s", row, summary)
		}
	}
	var js, plan bytes.Buffer
	if err := WriteJSON(&js, res); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if err := writePlan(&plan, res.Changes); err != nil {
		t.Fatalf("writePlan: %v", err)
	}
	for name, text := range map[string]string{"summary": summary, "JSON": js.String(), "plan": plan.String()} {
		if strings.Contains(text, token) {
			t.Errorf("the %s shows the token:\n%s", name, text)
		}
	}
}

func TestWriteJSON_Shape(t *testing.T) {
	var out bytes.Buffer
	if err := WriteJSON(&out, secretResult()); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Errorf("JSON holds a monitor URL credential:\n%s", out.String())
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out.String())
	}
	res := secretResult()
	want := map[string]any{
		"project":    "shop",
		"project_id": "p_1",
		"env":        map[string]any{"KISSOPS_DSN": res.Env["KISSOPS_DSN"], "KISSOPS_ALERT_ROUTING_KEY_CI": "rk_secret_ci"},
		"extra": map[string]any{
			"KISSOPS_INGEST_TOKEN":     "ingest-secret",
			"KISSOPS_INGEST_BASE_URL":  res.Extra["KISSOPS_INGEST_BASE_URL"],
			"KISSOPS_PING_URL_NIGHTLY": res.Extra["KISSOPS_PING_URL_NIGHTLY"],
		},
		"changes": []any{
			map[string]any{"op": "noop", "kind": "project", "name": "shop", "id": "p_1"},
			map[string]any{"op": "update", "kind": "ingest_token", "name": "shop", "detail": "rotate — KISSOPS_DSN will change"},
			map[string]any{"op": "create", "kind": "monitor", "name": "nightly", "detail": "every 1h, grace 5m"},
			map[string]any{"op": "update", "kind": "monitor", "name": "web", "id": "mon_web", "detail": res.Changes[3].Detail},
			map[string]any{"op": "noop", "kind": "monitor", "name": "api", "id": "mon_api"},
			map[string]any{"op": "create", "kind": "routing_key", "name": "ci"},
			map[string]any{"op": "delete", "kind": "backup", "name": "mysql"},
			map[string]any{"op": "undeclared", "kind": "routing_key", "name": "old", "id": "rk_old"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("JSON =\n%s\nwant %v", out.String(), want)
	}

	out.Reset()
	if err := WriteJSON(&out, &Result{ProjectSlug: "shop"}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	for _, empty := range []string{`"env": {}`, `"extra": {}`, `"changes": []`} {
		if !strings.Contains(out.String(), empty) {
			t.Errorf("an empty result must give %s, not null:\n%s", empty, out.String())
		}
	}
}

// assertNoTempFiles fails if UpsertDotenv left a temporary file in dir.
func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".env.kissops-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) > 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestUpsertDotenv_FailedWriteKeepsTheOriginal(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test user cannot write to")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	original := "SECRET_KEY=keep-me\nKISSOPS_DSN=https://old@kissops.example.com/42\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	// The file stays writable, but no temporary file can be made next to it.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if err := UpsertDotenv(path, map[string]string{"KISSOPS_DSN": "https://new@kissops.example.com/42"}); err == nil {
		t.Fatal("UpsertDotenv succeeded without a temporary file")
	}
	got, mode := readFileMode(t, path)
	if got != original {
		t.Errorf("file after the failed write =\n%s\nwant the original\n%s", got, original)
	}
	if mode != 0o600 {
		t.Errorf("mode = %o, want 600: the file is tightened before anything else", mode)
	}
	assertNoTempFiles(t, dir)
}

func TestUpsertDotenv_WritesThroughASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "config", "app.env")
	if err := os.Mkdir(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("DEBUG=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".env")
	if err := os.Symlink(filepath.Join("config", "app.env"), link); err != nil {
		t.Fatal(err)
	}

	if err := UpsertDotenv(link, map[string]string{"KISSOPS_DSN": "https://new@kissops.example.com/42"}); err != nil {
		t.Fatalf("UpsertDotenv: %v", err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf(".env is no longer a symlink (err %v)", err)
	}
	got, mode := readFileMode(t, target)
	if want := "DEBUG=1\nKISSOPS_DSN=https://new@kissops.example.com/42\n"; got != want {
		t.Errorf("symlink target =\n%s\nwant\n%s", got, want)
	}
	if mode != 0o600 {
		t.Errorf("symlink target mode = %o, want 600", mode)
	}
	assertNoTempFiles(t, dir)
	assertNoTempFiles(t, filepath.Dir(target))
}

// TestOutputs_NeverShowNotifyValues checks the plan, the JSON result and the
// job summary of notify changes: channel names and tags, never the email
// address or webhook URL a channel create carries.
func TestOutputs_NeverShowNotifyValues(t *testing.T) {
	const hook, address = "https://hooks.slack.com/services/T0/B0/SECRET", "oncall@acme.io"
	res := &Result{
		ProjectID:   "p_1",
		ProjectSlug: "shop",
		Pending:     true,
		Env:         map[string]string{"KISSOPS_DSN": "https://tok@kissops.example.com/1"},
		Extra:       map[string]string{},
		Changes: []Change{
			{Op: OpNoop, Kind: KindProject, Name: "shop", ID: "p_1"},
			{Op: OpCreate, Kind: KindChannel, Name: "kissops:shop:slack:1a2b3c4d",
				Channel: &apiclient.ChannelReq{Name: "kissops:shop:slack:1a2b3c4d", Kind: "webhook", Preset: "slack", URL: hook}},
			{Op: OpCreate, Kind: KindChannel, Name: "kissops:shop:email:9f8e7d6c",
				Channel: &apiclient.ChannelReq{Name: "kissops:shop:email:9f8e7d6c", Kind: "email", ToAddress: address}},
			{Op: OpUpdate, Kind: KindPolicy, Name: "kissops:shop", ID: "pol_1", Detail: "notify: slack:00000000 → slack:1a2b3c4d, email:9f8e7d6c",
				Stage: &NotifyStage{Channels: []string{"kissops:shop:slack:1a2b3c4d", "kissops:shop:email:9f8e7d6c"}}},
			{Op: OpUpdate, Kind: KindPolicyLink, Name: "kissops:shop", Detail: "policy: none → kissops:shop"},
			{Op: OpUndeclared, Kind: KindPolicy, Name: "kissops:shop", ID: "pol_dup"},
			{Op: OpDelete, Kind: KindChannel, Name: "kissops:shop:slack:00000000", ID: "ch_old"},
		},
	}

	var plan, js bytes.Buffer
	if err := writePlan(&plan, res.Changes); err != nil {
		t.Fatal(err)
	}
	wantPlan := `+ channel "kissops:shop:slack:1a2b3c4d"
+ channel "kissops:shop:email:9f8e7d6c"
~ policy "kissops:shop": notify: slack:00000000 → slack:1a2b3c4d, email:9f8e7d6c
~ policy link "kissops:shop": policy: none → kissops:shop
! policy "kissops:shop" is a duplicate of the managed policy (delete it in KissOPS)
- channel "kissops:shop:slack:00000000"
Plan: 2 to create, 2 to update, 1 to delete, 1 undeclared.
`
	if plan.String() != wantPlan {
		t.Errorf("plan =\n%s\nwant\n%s", plan.String(), wantPlan)
	}
	if err := WriteJSON(&js, res); err != nil {
		t.Fatal(err)
	}
	for what, out := range map[string]string{"plan": plan.String(), "JSON": js.String(), "job summary": githubSummary(res)} {
		for _, value := range []string{hook, "SECRET", address} {
			if strings.Contains(out, value) {
				t.Errorf("the %s shows %q:\n%s", what, value, out)
			}
		}
	}
}
