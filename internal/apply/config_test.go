// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func mapLookup(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

// mustLoad loads src with every variable it references resolvable from vars.
func mustLoad(t *testing.T, src string, vars map[string]string) *Config {
	t.Helper()
	cfg, missing, err := Load([]byte(src), mapLookup(vars), false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("missing = %v, want none", missing)
	}
	return cfg
}

// loadWithEnv is mustLoad, named for readability at call sites that are all
// about the variables a notify target's params reference.
func loadWithEnv(t *testing.T, src string, vars map[string]string) *Config {
	t.Helper()
	return mustLoad(t, src, vars)
}

// validateSrc loads src with no variable resolvable and returns cfg.Validate
// (or the Load error itself, if decoding fails first): the one-call path a
// test takes to assert a config is refused, without caring which stage
// refused it.
func validateSrc(t *testing.T, src string) error {
	t.Helper()
	cfg, _, err := Load([]byte(src), mapLookup(nil), true)
	if err != nil {
		return err
	}
	return cfg.Validate()
}

func TestLoad_ExpandsVarsInScalarValues(t *testing.T) {
	cfg := mustLoad(t, `
project: ${SLUG}
name: "Shop at ${HOST}"
monitors:
  uptime:
    - name: web
      url: https://${HOST}:${PORT}/health
      timeout: ${TIMEOUT}
  cron:
    - name: nightly
      every: ${EVERY}
      grace: 5m
alerts:
  routing_keys: [ci, "${RK}"]
`, map[string]string{
		"SLUG": "shop", "HOST": "shop.example.com", "PORT": "8443",
		"TIMEOUT": "15s", "EVERY": "24h", "RK": "deploy",
	})

	if cfg.Project != "shop" {
		t.Errorf("project = %q, want shop", cfg.Project)
	}
	if cfg.Name != "Shop at shop.example.com" {
		t.Errorf("name = %q", cfg.Name)
	}
	up := (*cfg.Monitors.Uptime)[0]
	if up.URL != "https://shop.example.com:8443/health" {
		t.Errorf("url = %q, want both variables expanded", up.URL)
	}
	if up.Timeout.Unresolved || up.Timeout.Duration != 15*time.Second {
		t.Errorf("timeout = %+v, want 15s resolved", up.Timeout)
	}
	cron := (*cfg.Monitors.Cron)[0]
	if cron.Every.Unresolved || cron.Every.Duration != 24*time.Hour {
		t.Errorf("every = %+v, want 24h parsed after expansion", cron.Every)
	}
	if got, want := *cfg.Alerts.RoutingKeys, []string{"ci", "deploy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("routing_keys = %v, want %v (flow sequence items are values too)", got, want)
	}
}

func TestLoad_DoesNotExpandMappingKeysOrLoneDollar(t *testing.T) {
	t.Run("walker skips mapping keys", func(t *testing.T) {
		// No Config field can have a ${…} key (the strict pass rejects it
		// first), so the walker is exercised directly. Flow-sequence items
		// are quoted: an unquoted { is a flow indicator there.
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte("${KEY}: ${VAL}\nlist: [\"${VAL}\", \"${GONE}\"]\n"), &doc); err != nil {
			t.Fatal(err)
		}
		missing, err := expand(&doc, mapLookup(map[string]string{"KEY": "k", "VAL": "v"}))
		if err != nil {
			t.Fatalf("expand: %v", err)
		}
		m := doc.Content[0]
		if m.Content[0].Value != "${KEY}" {
			t.Errorf("mapping key = %q, want it left as ${KEY}", m.Content[0].Value)
		}
		if m.Content[1].Value != "v" {
			t.Errorf("mapping value = %q, want v", m.Content[1].Value)
		}
		if got := m.Content[3].Content[0].Value; got != "v" {
			t.Errorf("sequence item = %q, want v", got)
		}
		if !reflect.DeepEqual(missing, []string{"GONE"}) {
			t.Errorf("missing = %v, want [GONE] (never KEY, never a key)", missing)
		}
	})

	t.Run("dollar forms other than ${NAME} stay literal", func(t *testing.T) {
		cfg := mustLoad(t, `
# ${IN_A_COMMENT} is not a scalar, so it is neither expanded nor missing.
project: shop
monitors:
  uptime:
    - name: web
      url: https://shop.example.com
      body_contains: "costs $5, a lone $, $HOME, $$ and ${ NOT_A_NAME }"
`, map[string]string{"HOME": "/root", "NOT_A_NAME": "x"})
		want := "costs $5, a lone $, $HOME, $$ and ${ NOT_A_NAME }"
		if got := (*cfg.Monitors.Uptime)[0].BodyContains; got != want {
			t.Errorf("body_contains = %q, want %q", got, want)
		}
	})
}

func TestLoad_ReportsAllMissingVars(t *testing.T) {
	cfg, missing, err := Load([]byte(`
project: shop
monitors:
  uptime:
    - name: web
      url: ${B}
    - name: api
      url: ${A}/api
  cron:
    - name: nightly
      every: ${B}
      grace: ${PRESENT}
`), mapLookup(map[string]string{"PRESENT": "5m"}), false)

	if err == nil {
		t.Fatal("Load succeeded, want a missing-variables error")
	}
	if want := "missing variables: A, B (set them in your shell or in .env)"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
	if !reflect.DeepEqual(missing, []string{"A", "B"}) {
		t.Errorf("missing = %v, want [A B] sorted and de-duplicated", missing)
	}
	if cfg != nil {
		t.Errorf("cfg = %+v, want nil on error", cfg)
	}
}

func TestLoad_AllowMissingKeepsPlaceholders(t *testing.T) {
	cfg, missing, err := Load([]byte(`
project: shop
monitors:
  uptime:
    - name: web
      url: https://${HOST}/health
      timeout: ${TIMEOUT}
  cron:
    - name: nightly
      every: ${EVERY}
      grace: ${GRACE}
`), mapLookup(map[string]string{"GRACE": "10m"}), true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(missing, []string{"EVERY", "HOST", "TIMEOUT"}) {
		t.Errorf("missing = %v, want [EVERY HOST TIMEOUT]", missing)
	}
	up := (*cfg.Monitors.Uptime)[0]
	if up.URL != "https://${HOST}/health" {
		t.Errorf("url = %q, want the placeholder kept", up.URL)
	}
	if !up.Timeout.Unresolved || up.Timeout.Duration != 0 {
		t.Errorf("timeout = %+v, want Unresolved and unparsed", up.Timeout)
	}
	cron := (*cfg.Monitors.Cron)[0]
	if !cron.Every.Unresolved {
		t.Errorf("every = %+v, want Unresolved", cron.Every)
	}
	if cron.Grace.Unresolved || cron.Grace.Duration != 10*time.Minute {
		t.Errorf("grace = %+v, want the resolved variable parsed as 10m", cron.Grace)
	}
}

func TestLoad_RejectsNestedVariables(t *testing.T) {
	// .env files often reference other variables, compose-style. Substituted
	// text is not expanded again, so such a value must be refused rather than
	// reach the server as literal ${…} text (or as an Unresolved zero duration).
	// DOMAIN and CRON_EVERY are set: nesting is rejected, not resolved.
	const src = `
project: shop
monitors:
  uptime:
    - name: web
      url: ${APP_URL}
    - name: api
      url: ${APP_URL}/api
  cron:
    - name: nightly
      every: ${EVERY}
      grace: 30s
`
	vars := map[string]string{
		"APP_URL": "https://${DOMAIN}/health", "DOMAIN": "shop.example.com",
		"EVERY": "${CRON_EVERY}", "CRON_EVERY": "1h",
	}
	for _, tc := range []struct {
		name         string
		allowMissing bool
	}{{"apply", false}, {"validate (allowMissing)", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := Load([]byte(src), mapLookup(vars), tc.allowMissing)
			if err == nil {
				t.Fatalf("Load succeeded (%+v), want nested variables rejected", cfg)
			}
			for _, want := range []string{
				"APP_URL's value contains ${DOMAIN}: nested variables are not supported",
				"EVERY's value contains ${CRON_EVERY}: nested variables are not supported",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %q\nwant it to contain %q", err, want)
				}
			}
			if n := strings.Count(err.Error(), "APP_URL's value"); n != 1 {
				t.Errorf("APP_URL is referenced twice but reported %d times, want once: %q", n, err)
			}
			if cfg != nil {
				t.Errorf("cfg = %+v, want nil on error", cfg)
			}
		})
	}

	t.Run("reported together with missing variables", func(t *testing.T) {
		_, missing, err := Load([]byte("project: shop\nname: ${GONE}\nmonitors:\n  uptime:\n    - name: web\n      url: ${APP_URL}\n"), mapLookup(vars), false)
		for _, want := range []string{"APP_URL's value contains ${DOMAIN}", "missing variables: GONE"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want it to contain %q", err, want)
			}
		}
		if !reflect.DeepEqual(missing, []string{"GONE"}) {
			t.Errorf("missing = %v, want [GONE]", missing)
		}
	})

	t.Run("a value with $5, a lone $ or $NAME is literal", func(t *testing.T) {
		cfg := mustLoad(t, "project: shop\nmonitors:\n  uptime:\n    - name: web\n      url: ${APP_URL}\n      body_contains: ${BODY}\n", map[string]string{
			"APP_URL": "https://shop.example.com/?price=$5",
			"BODY":    "costs $5, a lone $, $HOME and ${ NOT_A_NAME }",
		})
		up := (*cfg.Monitors.Uptime)[0]
		if up.URL != "https://shop.example.com/?price=$5" {
			t.Errorf("url = %q", up.URL)
		}
		if up.BodyContains != "costs $5, a lone $, $HOME and ${ NOT_A_NAME }" {
			t.Errorf("body_contains = %q", up.BodyContains)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate: %v", err)
		}
	})
}

func TestLoad_RejectsUnknownFieldWithLine(t *testing.T) {
	_, _, err := Load([]byte(`project: shop
monitors:
  uptime:
    - name: web
      url: ${APP_URL}
      interval: 60s
alerts:
  polcy: Backend
`), mapLookup(map[string]string{"APP_URL": "https://shop.example.com"}), false)
	if err == nil {
		t.Fatal("Load accepted unknown fields")
	}
	for _, want := range []string{"line 6: field interval not found", "line 8: field polcy not found"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
}

func TestLoad_BadDurationHasLine(t *testing.T) {
	t.Run("literal", func(t *testing.T) {
		_, _, err := Load([]byte(`project: shop
monitors:
  cron:
    - name: nightly
      every: 5 min
      grace: 30s
`), mapLookup(nil), false)
		if err == nil || !strings.Contains(err.Error(), `line 5: invalid duration "5 min"`) {
			t.Fatalf("err = %v, want line 5: invalid duration \"5 min\"", err)
		}
	})
	t.Run("from a variable keeps the original line", func(t *testing.T) {
		_, _, err := Load([]byte(`project: shop
monitors:
  cron:
    - name: nightly
      every: 1h
      grace: ${GRACE}
`), mapLookup(map[string]string{"GRACE": "soon"}), false)
		if err == nil || !strings.Contains(err.Error(), `line 6: invalid duration "soon"`) {
			t.Fatalf("err = %v, want line 6: invalid duration \"soon\"", err)
		}
	})
	t.Run("malformed placeholder is not a placeholder", func(t *testing.T) {
		_, _, err := Load([]byte(`project: shop
monitors:
  cron:
    - name: nightly
      every: ${ EVERY }
      grace: 30s
`), mapLookup(map[string]string{"EVERY": "1h"}), true)
		if err == nil || !strings.Contains(err.Error(), `line 5: invalid duration "${ EVERY }"`) {
			t.Fatalf("err = %v, want line 5: invalid duration, not a silent zero", err)
		}
	})
}

func TestLoad_GenericKindMonitors(t *testing.T) {
	cfg := mustLoad(t, `
project: shop
monitors:
  tcp:
    - name: db
      host: db.internal:5432
      every: 30s
      grace: 1m
  dns:
    - name: apex
      record: example.org
      type: CNAME
`, nil)
	if cfg.Monitors.Kinds == nil {
		t.Fatal("Kinds = nil, want the declared tcp and dns lists")
	}
	tcp := cfg.Monitors.Kinds["tcp"]
	if len(tcp) != 1 || tcp[0].Name != "db" || tcp[0].Every.Duration != 30*time.Second ||
		tcp[0].Grace.Duration != time.Minute || tcp[0].Config["host"] != "db.internal:5432" {
		t.Errorf("tcp = %+v", tcp)
	}
	dns := cfg.Monitors.Kinds["dns"]
	if len(dns) != 1 || dns[0].Name != "apex" || dns[0].Config["record"] != "example.org" || dns[0].Config["type"] != "CNAME" {
		t.Errorf("dns = %+v", dns)
	}
}

func TestLoad_GenericKindFieldsStayLiteralText(t *testing.T) {
	// A field holding a YAML number or boolean keeps its literal text in
	// Config, not a re-formatted Go value.
	cfg := mustLoad(t, "project: shop\nmonitors:\n  tcp:\n    - name: db\n      host: x:1\n      count: 5\n      strict: true\n", nil)
	got := cfg.Monitors.Kinds["tcp"][0].Config
	if got["count"] != "5" || got["strict"] != "true" {
		t.Errorf(`Config = %+v, want count: "5", strict: "true"`, got)
	}
}

func TestLoad_GenericKindBadDurationHasLine(t *testing.T) {
	_, _, err := Load([]byte("project: shop\nmonitors:\n  tcp:\n    - name: db\n      host: x:1\n      every: 5 min\n"), mapLookup(nil), false)
	if err == nil || !strings.Contains(err.Error(), `line 6: invalid duration "5 min"`) {
		t.Fatalf(`err = %v, want line 6: invalid duration "5 min"`, err)
	}
}

func TestLoad_GenericKindNonScalarFieldIsError(t *testing.T) {
	_, _, err := Load([]byte("project: shop\nmonitors:\n  tcp:\n    - name: db\n      host:\n        - a\n        - b\n"), mapLookup(nil), false)
	if err == nil || !strings.Contains(err.Error(), "host must be a plain value") {
		t.Fatalf("err = %v, want host must be a plain value", err)
	}
}

func TestLoad_AbsentSectionIsNilEmptyListIsNotNil(t *testing.T) {
	cfg := mustLoad(t, `
project: shop
monitors:
  cron: []
  uptime:
`, nil)
	if cfg.Monitors == nil {
		t.Fatal("monitors = nil, want the declared section")
	}
	if cfg.Monitors.Cron == nil || len(*cfg.Monitors.Cron) != 0 {
		t.Errorf("cron = %v, want a non-nil empty list (managed, nothing declared)", cfg.Monitors.Cron)
	}
	if cfg.Monitors.Uptime != nil {
		t.Errorf("uptime = %v, want nil: a key with no value is not a declared list", *cfg.Monitors.Uptime)
	}
	if cfg.Backups != nil || cfg.Alerts != nil {
		t.Errorf("backups = %v, alerts = %v, want both nil when absent", cfg.Backups, cfg.Alerts)
	}

	cfg = mustLoad(t, "project: shop\nbackups: []\nalerts:\n  routing_keys: []\n", nil)
	if cfg.Monitors != nil {
		t.Errorf("monitors = %+v, want nil", cfg.Monitors)
	}
	if cfg.Backups == nil || len(*cfg.Backups) != 0 {
		t.Errorf("backups = %v, want a non-nil empty list", cfg.Backups)
	}
	if cfg.Alerts == nil || cfg.Alerts.RoutingKeys == nil || len(*cfg.Alerts.RoutingKeys) != 0 {
		t.Errorf("alerts = %+v, want routing_keys as a non-nil empty list", cfg.Alerts)
	}
}

func TestLoad_EmptyFileLoadsAndFailsValidation(t *testing.T) {
	for _, src := range []string{"", "# only a comment\n"} {
		cfg, _, err := Load([]byte(src), mapLookup(nil), false)
		if err != nil {
			t.Fatalf("Load(%q): %v", src, err)
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "project is required") {
			t.Errorf("Validate(%q) = %v, want project is required", src, err)
		}
	}
}

// valid returns a config that passes Validate, for the rule tests to break.
func valid() *Config {
	return &Config{
		Project: "shop",
		Monitors: &Monitors{
			Uptime: &[]Uptime{{Name: "web", URL: "https://shop.example.com"}},
			Cron:   &[]Cron{{Name: "nightly", Every: dur(24 * time.Hour), Grace: dur(30 * time.Minute)}},
		},
		Backups: &[]Backup{{Source: "postgres", Every: dur(24 * time.Hour)}},
		Alerts:  &Alerts{RoutingKeys: &[]string{"ci"}},
	}
}

func dur(d time.Duration) Duration { return Duration{Duration: d} }

// wantErrors asserts that err mentions every substring in want, or is nil
// when want is empty.
func wantErrors(t *testing.T, err error, want ...string) {
	t.Helper()
	if len(want) == 0 {
		if err != nil {
			t.Errorf("Validate = %v, want nil", err)
		}
		return
	}
	if err == nil {
		t.Errorf("Validate = nil, want errors containing %q", want)
		return
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("Validate = %q\nwant it to contain %q", err, w)
		}
	}
}

func TestValidate_Valid(t *testing.T) {
	wantErrors(t, valid().Validate())
}

func TestValidate_ProjectRules(t *testing.T) {
	for _, tc := range []struct {
		project string
		want    []string
	}{
		{"shop", nil},
		{"0-shop-2", nil},
		{"", []string{"project is required"}},
		{"Shop", []string{`project "Shop" must be a slug`}},
		{"-shop", []string{`project "-shop" must be a slug`}},
		{"my shop", []string{`project "my shop" must be a slug`}},
	} {
		c := valid()
		c.Project = tc.project
		wantErrors(t, c.Validate(), tc.want...)
	}
}

func TestValidate_NameUniqueAcrossUptimeAndCron(t *testing.T) {
	c := valid()
	*c.Monitors.Uptime = append(*c.Monitors.Uptime, Uptime{URL: "https://shop.example.com/b"})
	*c.Monitors.Cron = append(*c.Monitors.Cron,
		Cron{Name: "web", Every: dur(time.Hour), Grace: dur(time.Minute)},
		Cron{Name: "nightly", Every: dur(time.Hour), Grace: dur(time.Minute)},
	)
	err := c.Validate()
	wantErrors(t, err,
		`monitors.uptime[1]: name is required`,
		`monitors.cron[1] "web": name is already used by monitors.uptime[0]`,
		`monitors.cron[2] "nightly": name is already used by monitors.cron[0]`,
	)
	if err != nil && strings.Contains(err.Error(), "become") {
		t.Errorf("an identical name is reported as a duplicate, not also as an env key collision: %q", err)
	}
}

func TestValidate_EnvKeyCollision(t *testing.T) {
	if got := EnvKey("api-health.v2 é"); got != "API_HEALTH_V2__" {
		t.Errorf("EnvKey = %q, want API_HEALTH_V2__", got)
	}

	c := valid()
	(*c.Monitors.Uptime)[0].Name = "api-health"
	(*c.Monitors.Cron)[0].Name = "api.health"
	*c.Alerts.RoutingKeys = []string{"ci-deploy", "ci_deploy"}
	wantErrors(t, c.Validate(),
		`monitors.cron[0] "api.health": name collides with monitors.uptime[0] "api-health": both become API_HEALTH in environment variable names`,
		`alerts.routing_keys[1] "ci_deploy": name collides with alerts.routing_keys[0] "ci-deploy": both become KISSOPS_ALERT_ROUTING_KEY_CI_DEPLOY`,
	)
}

func TestValidate_UptimeRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(u *Uptime)
		want string // "" = valid
	}{
		{"url missing", func(u *Uptime) { u.URL = "" }, `monitors.uptime[0] "web": url is required`},
		{"url scheme", func(u *Uptime) { u.URL = "ftp://shop.example.com" }, `monitors.uptime[0] "web": url must start with http:// or https://`},
		{"url http", func(u *Uptime) { u.URL = "http://shop.example.com" }, ""},
		{"timeout default", func(u *Uptime) { u.Timeout = dur(0) }, ""},
		{"timeout 1s", func(u *Uptime) { u.Timeout = dur(time.Second) }, ""},
		{"timeout 30s", func(u *Uptime) { u.Timeout = dur(30 * time.Second) }, ""},
		{"timeout too short", func(u *Uptime) { u.Timeout = dur(500 * time.Millisecond) }, `timeout 500ms must be between 1s and 30s`},
		{"timeout too long", func(u *Uptime) { u.Timeout = dur(31 * time.Second) }, `timeout 31s must be between 1s and 30s`},
		{"timeout negative", func(u *Uptime) { u.Timeout = dur(-time.Second) }, `timeout -1s must be between 1s and 30s`},
		{"method GET", func(u *Uptime) { u.Method = "GET" }, ""},
		{"method HEAD", func(u *Uptime) { u.Method = "HEAD" }, ""},
		{"method POST", func(u *Uptime) { u.Method = "POST" }, ""},
		{"method PUT", func(u *Uptime) { u.Method = "PUT" }, `method "PUT" must be GET, HEAD or POST`},
		{"method lowercase", func(u *Uptime) { u.Method = "get" }, `method "get" must be GET, HEAD or POST`},
		{"status 100", func(u *Uptime) { u.ExpectedStatus = 100 }, ""},
		{"status 599", func(u *Uptime) { u.ExpectedStatus = 599 }, ""},
		{"status 99", func(u *Uptime) { u.ExpectedStatus = 99 }, `expected_status 99 must be between 100 and 599`},
		{"status 600", func(u *Uptime) { u.ExpectedStatus = 600 }, `expected_status 600 must be between 100 and 599`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.edit(&(*c.Monitors.Uptime)[0])
			if tc.want == "" {
				wantErrors(t, c.Validate())
			} else {
				wantErrors(t, c.Validate(), tc.want)
			}
		})
	}
}

func TestValidate_CronRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(c *Cron)
		want string
	}{
		{"every missing", func(c *Cron) { c.Every = dur(0) }, `monitors.cron[0] "nightly": every must be set and greater than 0`},
		{"every negative", func(c *Cron) { c.Every = dur(-time.Hour) }, `every must be set and greater than 0`},
		{"grace missing", func(c *Cron) { c.Grace = dur(0) }, `monitors.cron[0] "nightly": grace must be set and greater than 0`},
		{"grace negative", func(c *Cron) { c.Grace = dur(-time.Minute) }, `grace must be set and greater than 0`},
		{"short but positive", func(c *Cron) { c.Every, c.Grace = dur(time.Second), dur(time.Second) }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.edit(&(*c.Monitors.Cron)[0])
			if tc.want == "" {
				wantErrors(t, c.Validate())
			} else {
				wantErrors(t, c.Validate(), tc.want)
			}
		})
	}
}

// TestValidate_GenericKindRules starts every case from valid(), whose uptime
// monitor is named "web" and cron "nightly", and only sets Kinds.
func TestValidate_GenericKindRules(t *testing.T) {
	t.Run("valid tcp and dns", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{
			"tcp": {{Name: "db", Config: map[string]string{"host": "db.internal:5432"}}},
			"dns": {{Name: "apex", Config: map[string]string{"record": "example.org"}}},
		}
		wantErrors(t, c.Validate())
	})

	t.Run("unknown kind names every known one", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{"tcpx": {{Name: "db", Config: map[string]string{"host": "x:1"}}}}
		wantErrors(t, c.Validate(), "unknown monitor kind tcpx; known:", "dns", "tcp")
	})

	t.Run("uptime as a Kinds key is unknown: it is not decoded there", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{"uptime": {{Name: "web2", Config: map[string]string{"url": "https://x"}}}}
		wantErrors(t, c.Validate(), "unknown monitor kind uptime; known:")
	})

	t.Run("missing name", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{"tcp": {{Config: map[string]string{"host": "x:1"}}}}
		wantErrors(t, c.Validate(), "monitors.tcp[0]: name is required")
	})

	t.Run("name collides with uptime's", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{"tcp": {{Name: "web", Config: map[string]string{"host": "x:1"}}}}
		wantErrors(t, c.Validate(), `monitors.tcp[0] "web": name is already used by monitors.uptime[0]`)
	})

	t.Run("kind's own Validate: required field missing", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{"tcp": {{Name: "db"}}}
		wantErrors(t, c.Validate(), `monitors.tcp[0] "db": Host and port is required`)
	})

	t.Run("kind's own Validate: bad select value", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{
			"dns": {{Name: "apex", Config: map[string]string{"record": "example.org", "type": "BOGUS"}}},
		}
		wantErrors(t, c.Validate(), `monitors.dns[0] "apex": Record type must be one of A, AAAA, CNAME, MX, TXT`)
	})

	t.Run("every and grace are optional but must not be negative", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{
			"tcp": {{Name: "db", Every: dur(-time.Minute), Config: map[string]string{"host": "x:1"}}},
		}
		wantErrors(t, c.Validate(), `monitors.tcp[0] "db": every must not be negative`)
	})

	t.Run("every and grace must be whole seconds when set", func(t *testing.T) {
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{
			"tcp": {{Name: "db", Every: dur(1500 * time.Millisecond), Config: map[string]string{"host": "x:1"}}},
		}
		wantErrors(t, c.Validate(), `monitors.tcp[0] "db": every 1.5s must be a whole number of seconds`)
	})

	// TestValidate_GenericKindRules/skips unresolved vars reproduces the
	// final review's own YAML: a tcp host and a dns record type left as
	// ${VAR} references (missing from the environment, as `kissops-cli validate`
	// runs offline) must validate with only a warning about the missing
	// variables, not a "must be host:port" / "must be one of A, AAAA, ..."
	// error from a kind's own Validate seeing the literal placeholder text.
	t.Run("skips unresolved vars in a generic kind's own Validate", func(t *testing.T) {
		err := validateSrc(t, `
project: shop
monitors:
  tcp:
    - name: db
      host: ${DB_HOSTPORT}
  dns:
    - name: apex
      record: example.org
      type: ${RECORD_TYPE}
`)
		if err != nil {
			t.Fatalf("Validate = %v, want nil: unresolved ${VAR} fields must not fail a kind's own Validate", err)
		}
	})

	t.Run("names are unique across uptime, cron and every generic kind", func(t *testing.T) {
		// Kinds are validated in sorted key order (a map has no order of its
		// own), so "dns" claims "db" before "tcp" gets to it.
		c := valid()
		c.Monitors.Kinds = map[string][]GenericMonitor{
			"tcp": {{Name: "db", Config: map[string]string{"host": "x:1"}}},
			"dns": {{Name: "db", Config: map[string]string{"record": "x"}}},
		}
		wantErrors(t, c.Validate(), `monitors.tcp[0] "db": name is already used by monitors.dns[0]`)
	})
}

func TestValidate_DurationsAreWholeSeconds(t *testing.T) {
	// The server stores these as whole seconds: 1500ms would be saved as 1s
	// and show up as a change on every apply.
	for _, f := range []struct {
		name     string
		set      func(c *Config, d Duration)
		accepted []string
		rejected map[string]string // value → error
	}{
		{
			"uptime timeout", func(c *Config, d Duration) { (*c.Monitors.Uptime)[0].Timeout = d },
			[]string{"15s", "0m20s", "30s"},
			map[string]string{"1500ms": `monitors.uptime[0] "web": timeout 1.5s must be a whole number of seconds`, "29.5s": `timeout 29.5s must be a whole number of seconds`},
		},
		{
			"cron every", func(c *Config, d Duration) { (*c.Monitors.Cron)[0].Every = d },
			[]string{"90s", "1m30s", "24h"},
			map[string]string{"1500ms": `monitors.cron[0] "nightly": every 1.5s must be a whole number of seconds`, "1m30.5s": `every 1m30.5s must be a whole number of seconds`},
		},
		{
			"cron grace", func(c *Config, d Duration) { (*c.Monitors.Cron)[0].Grace = d },
			[]string{"90s", "1m30s"},
			map[string]string{"1500ms": `monitors.cron[0] "nightly": grace 1.5s must be a whole number of seconds`, "250ms": `grace 250ms must be a whole number of seconds`},
		},
		{
			"backup every", func(c *Config, d Duration) { (*c.Backups)[0].Every = d },
			[]string{"90s", "1m30s", "4h"},
			map[string]string{"1500ms": `backups[0] "postgres": every 1.5s must be a whole number of seconds`},
		},
		{
			"backup grace", func(c *Config, d Duration) { (*c.Backups)[0].Grace = d },
			[]string{"0s", "90s", "1m30s"},
			map[string]string{"1500ms": `backups[0] "postgres": grace 1.5s must be a whole number of seconds`, "500ms": `grace 500ms must be a whole number of seconds`},
		},
	} {
		t.Run(f.name, func(t *testing.T) {
			for _, s := range f.accepted {
				c := valid()
				f.set(c, parseDur(t, s))
				if err := c.Validate(); err != nil {
					t.Errorf("%s: Validate = %v, want nil", s, err)
				}
			}
			for s, want := range f.rejected {
				c := valid()
				f.set(c, parseDur(t, s))
				wantErrors(t, c.Validate(), want)
			}
		})
	}
}

// parseDur parses s the way Duration.UnmarshalYAML does.
func parseDur(t *testing.T, s string) Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return dur(d)
}

func TestValidate_BackupRules(t *testing.T) {
	c := valid()
	*c.Backups = []Backup{
		{Source: "", Every: dur(time.Hour)},
		{Source: "postgres", Every: dur(0)},
		{Source: "postgres", Every: dur(time.Hour)},
		{Source: "uploads", Every: dur(time.Hour), Grace: dur(-time.Minute)},
		{Source: "logs", Every: dur(time.Hour), Grace: dur(0)},
	}
	err := c.Validate()
	wantErrors(t, err,
		`backups[0]: source is required`,
		`backups[1] "postgres": every must be set and greater than 0`,
		`backups[2] "postgres": source is already used by backups[1]`,
		`backups[3] "uploads": grace must not be negative`,
	)
	if err != nil && strings.Contains(err.Error(), `"logs"`) {
		t.Errorf("grace 0 is valid for a backup: %q", err)
	}
}

func TestValidate_RoutingKeysAndPolicy(t *testing.T) {
	c := valid()
	*c.Alerts.RoutingKeys = []string{"ci", "", "ci"}
	wantErrors(t, c.Validate(),
		`alerts.routing_keys[1]: must not be empty`,
		`alerts.routing_keys[2] "ci": name is already used by alerts.routing_keys[0]`,
	)

	for _, tc := range []struct {
		src  string
		vars map[string]string
		want string
	}{
		{"project: shop\nalerts:\n  policy: Backend on-call\n", nil, ""},
		{"project: shop\nalerts:\n  routing_keys: [ci]\n", nil, ""},
		{"project: shop\nalerts:\n  policy: \"\"\n", nil, "alerts.policy must not be empty"},
		{"project: shop\nalerts:\n  policy:\n", nil, "alerts.policy must not be empty"},
		{"project: shop\nalerts:\n  policy: ${POLICY}\n", map[string]string{"POLICY": ""}, "alerts.policy must not be empty"},
	} {
		cfg := mustLoad(t, tc.src, tc.vars)
		if tc.want == "" {
			wantErrors(t, cfg.Validate())
		} else {
			wantErrors(t, cfg.Validate(), tc.want)
		}
	}
}

func TestValidate_SkipsUnresolved(t *testing.T) {
	cfg, missing, err := Load([]byte(`
project: ${SLUG}
monitors:
  uptime:
    - name: ${NAME}
      url: ${APP_URL}/health
      timeout: ${TIMEOUT}
      method: ${METHOD}
    - name: ${NAME}
      url: ${APP_URL}
    - name: literal
      url: shop.example.com
  cron:
    - name: nightly
      every: ${EVERY}
      grace: ${GRACE}
backups:
  - source: ${SOURCE}
    every: ${EVERY}
    grace: ${GRACE}
alerts:
  policy: ${POLICY}
  routing_keys: ["${RK}", "${RK}"]
`), mapLookup(nil), true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(missing) == 0 {
		t.Fatal("missing = [], want the unresolved names")
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("Validate = nil, want only the literal url reported")
	}
	if got, want := err.Error(), `monitors.uptime[2] "literal": url must start with http:// or https://`; got != want {
		t.Errorf("Validate = %q\nwant only %q: checks on unresolved values must be skipped, the rest kept", got, want)
	}
}

func TestTestdataFull_LoadsAndValidates(t *testing.T) {
	raw := readFile(t, "testdata/full.yaml")
	cfg, missing, err := Load(raw, mapLookup(map[string]string{"APP_URL": "https://shop.example.com"}), false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	want := &Config{
		Project: "shop",
		Name:    "Shop (production)",
		Monitors: &Monitors{
			Uptime: &[]Uptime{
				{Name: "storefront", URL: "https://shop.example.com", Timeout: dur(15 * time.Second), ExpectedStatus: 200, Method: "HEAD", BodyContains: "Add to cart"},
				{Name: "api", URL: "https://shop.example.com/api/health"},
			},
			Cron: &[]Cron{{Name: "nightly-invoices", Every: dur(24 * time.Hour), Grace: dur(30 * time.Minute)}},
		},
		Backups: &[]Backup{
			{Source: "postgres-nightly", Every: dur(24 * time.Hour), Grace: dur(2 * time.Hour)},
			{Source: "uploads-hourly", Every: dur(time.Hour)},
		},
		Alerts: &Alerts{Policy: "Backend on-call", RoutingKeys: &[]string{"ci", "deploy-bot"}, policySet: true},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("full.yaml loaded as\n%+v\nwant\n%+v", cfg, want)
	}
}

func TestDuration_MarshalYAMLIsCompact(t *testing.T) {
	type doc struct {
		D Duration `yaml:"d"`
	}
	for d, want := range map[time.Duration]string{
		24 * time.Hour:               "24h",
		90 * time.Minute:             "1h30m",
		90 * time.Second:             "1m30s",
		30 * time.Second:             "30s",
		time.Hour + 30*time.Second:   "1h30s",
		26*time.Hour + 3*time.Second: "26h3s",
		0:                            "0s",
		1500 * time.Millisecond:      "1.5s",
	} {
		out, err := yaml.Marshal(doc{dur(d)})
		if err != nil || string(out) != "d: "+want+"\n" {
			t.Errorf("Marshal(%s) = %q, %v; want %q", d, out, err, "d: "+want+"\n")
			continue
		}
		var back doc
		if err := yaml.Unmarshal(out, &back); err != nil || back.D != dur(d) {
			t.Errorf("%q reads back as %v, %v; want %s", out, back.D, err, d)
		}
	}
	if out, err := yaml.Marshal(doc{Duration{Unresolved: true}}); err == nil {
		t.Errorf("Marshal of an unresolved duration = %q, want an error: its placeholder is lost", out)
	}
}

func TestLoad_BrowserOrigins(t *testing.T) {
	cfg := mustLoad(t, "project: shop\nbrowser:\n  origins: [https://app.example.com, \"*.example.com\"]\n", nil)
	if cfg.Browser == nil || !reflect.DeepEqual(cfg.Browser.Origins, []string{"https://app.example.com", "*.example.com"}) {
		t.Fatalf("browser = %+v", cfg.Browser)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	cfg = mustLoad(t, "project: shop\nbrowser: {}\n", nil)
	if cfg.Browser == nil || cfg.Browser.Origins != nil {
		t.Fatalf("empty browser section must be non-nil with no origins: %+v", cfg.Browser)
	}
	for _, bad := range []string{"app.example.com", "https://app.example.com/path", "https://app.example.com/", "*example.com", "https://"} {
		cfg = mustLoad(t, "project: shop\nbrowser:\n  origins: [\""+bad+"\"]\n", nil)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "browser.origins[0]") {
			t.Errorf("origin %q: want a browser.origins[0] error, got %v", bad, err)
		}
	}
	cfg = mustLoad(t, "project: shop\nbrowser:\n  origins: [https://a.example, https://a.example]\n", nil)
	if err := cfg.Validate(); err == nil {
		t.Error("duplicate origins must be refused")
	}
}

func TestNotifyTarget_PresetWithParams(t *testing.T) {
	// pushover's token is quoted: unquoted, its ${...} braces would be read as
	// flow-mapping syntax rather than plain text (ntfy's bare https URL has no
	// such trouble, so it is left as the brief wrote it).
	src := "alerts:\n  notify:\n    - ntfy: {server: https://ntfy.sh, topic: ops}\n    - pushover: {token: \"${PUSHOVER_TOKEN}\", user: u123}\n    - slack: ${SLACK_URL}\n"
	cfg := loadWithEnv(t, src, map[string]string{"PUSHOVER_TOKEN": "tk", "SLACK_URL": "https://hooks.slack.com/x"})
	n := *cfg.Alerts.Notify
	if n[0].Kind != "ntfy" || n[0].Params["topic"] != "ops" || n[1].Params["token"] != "tk" || n[2].Value == "" {
		t.Fatalf("targets = %+v", n)
	}
}

func TestNotifyTarget_LiteralSecretParamRefused(t *testing.T) {
	src := "alerts:\n  notify:\n    - pushover: {token: literal-token, user: u123}\n"
	err := validateSrc(t, src)
	if err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("want refusal naming the secret param, got %v", err)
	}
}
