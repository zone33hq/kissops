// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"errors"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/ingest"
	"github.com/zone33hq/kissops/internal/netguard"
	"github.com/zone33hq/kissops/internal/publicurl"
)

type Config struct {
	DeployMode string // "self_hosted" | "saas"
	HTTPAddr   string // e.g. ":8080"
	BaseURL    string // e.g. "https://ops.example.com" — used in magic-link emails
	// Backend selects the persistence engine: "sqlite" (default) or "postgres".
	// Deliberately independent of DeployMode — a paid on-prem install is
	// self_hosted on Postgres, and overloading DeployMode would make that
	// combination unexpressible.
	Backend     string
	SQLitePath  string // file path or ":memory:"; Backend=sqlite only
	PostgresURL string // libpq/pgx URL; Backend=postgres only
	// PostgresAdminURL reaches the same database as the privileged role that
	// owns the tables and bypasses RLS. Empty falls back to PostgresURL, which
	// is only right for a single-tenant install.
	PostgresAdminURL string
	// NoMigrate skips ApplyMigrations when Build opens storage. Set only by
	// the support-bundle / support-bundle --check path: a diagnostic command
	// must not mutate the schema of a database that may already be
	// struggling, and it assumes a normal boot has already migrated it.
	// LoadConfig never sets this; it is not an env var.
	NoMigrate      bool
	CookieSecret   []byte // >= 32 bytes
	InitAdminEmail string
	InitAdminPass  string
	SessionDays    int
	// OutboundAllowPrivate lets uptime probes, webhook notifiers and the
	// archive client reach loopback, RFC 1918, CGNAT, unique-local and
	// 0.0.0.0/8 addresses. Link-local and cloud metadata are refused
	// regardless.
	// Default: true on self_hosted (a LAN is what those installs monitor),
	// false on saas. Env KISSOPS_OUTBOUND_ALLOW_PRIVATE=true|false overrides.
	OutboundAllowPrivate bool
	// OutboundProxy is the operator-named proxy every outbound client uses
	// for destinations outside OutboundNoProxy; nil for none.
	// `KISSOPS_OUTBOUND_PROXY`, `KISSOPS_OUTBOUND_NO_PROXY`; refused on saas,
	// where an operator-run proxy would bypass the private-range refusal.
	OutboundProxy   *url.URL
	OutboundNoProxy netguard.NoProxy
	// TrustedProxies: CIDRs whose X-Forwarded-For is believed;
	// `KISSOPS_TRUSTED_PROXIES`.
	TrustedProxies string
	// SMTP (Alert Router email notifier). Empty SMTPHost disables email.
	SMTPHost string
	SMTPPort int
	SMTPUser string
	SMTPPass string
	SMTPFrom string

	// OVH SMS notifier ("sms" channel kind). All five required; if any is
	// empty the notifier disables itself at wire time and the kind drops out
	// of the registry. Customers can still use the webhook channel to drive
	// their own SMS gateway.
	OVHEndpoint       string
	OVHApplicationKey string
	OVHAppSecret      string
	OVHConsumerKey    string
	OVHSMSServiceName string
	OVHSMSSender      string

	// 46elks voice notifier ("voice" channel kind). All five required.
	// ElksCallbackBase is the public base URL the call-flow callback resolves
	// against (e.g. "https://app.kissops.io"); ElksCallbackSecret is the HMAC
	// key used to sign /voice/calls/{org}/{alert} URLs.
	ElksAPIUsername    string
	ElksAPIPassword    string
	ElksFromNumber     string
	ElksCallbackBase   string
	ElksCallbackSecret string

	// EndpointPerfFlushInterval controls how often the in-process
	// TransactionAggregator flushes accumulated per-endpoint windows to
	// transaction_events. Default 30s. Override via
	// KISSOPS_ENDPOINT_PERF_FLUSH_INTERVAL (any Go duration: "30s", "1m", …).
	EndpointPerfFlushInterval time.Duration

	// AgentDir is where the cross-compiled vitals-agent binaries live, served
	// at /dl/<name> so a host on a private network can install the agent
	// without reaching the internet. Empty falls back to ./bin.
	AgentDir string

	// DebugBar enables per-request SQL capture and the /debug pages. Off by
	// default and never enabled in a customer deployment: captures are
	// process-global, so on a multi-tenant instance they would show one org's
	// statement shapes to another org's owner (spec D2/D9).
	// Set KISSOPS_DEBUG_BAR=1 to enable.
	DebugBar bool

	// Archive: the instance-wide destination and worker tuning. Nil ArchiveEnv
	// means no env destination; per-org rows may still exist.
	ArchiveEnv            map[string]string
	ArchiveSecretKey      string
	ArchiveSealLag        time.Duration
	ArchiveGraceDays      int
	ArchiveScanMaxObjects int
	ArchiveScanMaxBytes   int64
	ArchiveScanTimeout    time.Duration

	// SupportURL is the intake this instance POSTs a bundle to when an owner
	// clicks Send on the Instance page. There is no intake in this repository —
	// it runs as a separate project on the VM — so empty means the feature
	// is off: InstanceHandler does not render the button and the send route
	// refuses with 404. A compile-time default may be injected by the same
	// -ldflags step as the version vars once the intake has a home.
	SupportURL string
	// SupportToken tags an upload so it routes to the SLA queue. Optional,
	// minted per support-contract customer at contract start; classified
	// ClassSecret in internal/support/allowlist.go so a bundle reports it as
	// "set"/"unset" and never by value.
	SupportToken string

	// InstanceAdmins are the emails allowed to see instance internals (the
	// Instance page, Health, support bundles) on a SaaS deploy, in addition to
	// being an org owner. Ignored on self-hosted, where the single org's
	// owners are the operators. Unset on SaaS means nobody: fail closed.
	// Normalised by parseEmailList. See handlers.IsInstanceOperator.
	InstanceAdmins []string

	// KISSOPS_SELF_DSN: where this server reports its own errors and panics
	// (spec I12). Empty disables it. Validated at startup by selfreport.New;
	// a bad value disables forwarding with one warning, never stops the
	// boot.
	SelfDSN string

	// KISSOPS_BACKUP_DIR: where the daily SQLite snapshot goes
	// (internal/backup). Empty disables the worker; `kissops backup` still
	// runs by hand. KISSOPS_BACKUP_KEEP is how many snapshots stay (default 7).
	// Each one is reported to SelfDSN when it is set.
	BackupDir  string
	BackupKeep int

	// KISSOPS_INGEST_RATE_PER_MINUTE: requests per minute one server DSN may
	// send to the Sentry ingest endpoints before getting 429s. Default
	// ingest.DefaultServerEventsPerMinute; 0 turns the limit off. Public DSNs
	// keep their own fixed limit.
	IngestRatePerMinute int
}

func LoadConfig() (Config, error) {
	cfg := Config{
		DeployMode:                getEnv("DEPLOY_MODE", "self_hosted"),
		HTTPAddr:                  getEnv("HTTP_ADDR", ":8080"),
		BaseURL:                   getEnv("BASE_URL", publicurl.DefaultBaseURL),
		Backend:                   getEnv("KISSOPS_BACKEND", "sqlite"),
		SQLitePath:                getEnv("SQLITE_PATH", "./data/kissops.db"),
		PostgresURL:               os.Getenv("KISSOPS_PG_URL"),
		PostgresAdminURL:          os.Getenv("KISSOPS_PG_ADMIN_URL"),
		TrustedProxies:            os.Getenv("KISSOPS_TRUSTED_PROXIES"),
		CookieSecret:              []byte(os.Getenv("COOKIE_SECRET")),
		InitAdminEmail:            os.Getenv("INIT_ADMIN_EMAIL"),
		InitAdminPass:             os.Getenv("INIT_ADMIN_PASSWORD"),
		SessionDays:               atoiOr(os.Getenv("SESSION_DAYS"), 14),
		SMTPHost:                  os.Getenv("SMTP_HOST"),
		SMTPPort:                  atoiOr(os.Getenv("SMTP_PORT"), 587),
		SMTPUser:                  os.Getenv("SMTP_USER"),
		SMTPPass:                  os.Getenv("SMTP_PASS"),
		SMTPFrom:                  getEnv("SMTP_FROM", "kissops@localhost"),
		OVHEndpoint:               getEnv("OVH_ENDPOINT", "ovh-eu"),
		OVHApplicationKey:         os.Getenv("OVH_APPLICATION_KEY"),
		OVHAppSecret:              os.Getenv("OVH_APPLICATION_SECRET"),
		OVHConsumerKey:            os.Getenv("OVH_CONSUMER_KEY"),
		OVHSMSServiceName:         os.Getenv("OVH_SMS_SERVICE_NAME"),
		OVHSMSSender:              os.Getenv("OVH_SMS_SENDER"),
		ElksAPIUsername:           os.Getenv("ELKS_API_USERNAME"),
		ElksAPIPassword:           os.Getenv("ELKS_API_PASSWORD"),
		ElksFromNumber:            os.Getenv("ELKS_FROM_NUMBER"),
		ElksCallbackBase:          os.Getenv("ELKS_VOICE_CALLBACK_BASE"),
		ElksCallbackSecret:        os.Getenv("ELKS_CALLBACK_SECRET"),
		EndpointPerfFlushInterval: parseDurationOr(os.Getenv("KISSOPS_ENDPOINT_PERF_FLUSH_INTERVAL"), 30*time.Second),
		AgentDir:                  getEnv("KISSOPS_AGENT_DIR", ""),
		DebugBar:                  getEnv("KISSOPS_DEBUG_BAR", "") == "1",
		ArchiveEnv:                archiveEnv(),
		ArchiveSecretKey:          os.Getenv("ARCHIVE_SECRET_KEY"),
		ArchiveSealLag:            parseDurationOr(os.Getenv("KISSOPS_ARCHIVE_SEAL_LAG"), time.Hour),
		ArchiveGraceDays:          atoiOr(os.Getenv("KISSOPS_ARCHIVE_GRACE_DAYS"), 7),
		ArchiveScanMaxObjects:     atoiOr(os.Getenv("KISSOPS_ARCHIVE_SCAN_MAX_OBJECTS"), 200),
		ArchiveScanMaxBytes:       int64(atoiOr(os.Getenv("KISSOPS_ARCHIVE_SCAN_MAX_BYTES"), 1<<30)),
		ArchiveScanTimeout:        parseDurationOr(os.Getenv("KISSOPS_ARCHIVE_SCAN_TIMEOUT"), 30*time.Second),
		SupportURL:                getEnv("KISSOPS_SUPPORT_URL", ""),
		SupportToken:              getEnv("KISSOPS_SUPPORT_TOKEN", ""),
		InstanceAdmins:            parseEmailList(os.Getenv("KISSOPS_INSTANCE_ADMINS")),
		SelfDSN:                   os.Getenv("KISSOPS_SELF_DSN"),
		BackupDir:                 os.Getenv("KISSOPS_BACKUP_DIR"),
		BackupKeep:                atoiOr(os.Getenv("KISSOPS_BACKUP_KEEP"), 7),
		IngestRatePerMinute:       atoiOr(os.Getenv("KISSOPS_INGEST_RATE_PER_MINUTE"), ingest.DefaultServerEventsPerMinute),
	}
	// SESSION_DAYS=0 (or a negative/unparsable value falling back to 0) would,
	// now that session expiry is enforced, make every session expired on its
	// very next request — locking everyone out including whoever would fix
	// it. Clamp to a 1-day floor rather than let that footgun through.
	if cfg.SessionDays < 1 {
		cfg.SessionDays = 1
	}
	if cfg.DeployMode != "self_hosted" && cfg.DeployMode != "saas" {
		return cfg, errors.New("DEPLOY_MODE must be self_hosted or saas")
	}
	cfg.OutboundAllowPrivate = cfg.DeployMode == "self_hosted"
	if v := os.Getenv("KISSOPS_OUTBOUND_ALLOW_PRIVATE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, errors.New("KISSOPS_OUTBOUND_ALLOW_PRIVATE must be true or false")
		}
		cfg.OutboundAllowPrivate = b
	}
	if err := loadOutboundProxy(&cfg); err != nil {
		return cfg, err
	}
	if cfg.Backend != "sqlite" && cfg.Backend != "postgres" {
		return cfg, errors.New("KISSOPS_BACKEND must be sqlite or postgres")
	}
	if cfg.Backend == "postgres" && cfg.PostgresURL == "" {
		return cfg, errors.New("KISSOPS_PG_URL is required when KISSOPS_BACKEND=postgres")
	}
	// A SaaS instance is the only topology where the tenant boundary carries
	// other people's data, and under Postgres that boundary is row-level
	// security. RLS binds to a role that is neither a table owner nor
	// BYPASSRLS, so pointing both pools at one role leaves the policies in
	// place and inert — the install looks configured and is not.
	//
	// Scoped to saas deliberately: a paid on-prem install is single-tenant, and
	// one role there is a legitimate choice.
	if cfg.DeployMode == "saas" {
		if cfg.Backend != "postgres" {
			return cfg, errors.New("DEPLOY_MODE=saas requires KISSOPS_BACKEND=postgres: " +
				"SQLite has no row-level security, so tenant isolation would rest on the " +
				"application's WHERE clauses alone")
		}
		// Compared on the role each URL names rather than on the strings: the
		// same role reached through two spellings is the failure this exists to
		// catch, and two identical strings is only its most obvious form.
		if cfg.PostgresAdminURL == "" || pgRole(cfg.PostgresURL) == pgRole(cfg.PostgresAdminURL) {
			return cfg, errors.New("DEPLOY_MODE=saas requires KISSOPS_PG_ADMIN_URL to name a " +
				"different role than KISSOPS_PG_URL: with one role the application owns its " +
				"tables and every row-level-security policy is decoration")
		}
	}
	if len(cfg.CookieSecret) < 32 {
		return cfg, errors.New("COOKIE_SECRET must be at least 32 bytes (set via env)")
	}
	if cfg.EndpointPerfFlushInterval <= 0 {
		return cfg, errors.New("KISSOPS_ENDPOINT_PERF_FLUSH_INTERVAL must be > 0")
	}
	if _, err := auth.ParseCIDRs(cfg.TrustedProxies); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func parseDurationOr(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}

// pgRole returns the role name a Postgres URL connects as, or "" when the URL
// carries none or cannot be parsed.
//
// Returning "" for unparseable input is deliberate: two empty strings compare
// equal, so a malformed pair fails the SaaS two-role check rather than slipping
// through it.
func pgRole(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.User == nil {
		return ""
	}
	return u.User.Username()
}

// OutboundPolicy is the destination policy every user-controlled outbound
// HTTP client dials through. Fixed-destination clients take its
// FixedTransport().
func (c Config) OutboundPolicy() netguard.Policy {
	return netguard.Policy{AllowPrivate: c.OutboundAllowPrivate, Proxy: c.OutboundProxy, NoProxy: c.OutboundNoProxy}
}

// errOutboundProxy is the one message for every malformed proxy URL (spec
// D2). It never repeats the value, which may carry a password.
var errOutboundProxy = errors.New("KISSOPS_OUTBOUND_PROXY must be http(s)://host:port")

// loadOutboundProxy reads KISSOPS_OUTBOUND_PROXY and KISSOPS_OUTBOUND_NO_PROXY.
// A bad value stops the boot: a mistyped proxy would silently send every
// probe direct, and every external monitor would read as down.
func loadOutboundProxy(cfg *Config) error {
	raw := strings.TrimSpace(os.Getenv("KISSOPS_OUTBOUND_PROXY"))
	if raw == "" {
		return nil
	}
	if cfg.DeployMode == "saas" {
		return errors.New("KISSOPS_OUTBOUND_PROXY is refused with DEPLOY_MODE=saas: the destination check protects tenants from each other there, and a proxy would take it over")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errOutboundProxy
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return errOutboundProxy
	}
	u.Path = ""
	np, err := netguard.ParseNoProxy(os.Getenv("KISSOPS_OUTBOUND_NO_PROXY"))
	if err != nil {
		return errors.New("KISSOPS_OUTBOUND_NO_PROXY: " + err.Error())
	}
	if u.User != nil && u.Scheme == "http" {
		slog.Warn("KISSOPS_OUTBOUND_PROXY carries credentials over plain http: they cross the network in clear")
	}
	cfg.OutboundProxy, cfg.OutboundNoProxy = u, np
	return nil
}

// parseEmailList splits a comma-separated email list, trimming and
// lower-casing each entry and dropping empties, so the comparison in
// handlers.IsInstanceOperator is exact. Nil for an empty input.
func parseEmailList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if e := strings.ToLower(strings.TrimSpace(part)); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// LogFormatFromEnv reads KISSOPS_LOG_FORMAT for cmd/kissops, which needs it
// before LoadConfig runs (a config error must already go through the right
// logger). "json" (any case) selects one JSON object per line for a SIEM;
// empty or "text" is the default; anything else falls back to text and
// returns a warning for the caller to log once the logger exists.
func LogFormatFromEnv() (json bool, warning string) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("KISSOPS_LOG_FORMAT"))); v {
	case "", "text":
		return false, ""
	case "json":
		return true, ""
	default:
		return false, "KISSOPS_LOG_FORMAT=" + v + " is not text or json; using text"
	}
}

// archiveEnv collects the KISSOPS_ARCHIVE_* variables into a map so the
// archive package can be tested without touching the real environment.
func archiveEnv() map[string]string {
	keys := []string{"KISSOPS_ARCHIVE_ENABLED", "KISSOPS_ARCHIVE_PROVIDER", "KISSOPS_ARCHIVE_ENDPOINT",
		"KISSOPS_ARCHIVE_REGION", "KISSOPS_ARCHIVE_BUCKET", "KISSOPS_ARCHIVE_PREFIX", "KISSOPS_ARCHIVE_CATEGORIES",
		"KISSOPS_ARCHIVE_ACCESS_KEY", "KISSOPS_ARCHIVE_SECRET_KEY", "KISSOPS_ARCHIVE_PATH_STYLE", "KISSOPS_ARCHIVE_SSE"}
	out := map[string]string{}
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			out[k] = v
		}
	}
	return out
}
