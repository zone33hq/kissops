// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/apply"
	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/debugbar"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/ingest"
	"github.com/zone33hq/kissops/internal/installer"
	"github.com/zone33hq/kissops/internal/selflog"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/collect"
	"github.com/zone33hq/kissops/internal/support/selfstat"
	"github.com/zone33hq/kissops/internal/web"
	"github.com/zone33hq/kissops/internal/web/handlers"
	"github.com/zone33hq/kissops/internal/web/middleware"
)

// NewHTTPServer wires routes onto a stdlib ServeMux.
func NewHTTPServer(ctx context.Context, c *Container) (*http.Server, error) {
	tmpl, err := web.Templates()
	if err != nil {
		return nil, err
	}
	staticFS, err := web.StaticFS()
	if err != nil {
		return nil, err
	}

	authDeps := &handlers.AuthDeps{
		Meta:       c.Meta,
		Signer:     c.Signer,
		Templates:  tmpl,
		SessionTTL: time.Duration(c.Cfg.SessionDays) * 24 * time.Hour,
		Throttle:   c.Throttle,
	}
	errorsHandler := handlers.NewErrorsHandler(c.Meta, c.Events, tmpl)
	projectsHandler := handlers.NewProjectsHandler(c.Meta, c.Events, tmpl, c.Bus, c.Hash)
	warroomHandler := handlers.NewWarroomHandler(c.Meta, c.Events, tmpl).WithBackups(c.Backups).WithStatusPages(c.Status)
	digestHandler := handlers.NewDigestHandler(c.Meta, c.Events, c.Events, c.Events, tmpl)
	homeHandler := handlers.NewHomeHandler(c.Meta, c.Events, warroomHandler, tmpl)
	logsHTML := handlers.NewLogsHandler(c.Meta, c.Events, c.Firehose, c.Metrics, tmpl)
	if c.Archive != nil {
		logsHTML.WithArchive(logsArchiveDeps(c))
	}
	monsHTML := handlers.NewMonitorsHandler(c.Meta, c.Events, c.Status, tmpl)
	endpointsHTML := handlers.NewEndpointsHandler(c.Meta, c.Events, tmpl).WithReleases(c.Events)
	alertsHTML := handlers.NewAlertsHandler(c.Meta, tmpl)
	rotationsHTML := handlers.NewRotationsHandler(c.Meta, tmpl)
	channelsHTML := handlers.NewChannelsHandler(c.Meta, tmpl).
		WithNotifier(c.Notifiers, c.Cfg.BaseURL)
	voiceCallback := handlers.NewVoiceCallbackHandler(c.Meta, c.Cfg.ElksCallbackSecret)
	policiesHTML := handlers.NewPoliciesHandler(c.Meta, tmpl)
	membersHTML := handlers.NewMembersHandler(c.Meta, c.SMTP, tmpl, c.Cfg.BaseURL)
	scopeHTML := handlers.NewScopeHandler(c.Meta)
	retentionHTML := handlers.NewRetentionHandler(c.Meta, tmpl)
	apiKeysHTML := handlers.NewAPIKeysHandler(c.Meta, tmpl)
	agentsHTML := handlers.NewAgentsHandler(c.Meta, c.Events, tmpl, c.Cfg.BaseURL)
	orgsHTML := handlers.NewOrgsHandler(c.Meta, c.Signer, tmpl)
	archiveHTML := handlers.NewArchiveSettingsHandler(archiveSettingsDeps(c), tmpl)
	instanceHTML := handlers.NewInstanceHandler(handlers.BuildInfo{
		Version:   Version,
		Commit:    Commit,
		BuildTime: BuildTime,
	}, tmpl).WithSupportSend(c.Cfg.SupportURL != "").
		WithHealth(instanceHealth(supportBundleBuilder(c, true), instanceHealthTimeout)).
		WithEvents(func(ctx context.Context, level string) ([]domain.InstanceEvent, error) {
			return c.Meta.ListInstanceEvents(ctx, time.Now(), level)
		}, selflog.Dropped)
	if c.SelfReport != nil {
		instanceHTML = instanceHTML.WithSelfReport(c.SelfReport.Stats)
	}
	if len(c.Profilers) > 0 {
		instanceHTML = instanceHTML.WithDatabase(c.Meta.LatestStorageProfile, selfstat.Beats)
	}
	supportBundleHTML := handlers.NewSupportBundleHandler(supportBundleBuilder(c, false), time.Now,
		c.Cfg.SupportURL, c.Cfg.SupportToken, &http.Client{Timeout: 20 * time.Second, Transport: c.Cfg.OutboundPolicy().FixedTransport()})
	monsAPI := handlers.NewMonitorsAPI(c.Meta).WithPings(c.Events)
	statusPub := handlers.NewStatusPublicHandler(c.Meta, c.Status, tmpl)
	statusAdmin := handlers.NewStatusAdminHandler(c.Meta, c.Status, tmpl)
	hostsHTML := handlers.NewHostsHandler(c.Meta, c.Events, tmpl)
	backupsHTML := handlers.NewBackupsHandler(c.Meta, c.Backups, tmpl)
	backupReportHTML := handlers.NewBackupReportHandler(c.Meta, c.Backups, c.Meta, tmpl)
	usageHTML := handlers.NewUsageHandler(c.Meta, tmpl, scopeForDeployMode(c.Cfg.DeployMode)).
		WithScanner(c.Scanner).
		WithDropCounter(c.RouteTimer).
		WithOperators(c.Cfg.InstanceAdmins)
	sentryHandler := ingest.NewSentryHandler(c.Meta, c.Bus, c.Hash).WithMisuseRecorder(c.Meta).WithServerRate(c.Cfg.IngestRatePerMinute)
	logsIngest := ingest.NewLogsHandler(c.Meta, c.Meta, c.Bus, c.Firehose, c.Metrics)
	alertsIngest := ingest.NewAlertsHandler(c.Meta)
	pingHandler := ingest.NewPingHandler(c.Meta, c.Bus)
	pingByNameHandler := ingest.NewPingByNameHandler(c.Meta, c.Meta, c.Bus)
	deployHandler := ingest.NewDeployHandler(c.Meta, c.Meta)
	agentMetrics := ingest.NewAgentMetricsHandler(c.Meta, c.Meta, c.Bus)
	agentHardware := ingest.NewAgentHardwareHandler(c.Meta, c.Meta, c.Bus)
	agentInventory := ingest.NewAgentInventoryHandler(c.Meta, c.Bus)
	backupReport := ingest.NewBackupReportHandler(c.Meta, c.Backups)
	backupInventory := ingest.NewBackupInventoryHandler(c.Meta, c.Backups)
	backupSchedule := ingest.NewBackupScheduleHandler(c.Meta, c.Backups)

	sessionTTL := time.Duration(c.Cfg.SessionDays) * 24 * time.Hour
	authAPI := &handlers.AuthAPIDeps{Meta: c.Meta, Signer: c.Signer, SessionTTL: sessionTTL, Throttle: c.Throttle}
	projectsAPI := handlers.NewProjectsAPI(c.Meta)
	backupSchedulesAPI := handlers.NewBackupSchedulesAPI(c.Meta, c.Backups)
	groupsAPI := handlers.NewGroupsAPI(c.Events)
	logsAPI := handlers.NewLogsAPI(c.Events)
	if c.Archive != nil {
		logsAPI.WithArchive(logsArchiveDeps(c))
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	// Browsers request /favicon.ico unprompted on every page view. Without a
	// route it falls through to the "/" subtree below and runs the full home
	// handler — a complete authenticated page render (27 queries, including an
	// N+1) returned as the body of a favicon request, on every navigation.
	// middleware.Timing already discards that traffic (timing.go: pattern
	// "GET /" with a non-root path), which is exactly why the cost stayed
	// invisible in the latency figures. 204 is correct here: we ship no icon,
	// and an empty body stops the browser re-asking on every page.
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// An instance is a private tool on a public address: nothing on it belongs
	// in a search index. Without this, crawlers were redirected to /login and
	// kept probing ingest, installer and capability URLs; status pages are
	// capability URLs, so indexing one would publish its token.
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
	})

	// Public Sentry-compatible ingest (auth via X-Sentry-Auth, not session).
	mux.Handle("POST /api/{project_id}/store/", sentryHandler)
	mux.HandleFunc("POST /api/{project_id}/envelope/", sentryHandler.ServeEnvelope)

	// Browser SDKs preflight only when a tunnel or custom header is in play;
	// answering OPTIONS is what keeps those setups from a silent 405.
	mux.HandleFunc("OPTIONS /api/{project_id}/store/", sentryHandler.ServePreflight)
	mux.HandleFunc("OPTIONS /api/{project_id}/envelope/", sentryHandler.ServePreflight)

	// Public logs ingest (auth via Bearer token).
	mux.Handle("POST /v1/logs/{category}", logsIngest)

	// Public alerts ingest (auth via Bearer routing-key token).
	mux.Handle("POST /v1/alerts", alertsIngest)

	// Public vitals-agent ingest (auth via Bearer ingest token). Three endpoints,
	// one per agent loop: 60s metrics, 5m hardware, 12h inventory.
	mux.Handle("POST /v1/agent/metrics", agentMetrics)
	mux.Handle("POST /v1/agent/hardware", agentHardware)
	mux.Handle("POST /v1/agent/inventory", agentInventory)

	// Public backup ingest (auth via Bearer ingest token).
	mux.Handle("POST /v1/backup/report", backupReport)
	mux.Handle("POST /v1/backup/inventory", backupInventory)
	mux.Handle("POST /v1/backup/schedule", backupSchedule)

	// Public agent + CLI installers and binaries. Unauthenticated by design:
	// the agent install command carries its own ingest token and the CLI has
	// its own login flow, so neither needs a session, and the machine running
	// either may have none. Serving these from the instance is what lets them
	// be installed on a private network with no route to the internet, and
	// what guarantees the CLI downloaded always matches this server's version.
	binInstaller := installer.New(c.Cfg.AgentDir, c.Cfg.BaseURL)
	mux.HandleFunc("GET /dl/install-agent.sh", binInstaller.ServeScript)
	mux.HandleFunc("GET /dl/install-agent.sh.sha256", binInstaller.ServeScript)
	mux.HandleFunc("GET /dl/install-cli.sh", binInstaller.ServeCLIInstallScript)
	mux.HandleFunc("GET /dl/install-cli.sh.sha256", binInstaller.ServeCLIInstallScript)
	mux.HandleFunc("GET /dl/{name}", binInstaller.ServeBinary)

	// Public JSON Schema of kissops.yaml, named in the yaml-language-server
	// header `kissops-cli init` writes: editors fetch it without a session, and
	// it is embedded, identical for every org.
	mux.HandleFunc("GET /schema/kissops.json", apply.ServeSchema)

	// Public ping ingest (no auth — token is in the URL path).
	mux.Handle("GET /ping/{token}", pingHandler)
	mux.Handle("HEAD /ping/{token}", pingHandler)
	mux.Handle("POST /ping/{token}", pingHandler)

	// Public cron ping by monitor name, authenticated with the project's
	// ingest token (Bearer or, for a bare
	// `curl "${KISSOPS_DSN%/*}/v1/ping/<name>"`, HTTP Basic auth) instead of a
	// per-monitor URL token — the "one secret" path.
	mux.Handle("GET /v1/ping/{name}", pingByNameHandler)
	mux.Handle("HEAD /v1/ping/{name}", pingByNameHandler)
	mux.Handle("POST /v1/ping/{name}", pingByNameHandler)
	mux.Handle("POST /v1/deploys", deployHandler)

	// Public 46elks voice callback. Unauthenticated by design — the URL is
	// HMAC-signed per (org_id, alert_id) by the voice notifier; a mismatched
	// or missing signature returns 403.
	mux.Handle("GET /voice/calls/{org_id}/{alert_id}", voiceCallback)

	// Cross-origin browser writes are refused on every cookie-authenticated
	// route (hardening D6). Sec-Fetch-Site decides when present; otherwise
	// Origin must match Host or BASE_URL. Requests with neither header, such
	// as the CLI, pass. Ingest routes are not wrapped: browser SDKs post
	// there cross-origin by design and they carry no cookie auth.
	csrf := http.NewCrossOriginProtection()
	if c.Cfg.BaseURL != "" {
		if err := csrf.AddTrustedOrigin(strings.TrimRight(c.Cfg.BaseURL, "/")); err != nil {
			return nil, fmt.Errorf("BASE_URL must be a bare origin (https://ops.example.com, no path); the server refuses to start otherwise: got %q: %w", c.Cfg.BaseURL, err)
		}
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
	}))
	// browser wraps every route a browser or the CLI posts a form or JSON
	// document to (everything but ingest): cross-origin protection, then a
	// 1 MiB body cap. Ingest routes are mounted without it and keep their own
	// limits.
	limitBody := middleware.LimitBody(middleware.MaxBody)
	browser := func(h http.Handler) http.Handler { return csrf.Handler(limitBody(h)) }

	// Public JSON auth login.
	mux.Handle("POST /api/v1/auth/login", browser(http.HandlerFunc(authAPI.Login)))

	// Public HTML auth pages.
	mux.HandleFunc("GET /login", authDeps.ShowLogin)
	mux.Handle("POST /login", browser(http.HandlerFunc(authDeps.HandleLogin)))
	mux.Handle("POST /logout", browser(http.HandlerFunc(authDeps.HandleLogout)))

	// Magic-link auth (public — the consumption IS the auth step).
	magicH := auth.NewMagicHandler(c.Meta, c.SMTP, c.Signer, c.Cfg.BaseURL, sessionTTL).WithThrottle(c.Throttle)
	mux.Handle("POST /login/magic", browser(http.HandlerFunc(magicH.Request)))
	mux.HandleFunc("GET /login/magic/{token}", magicH.Consume)

	// Invitation acceptance (public — invitee starts without an account).
	inviteH := handlers.NewInviteHandler(c.Meta, c.Signer, tmpl, sessionTTL)
	mux.HandleFunc("GET /invite/accept", inviteH.Show)
	mux.Handle("POST /invite/accept", browser(http.HandlerFunc(inviteH.Accept)))

	// Public status pages — capability URLs, no auth. The path segment is
	// {slug}-{token}: the token is the authorisation and the slug is the
	// readable half, split on the last hyphen by the handler. The slug alone no
	// longer resolves, which is the point — it used to default to the project's
	// own name, so every status page on an install was guessable.
	//
	// ServeMux requires each wildcard to occupy a full path segment, so the
	// JSON+Atom variants are nested rather than using a `.json` suffix.
	mux.HandleFunc("GET /status/{key}", statusPub.Page)
	mux.HandleFunc("GET /status/{key}/index.json", statusPub.JSON)
	mux.HandleFunc("GET /status/{key}/feed.atom", statusPub.Atom)

	mux.HandleFunc("GET /healthz", healthz)

	sessMW := auth.SessionMiddleware(c.Meta, c.Signer)
	apiKeyMW := auth.APIKeyMiddleware(c.Meta)

	// Authenticated JSON API. Each route is registered specifically (no /api/v1/
	// prefix handler) to avoid ServeMux conflict with POST /api/{project_id}/store/.
	// requireUserJSON returns a 401 JSON body instead of an HTML redirect.
	// Auth precedence: session cookie (sessMW) wins; a `kops_` bearer token
	// (apiKeyMW) authenticates machine clients when no cookie is present.
	chromeMW := handlers.ChromeMiddleware(c.Meta, c.DebugRing != nil, c.Cfg.DeployMode == "saas", c.Cfg.InstanceAdmins)
	//
	// chromeMW is in the chain for its per-project scope enforcement, not for
	// the nav: these routes are mounted on the root mux, so without it a
	// scoped member could list every project in the org through the JSON API
	// while the HTML surface correctly refused them. It no-ops for API-key
	// principals, which carry no membership row and are unscoped by design.
	// api registers a JSON route on the root mux behind the role table, and
	// behind humanOnly for the handful of routes an API-key principal must
	// never reach regardless of rank.
	api := func(pattern string, h http.HandlerFunc) {
		var inner http.Handler = requireRole(minRoleFor(pattern), true, h)
		if isHumanOnly(pattern) {
			inner = denyAPIKeyPrincipal(inner)
		}
		mux.Handle(pattern, browser(sessMW(apiKeyMW(requireUserJSON(chromeMW(inner))))))
	}
	api("POST /api/v1/auth/logout", authAPI.Logout)
	api("GET /api/v1/auth/me", authAPI.Me)
	api("GET /api/v1/projects", projectsAPI.ListProjects)
	api("POST /api/v1/projects", projectsAPI.CreateProject)
	api("GET /api/v1/projects/{id}", projectsAPI.GetProject)
	api("POST /api/v1/projects/{id}/tokens/rotate", projectsAPI.RotateToken)
	api("GET /api/v1/projects/{id}/routing-keys", projectsAPI.ListRoutingKeys)
	api("POST /api/v1/projects/{id}/routing-keys", projectsAPI.CreateRoutingKey)
	api("DELETE /api/v1/projects/{id}/routing-keys/{rkid}", projectsAPI.RevokeRoutingKey)
	api("GET /api/v1/projects/{id}/public-keys", projectsAPI.ListPublicKeys)
	api("POST /api/v1/projects/{id}/public-keys", projectsAPI.CreatePublicKey)
	api("PUT /api/v1/projects/{id}/public-keys/{tid}", projectsAPI.UpdatePublicKey)
	api("DELETE /api/v1/projects/{id}/public-keys/{tid}", projectsAPI.RevokePublicKey)
	api("PUT /api/v1/projects/{id}/policy", projectsAPI.SetPolicy)
	api("GET /api/v1/projects/{id}/backup-schedules", backupSchedulesAPI.List)
	api("PUT /api/v1/projects/{id}/backup-schedules/{source}", backupSchedulesAPI.Put)
	api("DELETE /api/v1/projects/{id}/backup-schedules/{source}", backupSchedulesAPI.Delete)
	api("GET /api/v1/groups", groupsAPI.ListGroups)
	api("GET /api/v1/groups/{group_key}/events", groupsAPI.GetGroupEvents)
	api("POST /api/v1/groups/{group_key}/status", groupsAPI.SetGroupStatus)
	api("GET /api/v1/logs", logsAPI.ListLogs)
	api("GET /api/v1/logs/context", logsAPI.ContextLogs)
	api("GET /api/v1/logs/archive", logsAPI.ArchiveLogs)
	api("GET /api/v1/monitors", monsAPI.List)
	api("POST /api/v1/monitors", monsAPI.Create)
	api("PUT /api/v1/monitors/{id}", monsAPI.Update)
	api("DELETE /api/v1/monitors/{id}", monsAPI.Delete)
	api("GET /api/v1/monitors/{id}/sla", monsAPI.SLA)
	alertsAPI := handlers.NewAlertsAPI(c.Meta)
	api("GET /api/v1/alerts", alertsAPI.List)
	api("POST /api/v1/alerts/{id}/ack", alertsAPI.Ack)
	api("POST /api/v1/alerts/{id}/resolve", alertsAPI.Resolve)
	channelsAPI := handlers.NewChannelsAPI(c.Meta)
	api("GET /api/v1/channels", channelsAPI.List)
	api("POST /api/v1/channels", channelsAPI.Create)
	api("DELETE /api/v1/channels/{id}", channelsAPI.Delete)
	membersAPI := handlers.NewMembersAPI(c.Meta, c.SMTP, c.Cfg.BaseURL)
	api("GET /api/v1/members", membersAPI.List)
	api("POST /api/v1/members/invite", membersAPI.Invite)
	api("DELETE /api/v1/invitations/{id}", membersAPI.RevokeInvitation)
	policiesAPI := handlers.NewPoliciesAPI(c.Meta)
	api("GET /api/v1/policies", policiesAPI.List)
	api("GET /api/v1/policies/{id}", policiesAPI.Get)
	api("POST /api/v1/policies", policiesAPI.Create)
	api("PUT /api/v1/policies/{id}", policiesAPI.Update)
	rotationsAPI := handlers.NewRotationsAPI(c.Meta)
	api("GET /api/v1/rotations", rotationsAPI.List)
	apiKeysAPI := handlers.NewAPIKeysAPI(c.Meta)
	api("GET /api/v1/apikeys", apiKeysAPI.List)
	api("POST /api/v1/apikeys", apiKeysAPI.Create)
	api("DELETE /api/v1/apikeys/{id}", apiKeysAPI.Delete)
	agentKeysAPI := handlers.NewAgentKeysAPI(c.Meta)
	api("GET /api/v1/agent-keys", agentKeysAPI.List)
	api("POST /api/v1/agent-keys", agentKeysAPI.Create)
	api("DELETE /api/v1/agent-keys/{id}", agentKeysAPI.Revoke)

	// Agent API. A separate chain,
	// not api(): no session middleware and no kops_ middleware run here, so a
	// cookie or an admin key is a 401 by construction, and a kagt_ key is a
	// 401 everywhere else because no other chain reads it. Audit sits outside
	// auth so it records denials and 429s too.
	agentAudit := auth.NewAgentAudit(auth.StoreAuditWriter{Store: c.Meta}, time.Now)
	agentKeyMW := auth.AgentKeyMiddleware(c.Meta, auth.NewAgentLimiter(auth.AgentRatePerMinute, auth.AgentRateBurst), time.Now)
	agentAPI := handlers.NewAgentAPI(c.Meta, c.Events)
	agent := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, agentAudit.Middleware(agentKeyMW(requireAgentRoute(agentRouteFor(pattern), h))))
	}
	agent("GET /api/v1/agent/whoami", agentAPI.Whoami)
	agent("GET /api/v1/agent/status", agentAPI.Status)
	agent("GET /api/v1/agent/alerts", agentAPI.Alerts)
	agent("GET /api/v1/agent/alerts/{id}", agentAPI.Alert)
	agent("GET /api/v1/agent/groups", agentAPI.Groups)
	agent("GET /api/v1/agent/groups/{group_key}", agentAPI.Group)
	agent("GET /api/v1/agent/logs", agentAPI.Logs)
	agent("GET /api/v1/agent/logs/context", agentAPI.LogContext)
	agent("GET /api/v1/agent/monitors", agentAPI.Monitors)
	agent("GET /api/v1/agent/hosts", agentAPI.Hosts)
	// Everything else under /api/v1/agent/ that no agent() registration above
	// claims — an unknown path, or a known one called with the wrong method
	// (M1). Deliberately outside agent()/agentRoutes (a bare prefix has no
	// single signal to declare) but on the exact same auth chain: audit, then
	// the agent key. Without this, an unmatched agent path falls through to
	// the "/" catch-all below and a valid kagt_ bearer reads there as "no
	// session", so the request gets a 303 to the HTML /login page instead of
	// JSON — a trap for an MCP client, which follows the redirect into a 200
	// HTML body. TestOnlyAgentRegistersTheAgentPrefix (authz_agent_test.go)
	// is the guard: this is the one pattern under /api/v1/agent/ any
	// registrar other than agent() may claim.
	mux.Handle("/api/v1/agent/", agentAudit.Middleware(agentKeyMW(http.HandlerFunc(agentUnrouted))))

	// Authenticated HTML UI.
	protected := http.NewServeMux()
	// reg registers an HTML route on the protected mux behind the role table.
	// GET defaults to viewer; a mutating pattern missing from routeRoles
	// panics here, at boot.
	reg := func(pattern string, h http.HandlerFunc) {
		protected.Handle(pattern, requireRole(minRoleFor(pattern), false, h))
	}
	// saasOnly wraps an HTML handler with requireSaaS, bound to this
	// instance's own topology.
	saasOnly := func(h http.HandlerFunc) http.HandlerFunc { return requireSaaS(c.Cfg.DeployMode, h) }
	reg("GET /", homeHandler.Index)
	reg("GET /errors", errorsHandler.ListGroups)
	reg("GET /groups/{group_key}", errorsHandler.GroupDetail)
	reg("POST /groups/{group_key}/status", errorsHandler.SetGroupStatus)
	reg("POST /groups/{group_key}/assign", errorsHandler.Assign)
	reg("POST /groups/{group_key}/unassign", errorsHandler.Unassign)
	reg("POST /groups/{group_key}/snooze", errorsHandler.Snooze)
	reg("POST /groups/{group_key}/unsnooze", errorsHandler.Unsnooze)
	reg("POST /groups/{group_key}/link", errorsHandler.Link)
	reg("POST /groups/{group_key}/alert-rule", errorsHandler.AlertRule)
	reg("POST /groups/{group_key}/clear-alert-rule", errorsHandler.ClearAlertRule)
	reg("GET /projects", projectsHandler.List)
	reg("GET /projects/new", projectsHandler.ShowNew)
	reg("POST /projects", projectsHandler.Create)
	reg("POST /orgs/switch", saasOnly(orgsHTML.Switch))
	reg("GET /orgs/new", saasOnly(orgsHTML.New))
	reg("POST /orgs", saasOnly(orgsHTML.Create))
	reg("GET /projects/{id}", projectsHandler.Detail)
	reg("GET /projects/{id}/warroom", warroomHandler.Show)
	reg("GET /projects/{id}/digest", digestHandler.Show)
	reg("POST /projects/{id}/snooze", warroomHandler.Snooze)
	reg("POST /projects/{id}/snooze/cancel", warroomHandler.SnoozeCancel)
	reg("POST /projects/{id}/tokens/rotate", projectsHandler.RotateToken)
	reg("POST /projects/{id}/test-event", projectsHandler.SendTestEvent)
	reg("GET /projects/{id}/first-event", projectsHandler.FirstEventStatus)
	reg("POST /projects/{id}/routing-keys", projectsHandler.CreateRoutingKey)
	reg("POST /projects/{id}/routing-keys/{rkid}/revoke", projectsHandler.RevokeRoutingKey)
	reg("POST /projects/{id}/policy", projectsHandler.SetPolicy)
	reg("POST /projects/{id}/routing-keys/{rkid}/policy", projectsHandler.SetRoutingKeyPolicy)
	reg("POST /projects/{id}/public-keys", projectsHandler.CreatePublicKey)
	reg("POST /projects/{id}/public-keys/{tid}/revoke", projectsHandler.RevokePublicKey)
	reg("POST /projects/{id}/public-keys/{tid}/origins", projectsHandler.SetPublicKeyOrigins)
	reg("GET /logs", logsHTML.Page)
	reg("GET /logs/tail", logsHTML.Tail)
	reg("GET /logs/sparks", logsHTML.Sparks)
	reg("GET /logs/history", logsHTML.History)
	reg("GET /logs/context", logsHTML.Context)
	reg("GET /logs/archive", logsHTML.Archive)
	reg("GET /logs/archive/object", logsHTML.ArchiveObject)
	reg("POST /logs/archive/verify", logsHTML.ArchiveVerify)
	reg("GET /logs/archive/context", logsHTML.ArchiveContext)
	reg("GET /monitors", monsHTML.List)
	reg("POST /monitors", monsHTML.Create)
	reg("POST /monitors/{id}/delete", monsHTML.Delete)
	reg("GET /endpoints", endpointsHTML.List)
	reg("GET /hosts", hostsHTML.List)
	reg("GET /hosts/{agent_id}/details", hostsHTML.Details)
	reg("GET /backups", backupsHTML.List)
	reg("POST /backups/schedules", backupsHTML.SaveSchedule)
	reg("POST /backups/schedules/{source}/delete", backupsHTML.DeleteSchedule)
	reg("GET /backups/report", backupReportHTML.Show)
	reg("POST /hosts/{agent_id}/links", hostsHTML.LinkProject)
	reg("POST /hosts/{agent_id}/links/{project_id}/delete", hostsHTML.UnlinkProject)
	reg("POST /hosts/{agent_id}/forget", hostsHTML.Forget)
	reg("GET /projects/{id}/status", statusAdmin.Show)
	reg("POST /projects/{id}/status", statusAdmin.SaveSettings)
	reg("POST /projects/{id}/status/regenerate-link", statusAdmin.RegenerateLink)
	reg("POST /projects/{id}/status/components", statusAdmin.CreateComponent)
	reg("POST /projects/{id}/status/components/{component_id}/status", statusAdmin.SetComponentStatus)
	reg("POST /projects/{id}/status/components/{component_id}/delete", statusAdmin.DeleteComponent)
	reg("GET /alerts", alertsHTML.List)
	reg("GET /alerts/feed", alertsHTML.Feed)
	reg("GET /alerts/{id}", alertsHTML.Detail)
	reg("POST /alerts/{id}/ack", alertsHTML.Ack)
	reg("POST /alerts/{id}/resolve", alertsHTML.Resolve)
	reg("POST /alerts/{id}/assign", alertsHTML.Assign)
	reg("POST /alerts/{id}/unassign", alertsHTML.Unassign)
	reg("POST /alerts/{id}/link", alertsHTML.Link)
	reg("POST /alerts/{id}/comments", alertsHTML.Comment)
	reg("POST /alerts/bulk/ack", alertsHTML.BulkAck)
	reg("POST /alerts/bulk/resolve", alertsHTML.BulkResolve)
	reg("POST /alerts/bulk/assign", alertsHTML.BulkAssign)
	reg("GET /channels", channelsHTML.List)
	reg("GET /channels/new", channelsHTML.NewForm)
	reg("POST /channels", channelsHTML.Create)
	reg("POST /channels/{id}/delete", channelsHTML.Delete)
	reg("POST /channels/{id}/test", channelsHTML.Test)
	reg("GET /rotations", rotationsHTML.List)
	reg("POST /rotations", rotationsHTML.Create)
	reg("GET /rotations/{id}", rotationsHTML.Detail)
	reg("POST /rotations/{id}", rotationsHTML.Update)
	reg("POST /rotations/{id}/delete", rotationsHTML.Delete)
	reg("POST /rotations/{id}/take-pager", rotationsHTML.TakePager)
	reg("POST /rotations/{id}/overrides/{ovid}/cancel", rotationsHTML.CancelOverride)
	reg("GET /policies", policiesHTML.List)
	reg("GET /policies/new", policiesHTML.New)
	reg("GET /policies/{id}/edit", policiesHTML.Edit)
	reg("POST /policies/{id}", policiesHTML.Save)
	reg("POST /policies/{id}/delete", policiesHTML.Delete)
	reg("GET /members", membersHTML.List)
	reg("POST /members/invite", membersHTML.Invite)
	reg("POST /members/{user_id}/remove", membersHTML.Remove)
	reg("POST /members/{user_id}/scope", scopeHTML.Set)
	reg("GET /settings/retention", retentionHTML.Show)
	reg("POST /settings/retention", retentionHTML.Save)
	reg("GET /settings/instance", instanceOnly(c, instanceHTML.Show))
	reg("GET /settings/about", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/settings/instance", http.StatusMovedPermanently)
	})
	reg("GET /settings/support-bundle", instanceOnly(c, supportBundleHTML.Download))
	reg("POST /settings/support-bundle/send", instanceOnly(c, supportBundleHTML.Send))
	reg("GET /settings/apikeys", apiKeysHTML.Show)
	reg("POST /settings/apikeys", apiKeysHTML.Create)
	reg("POST /settings/apikeys/{id}/revoke", apiKeysHTML.Revoke)
	reg("GET /settings/agents", agentsHTML.List)
	reg("GET /settings/agents/new", agentsHTML.New)
	reg("POST /settings/agents", agentsHTML.Create)
	reg("POST /settings/agents/preview", agentsHTML.Preview)
	reg("POST /settings/agents/{id}/revoke", agentsHTML.Revoke)
	reg("GET /settings/agents/activity", agentsHTML.Activity)
	reg("GET /settings/agents/{id}/activity", agentsHTML.KeyActivity)
	// Not the spec's /settings/agents/activity/{call_id}: that pattern and
	// /settings/agents/{id}/activity both match /settings/agents/activity/activity
	// and neither is more specific, so ServeMux would panic at registration.
	reg("GET /settings/agents/{id}/activity/{call_id}", agentsHTML.Call)
	reg("GET /settings/archive", archiveHTML.Show)
	reg("POST /settings/archive", archiveHTML.Save)
	reg("GET /settings/archive/preset", archiveHTML.Preset)
	reg("POST /settings/archive/test", archiveHTML.TestConnection)
	reg("POST /settings/archive/verify", archiveHTML.VerifyProtections)
	reg("POST /settings/archive/verify-chain", archiveHTML.VerifyChain)
	reg("POST /invitations/{id}/revoke", membersHTML.RevokeInvitation)
	reg("POST /invitations/{id}/resend", membersHTML.ResendInvitation)
	reg("GET /usage", usageHTML.Show)
	reg("POST /usage/refresh", usageHTML.Refresh)
	if c.DebugRing != nil {
		debugHTML := handlers.NewDebugHandler(c.DebugRing, tmpl)
		if c.Explainer != nil {
			debugHTML = debugHTML.WithExplainer(c.Explainer)
		}
		reg("GET /debug/requests", debugHTML.List)
		reg("GET /debug/requests/{id}", debugHTML.Detail)
		reg("GET /debug/last", debugHTML.Last)
		reg("POST /debug/requests/{id}/explain", debugHTML.Explain)
	}
	// chromeMW wraps protected (not the other way around) and is passed as
	// Timing's dispatch target, so its ListProjects query lands inside the
	// timed span alongside the matched handler — see middleware.Timing's doc
	// comment for why that matters (the pool-of-1 incident this feature
	// exists to catch would otherwise render as fast pages).
	// appHandler is Timing's dispatch target. chromeMW must stay inside the
	// timed span (see the comment above); debugTagged's TagRoute goes just
	// outside chromeMW so the precise `protected` pattern overwrites the
	// outer mux's catch-all tag (see debugTagged's doc comment).
	appHandler := debugTagged(protected, chromeMW(protected), c.DebugRing)
	mux.Handle("/", browser(sessMW(auth.RequireUser(middleware.Timing(protected, appHandler, c.RouteTimer)))))

	srv := &http.Server{
		Addr: c.Cfg.HTTPAddr,
		Handler: auth.ClientIPMiddleware(mustCIDRs(c.Cfg.TrustedProxies))(
			middleware.Recover(mux, middleware.SecurityHeaders(strings.HasPrefix(c.Cfg.BaseURL, "https://"))(debugWrap(mux, c.DebugRing)))),
		ReadHeaderTimeout: 5 * time.Second,
		// ReadTimeout bounds the whole request, body included: a client that
		// trickles a payload cannot hold a connection for ever. Five minutes
		// lets a 10 MiB envelope through a ~35 KB/s link (an agent or SDK on
		// a poor uplink); bodies are size-capped anyway.
		ReadTimeout: 5 * time.Minute,
		// No endpoint streams (no SSE, no long polling; MCP runs in
		// kissops-cli over stdio), so a write deadline is safe. It is generous
		// because the largest responses are downloads (agent and CLI binaries
		// under /dl/, hourly log archives, support bundles) that a slow link
		// takes minutes to fetch. A future streaming handler must extend its
		// own deadline with http.ResponseController.SetWriteDeadline.
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}
	return srv, nil
}

// scopeForDeployMode derives the /usage page's topology scope from
// cfg.DeployMode, which config.go has already validated to "self_hosted" or
// "saas". Deriving it here (rather than a hardcoded constant) is what makes
// spec D12 actually hold: an operator running DEPLOY_MODE=saas must get
// ScopeSaaS, or every org member sees instance-wide storage figures that
// belong to other tenants.
func scopeForDeployMode(mode string) handlers.Scope {
	if mode == "saas" {
		return handlers.ScopeSaaS
	}
	return handlers.ScopeSelfHosted
}

// debugWrap adds the outermost capture middleware and top-level route tagging.
// A nil ring means the feature is off, and the mux is returned untouched —
// there is no no-op wrapper left in the request path.
func debugWrap(mux *http.ServeMux, ring *debugbar.Ring) http.Handler {
	if ring == nil {
		return mux
	}
	return debugbar.CaptureMiddleware(debugbar.TagRoute(mux, mux), ring)
}

// debugTagged is the inner half of the two-level route-tagging wiring:
// debugWrap tags the outer mux's catch-all pattern first, then this — applied
// just outside chromeMW at server.go's mux.Handle("/", ...) site — tags the
// precise `protected` pattern over it, so e.g. /logs ends up "GET /logs"
// rather than the outer's generic route (TagRoute's calls are last-write-wins;
// see its doc comment). A nil ring returns next unchanged — same off-by-
// default guarantee as debugWrap.
func debugTagged(protected *http.ServeMux, next http.Handler, ring *debugbar.Ring) http.Handler {
	if ring == nil {
		return next
	}
	return debugbar.TagRoute(protected, next)
}

// logsArchiveDeps bundles what cold search from /logs needs. Callers must
// only invoke this when c.Archive != nil.
func logsArchiveDeps(c *Container) *handlers.LogsArchiveDeps {
	return &handlers.LogsArchiveDeps{
		Manifest: c.Archive.Manifest,
		Resolver: c.Archive.Resolver,
		Policies: c.Meta,
		Orgs:     c.Meta,
		Health:   archiveHealthRef{c: c},
		OpenBucket: func(d domain.ArchiveDest) (domain.ObjectStore, error) {
			return archive.NewBucketWithTransport(d, c.Cfg.OutboundPolicy().Transport())
		},
		Budget: archive.Budget{
			MaxObjects: c.Cfg.ArchiveScanMaxObjects,
			MaxBytes:   c.Cfg.ArchiveScanMaxBytes,
			Timeout:    c.Cfg.ArchiveScanTimeout,
			MaxRows:    200,
		},
	}
}

// archiveHealthRef reads the container's health view at request time rather
// than at wiring time. NewHTTPServer runs before StartWorkers, which is where
// the view is built, so a handler that captured c.ArchiveHealth directly would
// hold the nil it saw during wiring and never show a status strip or a banner.
type archiveHealthRef struct{ c *Container }

func (a archiveHealthRef) ListArchiveHealth(ctx context.Context, orgID domain.OrgID) ([]domain.ArchiveHealth, error) {
	if a.c.ArchiveHealth == nil {
		return nil, nil
	}
	return a.c.ArchiveHealth.ListArchiveHealth(ctx, orgID)
}

// archiveSettingsDeps is nil-safe: a backend without archive support gives
// the page a Resolver of nil and it renders "unavailable".
func archiveSettingsDeps(c *Container) handlers.ArchiveSettingsDeps {
	d := handlers.ArchiveSettingsDeps{
		Meta: c.Meta, Policies: c.Meta, Health: archiveHealthRef{c: c}, SealLag: c.Cfg.ArchiveSealLag,
		OpenBucket: func(d domain.ArchiveDest) (*archive.Bucket, error) {
			return archive.NewBucketWithTransport(d, c.Cfg.OutboundPolicy().Transport())
		},
	}
	if c.Archive != nil {
		d.Dests, d.Manifest, d.Source, d.Resolver = c.Archive.Dests, c.Archive.Manifest, c.Archive.Source, c.Archive.Resolver
		d.Sealer = c.Archive.Sealer
	}
	return d
}

// supportBundleBuilder adapts collect.Build into the closure
// handlers.SupportBundleHandler calls, filling collect.Deps from the live
// container the way runSupportBundle's success path does in
// cmd/kissops/support.go: c.Stores.DB, c.Meta, the real dialect and
// os.Environ().
//
// Source is always "server": a request only reaches this closure once the
// app has already started, so it is the first producer of that value — the
// one that lets the worker-heartbeat rules (prune_stall, db_pool_wait,
// clock_skew, worker_silent) evaluate for real instead of reporting "not
// evaluated" the way every CLI-collected bundle has. Degraded is always
// false for the same reason. NoMigrate is not threaded in here: that flag
// exists so the CLI does not migrate a box it was asked to diagnose, and the
// server already migrated at boot, so it would mean nothing on this path.
//
// live is true only for the Health panel's wiring: it sets
// collect.Deps.SkipIntegrityCheck so the on-page collection does not run
// PRAGMA integrity_check (a full-database scan on the single SQLite
// connection) on every page load. The Download/Send routes pass false and
// keep running it.
func supportBundleBuilder(c *Container, live bool) handlers.BundleBuilder {
	return func(ctx context.Context) (map[string][]byte, support.Manifest, error) {
		d := collect.Deps{
			Build:              support.Generator(BuildInfo()),
			DeployMode:         c.Cfg.DeployMode,
			InstallID:          collect.InstallID(),
			Environ:            os.Environ(),
			DB:                 c.Stores.DB,
			Profiles:           c.Meta,
			SkipIntegrityCheck: live,
		}
		if c.Stores.DB != nil {
			// sqlstore.Dialect is an interface (Name, Rebind, Greatest, ...),
			// not a string-kinded type, so it must go through Name() —
			// string(c.Stores.DB.Dialect()) does not compile.
			d.Dialect = c.Stores.DB.Dialect().Name()
		}
		files, m, failures := collect.Build(ctx, d, "server", false)
		for _, f := range failures {
			// Printed, not returned: a collector error can name a database
			// path, and the handler must not put that in the response body.
			slog.Warn("support-bundle: collector failed", "collector", f.Collector, "err_type", f.ErrType)
		}
		return files, m, nil
	}
}

// requireUserJSON gates protected JSON endpoints. Unauthenticated requests get
// a JSON 401 instead of the HTML redirect that auth.RequireUser emits.
func requireUserJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := auth.UserFromContext(r.Context()); !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"not authenticated"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// healthz is the liveness probe and deliberately not a diagnostics endpoint.
// It says "ok" and stops. The build triple is reachable from the settings
// page and from a support bundle, both of which already require a login or a
// shell — an unauthenticated endpoint that names the exact binary is a gift
// to anyone scanning for a version with a known CVE.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ok"))
}
