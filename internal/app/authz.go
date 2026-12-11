// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"encoding/json"
	"html/template"
	"net/http"
	"slices"
	"strings"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/web/handlers"
)

// roleRank orders the four org roles; see domain.RoleRank.
func roleRank(role string) int { return domain.RoleRank(role) }

// routeRoles is the one place that says which role a route needs. Keys are
// the exact pattern handed to the mux, so the guard test in authz_test.go can
// match them against server.go. Every mutating route must be here: minRoleFor
// panics at boot otherwise. GET routes default to viewer unless listed.
//
// Two classes, per the hardening spec D1: responders act on incidents,
// owners and admins change configuration.
var routeRoles = map[string]string{
	// --- incident actions: responder ---
	"POST /groups/{group_key}/status":                             domain.RoleResponder,
	"POST /groups/{group_key}/assign":                             domain.RoleResponder,
	"POST /groups/{group_key}/unassign":                           domain.RoleResponder,
	"POST /groups/{group_key}/snooze":                             domain.RoleResponder,
	"POST /groups/{group_key}/unsnooze":                           domain.RoleResponder,
	"POST /groups/{group_key}/link":                               domain.RoleResponder,
	"POST /projects/{id}/snooze":                                  domain.RoleResponder,
	"POST /projects/{id}/snooze/cancel":                           domain.RoleResponder,
	"POST /projects/{id}/test-event":                              domain.RoleResponder,
	"POST /projects/{id}/status/components/{component_id}/status": domain.RoleResponder,
	"POST /alerts/{id}/ack":                                       domain.RoleResponder,
	"POST /alerts/{id}/resolve":                                   domain.RoleResponder,
	"POST /alerts/{id}/assign":                                    domain.RoleResponder,
	"POST /alerts/{id}/unassign":                                  domain.RoleResponder,
	"POST /alerts/{id}/link":                                      domain.RoleResponder,
	"POST /alerts/{id}/comments":                                  domain.RoleResponder,
	"POST /alerts/bulk/ack":                                       domain.RoleResponder,
	"POST /alerts/bulk/resolve":                                   domain.RoleResponder,
	"POST /alerts/bulk/assign":                                    domain.RoleResponder,
	"POST /rotations/{id}/take-pager":                             domain.RoleResponder,
	"POST /hosts/{agent_id}/forget":                               domain.RoleResponder,
	"POST /rotations/{id}/overrides/{ovid}/cancel":                domain.RoleResponder,
	"POST /api/v1/groups/{group_key}/status":                      domain.RoleResponder,
	"POST /api/v1/alerts/{id}/ack":                                domain.RoleResponder,
	"POST /api/v1/alerts/{id}/resolve":                            domain.RoleResponder,

	// --- anyone with a membership ---
	"POST /api/v1/auth/logout": domain.RoleViewer,
	"POST /orgs/switch":        domain.RoleViewer,
	"POST /orgs":               domain.RoleViewer,

	// --- configuration: admin (owner passes by rank) ---
	"POST /groups/{group_key}/alert-rule":                         domain.RoleAdmin,
	"POST /groups/{group_key}/clear-alert-rule":                   domain.RoleAdmin,
	"POST /projects":                                              domain.RoleAdmin,
	"POST /projects/{id}/tokens/rotate":                           domain.RoleAdmin,
	"POST /projects/{id}/routing-keys":                            domain.RoleAdmin,
	"POST /projects/{id}/routing-keys/{rkid}/revoke":              domain.RoleAdmin,
	"POST /projects/{id}/policy":                                  domain.RoleAdmin,
	"POST /projects/{id}/routing-keys/{rkid}/policy":              domain.RoleAdmin,
	"POST /projects/{id}/public-keys":                             domain.RoleAdmin,
	"POST /projects/{id}/public-keys/{tid}/revoke":                domain.RoleAdmin,
	"POST /projects/{id}/public-keys/{tid}/origins":               domain.RoleAdmin,
	"POST /logs/archive/verify":                                   domain.RoleAdmin,
	"POST /monitors":                                              domain.RoleAdmin,
	"POST /monitors/{id}/delete":                                  domain.RoleAdmin,
	"POST /backups/schedules":                                     domain.RoleAdmin,
	"POST /backups/schedules/{source}/delete":                     domain.RoleAdmin,
	"POST /hosts/{agent_id}/links":                                domain.RoleAdmin,
	"POST /hosts/{agent_id}/links/{project_id}/delete":            domain.RoleAdmin,
	"POST /projects/{id}/status":                                  domain.RoleAdmin,
	"POST /projects/{id}/status/regenerate-link":                  domain.RoleAdmin,
	"POST /projects/{id}/status/components":                       domain.RoleAdmin,
	"POST /projects/{id}/status/components/{component_id}/delete": domain.RoleAdmin,
	"POST /channels":                                              domain.RoleAdmin,
	"POST /channels/{id}/delete":                                  domain.RoleAdmin,
	"POST /channels/{id}/test":                                    domain.RoleAdmin,
	"POST /rotations":                                             domain.RoleAdmin,
	"POST /rotations/{id}":                                        domain.RoleAdmin,
	"POST /rotations/{id}/delete":                                 domain.RoleAdmin,
	"POST /policies/{id}":                                         domain.RoleAdmin,
	"POST /policies/{id}/delete":                                  domain.RoleAdmin,
	"POST /members/invite":                                        domain.RoleAdmin,
	"POST /members/{user_id}/remove":                              domain.RoleAdmin,
	"POST /members/{user_id}/scope":                               domain.RoleAdmin,
	"POST /settings/retention":                                    domain.RoleAdmin,
	"POST /settings/archive":                                      domain.RoleAdmin,
	"POST /settings/archive/test":                                 domain.RoleAdmin,
	"POST /settings/archive/verify":                               domain.RoleAdmin,
	"POST /settings/archive/verify-chain":                         domain.RoleAdmin,
	"POST /invitations/{id}/revoke":                               domain.RoleAdmin,
	"POST /invitations/{id}/resend":                               domain.RoleAdmin,
	"POST /usage/refresh":                                         domain.RoleAdmin,
	"POST /debug/requests/{id}/explain":                           domain.RoleAdmin,
	"POST /api/v1/projects":                                       domain.RoleAdmin,
	"POST /api/v1/projects/{id}/tokens/rotate":                    domain.RoleAdmin,
	"POST /api/v1/monitors":                                       domain.RoleAdmin,
	"DELETE /api/v1/monitors/{id}":                                domain.RoleAdmin,
	"POST /api/v1/members/invite":                                 domain.RoleAdmin,
	"DELETE /api/v1/invitations/{id}":                             domain.RoleAdmin,
	// The monitoring-as-code JSON routes. Each takes the class its HTML
	// equivalent already has above: routing keys, project policy, backup
	// schedules, monitors, channels and escalation policies are all org
	// configuration, so admin.
	"POST /api/v1/projects/{id}/routing-keys":                domain.RoleAdmin,
	"DELETE /api/v1/projects/{id}/routing-keys/{rkid}":       domain.RoleAdmin,
	"POST /api/v1/projects/{id}/public-keys":                 domain.RoleAdmin,
	"PUT /api/v1/projects/{id}/public-keys/{tid}":            domain.RoleAdmin,
	"DELETE /api/v1/projects/{id}/public-keys/{tid}":         domain.RoleAdmin,
	"PUT /api/v1/projects/{id}/policy":                       domain.RoleAdmin,
	"PUT /api/v1/projects/{id}/backup-schedules/{source}":    domain.RoleAdmin,
	"DELETE /api/v1/projects/{id}/backup-schedules/{source}": domain.RoleAdmin,
	"PUT /api/v1/monitors/{id}":                              domain.RoleAdmin,
	"POST /api/v1/channels":                                  domain.RoleAdmin,
	"DELETE /api/v1/channels/{id}":                           domain.RoleAdmin,
	"POST /api/v1/policies":                                  domain.RoleAdmin,
	"PUT /api/v1/policies/{id}":                              domain.RoleAdmin,
	// Settings -> API keys, the browser half of /api/v1/apikeys. The GET is
	// listed for the same reason its JSON twin is: the page lists the org's
	// keys, and minting one from it is an owner/admin act.
	"GET /settings/apikeys":              domain.RoleAdmin,
	"POST /settings/apikeys":             domain.RoleAdmin,
	"POST /settings/apikeys/{id}/revoke": domain.RoleAdmin,
	// GET /api/v1/apikeys is the sole GET in this admin block: listing API
	// keys is as sensitive as minting one, so it isn't left at the viewer
	// default the way every other GET route is.
	"GET /api/v1/apikeys":         domain.RoleAdmin,
	"POST /api/v1/apikeys":        domain.RoleAdmin,
	"DELETE /api/v1/apikeys/{id}": domain.RoleAdmin,

	// --- agent keys: any member ---
	// Keys are personal: any member mints a read key for the projects they
	// see. The table says viewer; the handlers apply domain.GrantAllowed
	// (triage needs responder, raw needs admin) and let only the key's owner
	// or an owner/admin revoke it.
	"POST /api/v1/agent-keys":           domain.RoleViewer,
	"DELETE /api/v1/agent-keys/{id}":    domain.RoleViewer,
	"POST /settings/agents":             domain.RoleViewer,
	"POST /settings/agents/preview":     domain.RoleViewer,
	"POST /settings/agents/{id}/revoke": domain.RoleViewer,

	// The Instance page:
	// build triple, live Health, support bundle. Owner rather than admin: it
	// exposes server internals. On SaaS, instanceOnly narrows it further.
	"GET /settings/instance": domain.RoleOwner,
	// The old path, kept as a redirect for bookmarks. Same rank, so a
	// non-owner learns nothing from where it points.
	"GET /settings/about": domain.RoleOwner,
	// The download itself: same rank as the page it lives on. It streams a
	// tarball carrying schema, config values and process state — an admin
	// does not get server internals just for administering an org.
	"GET /settings/support-bundle": domain.RoleOwner,
	// The opt-in send to KissOPS support.
	// Same rank as the download it sits beside: it collects and transmits the
	// same tarball, just to us instead of to the browser.
	"POST /settings/support-bundle/send": domain.RoleOwner,
}

// minRoleFor returns the role a registered pattern needs. A mutating pattern
// missing from routeRoles panics: the server refuses to boot rather than
// ship an ungated write, and every apptest journey boots the server, so the
// omission fails the suite too.
func minRoleFor(pattern string) string {
	if r, ok := routeRoles[pattern]; ok {
		return r
	}
	method, _, _ := strings.Cut(pattern, " ")
	if method == "GET" || method == "HEAD" {
		return domain.RoleViewer
	}
	panic("authz: mutating route " + pattern + " has no entry in routeRoles (internal/app/authz.go)")
}

// humanOnlyPrefixes are the API path prefixes an API-key principal is
// refused on, whatever its rank: managing keys, members and invitations is a
// human act. This is a prefix, not an exact-pattern allowlist (D1 v2), so a
// future route added under one of these — a GET /api/v1/invitations list, a
// DELETE /api/v1/members/{id} — is covered automatically instead of silently
// falling through to whatever rank the route table grants it.
var humanOnlyPrefixes = []string{
	"/api/v1/apikeys",
	"/api/v1/agent-keys",
	"/api/v1/members",
	"/api/v1/invitations",
}

// isHumanOnly reports whether pattern's path — the part after the method and
// space, e.g. "/api/v1/members/{id}" for "DELETE /api/v1/members/{id}" — is
// one of humanOnlyPrefixes or nested under one. Matching stops at a "/"
// boundary, so "/api/v1/membersx" does not match "/api/v1/members".
func isHumanOnly(pattern string) bool {
	_, path, ok := strings.Cut(pattern, " ")
	if !ok {
		path = pattern
	}
	for _, p := range humanOnlyPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func denyAPIKeyPrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.IsAPIKeyPrincipal(r.Context()) {
			forbid(w, r, true)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireSaaS 404s a route that exists only on the SaaS (org switching and
// org creation): self-hosted has no org self-service surface. 404, not 403 — the same "this doesn't exist here" answer every
// other topology-gated surface in the app gives, so a self-hosted instance
// never reveals that the route would do something on a different topology.
func requireSaaS(deployMode string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deployMode != "saas" {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// agentSignalLogs marks the two log routes: the signal they need depends on
// ?category= (logs:app, logs:access, logs:audit), and without one any granted
// log category will do.
const agentSignalLogs = "logs"

// agentRoute is what an agent route needs beyond a valid agent key.
type agentRoute struct {
	Signal      string // a domain.Signal*, agentSignalLogs, or "" for none
	NeedsTriage bool
}

// agentRoutes is the one place that says what each /api/v1/agent/* route
// needs, the agent twin of routeRoles. Keys are the exact patterns handed to
// the mux; agentRouteFor panics at boot on a pattern missing here, and
// TestEveryAgentRouteIsDeclared checks server.go against this table.
var agentRoutes = map[string]agentRoute{
	"GET /api/v1/agent/whoami":             {},
	"GET /api/v1/agent/status":             {}, // sections are filtered per signal in the handler
	"GET /api/v1/agent/alerts":             {Signal: domain.SignalAlerts},
	"GET /api/v1/agent/alerts/{id}":        {Signal: domain.SignalAlerts},
	"GET /api/v1/agent/groups":             {Signal: domain.SignalErrors},
	"GET /api/v1/agent/groups/{group_key}": {Signal: domain.SignalErrors},
	"GET /api/v1/agent/logs":               {Signal: agentSignalLogs},
	"GET /api/v1/agent/logs/context":       {Signal: agentSignalLogs},
	"GET /api/v1/agent/monitors":           {Signal: domain.SignalMonitors},
	"GET /api/v1/agent/hosts":              {Signal: domain.SignalHosts},
}

// agentRouteFor returns what a registered agent pattern needs, and panics on
// one that is not declared: the server refuses to boot with an agent route
// nobody decided the signal for. It also panics if the declared Signal is not
// a real domain.Signal*, agentSignalLogs, or empty (M4b) — the same
// boot-refusal style as minRoleFor, catching a typo (e.g. "logs:tracks")
// before it ever gates a request.
func agentRouteFor(pattern string) agentRoute {
	r, ok := agentRoutes[pattern]
	if !ok {
		panic("authz: agent route " + pattern + " has no entry in agentRoutes (internal/app/authz.go)")
	}
	if !validAgentSignal(r.Signal) {
		panic("authz: agent route " + pattern + " declares unknown signal " + jsonQuote(r.Signal) + " (internal/app/authz.go)")
	}
	return r
}

// validAgentSignal reports whether s is a signal an agentRoutes entry may
// declare: a real domain.Signal*, the logs.go "any category" marker, or none.
func validAgentSignal(s string) bool {
	return s == "" || s == agentSignalLogs || slices.Contains(domain.AgentSignals, s)
}

// jsonQuote quotes s for a panic message without pulling in strconv just for
// this one call site.
func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// requireAgentRoute refuses a call whose key lacks the route's signal (403
// signal_not_granted, naming the signal so the agent learns its limits), a
// log call naming an unknown category (400 unknown_category) or, for a
// write, triage access (403 triage_not_granted). Project scope is the
// handler's job: it answers 404, as for a project that does not exist.
func requireAgentRoute(rule agentRoute, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ag, ok := auth.AgentFromContext(r.Context())
		if !ok {
			auth.WriteAgentError(w, http.StatusUnauthorized, auth.AgentError{Error: "unauthorized", Message: "agent key required"})
			return
		}
		signal := rule.Signal
		if signal == agentSignalLogs {
			// A named category needs its own signal. No category needs any
			// log signal; with none granted, "logs" stays and is refused.
			// handlers.AgentLogCategoryParam/AgentLogSignal are the same
			// helper agentLogCategories uses to build the data filter (M6),
			// so this check and what a call actually reads cannot drift.
			if cat := handlers.AgentLogCategoryParam(r); cat != "" {
				signal = handlers.AgentLogSignal(cat)
				// An unknown category is a fixed 400: the error body is
				// stored unfiltered in the audit output, so the caller's
				// value is never echoed (I2). Past this point every signal
				// named below is a real one, never caller input.
				if !slices.Contains(domain.AgentSignals, signal) {
					auth.WriteAgentError(w, http.StatusBadRequest, auth.AgentError{Error: "unknown_category",
						Message: "category must be one of app, access, audit"})
					return
				}
			} else if len(ag.Scope.LogCategories()) > 0 {
				signal = ""
			}
		}
		if signal != "" && !ag.Scope.HasSignal(signal) {
			auth.WriteAgentError(w, http.StatusForbidden, auth.AgentError{Error: "signal_not_granted",
				Message: "this agent key is not granted " + signal, Signal: signal})
			return
		}
		if rule.NeedsTriage && !ag.Scope.CanTriage() {
			auth.WriteAgentError(w, http.StatusForbidden, auth.AgentError{Error: "triage_not_granted",
				Message: "this agent key has read access only"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// agentUnrouted answers every /api/v1/agent/* request that no agent()
// registration claims — an unregistered path, or a known path called with
// the wrong method. It sits behind agentAudit/agentKeyMW (see its
// registration in server.go), never the "/" catch-all's session chain, so a
// missing or invalid kagt_ key is the usual 401 and a valid key just gets a
// plain 404: an MCP client that mistypes a route never sees a 200 HTML login
// page (M1).
func agentUnrouted(w http.ResponseWriter, _ *http.Request) {
	auth.WriteAgentError(w, http.StatusNotFound, auth.AgentError{Error: "not_found", Message: "unknown agent route"})
}

// requireRole denies the request unless the caller's membership in the
// active org ranks at or above min. json selects the deny body: a JSON error
// for the /api/v1 routes, an HTML page (or an HTMX fragment) for the rest.
func requireRole(min string, json bool, next http.Handler) http.Handler {
	need := roleRank(min)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		have := -1
		if orgID, ok := auth.ActiveOrgFromContext(r.Context()); ok {
			ms, _ := auth.MembershipsFromContext(r.Context())
			for _, m := range ms {
				if m.OrgID == orgID {
					have = roleRank(m.Role)
					break
				}
			}
		}
		if have < need {
			forbid(w, r, json)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var forbiddenTmpl = template.Must(template.New("forbidden").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Not allowed · KissOPS</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family:system-ui,sans-serif;max-width:480px;margin:4rem auto;padding:0 1rem;color:#e2e8f0;background:#0f172a">
<h1 style="font-size:1.5rem;font-weight:600;margin-bottom:1rem">Not allowed</h1>
<p>Your role in this organisation cannot do that. Ask an owner or admin.</p>
<p style="margin-top:2rem"><a href="/" style="color:#818cf8">← Home</a></p>
<form method="post" action="/logout" style="margin-top:1rem">
<button type="submit" style="background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:6px;padding:0.5rem 1rem;font:inherit;cursor:pointer">Sign out</button>
</form>
</body>
</html>`))

func forbid(w http.ResponseWriter, r *http.Request, asJSON bool) {
	switch {
	case asJSON:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "forbidden"})
	case r.Header.Get("HX-Request") == "true":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<p class="text-rose-400 text-sm">Your role cannot do that.</p>`))
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = forbiddenTmpl.Execute(w, nil)
	}
}
