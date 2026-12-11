// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/publicurl"
)

// ChromeMetaStore is the narrow MetaStore subset the global nav needs.
type ChromeMetaStore interface {
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	GetMemberProjectScope(ctx context.Context, orgID domain.OrgID, userID domain.UserID) ([]domain.ProjectID, error)
	// ListOrgsForUser backs the SaaS org switcher (O2). Never called when
	// ChromeMiddleware was built with saas=false.
	ListOrgsForUser(ctx context.Context, userID domain.UserID) ([]domain.OrgMembership, error)
	// CountInstanceErrorsSince backs the nav badge (I15): how many instance
	// errors have landed since the viewer last opened the Instance page.
	// Only ever called for an instance operator on a real page navigation —
	// never for an HTMX partial poll (hosts/logs/project pages re-fetch
	// every few seconds via hx-trigger) or a /api/* JSON call, both of which
	// run through this same middleware far more often than "per page load".
	CountInstanceErrorsSince(ctx context.Context, since, now time.Time) (int, error)
}

// Chrome carries the data the base layout needs for the global nav: the list
// of projects the user can switch to, and which project is "current" so the
// switcher and project-context tabs can render an active state. Populated by
// ChromeMiddleware and consumed by every handler's render via MergeChrome.
type Chrome struct {
	Projects         []domain.Project
	CurrentProjectID domain.ProjectID
	// CurrentPageKind classifies the current request so the project switcher
	// can stay on the same page when the user picks a different project.
	// One of: "warroom", "errors", "logs", "monitors", "endpoints", "hosts",
	// "alerts", "backups", "usage", or "" (org-wide page — switcher falls
	// back to warroom).
	CurrentPageKind string
	// DebugBar reports whether the debug bar footer badge should render.
	// Mirrors Container.DebugRing != nil -- see ChromeMiddleware.
	DebugBar bool
	// Scoped reports that this member is restricted to a subset of projects.
	// Templates use it to drop the org-wide configuration entries (channels,
	// policies, rotations, members, usage) from the nav — a scoped member is a
	// contractor on one site, not someone who configures the org.
	Scoped bool
	// OrgManager reports an owner/admin membership. Gates the same org-wide
	// entries from the other direction.
	OrgManager bool
	// OrgOwner reports an owner membership specifically. A few settings
	// routes are owner-only rather than owner-or-admin — /settings/instance is
	// the current one, and the support-bundle download hangs off it next —
	// and OrgManager is one notch too wide to gate their nav entries: an
	// admin would see the link and get a 403 from requireRole.
	OrgOwner bool
	// InstanceOperator reports an owner who may also see instance internals:
	// always on self-hosted, only KISSOPS_INSTANCE_ADMINS on SaaS
	// (IsInstanceOperator). Gates the Instance nav entry so it matches the
	// route's gate exactly: an owner on SaaS who is a customer gets neither.
	InstanceOperator bool
	// InstanceErrors is how many instance errors have landed since this
	// viewer last opened the Instance page (I15). Zero for anyone who is not
	// an InstanceOperator — the count is never queried for them.
	InstanceErrors int
	// SaaS reports whether this instance runs DEPLOY_MODE=saas. Templates
	// use it to gate the org switcher — self-hosted never shows one (O1).
	SaaS bool
	// OrgName is the active org's display name, populated only when SaaS.
	OrgName string
	// Orgs is every org this user belongs to (ListOrgsForUser's own
	// order, joined_at then name), populated only when SaaS.
	Orgs []domain.OrgMembership
}

type chromeKey struct{}

// ChromeMiddleware runs after session auth and stashes the projects list +
// current-project hint on the request context. Tolerant: if there's no active
// org (unauthenticated path leaking in) it's a no-op. saas gates the org
// switcher (O1/O2): false on self-hosted, where ListOrgsForUser is never even
// called.
func ChromeMiddleware(meta ChromeMetaStore, debugBar bool, saas bool, instanceAdmins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			orgID, ok := auth.ActiveOrgFromContext(r.Context())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			uid, _ := auth.UserFromContext(r.Context())
			ms, _ := auth.MembershipsFromContext(r.Context())

			// Two queries, as before: the scope lookup is a tiny indexed read
			// that returns nothing for the overwhelmingly common unscoped
			// member, and filtering a handful of projects in Go is cheaper than
			// a second round trip. It also yields Scoped for free.
			projects, _ := meta.ListProjects(r.Context(), orgID)
			scope, _ := meta.GetMemberProjectScope(r.Context(), orgID, uid)
			if len(scope) > 0 {
				projects = keepProjects(projects, scope)
			}

			current := currentProjectFromRequest(r)

			// The whole enforcement seam. A request naming a project this
			// member cannot see is refused HERE, before any handler runs, so
			// none of the ~60 project-id extraction sites downstream needs a
			// check of its own.
			//
			// 404 rather than 403: a scoped member must not be able to probe
			// for the existence of project ids they have no business knowing.
			if current != "" && !containsProject(projects, current) {
				http.NotFound(w, r)
				return
			}

			scoped := len(scope) > 0

			// A scoped member always browses inside a project. Without this,
			// the org-wide branch of every list handler would run for them and
			// we would be reduced to filtering its results — which silently
			// truncates, because those queries take a LIMIT before we ever see
			// the rows. Defaulting the project instead means the handlers'
			// existing per-project path does the work, unchanged.
			if scoped && current == "" && len(projects) > 0 {
				current = projects[0].ID
			}

			orgManager := domain.CanManageOrg(ms, orgID, uid)
			if deniedOrgSurface(r.URL.Path, scoped, orgManager) {
				http.NotFound(w, r)
				return
			}

			owner := domain.IsOrgOwner(ms, orgID, uid)
			email, _ := auth.UserEmailFromContext(r.Context())

			var orgs []domain.OrgMembership
			orgName := ""
			if saas {
				orgs, _ = meta.ListOrgsForUser(r.Context(), uid)
				for _, o := range orgs {
					if o.OrgID == orgID {
						orgName = o.Name
						break
					}
				}
			}

			instanceOperator := owner && IsInstanceOperator(saas, instanceAdmins, email)

			// The count costs a query per page load, so it must never run
			// for anyone but an instance operator (I15) — and, even for an
			// operator, never for an HTMX partial poll or a /api/* call:
			// ChromeMiddleware wraps those too, and they fire far more
			// often than a real navigation (hx-trigger "every 2s/5s" on
			// hosts/logs/project pages; any agent or SDK hitting /api/v1).
			instanceErrors := 0
			isBackgroundRequest := r.Header.Get("HX-Request") == "true" || strings.HasPrefix(r.URL.Path, "/api/")
			if instanceOperator && !isBackgroundRequest {
				var since time.Time
				if c, err := r.Cookie(InstanceSeenCookie); err == nil {
					if sec, err := strconv.ParseInt(c.Value, 10, 64); err == nil {
						since = time.Unix(sec, 0)
					}
				}
				instanceErrors, _ = meta.CountInstanceErrorsSince(r.Context(), since, time.Now())
			}

			ch := Chrome{
				Projects:         projects,
				CurrentProjectID: current,
				CurrentPageKind:  pageKindFromPath(r.URL.Path),
				DebugBar:         debugBar,
				Scoped:           scoped,
				OrgManager:       orgManager,
				OrgOwner:         owner,
				InstanceOperator: instanceOperator,
				InstanceErrors:   instanceErrors,
				SaaS:             saas,
				OrgName:          orgName,
				Orgs:             orgs,
			}
			ctx := context.WithValue(r.Context(), chromeKey{}, ch)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CurrentProjectIDFromContext returns the project the top-nav considers
// "current" — either parsed from the URL path or from the ?project= query.
// Empty when no project is selected (org-wide pages).
func CurrentProjectIDFromContext(ctx context.Context) domain.ProjectID {
	if ch, ok := ctx.Value(chromeKey{}).(Chrome); ok {
		return ch.CurrentProjectID
	}
	return ""
}

// MergeChrome decorates the data map every handler passes to ExecuteTemplate
// so the base layout can render the nav. Safe to call when the middleware
// didn't run — it simply leaves the map untouched.
func MergeChrome(ctx context.Context, data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	if ch, ok := ctx.Value(chromeKey{}).(Chrome); ok {
		data["Projects"] = ch.Projects
		data["CurrentProjectID"] = string(ch.CurrentProjectID)
		data["CurrentPageKind"] = ch.CurrentPageKind
		data["DebugBar"] = ch.DebugBar
		data["Scoped"] = ch.Scoped
		data["OrgManager"] = ch.OrgManager
		data["OrgOwner"] = ch.OrgOwner
		data["InstanceOperator"] = ch.InstanceOperator
		data["InstanceErrors"] = ch.InstanceErrors
		data["SaaS"] = ch.SaaS
		data["OrgName"] = ch.OrgName
		data["Orgs"] = ch.Orgs
		// Pages whose URL names an entity (an error group, an alert) rather
		// than a project set ChromeProjectID so the switcher and tab links
		// stay on that entity's project instead of resetting to "all".
		if pid, ok := data["ChromeProjectID"].(domain.ProjectID); ok && pid != "" {
			data["CurrentProjectID"] = string(pid)
		}
	}
	return data
}

// pageKindFromPath returns a short classifier for the current page so the
// top-nav project switcher can preserve it across project switches.
func pageKindFromPath(path string) string {
	switch {
	case strings.HasPrefix(path, "/projects/") && strings.HasSuffix(path, "/warroom"):
		return "warroom"
	case path == "/" || path == "":
		return ""
	case strings.HasPrefix(path, "/errors") || strings.HasPrefix(path, "/groups"):
		return "errors"
	case strings.HasPrefix(path, "/logs"):
		return "logs"
	case strings.HasPrefix(path, "/monitors"):
		return "monitors"
	case strings.HasPrefix(path, "/endpoints"):
		return "endpoints"
	case strings.HasPrefix(path, "/hosts"):
		return "hosts"
	case strings.HasPrefix(path, "/alerts"):
		return "alerts"
	case strings.HasPrefix(path, "/backups"):
		return "backups"
	case strings.HasPrefix(path, "/usage"):
		return "usage"
	}
	return ""
}

// currentProjectFromRequest picks the project the user is "in" right now so
// the switcher can highlight it. Two sources, in order:
//
//  1. URL path /projects/{id}/...  — covers project detail, warroom, status admin
//  2. ?project=<id> query string   — covers errors/logs/monitors/endpoints lists
//
// Empty string means "no project selected" (org-wide pages, e.g. Channels).
func currentProjectFromRequest(r *http.Request) domain.ProjectID {
	if id := projectIDFromPath(r.URL.Path); id != "" {
		return id
	}
	if id := r.URL.Query().Get("project"); id != "" {
		return domain.ProjectID(id)
	}
	return ""
}

// projectIDFromPath extracts the project a URL names, for both shapes the app
// serves it under. The /api/v1 form matters as much as the HTML one: those
// routes are mounted on the root mux with their own gate, so if this function
// does not recognise them the scope refusal in ChromeMiddleware silently never
// fires for the JSON API.
func projectIDFromPath(path string) domain.ProjectID {
	for _, prefix := range []string{"/projects/", "/api/v1/projects/"} {
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		rest := strings.TrimPrefix(path, prefix)
		if rest == "" || rest == "new" {
			return ""
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		return domain.ProjectID(rest)
	}
	return ""
}

// keepProjects filters a project list down to an allow-list of ids, preserving
// the original ordering so the switcher stays stable.
func keepProjects(projects []domain.Project, allow []domain.ProjectID) []domain.Project {
	set := make(map[domain.ProjectID]bool, len(allow))
	for _, id := range allow {
		set[id] = true
	}
	out := make([]domain.Project, 0, len(allow))
	for _, p := range projects {
		if set[p.ID] {
			out = append(out, p)
		}
	}
	return out
}

// containsProject reports whether id is in the list the member may see.
func containsProject(projects []domain.Project, id domain.ProjectID) bool {
	for _, p := range projects {
		if p.ID == id {
			return true
		}
	}
	return false
}

// AllowedProjectIDsFromContext returns the ids the current member may see, for
// the org-wide list pages that query across every project and therefore cannot
// rely on the middleware's per-request refusal. Nil means unrestricted.
func AllowedProjectIDsFromContext(ctx context.Context) []domain.ProjectID {
	ch, ok := ctx.Value(chromeKey{}).(Chrome)
	if !ok || !ch.Scoped {
		return nil
	}
	ids := make([]domain.ProjectID, 0, len(ch.Projects))
	for _, p := range ch.Projects {
		ids = append(ids, p.ID)
	}
	return ids
}

// IsScopedFromContext reports whether the current member is restricted to a
// subset of projects.
func IsScopedFromContext(ctx context.Context) bool {
	ch, ok := ctx.Value(chromeKey{}).(Chrome)
	return ok && ch.Scoped
}

// orgConfigPrefixes are the surfaces that configure the organisation rather
// than observe a project. A member restricted to a subset of projects is a
// contractor on one site — they have no business editing who gets paged or
// which webhook fires — so these 404 for them.
//
// /rotations (the HTML page) is deliberately absent: "Take the Pager" is a
// responder gesture and lives there, so blocking it would break the
// product's flagship on-call action for exactly the people expected to use
// it. A scoped member can only be on a rotation for a project they can see
// (enforced when the scope is set), so the page tells them nothing they
// should not know.
//
// /api/v1/rotations IS listed, unlike its HTML counterpart: it exists for
// `kissops-cli apply` (an org-level actor resolving `oncall:` targets while
// writing an escalation policy), not for a responder's own on-call view, so
// it gets the same org-config treatment as /api/v1/policies.
var orgConfigPrefixes = []string{
	"/channels",
	"/policies",
	"/members",
	"/api/v1/members",
	"/api/v1/policies",
	"/api/v1/rotations",
	"/api/v1/channels",
	"/api/v1/apikeys",
}

// memberSettingsPrefix is the one /settings/ surface every member reaches:
// agent keys are personal (D8), so a responder or a viewer manages their own
// under it, and its handlers decide who sees which key and which call.
const memberSettingsPrefix = "/settings/agents"

// deniedOrgSurface reports whether this request must 404 on role grounds.
//
// Two separate rules, deliberately not merged: scoped members lose org
// configuration, and /usage is owner/admin only because it reports
// instance-wide storage totals that are nobody else's business.
func deniedOrgSurface(path string, scoped, orgManager bool) bool {
	// /usage reports instance-wide storage totals; /settings/retention decides
	// when customer data is destroyed. Neither is a responder's business.
	memberSettings := path == memberSettingsPrefix || strings.HasPrefix(path, memberSettingsPrefix+"/")
	if !orgManager && (strings.HasPrefix(path, "/usage") || (strings.HasPrefix(path, "/settings/") && !memberSettings)) {
		return true
	}
	if !scoped {
		return false
	}
	for _, p := range orgConfigPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// KeepAllowedProjects drops items belonging to projects the current member
// cannot see. Defence in depth for the handful of list pages that can still
// reach an org-wide query despite the middleware defaulting a scoped member
// into a project — /alerts?scope=global is the one that actually does.
//
// Returns items untouched for unscoped members, which is every member on an
// install that never uses this feature.
func KeepAllowedProjects[T any](ctx context.Context, items []T, projectOf func(T) domain.ProjectID) []T {
	allow := AllowedProjectIDsFromContext(ctx)
	if allow == nil {
		return items
	}
	set := make(map[domain.ProjectID]bool, len(allow))
	for _, id := range allow {
		set[id] = true
	}
	out := make([]T, 0, len(items))
	for _, it := range items {
		// A zero project id means org-level, not another tenant's project:
		// keep it, the middleware already refused anything cross-project.
		if pid := projectOf(it); pid == "" || set[pid] {
			out = append(out, it)
		}
	}
	return out
}

// VisibleProjectsFromContext returns the projects the current member may see,
// already filtered by ChromeMiddleware. Handlers that render a list of
// projects — the home status grid, the per-page project pickers — must use
// this rather than re-querying ListProjects, which returns the whole org.
//
// Falls back to nil when the middleware did not run, so callers keep their own
// query as the unauthenticated/no-org path.
func VisibleProjectsFromContext(ctx context.Context) []domain.Project {
	if ch, ok := ctx.Value(chromeKey{}).(Chrome); ok {
		return ch.Projects
	}
	return nil
}

// DenyHiddenProject writes 404 and returns true when the current member is not
// allowed to see projectID.
//
// ChromeMiddleware refuses requests that name a project in the URL, but a URL
// naming a CHILD — an error group, an alert, a host — carries no project id to
// refuse on. Those handlers must resolve the resource first and then call this
// with the project it belongs to. 404, like the middleware, so an id cannot be
// probed for existence.
func DenyHiddenProject(w http.ResponseWriter, ctx context.Context, projectID domain.ProjectID) bool {
	allow := AllowedProjectIDsFromContext(ctx)
	if allow == nil || projectID == "" {
		return false
	}
	for _, id := range allow {
		if id == projectID {
			return false
		}
	}
	// Same body http.NotFound writes; it takes a *http.Request it never reads,
	// and this is called from handlers that have already consumed theirs.
	http.Error(w, "404 page not found", http.StatusNotFound)
	return true
}

// PublicBaseURL returns the scheme+host a reader should use to reach this
// instance, for the snippets the UI hands out: ingest DSNs, agent install
// commands, cron ping URLs, public status-page links.
//
// It exists because those were built from r.TLS, and r.TLS is nil on every
// production deployment: Caddy, nginx and Traefik all terminate TLS and proxy
// plain HTTP to the app. So an instance served over HTTPS printed
//
//	curl -fsSL http://kissops.example.com/dl/install-agent.sh | KISSOPS_INGEST_TOKEN=… sudo -E bash
//
// — a token, and a root shell, over a URL whose first hop is cleartext. The
// redirect that follows does not help: the token is already on the wire.
//
// X-Forwarded-Proto is set by every reverse proxy worth using and is the
// standard answer here. It is a request header, so it is only trustworthy
// behind a proxy you control — which is the deployment this is for, and it is
// used for building display URLs, never for an authorisation decision.
//
// It is publicurl.FromRequest, which the installer shares.
func PublicBaseURL(r *http.Request) string {
	return publicurl.FromRequest(r)
}

// ProjectSlugs indexes a project list by ID for list templates that show a
// project chip per row in all-projects mode.
func ProjectSlugs(projects []domain.Project) map[domain.ProjectID]string {
	m := make(map[domain.ProjectID]string, len(projects))
	for _, p := range projects {
		m[p.ID] = p.Slug
	}
	return m
}

func publicScheme(r *http.Request) string {
	return publicurl.Scheme(r)
}
