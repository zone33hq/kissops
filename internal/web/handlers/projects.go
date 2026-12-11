// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// ProjectsMetaStore is the narrow MetaStore subset the projects handler needs.
type ProjectsMetaStore interface {
	CreateProject(ctx context.Context, p *domain.Project) error
	GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error)
	ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error)
	CreateIngestToken(ctx context.Context, t *domain.IngestToken) error
	ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error)
	RevokeIngestToken(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID) error
	CreateRoutingKey(ctx context.Context, k *domain.RoutingKey) error
	ListRoutingKeys(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.RoutingKey, error)
	RevokeRoutingKey(ctx context.Context, orgID domain.OrgID, id domain.RoutingKeyID, at time.Time) error
	ListEscalationPolicies(ctx context.Context, orgID domain.OrgID) ([]domain.EscalationPolicy, error)
	UpdateProjectPolicy(ctx context.Context, orgID domain.OrgID, id domain.ProjectID, policyID *domain.EscalationPolicyID) error
	UpdateRoutingKeyPolicy(ctx context.Context, orgID domain.OrgID, id domain.RoutingKeyID, policyID *domain.EscalationPolicyID) error
	UpdateIngestTokenOrigins(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID, origins string) error
}

// ProjectsEventStore is the narrow EventStore subset used to power the
// first-event poll on the project detail page.
type ProjectsEventStore interface {
	CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error)
}

type ProjectsHandler struct {
	meta      ProjectsMetaStore
	events    ProjectsEventStore
	templates map[string]*template.Template
	bus       domain.EventBus
	hasher    domain.Hasher
}

func NewProjectsHandler(meta ProjectsMetaStore, events ProjectsEventStore, templates map[string]*template.Template, bus domain.EventBus, hasher domain.Hasher) *ProjectsHandler {
	return &ProjectsHandler{meta: meta, events: events, templates: templates, bus: bus, hasher: hasher}
}

// GET /projects
func (h *ProjectsHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	projects, err := h.meta.ListProjects(r.Context(), orgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	h.render(w, r, "projects_list", map[string]any{
		"User":      uid,
		"UserEmail": email,
		"OrgID":     orgID,
		"Projects":  projects,
	})
}

// GET /projects/new
func (h *ProjectsHandler) ShowNew(w http.ResponseWriter, r *http.Request) {
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	h.render(w, r, "project_new", map[string]any{
		"User": uid, "UserEmail": email, "OrgID": orgID,
		// O11: a brand-new self-served org lands here from POST /orgs.
		"Welcome": r.URL.Query().Get("welcome") == "1",
	})
}

// POST /projects
func (h *ProjectsHandler) Create(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	slug := strings.TrimSpace(r.FormValue("slug"))
	if slug == "" {
		slug = slugify(name)
	}
	if name == "" || slug == "" {
		uid, _ := auth.UserFromContext(r.Context())
		email, _ := auth.UserEmailFromContext(r.Context())
		h.render(w, r, "project_new", map[string]any{
			"User": uid, "UserEmail": email, "OrgID": orgID, "Error": "Name and slug are required",
			"Name": name, "Slug": slug,
		})
		return
	}

	now := time.Now().UTC()
	pid := domain.ProjectID("p_" + randID(12))
	if err := h.meta.CreateProject(r.Context(), &domain.Project{
		ID: pid, OrgID: orgID, Slug: slug, Name: name, CreatedAt: now,
	}); err != nil {
		uid, _ := auth.UserFromContext(r.Context())
		email, _ := auth.UserEmailFromContext(r.Context())
		h.render(w, r, "project_new", map[string]any{
			"User": uid, "UserEmail": email, "OrgID": orgID, "Error": "Could not create project: " + err.Error(),
			"Name": name, "Slug": slug,
		})
		return
	}

	// Auto-create the first ingest token.
	if err := h.meta.CreateIngestToken(r.Context(), &domain.IngestToken{
		ID:        domain.IngestTokenID("tok_" + randID(12)),
		OrgID:     orgID,
		ProjectID: pid,
		Token:     domain.NewTokenValue(24),
		CreatedAt: now,
	}); err != nil {
		http.Error(w, "project created, but token failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/projects/"+string(pid), http.StatusSeeOther)
}

// GET /projects/{id}
func (h *ProjectsHandler) Detail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	p, err := h.meta.GetProject(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tokens, err := h.meta.ListIngestTokens(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Active token = first non-revoked SERVER token (domain.ActiveServerToken;
	// a public key sorts ahead of it under ListIngestTokens' ordering but
	// never qualifies). Public keys are split out into their own list; each
	// gets its own DSN.
	var activeToken *domain.IngestToken
	var serverTokens []domain.IngestToken
	type publicKeyView struct {
		domain.IngestToken
		DSN string
	}
	var publicKeys []publicKeyView
	scheme := publicScheme(r)
	host := r.Host
	for i := range tokens {
		t := tokens[i]
		if t.IsPublic() {
			publicKeys = append(publicKeys, publicKeyView{IngestToken: t,
				DSN: fmt.Sprintf("%s://%s@%s/%d", scheme, t.Token, host, p.DSNID)})
			continue
		}
		serverTokens = append(serverTokens, t)
	}
	activeToken = domain.ActiveServerToken(serverTokens)
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	dsn := ""
	if activeToken != nil {
		dsn = fmt.Sprintf("%s://%s@%s/%d", scheme, activeToken.Token, host, p.DSNID)
	}
	keys, _ := h.meta.ListRoutingKeys(r.Context(), orgID, id)
	policies, _ := h.meta.ListEscalationPolicies(r.Context(), orgID)
	// Pre-compute string versions for template comparisons (avoids *EscalationPolicyID
	// vs EscalationPolicyID type mismatch in html/template).
	selectedProjectPolicy := ""
	if p.PolicyID != nil {
		selectedProjectPolicy = string(*p.PolicyID)
	}
	// Build a map from routing key ID → policy ID string for the template.
	rkPolicies := make(map[string]string, len(keys))
	for _, k := range keys {
		if k.PolicyID != nil {
			rkPolicies[string(k.ID)] = string(*k.PolicyID)
		}
	}
	// Onboarding block: env snippet + agent prompt. The first active routing
	// key is surfaced as KISSOPS_ROUTING_KEY; if none exists yet a placeholder
	// keeps the snippet copy-paste-able and prompts the user to create one.
	baseURL := scheme + "://" + host
	var firstActiveRK string
	for _, k := range keys {
		if k.RevokedAt == nil {
			firstActiveRK = k.Token
			break
		}
	}
	envSnippet := renderEnvSnippet(p, baseURL, dsn, activeToken, firstActiveRK, email)
	agentPrompt := renderAgentPrompt(p.Name)
	// EventsSeen drives the first-event "waiting…" banner. Cheap query: 30-day
	// window. If zero, render the polling banner; once any event lands, the
	// banner permanently swaps to the success state on next render.
	now := time.Now().UTC()
	eventCount, _ := h.events.CountErrorsInWindow(r.Context(), orgID, id, now.Add(-30*24*time.Hour), now)
	h.render(w, r, "project_detail", map[string]any{
		"User":                  uid,
		"UserEmail":             email,
		"OrgID":                 orgID,
		"Project":               p,
		"ActiveToken":           activeToken,
		"Tokens":                serverTokens,
		"PublicKeys":            publicKeys,
		"DSN":                   dsn,
		"BaseURL":               baseURL,
		"EnvSnippet":            envSnippet,
		"AgentPrompt":           agentPrompt,
		"AgentDocURL":           "https://github.com/zone33hq/kissops/blob/main/INTEGRATING.md#host-metrics-the-agent",
		"RoutingKeys":           keys,
		"Policies":              policies,
		"SelectedProjectPolicy": selectedProjectPolicy,
		"RKPolicies":            rkPolicies,
		"EventsSeen":            eventCount > 0,
	})
}

// FirstEventStatus is the HTMX poll target hit every 2s while a project is
// "waiting for first event". Returns a small HTML fragment that either keeps
// polling (no events yet) or swaps to a success CTA pointing at the Warroom.
func (h *ProjectsHandler) FirstEventStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, id); err != nil {
		http.NotFound(w, r)
		return
	}
	now := time.Now().UTC()
	count, _ := h.events.CountErrorsInWindow(r.Context(), orgID, id, now.Add(-30*24*time.Hour), now)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if count > 0 {
		fmt.Fprintf(w,
			`<div id="first-event-watch" class="mb-6 border border-emerald-900/60 bg-emerald-950/20 rounded p-4 flex items-center justify-between gap-3">`+
				`<span class="text-emerald-300 text-sm">First event received — your project is wired up.</span>`+
				`<a href="/projects/%s/warroom" class="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 rounded text-sm font-medium">Open Warroom →</a>`+
				`</div>`, id)
		return
	}
	fmt.Fprintf(w,
		`<div id="first-event-watch" class="mb-6 border border-amber-900/60 bg-amber-950/10 rounded p-4 text-amber-200 text-sm flex items-center gap-2"`+
			` hx-get="/projects/%s/first-event" hx-trigger="every 2s" hx-swap="outerHTML">`+
			`<span class="inline-block h-2 w-2 rounded-full bg-amber-400 animate-pulse"></span>`+
			`Waiting for first event from your SDK… (sending a test event below also counts)`+
			`</div>`, id)
}

// POST /projects/{id}/tokens/rotate
func (h *ProjectsHandler) RotateToken(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, id); err != nil {
		http.NotFound(w, r)
		return
	}
	// Revoke all currently active tokens, then create a fresh one.
	tokens, err := h.meta.ListIngestTokens(r.Context(), orgID, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, t := range tokens {
		if t.RevokedAt == nil && !t.IsPublic() {
			if err := h.meta.RevokeIngestToken(r.Context(), orgID, t.ID); err != nil {
				http.Error(w, "revoke: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	if err := h.meta.CreateIngestToken(r.Context(), &domain.IngestToken{
		ID:        domain.IngestTokenID("tok_" + randID(12)),
		OrgID:     orgID,
		ProjectID: id,
		Token:     domain.NewTokenValue(24),
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		http.Error(w, "create new token: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(id), http.StatusSeeOther)
}

// SendTestEvent handles POST /projects/{id}/test-event — synthesizes a known
// payload and pushes it through the same hasher + bus + store pipeline that
// real Sentry events take. Redirects to the resulting group detail page so
// the user immediately sees confirmation.
func (h *ProjectsHandler) SendTestEvent(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	p, err := h.meta.GetProject(r.Context(), orgID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	e := &domain.ErrorEvent{
		ID:        "test_" + randID(12),
		OrgID:     p.OrgID,
		ProjectID: p.ID,
		Timestamp: time.Now().UTC(),
		Level:     "info",
		Platform:  "manual",
		ExcType:   "TestEvent",
		ExcValue:  "Synthesized from the project detail page",
		StackTrace: []domain.StackFrame{
			{
				Function:    "SendTestEvent",
				Module:      "internal/web/handlers",
				Filename:    "internal/web/handlers/projects.go",
				Lineno:      1,
				InApp:       true,
				ContextLine: "// Triggered via \"Send test event\" button on the project detail page.",
			},
		},
		Tags:        map[string]string{"source": "ui_test_event"},
		Environment: "manual",
		Release:     "test",
	}
	e.GroupKey = h.hasher.HashError(e)
	if err := h.bus.PublishError(r.Context(), e); err != nil {
		http.Error(w, "publish: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/groups/"+e.GroupKey, http.StatusSeeOther)
}

// newRoutingKey builds a fresh routing key for an org+project. ID and Token
// carry independent randomness; the caller is responsible for persisting it.
func newRoutingKey(org domain.OrgID, pid domain.ProjectID, name string) *domain.RoutingKey {
	return &domain.RoutingKey{
		ID:        domain.RoutingKeyID("rk_" + randID(12)),
		OrgID:     org,
		ProjectID: pid,
		Name:      name,
		Token:     "rk_" + randID(16) + randID(16), // ~32 bytes entropy
		CreatedAt: time.Now().UTC(),
	}
}

// newPublicToken mints a public DSN token: pub_ + 40 hex chars, so a human
// can tell at a glance that it is safe to ship in a bundle.
func newPublicToken(org domain.OrgID, pid domain.ProjectID, name, origins string) *domain.IngestToken {
	return &domain.IngestToken{
		ID: domain.IngestTokenID("tok_" + randID(12)), OrgID: org, ProjectID: pid,
		Token: "pub_" + domain.NewTokenValue(20), Kind: domain.TokenKindPublic,
		Name: strings.TrimSpace(name), AllowedOrigins: normalizeOrigins(origins), CreatedAt: time.Now().UTC(),
	}
}

// normalizeOrigins trims each comma- or newline-separated entry, drops
// empties, strips one trailing slash and lowercases it, so the stored list is
// exactly what ingest.OriginAllowed compares against. Entries without a
// scheme are left as typed here — validateOrigins is what refuses those, at
// submit time, so an admin finds out immediately rather than the entry
// failing closed silently in the ingest matcher later.
func normalizeOrigins(raw string) string {
	var out []string
	for _, e := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		e = strings.TrimSpace(e)
		e = strings.TrimSuffix(e, "/")
		e = strings.ToLower(e)
		if e != "" {
			out = append(out, e)
		}
	}
	return strings.Join(out, ",")
}

// validateOrigins checks a normalizeOrigins result: every entry must be a
// wildcard host (*.example.com) or carry a real scheme://host (https://a,
// http://localhost:5173) — not just something that happens to contain
// "://" with nothing useful on either side. Called right after normalizing,
// so a typo is a 400 at submit time instead of a silent, permanent mismatch
// in ingest.OriginAllowed.
func validateOrigins(list string) error {
	if list == "" {
		return nil
	}
	// Bound the stored value: OriginAllowed re-splits it on every ingest
	// request for the key (up to 120/min), so an unbounded paste would be a
	// per-request cost multiplier.
	if len(list) > maxOriginsListLen {
		return fmt.Errorf("allowed origins list too long (%d bytes; max %d)", len(list), maxOriginsListLen)
	}
	entries := strings.Split(list, ",")
	if len(entries) > maxOriginEntries {
		return fmt.Errorf("too many allowed origins (%d; max %d)", len(entries), maxOriginEntries)
	}
	for _, e := range entries {
		if strings.HasPrefix(e, "*.") && len(e) > len("*.") {
			continue
		}
		if i := strings.Index(e, "://"); i > 0 && i+len("://") < len(e) {
			continue
		}
		return fmt.Errorf("origin %q must be scheme://host (e.g. https://app.example.com) or a *.host wildcard", e)
	}
	return nil
}

// Bounds on public-key inputs, enforced at submit time in both the HTML and
// JSON handlers.
const (
	maxPublicKeyNameLen = 100
	maxOriginsListLen   = 2048
	maxOriginEntries    = 20
)

// validatePublicKeyName bounds a public key's display name.
func validatePublicKeyName(name string) error {
	if len(strings.TrimSpace(name)) > maxPublicKeyNameLen {
		return fmt.Errorf("name too long (%d characters; max %d)", len(strings.TrimSpace(name)), maxPublicKeyNameLen)
	}
	return nil
}

// POST /projects/{id}/public-keys
func (h *ProjectsHandler) CreatePublicKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := r.FormValue("name")
	if err := validatePublicKeyName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(name) == "" {
		name = "web"
	}
	origins := normalizeOrigins(r.FormValue("origins"))
	if err := validateOrigins(origins); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.meta.CreateIngestToken(r.Context(), newPublicToken(orgID, pid, name, r.FormValue("origins"))); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(pid), http.StatusSeeOther)
}

// POST /projects/{id}/public-keys/{tid}/revoke
func (h *ProjectsHandler) RevokePublicKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	tok, ok := h.publicKeyOf(r, orgID, pid, domain.IngestTokenID(r.PathValue("tid")))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := h.meta.RevokeIngestToken(r.Context(), orgID, tok.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(pid), http.StatusSeeOther)
}

// POST /projects/{id}/public-keys/{tid}/origins
func (h *ProjectsHandler) SetPublicKeyOrigins(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	tok, ok := h.publicKeyOf(r, orgID, pid, domain.IngestTokenID(r.PathValue("tid")))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	origins := normalizeOrigins(r.FormValue("origins"))
	if err := validateOrigins(origins); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.meta.UpdateIngestTokenOrigins(r.Context(), orgID, tok.ID, origins); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(pid), http.StatusSeeOther)
}

// publicKeyOf resolves tid to one of the project's PUBLIC tokens. The store
// revokes by (org, id) only, so the project and kind are checked here: a
// server token's id must 404, never be revoked through the public-key route.
func (h *ProjectsHandler) publicKeyOf(r *http.Request, orgID domain.OrgID, pid domain.ProjectID, tid domain.IngestTokenID) (*domain.IngestToken, bool) {
	toks, err := h.meta.ListIngestTokens(r.Context(), orgID, pid)
	if err != nil {
		return nil, false
	}
	for i := range toks {
		if toks[i].ID == tid && toks[i].IsPublic() {
			return &toks[i], true
		}
	}
	return nil, false
}

// POST /projects/{id}/routing-keys
func (h *ProjectsHandler) CreateRoutingKey(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	name := r.FormValue("name")
	if name == "" {
		name = "default"
	}
	k := newRoutingKey(orgID, domain.ProjectID(projectID), name)
	if err := h.meta.CreateRoutingKey(r.Context(), k); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/projects/"+projectID, http.StatusSeeOther)
}

// POST /projects/{id}/policy
func (h *ProjectsHandler) SetPolicy(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	projectID := domain.ProjectID(r.PathValue("id"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var policyID *domain.EscalationPolicyID
	if v := r.FormValue("policy_id"); v != "" {
		p := domain.EscalationPolicyID(v)
		policyID = &p
	}
	if err := h.meta.UpdateProjectPolicy(r.Context(), orgID, projectID, policyID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+string(projectID), http.StatusSeeOther)
}

// POST /projects/{id}/routing-keys/{rkid}/policy
func (h *ProjectsHandler) SetRoutingKeyPolicy(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	projectID := r.PathValue("id")
	rkid := domain.RoutingKeyID(r.PathValue("rkid"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var policyID *domain.EscalationPolicyID
	if v := r.FormValue("policy_id"); v != "" {
		p := domain.EscalationPolicyID(v)
		policyID = &p
	}
	if err := h.meta.UpdateRoutingKeyPolicy(r.Context(), orgID, rkid, policyID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/projects/"+projectID, http.StatusSeeOther)
}

// POST /projects/{id}/routing-keys/{rkid}/revoke
func (h *ProjectsHandler) RevokeRoutingKey(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	projectID := r.PathValue("id")
	kid := r.PathValue("rkid")
	_ = h.meta.RevokeRoutingKey(r.Context(), orgID, domain.RoutingKeyID(kid), time.Now().UTC())
	http.Redirect(w, r, "/projects/"+projectID, http.StatusSeeOther)
}

func (h *ProjectsHandler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	tmpl, ok := h.templates[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data = MergeChrome(r.Context(), data)
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
	}
}

// renderEnvSnippet builds the `.env`-style block the user copies into their
// app or hands to an AI coding agent. Tokens are project-scoped; the routing
// key is left as a placeholder if none exists yet so the snippet is still
// copy-paste-safe (the agent will then prompt to create one).
func renderEnvSnippet(p *domain.Project, baseURL, dsn string, tok *domain.IngestToken, routingKey, byEmail string) string {
	if dsn == "" {
		dsn = "(no active ingest token — generate one in UI)"
	}
	logTok := "(no active ingest token — generate one in UI)"
	if tok != nil {
		logTok = tok.Token
	}
	rk := routingKey
	if rk == "" {
		rk = "(create a routing key in the UI then paste it here)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# KissOPS — project %q (slug=%s)\n", p.Name, p.Slug)
	fmt.Fprintf(&b, "# Generated %s", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	if byEmail != "" {
		fmt.Fprintf(&b, " by %s", byEmail)
	}
	b.WriteString("\n")
	b.WriteString("# Secrets — anyone with these tokens can ingest as this project. Do NOT commit.\n\n")
	fmt.Fprintf(&b, "KISSOPS_DSN=%s\n", dsn)
	fmt.Fprintf(&b, "KISSOPS_LOG_URL=%s/v1/logs\n", baseURL)
	fmt.Fprintf(&b, "KISSOPS_LOG_TOKEN=%s\n", logTok)
	fmt.Fprintf(&b, "KISSOPS_ALERT_URL=%s/v1/alerts\n", baseURL)
	fmt.Fprintf(&b, "KISSOPS_ROUTING_KEY=%s\n", rk)
	fmt.Fprintf(&b, "KISSOPS_PING_BASE=%s/ping\n", baseURL)
	return b.String()
}

// renderAgentPrompt returns a self-contained instruction block the user can
// paste into Claude Code / Cursor / Aider after the .env snippet, so the agent
// wires the host application up to KissOPS without further hand-holding.
func renderAgentPrompt(projectName string) string {
	return fmt.Sprintf(`Wire this repo up to KissOPS observability for project %q.

You will find the credentials in the .env block above (or in .env if I pasted them there). Use these variables:

- KISSOPS_DSN — Sentry-compatible DSN. Install the official Sentry SDK for this project's language and call init() at app startup with that DSN, environment="production", release=<git short SHA if available>.
- KISSOPS_LOG_URL + KISSOPS_LOG_TOKEN — JSON application logs. Forward batches by POSTing to ${KISSOPS_LOG_URL}/app with the header "Authorization: Bearer ${KISSOPS_LOG_TOKEN}" and a body of the form {"events":[{"ts":"<RFC3339>","level":"info","raw":"<line>"}]}. For Python use structlog or python-json-logger; for Node use pino; otherwise generate a FluentBit or Vector config.
- KISSOPS_ALERT_URL + KISSOPS_ROUTING_KEY — internal alerts. When the app raises a Prometheus/Watchtower-style alert, POST to ${KISSOPS_ALERT_URL} with "Authorization: Bearer ${KISSOPS_ROUTING_KEY}" and a JSON body {"title":"…","severity":"warning|error|critical","dedup_key":"…","summary":"…"}.
- KISSOPS_PING_BASE — cron/backup heartbeats. At the end of every successful scheduled job, curl --max-time 5 ${KISSOPS_PING_BASE}/<monitor_token>. Monitor tokens are created in the KissOPS UI; ask me to paste them.

Rules:
- Do NOT commit .env. If .gitignore does not already cover it, add it.
- Do NOT echo secret values to stdout or to logs.
- Keep changes minimal and idiomatic for this project's stack.
- After wiring, run a smoke test: trigger one error so the Sentry SDK reports it; tail-send one log line; describe to me how to confirm both arrived in the KissOPS UI.

Docs: https://github.com/zone33hq/kissops/blob/main/INTEGRATING.md#host-metrics-the-agent`, projectName)
}

// slugify produces a URL-safe lowercase slug from a name.
func slugify(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevDash = false
		case r == ' ' || r == '-' || r == '_':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if out == "" {
		out = "project"
	}
	return out
}

// randID returns n bytes of URL-safe base64 random.
func randID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
