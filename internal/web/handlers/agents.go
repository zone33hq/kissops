// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
)

// AgentsMeta is what Settings → Agents needs from the meta store.
type AgentsMeta interface {
	AgentKeysMeta
	OrgPrivacySecret(ctx context.Context, orgID domain.OrgID) ([]byte, error)
	ListAgentAuditCalls(ctx context.Context, q domain.AgentAuditQuery) ([]domain.AgentAuditRow, error)
	GetAgentAuditCall(ctx context.Context, orgID domain.OrgID, id string) (*domain.AgentAuditRow, error)
}

// AgentPreviewEvents is what the "What this key sees" preview reads.
type AgentPreviewEvents interface {
	ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error)
	ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error)
	SearchLogs(ctx context.Context, q domain.LogQuery) ([]domain.LogEvent, error)
}

// AgentsHandler serves Settings → Agents: a member's own agent keys (every key, for an owner or admin), the
// create form and its preview, the one-time token page, revoke, and the
// agent audit log. The routes sit at viewer in routeRoles and chrome.go lets
// every member reach /settings/agents; D8 and D11 are enforced here.
type AgentsHandler struct {
	meta    AgentsMeta
	events  AgentPreviewEvents
	tmpl    map[string]*template.Template
	now     func() time.Time
	baseURL string
}

// NewAgentsHandler wires Settings → Agents. baseURL is the operator's
// configured BASE_URL (may be ""); the token page's snippets use it in
// preference to the request's Host header (see publicBaseURLOrLocal), the
// same pattern NewMembersHandler uses for magic-link emails.
func NewAgentsHandler(meta AgentsMeta, events AgentPreviewEvents, tmpl map[string]*template.Template, baseURL string) *AgentsHandler {
	return &AgentsHandler{meta: meta, events: events, tmpl: tmpl, now: time.Now, baseURL: strings.TrimRight(baseURL, "/")}
}

// mayGrant reports whether domain.GrantAllowed accepts access and privacy
// from this viewer, so the form offers exactly what creation accepts.
func (v agentViewer) mayGrant(access domain.AgentAccess, privacy domain.AgentPrivacy) bool {
	if len(v.Visible) == 0 {
		return false
	}
	return domain.GrantAllowed(v.rights(), domain.AgentGrant{
		ProjectIDs: []domain.ProjectID{v.Visible[0].ID}, Signals: []string{domain.SignalErrors},
		Access: access, Privacy: privacy,
	}) == nil
}

// agentSignalOption is one signal checkbox on the create form.
type agentSignalOption struct {
	Signal, Label, Help string
}

// agentSignalOptions lists the signals in domain.AgentSignals order.
var agentSignalOptions = []agentSignalOption{
	{domain.SignalErrors, "Errors", "Error groups and events: stack frames, variables, breadcrumbs, request."},
	{domain.SignalAlerts, "Alerts", "Alerts and their timeline."},
	{domain.SignalMonitors, "Monitors", "Uptime and cron monitor state."},
	{domain.SignalHosts, "Hosts", "Latest host vitals."},
	{domain.SignalLogsApp, "Application logs", "Your app's own log lines."},
	{domain.SignalLogsAccess, "Access logs", "HTTP access lines, which carry client IP addresses."},
	{domain.SignalLogsAudit, "Audit logs", "Who did what in your app. Off by default."},
}

// agentForm is the create form's state: its defaults, or what was posted.
type agentForm struct {
	Name       string
	ProjectIDs []string // ticked, in form order
	Projects   map[domain.ProjectID]bool
	Signals    map[string]bool
	Access     string
	Privacy    string
	Days       int
	Error      string
}

// defaultAgentForm ticks every signal but logs:audit and picks read,
// pseudonymized and 30 days.
func defaultAgentForm() agentForm {
	f := agentForm{Projects: map[domain.ProjectID]bool{}, Signals: map[string]bool{},
		Access: string(domain.AgentAccessRead), Privacy: string(domain.AgentPrivacyPseudonymize), Days: 30}
	for _, s := range domain.AgentSignals {
		f.Signals[s] = s != domain.SignalLogsAudit
	}
	return f
}

// agentFormFrom reads a posted create form; r.ParseForm has run.
func agentFormFrom(r *http.Request) agentForm {
	f := agentForm{Name: strings.TrimSpace(r.PostFormValue("name")), Projects: map[domain.ProjectID]bool{},
		Signals: map[string]bool{}, Access: r.PostFormValue("access"), Privacy: r.PostFormValue("privacy")}
	for _, id := range r.PostForm["project_id"] {
		if id = strings.TrimSpace(id); id != "" && !f.Projects[domain.ProjectID(id)] {
			f.Projects[domain.ProjectID(id)] = true
			f.ProjectIDs = append(f.ProjectIDs, id)
		}
	}
	for _, s := range r.PostForm["signal"] {
		f.Signals[s] = true
	}
	f.Days, _ = strconv.Atoi(r.PostFormValue("days"))
	return f
}

// request is the form as a key to create. mintAgentKey orders the signals.
func (f agentForm) request() agentKeyRequest {
	req := agentKeyRequest{Name: f.Name, Projects: f.ProjectIDs, Access: f.Access, Privacy: f.Privacy, Days: f.Days}
	for s, on := range f.Signals {
		if on {
			req.Signals = append(req.Signals, s)
		}
	}
	return req
}

// List is GET /settings/agents.
func (h *AgentsHandler) List(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	rows, err := listAgentKeys(r.Context(), h.meta, v, h.now().UTC())
	if err != nil {
		slog.Error("agents: list failed", "org", v.OrgID, "err", err)
		http.Error(w, "could not list agent keys", http.StatusInternalServerError)
		return
	}
	h.render(w, r, "settings_agents", http.StatusOK, map[string]any{
		"Keys":    rows,
		"Manager": v.Manager,
		"Revoked": r.URL.Query().Get("revoked") != "",
	})
}

// New is GET /settings/agents/new.
func (h *AgentsHandler) New(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	h.renderForm(w, r, v, defaultAgentForm(), http.StatusOK)
}

func (h *AgentsHandler) renderForm(w http.ResponseWriter, r *http.Request, v agentViewer, f agentForm, status int) {
	h.render(w, r, "settings_agents_new", status, map[string]any{
		"Form":       f,
		"Visible":    v.Visible,
		"Signals":    agentSignalOptions,
		"ExpiryDays": domain.AgentKeyExpiryDays,
		"CanTriage":  v.mayGrant(domain.AgentAccessTriage, domain.AgentPrivacyPseudonymize),
		"CanRaw":     v.mayGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw),
	})
}

// Create is POST /settings/agents. A refused grant re-renders the form with
// the reason. A created key renders its token here, once: no redirect, so the
// token never lands in a URL or a cookie, and no-store keeps caches off it.
func (h *AgentsHandler) Create(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f := agentFormFrom(r)
	k, token, err := mintAgentKey(r.Context(), h.meta, v, f.request(), h.now().UTC())
	if errors.Is(err, domain.ErrAgentGrant) {
		f.Error = agentGrantMessage(err)
		h.renderForm(w, r, v, f, http.StatusBadRequest)
		return
	}
	if err != nil {
		slog.Error("agents: create failed", "org", v.OrgID, "err", err)
		http.Error(w, "could not create the agent key", http.StatusInternalServerError)
		return
	}
	base := h.baseURL
	if base == "" {
		base = publicBaseURLOrLocal(r)
	}
	mcp, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"kissops": map[string]any{
		"command": "kissops-cli",
		"args":    []string{"mcp"},
		"env":     map[string]string{"KISSOPS_HOST": base, "KISSOPS_AGENT_TOKEN": token},
	}}}, "", "  ")
	if err != nil {
		http.Error(w, "could not render the snippets", http.StatusInternalServerError)
		return
	}
	slugs := slugsByID(v.Visible)
	var projects []string
	for _, p := range k.Grant.ProjectIDs {
		projects = append(projects, slugs[p])
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, "settings_agents_created", http.StatusOK, map[string]any{
		"Key":         k,
		"KeyProjects": projects,
		"Token":       token,
		"BaseURL":     base,
		"MCPServers":  string(mcp),
	})
}

// Revoke is POST /settings/agents/{id}/revoke, for the key's owner or an owner
// or admin. Anyone else gets 404.
func (h *AgentsHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	err := revokeAgentKey(r.Context(), h.meta, v, domain.AgentKeyID(r.PathValue("id")), h.now().UTC())
	switch {
	case errors.Is(err, domain.ErrNotFound):
		http.NotFound(w, r)
	case err != nil:
		slog.Error("agents: revoke failed", "org", v.OrgID, "agent_key", r.PathValue("id"), "err", err)
		http.Error(w, "could not revoke the agent key", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, "/settings/agents?revoked=1", http.StatusSeeOther)
	}
}

// render executes page into a buffer first, so a template error is a clean
// 500 rather than half a page.
func (h *AgentsHandler) render(w http.ResponseWriter, r *http.Request, page string, status int, data map[string]any) {
	tmpl, ok := h.tmpl[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	data["User"], data["UserEmail"], data["OrgID"] = uid, email, orgID
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "base", MergeChrome(r.Context(), data)); err != nil {
		slog.Error("agents: render page failed", "page", page, "err", err)
		http.Error(w, "could not render the page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// fragment executes one {{define}} block of page, for an HTMX swap.
func (h *AgentsHandler) fragment(w http.ResponseWriter, page, name string, data any) {
	tmpl, ok := h.tmpl[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("agents: render fragment failed", "page", page, "fragment", name, "err", err)
		http.Error(w, "could not render the fragment", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// agentPreviewLogLines is how many log lines the preview shows.
const agentPreviewLogLines = 5

// agentPreviewBlock is one signal in the preview: what KissOPS stores and what
// the key would send, as indented JSON, or why there is nothing to show.
type agentPreviewBlock struct {
	Title  string
	Empty  string
	Stored string
	Sent   string
}

// Preview is POST /settings/agents/preview, "What this key sees": for the form
// as it stands, the latest error event and the last 5 log lines of the first
// ticked project, as stored and as the key would send them, through the same
// DTO builders and Lens as the agent API. It creates no key and reads only a
// project the member can see.
func (h *AgentsHandler) Preview(w http.ResponseWriter, r *http.Request) {
	v, ok := agentViewerFrom(r)
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f := agentFormFrom(r)
	var project *domain.Project
	for _, id := range f.ProjectIDs {
		if i := slices.IndexFunc(v.Visible, func(p domain.Project) bool { return string(p.ID) == id }); i >= 0 {
			project = &v.Visible[i]
			break
		}
	}
	if project == nil {
		h.fragment(w, "settings_agents_new", "_agent_preview", map[string]any{
			"Message": "Tick a project to preview what this key would read.",
		})
		return
	}
	ctx := r.Context()
	raw := f.Privacy == string(domain.AgentPrivacyRaw) && v.mayGrant(domain.AgentAccessRead, domain.AgentPrivacyRaw)
	sender := &auth.AgentRequest{}
	if !raw {
		secret, err := h.meta.OrgPrivacySecret(ctx, v.OrgID)
		if err != nil {
			slog.Error("agents: preview privacy secret lookup failed", "org", v.OrgID, "err", err)
			http.Error(w, "could not load the privacy secret", http.StatusInternalServerError)
			return
		}
		sender.Lens = privacy.NewLens(secret)
	}
	errorsBlock, err := h.previewErrors(ctx, v.OrgID, project.ID, f, sender)
	if err != nil {
		slog.Error("agents: preview errors lookup failed", "org", v.OrgID, "project", project.ID, "err", err)
		http.Error(w, "could not read the latest error event", http.StatusInternalServerError)
		return
	}
	logsBlock, err := h.previewLogs(ctx, v.OrgID, *project, f, sender)
	if err != nil {
		slog.Error("agents: preview logs lookup failed", "org", v.OrgID, "project", project.ID, "err", err)
		http.Error(w, "could not read the latest log lines", http.StatusInternalServerError)
		return
	}
	h.fragment(w, "settings_agents_new", "_agent_preview", map[string]any{
		"Project": project.Slug,
		"Raw":     raw,
		"Blocks":  []agentPreviewBlock{errorsBlock, logsBlock},
	})
}

func (h *AgentsHandler) previewErrors(ctx context.Context, org domain.OrgID, pid domain.ProjectID, f agentForm, sender *auth.AgentRequest) (agentPreviewBlock, error) {
	b := agentPreviewBlock{Title: "Latest error event"}
	if !f.Signals[domain.SignalErrors] {
		b.Empty = "Errors are not ticked: the agent reads none."
		return b, nil
	}
	groups, err := h.events.ListErrorGroups(ctx, domain.ErrorGroupQuery{OrgID: org, ProjectID: &pid, Limit: 1})
	if err != nil {
		return b, err
	}
	if len(groups) == 0 {
		b.Empty = "No error event in this project yet."
		return b, nil
	}
	events, err := h.events.ListErrorEvents(ctx, domain.ErrorEventQuery{OrgID: org, ProjectID: pid, GroupKey: groups[0].GroupKey, Limit: 1})
	if err != nil {
		return b, err
	}
	if len(events) == 0 {
		b.Empty = "No error event in this project yet."
		return b, nil
	}
	b.Stored, b.Sent, err = previewPair(toAgentEvent(&auth.AgentRequest{}, events[0]), toAgentEvent(sender, events[0]), sender)
	return b, err
}

func (h *AgentsHandler) previewLogs(ctx context.Context, org domain.OrgID, p domain.Project, f agentForm, sender *auth.AgentRequest) (agentPreviewBlock, error) {
	b := agentPreviewBlock{Title: "Last log lines"}
	var lines []domain.LogEvent
	ticked := false
	for _, sig := range domain.AgentSignals {
		cat, isLog := strings.CutPrefix(sig, "logs:")
		if !isLog || !f.Signals[sig] {
			continue
		}
		ticked = true
		rows, err := h.events.SearchLogs(ctx, domain.LogQuery{OrgID: org, ProjectID: p.ID, Category: cat, Limit: agentPreviewLogLines})
		if err != nil {
			return b, err
		}
		lines = append(lines, rows...)
	}
	switch {
	case !ticked:
		b.Empty = "No log category is ticked: the agent reads no logs."
		return b, nil
	case len(lines) == 0:
		b.Empty = "No log line in the ticked categories yet."
		return b, nil
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].Timestamp.After(lines[j].Timestamp) })
	lines = lines[:min(len(lines), agentPreviewLogLines)]
	stored := make([]agentLogJSON, 0, len(lines))
	sent := make([]agentLogJSON, 0, len(lines))
	for _, l := range lines {
		stored = append(stored, toAgentLog(&auth.AgentRequest{}, l, p.Slug))
		sent = append(sent, toAgentLog(sender, l, p.Slug))
	}
	var err error
	b.Stored, b.Sent, err = previewPair(stored, sent, sender)
	return b, err
}

// previewPair renders what is stored and what sender would send as indented
// JSON. The second goes through the key's Lens exactly as writeAgentJSON
// sends it; a raw key's Lens is nil and changes nothing.
func previewPair(stored, sent any, sender *auth.AgentRequest) (string, string, error) {
	storedJSON, err := agentJSONBytes(stored)
	if err != nil {
		return "", "", err
	}
	sentJSON, err := agentJSONBytes(sent)
	if err != nil {
		return "", "", err
	}
	if sender.Lens != nil {
		if sentJSON, err = sender.Lens.JSON(sentJSON); err != nil {
			return "", "", err
		}
	}
	return prettyJSON(storedJSON), prettyJSON(sentJSON), nil
}
