// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

// AuthAPIDeps holds dependencies for the auth API endpoints (login/logout via JSON).
type AuthAPIDeps struct {
	Meta       APIAuthMetaStore
	Signer     *auth.Signer
	SessionTTL time.Duration
	Throttle   *auth.Throttle
}

// APIAuthMetaStore is the narrow subset used by the JSON auth endpoints.
type APIAuthMetaStore interface {
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	CreateSession(ctx context.Context, s *domain.Session) error
	RevokeSession(ctx context.Context, token string) error
	// ListOrgsForUser backs Me's orgs field (O14).
	ListOrgsForUser(ctx context.Context, userID domain.UserID) ([]domain.OrgMembership, error)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	SessionToken string    `json:"session_token"`
	SignedCookie string    `json:"signed_cookie"`
	ExpiresAt    time.Time `json:"expires_at"`
	UserID       string    `json:"user_id"`
}

// Login handles POST /api/v1/auth/login.
func (d *AuthAPIDeps) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	now := time.Now().UTC()
	if !d.Throttle.Check(r, req.Email, now) {
		writeJSONError(w, http.StatusTooManyRequests, "invalid email or password")
		return
	}
	u, err := d.Meta.GetUserByEmail(r.Context(), req.Email)
	hash := dummyHash
	if err == nil && u.PasswordHash != nil {
		hash = u.PasswordHash
	}
	// err must be checked before u.PasswordHash: u is nil on a miss.
	if cmp := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)); cmp != nil || err != nil || u.PasswordHash == nil {
		d.Throttle.RecordFailure(r, req.Email, now)
		writeJSONError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	tok, err := auth.NewToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	exp := now.Add(d.SessionTTL)
	if err := d.Meta.CreateSession(r.Context(), &domain.Session{
		Token:     tok,
		UserID:    u.ID,
		CreatedAt: now,
		ExpiresAt: exp,
		UserAgent: r.UserAgent(),
		IP:        auth.RequestIP(r),
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		SessionToken: tok,
		SignedCookie: d.Signer.Sign(tok),
		ExpiresAt:    exp,
		UserID:       string(u.ID),
	})
}

// Logout handles POST /api/v1/auth/logout. Reads the session cookie or
// Authorization header, revokes the session.
func (d *AuthAPIDeps) Logout(w http.ResponseWriter, r *http.Request) {
	signed := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if signed == "" {
		if c, err := r.Cookie("sess"); err == nil {
			signed = c.Value
		}
	}
	if val, ok := d.Signer.Verify(signed); ok {
		_ = d.Meta.RevokeSession(r.Context(), val)
	}
	w.WriteHeader(http.StatusNoContent)
}

type meOrgJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// Me handles GET /api/v1/auth/me. orgs and active_org_id are O14: a v1 that
// lets a future CLI list orgs without a breaking change, no switch in v1.
func (d *AuthAPIDeps) Me(w http.ResponseWriter, r *http.Request) {
	uid, ok := auth.UserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	orgs, err := d.Meta.ListOrgsForUser(r.Context(), uid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not list your organisations")
		return
	}
	out := make([]meOrgJSON, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, meOrgJSON{ID: string(o.OrgID), Name: o.Name, Role: o.Role})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":       string(uid),
		"active_org":    string(orgID),
		"active_org_id": string(orgID),
		"orgs":          out,
	})
}

// ProjectsAPI exposes project + ingest-token operations as JSON.
type ProjectsAPI struct {
	meta ProjectsMetaStore
}

func NewProjectsAPI(meta ProjectsMetaStore) *ProjectsAPI {
	return &ProjectsAPI{meta: meta}
}

type projectJSON struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org_id"`
	DSNID     int64     `json:"dsn_id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// PolicyID is the project-level escalation policy override, null when the
	// project falls through to the org default. No omitempty: a machine
	// client reconciling kissops.yaml needs to see "no override" explicitly
	// rather than infer it from a missing key.
	PolicyID *string `json:"policy_id"`
}

func projectToJSON(p domain.Project) projectJSON {
	pj := projectJSON{
		ID:        string(p.ID),
		OrgID:     string(p.OrgID),
		DSNID:     p.DSNID,
		Slug:      p.Slug,
		Name:      p.Name,
		CreatedAt: p.CreatedAt,
	}
	if p.PolicyID != nil {
		s := string(*p.PolicyID)
		pj.PolicyID = &s
	}
	return pj
}

// routingKeyJSON is the JSON shape of a domain.RoutingKey. The token is
// included — unlike ingest tokens, which the HTML page shows once and never
// again — because a routing key has no other JSON surface: kissops-cli apply
// needs it back to emit KISSOPS_ALERT_ROUTING_KEY_<name>.
type routingKeyJSON struct {
	ID        string     `json:"id"`
	ProjectID string     `json:"project_id"`
	Name      string     `json:"name"`
	Token     string     `json:"token"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	PolicyID  *string    `json:"policy_id,omitempty"`
}

func routingKeyToJSON(k domain.RoutingKey) routingKeyJSON {
	rk := routingKeyJSON{
		ID:        string(k.ID),
		ProjectID: string(k.ProjectID),
		Name:      k.Name,
		Token:     k.Token,
		CreatedAt: k.CreatedAt,
		RevokedAt: k.RevokedAt,
	}
	if k.PolicyID != nil {
		s := string(*k.PolicyID)
		rk.PolicyID = &s
	}
	return rk
}

type tokenJSON struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	Kind           string     `json:"kind"`
	Name           string     `json:"name,omitempty"`
	Token          string     `json:"token"`
	AllowedOrigins string     `json:"allowed_origins,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

func tokenToJSON(t domain.IngestToken) tokenJSON {
	kind := t.Kind
	if kind == "" {
		kind = domain.TokenKindServer
	}
	return tokenJSON{
		ID:             string(t.ID),
		ProjectID:      string(t.ProjectID),
		Kind:           kind,
		Name:           t.Name,
		Token:          t.Token,
		AllowedOrigins: t.AllowedOrigins,
		CreatedAt:      t.CreatedAt,
		RevokedAt:      t.RevokedAt,
	}
}

// ListProjects: GET /api/v1/projects
func (h *ProjectsAPI) ListProjects(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	ps, err := h.meta.ListProjects(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An unqualified list names no project, so the middleware's per-request
	// refusal never fires for it — this endpoint has to do its own filtering
	// or it hands a scoped member the id of every project in the org.
	ps = KeepAllowedProjects(r.Context(), ps, func(p domain.Project) domain.ProjectID { return p.ID })
	out := make([]projectJSON, 0, len(ps))
	for _, p := range ps {
		out = append(out, projectToJSON(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

type createProjectRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// CreateProject: POST /api/v1/projects
func (h *ProjectsAPI) CreateProject(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	var req createProjectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	slug := strings.TrimSpace(req.Slug)
	if slug == "" {
		slug = slugify(name)
	}
	if name == "" || slug == "" {
		writeJSONError(w, http.StatusBadRequest, "name and slug are required")
		return
	}
	pid := domain.ProjectID("p_" + randID(12))
	now := time.Now().UTC()
	p := &domain.Project{ID: pid, OrgID: orgID, Slug: slug, Name: name, CreatedAt: now}
	if err := h.meta.CreateProject(r.Context(), p); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok := &domain.IngestToken{
		ID:        domain.IngestTokenID("tok_" + randID(12)),
		OrgID:     orgID,
		ProjectID: pid,
		Token:     domain.NewTokenValue(24),
		CreatedAt: now,
	}
	if err := h.meta.CreateIngestToken(r.Context(), tok); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "project created, token failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"project": projectToJSON(*p),
		"token":   tokenToJSON(*tok),
	})
}

// GetProject: GET /api/v1/projects/{id}
func (h *ProjectsAPI) GetProject(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	p, err := h.meta.GetProject(r.Context(), orgID, id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	tokens, err := h.meta.ListIngestTokens(r.Context(), orgID, id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tokensOut := make([]tokenJSON, 0, len(tokens))
	publicOut := make([]tokenJSON, 0, len(tokens))
	for _, t := range tokens {
		if t.IsPublic() {
			publicOut = append(publicOut, tokenToJSON(t))
			continue
		}
		tokensOut = append(tokensOut, tokenToJSON(t))
	}
	var activeToken *tokenJSON
	if tok := domain.ActiveServerToken(tokens); tok != nil {
		tj := tokenToJSON(*tok)
		activeToken = &tj
	}
	dsn := ""
	if activeToken != nil {
		scheme := publicScheme(r)
		dsn = fmt.Sprintf("%s://%s@%s/%d", scheme, activeToken.Token, r.Host, p.DSNID)
	}
	if !canSeeSecrets(r) {
		for i := range tokensOut {
			tokensOut[i].Token = ""
		}
		if activeToken != nil {
			activeToken.Token = ""
		}
		dsn = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project":      projectToJSON(*p),
		"tokens":       tokensOut,
		"active_token": activeToken,
		"dsn":          dsn,
		"public_keys":  publicOut,
	})
}

// RotateToken: POST /api/v1/projects/{id}/tokens/rotate
func (h *ProjectsAPI) RotateToken(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	id := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	tokens, err := h.meta.ListIngestTokens(r.Context(), orgID, id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, t := range tokens {
		if t.RevokedAt == nil && !t.IsPublic() {
			if err := h.meta.RevokeIngestToken(r.Context(), orgID, t.ID); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "revoke: "+err.Error())
				return
			}
		}
	}
	newTok := &domain.IngestToken{
		ID:        domain.IngestTokenID("tok_" + randID(12)),
		OrgID:     orgID,
		ProjectID: id,
		Token:     domain.NewTokenValue(24),
		CreatedAt: time.Now().UTC(),
	}
	if err := h.meta.CreateIngestToken(r.Context(), newTok); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tokenToJSON(*newTok)})
}

// ListRoutingKeys: GET /api/v1/projects/{id}/routing-keys. Includes revoked
// keys (with revoked_at set) — a reconciler needs the full history to avoid
// re-minting a key it already revoked on purpose.
func (h *ProjectsAPI) ListRoutingKeys(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	keys, err := h.meta.ListRoutingKeys(r.Context(), orgID, pid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	seeSecrets := canSeeSecrets(r)
	out := make([]routingKeyJSON, 0, len(keys))
	for _, k := range keys {
		rk := routingKeyToJSON(k)
		if !seeSecrets {
			rk.Token = ""
		}
		out = append(out, rk)
	}
	writeJSON(w, http.StatusOK, map[string]any{"routing_keys": out})
}

type createRoutingKeyRequest struct {
	Name string `json:"name"`
}

// CreateRoutingKey: POST /api/v1/projects/{id}/routing-keys — body {"name"}.
func (h *ProjectsAPI) CreateRoutingKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	var req createRoutingKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "name is required")
		return
	}
	k := newRoutingKey(orgID, pid, name)
	if err := h.meta.CreateRoutingKey(r.Context(), k); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"routing_key": routingKeyToJSON(*k)})
}

// RevokeRoutingKey: DELETE /api/v1/projects/{id}/routing-keys/{rkid}. The
// store's RevokeRoutingKey only checks org, not project, so this looks the
// key up in ListRoutingKeys(org, pid) first — a key from a different project
// in the same org must 404, not silently revoke.
func (h *ProjectsAPI) RevokeRoutingKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	rkid := domain.RoutingKeyID(r.PathValue("rkid"))
	keys, err := h.meta.ListRoutingKeys(r.Context(), orgID, pid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	found := false
	for _, k := range keys {
		if k.ID == rkid {
			found = true
			break
		}
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "routing key not found")
		return
	}
	// Revoking an already-revoked key is a no-op, not an error — the store
	// does the same (RevokeRoutingKey only touches rows with RevokedAt==nil).
	if err := h.meta.RevokeRoutingKey(r.Context(), orgID, rkid, time.Now().UTC()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListPublicKeys: GET /api/v1/projects/{id}/public-keys. Revoked keys are
// included, as with routing keys: a reconciler needs the history.
func (h *ProjectsAPI) ListPublicKeys(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	toks, err := h.meta.ListIngestTokens(r.Context(), orgID, pid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]tokenJSON, 0)
	for _, t := range toks {
		if t.IsPublic() {
			out = append(out, tokenToJSON(t))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"public_keys": out})
}

type publicKeyRequest struct {
	Name           string `json:"name"`
	AllowedOrigins string `json:"allowed_origins"`
}

// CreatePublicKey: POST /api/v1/projects/{id}/public-keys.
func (h *ProjectsAPI) CreatePublicKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	var req publicKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := validatePublicKeyName(req.Name); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "web"
	}
	origins := normalizeOrigins(req.AllowedOrigins)
	if err := validateOrigins(origins); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok := newPublicToken(orgID, pid, req.Name, origins)
	if err := h.meta.CreateIngestToken(r.Context(), tok); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"public_key": tokenToJSON(*tok)})
}

// UpdatePublicKey: PUT /api/v1/projects/{id}/public-keys/{tid} — origins only.
func (h *ProjectsAPI) UpdatePublicKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	tok, found := h.publicKeyOf(r, orgID, pid, domain.IngestTokenID(r.PathValue("tid")))
	if !found {
		writeJSONError(w, http.StatusNotFound, "public key not found")
		return
	}
	var req publicKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	origins := normalizeOrigins(req.AllowedOrigins)
	if err := validateOrigins(origins); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.meta.UpdateIngestTokenOrigins(r.Context(), orgID, tok.ID, origins); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok.AllowedOrigins = origins
	writeJSON(w, http.StatusOK, map[string]any{"public_key": tokenToJSON(*tok)})
}

// RevokePublicKey: DELETE /api/v1/projects/{id}/public-keys/{tid}.
func (h *ProjectsAPI) RevokePublicKey(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	tok, found := h.publicKeyOf(r, orgID, pid, domain.IngestTokenID(r.PathValue("tid")))
	if !found {
		writeJSONError(w, http.StatusNotFound, "public key not found")
		return
	}
	if err := h.meta.RevokeIngestToken(r.Context(), orgID, tok.ID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// publicKeyOf mirrors ProjectsHandler.publicKeyOf: the store revokes by
// (org, id), so project and kind are checked here.
func (h *ProjectsAPI) publicKeyOf(r *http.Request, orgID domain.OrgID, pid domain.ProjectID, tid domain.IngestTokenID) (*domain.IngestToken, bool) {
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		return nil, false
	}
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

type setPolicyRequest struct {
	PolicyID *string `json:"policy_id"`
}

// SetPolicy: PUT /api/v1/projects/{id}/policy — body {"policy_id": "pol_…"}
// or {"policy_id": null} to clear the override and fall back to the org
// default.
func (h *ProjectsAPI) SetPolicy(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	pid := domain.ProjectID(r.PathValue("id"))
	if _, err := h.meta.GetProject(r.Context(), orgID, pid); err != nil {
		writeJSONError(w, http.StatusNotFound, "project not found")
		return
	}
	var req setPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	var policyID *domain.EscalationPolicyID
	if req.PolicyID != nil {
		policies, err := h.meta.ListEscalationPolicies(r.Context(), orgID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		known := false
		for _, p := range policies {
			if string(p.ID) == *req.PolicyID {
				known = true
				break
			}
		}
		if !known {
			writeJSONError(w, http.StatusBadRequest, "unknown policy")
			return
		}
		pol := domain.EscalationPolicyID(*req.PolicyID)
		policyID = &pol
	}
	if err := h.meta.UpdateProjectPolicy(r.Context(), orgID, pid, policyID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, err := h.meta.GetProject(r.Context(), orgID, pid)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"project": projectToJSON(*p)})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// GroupsAPIDeps holds the interface dependencies for the errors JSON API.
type GroupsAPIDeps interface {
	ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error)
	GetErrorGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string) (*domain.ErrorGroup, error)
	ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error)
	UpdateGroupStatus(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, status string) error
}

type GroupsAPI struct {
	events GroupsAPIDeps
}

func NewGroupsAPI(events GroupsAPIDeps) *GroupsAPI {
	return &GroupsAPI{events: events}
}

type groupJSON struct {
	OrgID      string    `json:"org_id"`
	ProjectID  string    `json:"project_id"`
	GroupKey   string    `json:"group_key"`
	Title      string    `json:"title"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	EventCount int64     `json:"event_count"`
	Status     string    `json:"status"`
}

func groupToJSON(g domain.ErrorGroup) groupJSON {
	return groupJSON{
		OrgID:      string(g.OrgID),
		ProjectID:  string(g.ProjectID),
		GroupKey:   g.GroupKey,
		Title:      g.Title,
		FirstSeen:  g.FirstSeen,
		LastSeen:   g.LastSeen,
		EventCount: g.EventCount,
		Status:     g.Status,
	}
}

// ListGroups: GET /api/v1/groups (?q=&status=&project=&since=24h&limit=&offset=)
func (h *GroupsAPI) ListGroups(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	q := r.URL.Query()
	query := domain.ErrorGroupQuery{
		OrgID:  orgID,
		Search: strings.TrimSpace(q.Get("q")),
		Status: q.Get("status"),
		Limit:  apiAtoiOr(q.Get("limit"), 50),
		Offset: apiAtoiOr(q.Get("offset"), 0),
	}
	if query.Status == "any" {
		query.Status = ""
	}
	// The chrome middleware validated this and defaults a project-scoped
	// member into one of theirs; the raw ?project= param would let a scoped
	// member fall through to the org-wide list.
	if pid := CurrentProjectIDFromContext(r.Context()); pid != "" {
		p := pid
		query.ProjectID = &p
	}
	if since := q.Get("since"); since != "" {
		if d, err := time.ParseDuration(since); err == nil {
			t := time.Now().UTC().Add(-d)
			query.Since = &t
		}
	}
	groups, err := h.events.ListErrorGroups(r.Context(), query)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	groups = KeepAllowedProjects(r.Context(), groups, func(g domain.ErrorGroup) domain.ProjectID { return g.ProjectID })
	out := make([]groupJSON, 0, len(groups))
	for _, g := range groups {
		out = append(out, groupToJSON(g))
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

// GetGroupEvents: GET /api/v1/groups/{group_key}/events (?limit=25)
func (h *GroupsAPI) GetGroupEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	groupKey := r.PathValue("group_key")
	limit := apiAtoiOr(r.URL.Query().Get("limit"), 25)

	// Find the project_id within the active org.
	all, err := h.events.ListErrorGroups(r.Context(), domain.ErrorGroupQuery{OrgID: orgID, Limit: 1000})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var found *domain.ErrorGroup
	for i := range all {
		if all[i].GroupKey == groupKey {
			found = &all[i]
			break
		}
	}
	if found == nil {
		writeJSONError(w, http.StatusNotFound, "group not found")
		return
	}
	// The URL names a group, not a project, so the middleware had nothing to
	// refuse on. Check ownership now that we know which project it belongs to.
	if DenyHiddenProject(w, r.Context(), found.ProjectID) {
		return
	}
	events, err := h.events.ListErrorEvents(r.Context(), domain.ErrorEventQuery{
		OrgID:     orgID,
		ProjectID: found.ProjectID,
		GroupKey:  groupKey,
		Limit:     limit,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group":  groupToJSON(*found),
		"events": events,
	})
}

// SetGroupStatus: POST /api/v1/groups/{group_key}/status — body {"status":"open|resolved|muted"}
func (h *GroupsAPI) SetGroupStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusForbidden, "no active org")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	switch req.Status {
	case "open", "resolved", "muted":
	default:
		writeJSONError(w, http.StatusBadRequest, "status must be open|resolved|muted")
		return
	}
	groupKey := r.PathValue("group_key")
	all, err := h.events.ListErrorGroups(r.Context(), domain.ErrorGroupQuery{OrgID: orgID, Limit: 1000})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var pid domain.ProjectID
	for _, g := range all {
		if g.GroupKey == groupKey {
			pid = g.ProjectID
			break
		}
	}
	if pid == "" {
		writeJSONError(w, http.StatusNotFound, "group not found")
		return
	}
	if err := h.events.UpdateGroupStatus(r.Context(), orgID, pid, groupKey, req.Status); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": req.Status})
}

// apiAtoiOr is a tiny helper local to the API file.
func apiAtoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}
