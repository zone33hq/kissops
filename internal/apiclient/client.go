// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package apiclient is a small HTTP client for the KissOPS management API,
// authenticating with a `kops_` bearer API key (or, after Login, a session
// cookie). It is used by kissops-cli, notably `kissops-cli apply` and
// `kissops-cli login`.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL string
	Token   string
	// SessionCookie, when set, is sent as `Cookie: sess=<value>` instead of
	// an `Authorization: Bearer` header. Login returns a Client with this
	// set (and Token empty); New leaves it empty.
	SessionCookie string
	HTTP          *http.Client
}

func New(baseURL, token string) *Client {
	c := &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
	// A 3xx here almost always means the wrong host (http vs https, a stale
	// bookmark) or a KissOPS version too old to have the route at all — not
	// something the CLI should ever silently follow.
	c.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c
}

// Host returns the host[:port] portion of BaseURL (for DSN / ping URL building).
func (c *Client) Host() string {
	if u, err := url.Parse(c.BaseURL); err == nil {
		return u.Host
	}
	return c.BaseURL
}

// Scheme returns the URL scheme of BaseURL ("https" by default).
func (c *Client) Scheme() string {
	if u, err := url.Parse(c.BaseURL); err == nil && u.Scheme != "" {
		return u.Scheme
	}
	return "https"
}

// StatusError is the error of a request the server answered with an HTTP
// error status (4xx or 5xx). Message is the server's JSON "error" field, or
// its trimmed body when it has none.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Message) }

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reqBody)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case c.SessionCookie != "":
		req.Header.Set("Cookie", "sess="+c.SessionCookie)
	case c.Token != "":
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("HTTP %d: unexpected redirect to %s (wrong host, or a server too old for this CLI?)",
			resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.StatusCode >= 400 {
		var er struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &er)
		if er.Error != "" {
			return &StatusError{Code: resp.StatusCode, Message: er.Error}
		}
		return &StatusError{Code: resp.StatusCode, Message: strings.TrimSpace(string(respBody))}
	}
	if out != nil && len(respBody) > 0 {
		// Neither the body nor the decoder's error goes into the message: a
		// success body may hold a session cookie or a plaintext token.
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("HTTP %d: the response to %s %s is not the JSON this client expects (wrong host, or an incompatible server version?)",
				resp.StatusCode, method, path)
		}
	}
	return nil
}

// Project mirrors internal/web/handlers.projectJSON.
type Project struct {
	ID    string `json:"id"`
	DSNID int64  `json:"dsn_id"`
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	// PolicyID is the project-level escalation-policy override; nil means
	// "no override, fall through to the org default" — not "unknown", so it
	// carries no omitempty (mirrors projectJSON).
	PolicyID *string `json:"policy_id"`
}

type Token struct {
	ID        string  `json:"id"`
	Token     string  `json:"token"`
	RevokedAt *string `json:"revoked_at,omitempty"`
}

// Monitor mirrors the JSON the monitors API emits. domain.PingMonitor has no
// JSON tags, so keys are the capitalised Go field names, and durations are
// plain nanosecond integers (time.Duration's default encoding).
type Monitor struct {
	ID             string        `json:"ID"`
	ProjectID      string        `json:"ProjectID"`
	Name           string        `json:"Name"`
	Kind           string        `json:"Kind"`
	Token          string        `json:"Token"`
	URL            string        `json:"URL"`
	ExpectedEvery  time.Duration `json:"ExpectedEvery"`
	GraceWindow    time.Duration `json:"GraceWindow"`
	ExpectedStatus int           `json:"ExpectedStatus"`
	TimeoutSeconds int           `json:"TimeoutSeconds"`
	Method         string        `json:"Method"`
	BodyContains   string        `json:"BodyContains"`
	// Config carries the field values for any kind besides uptime — a tcp
	// monitor's "host", a dns monitor's "record"/"type"/..., keyed exactly
	// as that kind's probes.Field.Key.
	Config    map[string]string `json:"Config"`
	CreatedAt time.Time         `json:"CreatedAt"`
}

// RoutingKey mirrors internal/web/handlers.routingKeyJSON.
type RoutingKey struct {
	ID        string     `json:"id"`
	ProjectID string     `json:"project_id"`
	Name      string     `json:"name"`
	Token     string     `json:"token"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	PolicyID  *string    `json:"policy_id,omitempty"`
}

// PublicKey mirrors internal/web/handlers.tokenJSON for a public DSN token.
// AllowedOrigins is the comma-separated list the server stores, normalised
// (lower-cased, no trailing slash); "" means any origin.
type PublicKey struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	Kind           string     `json:"kind"`
	Name           string     `json:"name"`
	Token          string     `json:"token"`
	AllowedOrigins string     `json:"allowed_origins"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

// BackupSchedule mirrors internal/web/handlers.backupScheduleJSON — seconds,
// not Go duration strings.
type BackupSchedule struct {
	Source               string `json:"source"`
	ExpectedEverySeconds int64  `json:"expected_every_seconds"`
	GraceWindowSeconds   int64  `json:"grace_window_seconds"`
}

// APIKey mirrors internal/web/handlers.apiKeyJSON. CreatedAt/LastUsedAt are
// pre-formatted RFC3339 strings on the wire, not time.Time.
type APIKey struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Prefix     string  `json:"prefix"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at,omitempty"`
}

func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	var r struct {
		Projects []Project `json:"projects"`
	}
	return r.Projects, c.do(ctx, http.MethodGet, "/api/v1/projects", nil, &r)
}

func (c *Client) CreateProject(ctx context.Context, name, slug string) (*Project, *Token, error) {
	var r struct {
		Project Project `json:"project"`
		Token   Token   `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects",
		map[string]string{"name": name, "slug": slug}, &r); err != nil {
		return nil, nil, err
	}
	return &r.Project, &r.Token, nil
}

func (c *Client) GetProject(ctx context.Context, id string) (*Project, []Token, error) {
	var r struct {
		Project Project `json:"project"`
		Tokens  []Token `json:"tokens"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+id, nil, &r); err != nil {
		return nil, nil, err
	}
	return &r.Project, r.Tokens, nil
}

func (c *Client) RotateToken(ctx context.Context, projectID string) (*Token, error) {
	var r struct {
		Token Token `json:"token"`
	}
	return &r.Token, c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/tokens/rotate", nil, &r)
}

// SetProjectPolicy sets (policyID != nil) or clears (policyID == nil) the
// project's escalation-policy override via PUT /api/v1/projects/{id}/policy.
func (c *Client) SetProjectPolicy(ctx context.Context, projectID string, policyID *string) (*Project, error) {
	var r struct {
		Project Project `json:"project"`
	}
	body := map[string]*string{"policy_id": policyID}
	if err := c.do(ctx, http.MethodPut, "/api/v1/projects/"+projectID+"/policy", body, &r); err != nil {
		return nil, err
	}
	return &r.Project, nil
}

func (c *Client) ListMonitors(ctx context.Context) ([]Monitor, error) {
	var r struct {
		Monitors []Monitor `json:"monitors"`
	}
	return r.Monitors, c.do(ctx, http.MethodGet, "/api/v1/monitors", nil, &r)
}

// MonitorReq carries the monitor fields apply sets, both to create a monitor
// (POST /api/v1/monitors) and to fully replace one
// (PUT /api/v1/monitors/{id} — see UpdateMonitor).
type MonitorReq struct {
	ProjectID            string `json:"project_id"`
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	ExpectedEverySeconds int    `json:"expected_every_seconds,omitempty"`
	GraceWindowSeconds   int    `json:"grace_window_seconds,omitempty"`
	URL                  string `json:"url,omitempty"`
	ExpectedStatus       int    `json:"expected_status,omitempty"`
	TimeoutSeconds       int    `json:"timeout_seconds,omitempty"`
	Method               string `json:"method,omitempty"`
	BodyContains         string `json:"body_contains,omitempty"`
	// Config carries a generic kind's own field values (e.g. tcp's "host",
	// dns's "record"/"type"/...); unused for kind "uptime" and "cron".
	Config map[string]string `json:"config,omitempty"`
}

func (c *Client) CreateMonitor(ctx context.Context, req MonitorReq) (*Monitor, error) {
	var r struct {
		Monitor Monitor `json:"monitor"`
	}
	return &r.Monitor, c.do(ctx, http.MethodPost, "/api/v1/monitors", req, &r)
}

// UpdateMonitor replaces monitor id wholesale via PUT /api/v1/monitors/{id}.
// The server treats this as a FULL replacement, with one exception: req.Kind
// must match the monitor's existing kind (it cannot be changed), and every
// other field left at its zero value is omitted from the JSON body (all
// fields are omitempty) and gets reset to the server's own default — callers
// must always send the complete desired MonitorReq, never a sparse diff.
// Config is the one field that doesn't reset on omission: a request that
// leaves it nil (the common case for renaming/retiming a generic-kind
// monitor) keeps the monitor's existing config instead, since resetting it
// would immediately fail that kind's own required-field validation. A
// request that does set Config still replaces it wholesale — a key present
// in the old config but absent from the new one is gone, not merged.
func (c *Client) UpdateMonitor(ctx context.Context, id string, req MonitorReq) (*Monitor, error) {
	var r struct {
		Monitor Monitor `json:"monitor"`
	}
	return &r.Monitor, c.do(ctx, http.MethodPut, "/api/v1/monitors/"+id, req, &r)
}

// DeleteMonitor deletes monitor id via DELETE /api/v1/monitors/{id} (204;
// 404 if unknown).
func (c *Client) DeleteMonitor(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/monitors/"+id, nil, nil)
}

// ListRoutingKeys lists every routing key for project pid, including revoked
// ones (RevokedAt set) — a reconciler needs the full history to avoid
// re-minting a key it already revoked on purpose.
func (c *Client) ListRoutingKeys(ctx context.Context, projectID string) ([]RoutingKey, error) {
	var r struct {
		RoutingKeys []RoutingKey `json:"routing_keys"`
	}
	return r.RoutingKeys, c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/routing-keys", nil, &r)
}

func (c *Client) CreateRoutingKey(ctx context.Context, projectID, name string) (*RoutingKey, error) {
	var r struct {
		RoutingKey RoutingKey `json:"routing_key"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/routing-keys",
		map[string]string{"name": name}, &r); err != nil {
		return nil, err
	}
	return &r.RoutingKey, nil
}

func (c *Client) RevokeRoutingKey(ctx context.Context, projectID, routingKeyID string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+projectID+"/routing-keys/"+routingKeyID, nil, nil)
}

// ListPublicKeys lists the project's public keys, revoked ones included, for
// the same reason ListRoutingKeys does.
func (c *Client) ListPublicKeys(ctx context.Context, projectID string) ([]PublicKey, error) {
	var r struct {
		PublicKeys []PublicKey `json:"public_keys"`
	}
	return r.PublicKeys, c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/public-keys", nil, &r)
}

// CreatePublicKey mints a public key named name, accepting events from
// origins (a comma-separated list; "" is any origin). The server normalises
// the list it stores, so the key it returns is what to compare against.
func (c *Client) CreatePublicKey(ctx context.Context, projectID, name, origins string) (*PublicKey, error) {
	var r struct {
		PublicKey PublicKey `json:"public_key"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/public-keys",
		map[string]string{"name": name, "allowed_origins": origins}, &r); err != nil {
		return nil, err
	}
	return &r.PublicKey, nil
}

// UpdatePublicKeyOrigins replaces a public key's origins, keeping its token.
func (c *Client) UpdatePublicKeyOrigins(ctx context.Context, projectID, id, origins string) (*PublicKey, error) {
	var r struct {
		PublicKey PublicKey `json:"public_key"`
	}
	if err := c.do(ctx, http.MethodPut, "/api/v1/projects/"+projectID+"/public-keys/"+id,
		map[string]string{"allowed_origins": origins}, &r); err != nil {
		return nil, err
	}
	return &r.PublicKey, nil
}

func (c *Client) RevokePublicKey(ctx context.Context, projectID, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/projects/"+projectID+"/public-keys/"+id, nil, nil)
}

func (c *Client) ListBackupSchedules(ctx context.Context, projectID string) ([]BackupSchedule, error) {
	var r struct {
		Schedules []BackupSchedule `json:"schedules"`
	}
	return r.Schedules, c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/backup-schedules", nil, &r)
}

// PutBackupSchedule upserts the schedule for source unconditionally (no
// server-side default rewriting — what's sent is what gets stored). source
// is url.PathEscape'd: backup sources can contain slashes or spaces (e.g.
// "db/nightly"), and the raw string would otherwise split the URL path.
func (c *Client) PutBackupSchedule(ctx context.Context, projectID, source string, everySeconds, graceSeconds int64) (*BackupSchedule, error) {
	var r struct {
		Schedule BackupSchedule `json:"schedule"`
	}
	body := struct {
		ExpectedEverySeconds int64 `json:"expected_every_seconds"`
		GraceWindowSeconds   int64 `json:"grace_window_seconds"`
	}{everySeconds, graceSeconds}
	path := "/api/v1/projects/" + projectID + "/backup-schedules/" + url.PathEscape(source)
	if err := c.do(ctx, http.MethodPut, path, body, &r); err != nil {
		return nil, err
	}
	return &r.Schedule, nil
}

// DeleteBackupSchedule deletes the schedule for source (url.PathEscape'd —
// see PutBackupSchedule).
func (c *Client) DeleteBackupSchedule(ctx context.Context, projectID, source string) error {
	path := "/api/v1/projects/" + projectID + "/backup-schedules/" + url.PathEscape(source)
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// ListAPIKeys lists the org's API keys. Owner/admin only: a responder
// session or a `kops_` bearer gets 403 "insufficient role".
func (c *Client) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	var r struct {
		APIKeys []APIKey `json:"api_keys"`
	}
	return r.APIKeys, c.do(ctx, http.MethodGet, "/api/v1/apikeys", nil, &r)
}

// CreateAPIKey mints a new API key and returns its plaintext token — the
// server returns it exactly once and never again after this call. Owner/admin
// only.
func (c *Client) CreateAPIKey(ctx context.Context, name string) (token string, key *APIKey, err error) {
	var r struct {
		APIKey APIKey `json:"api_key"`
		Token  string `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apikeys", map[string]string{"name": name}, &r); err != nil {
		return "", nil, err
	}
	return r.Token, &r.APIKey, nil
}

// RevokeAPIKey revokes API key id. Owner/admin only.
func (c *Client) RevokeAPIKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/apikeys/"+id, nil, nil)
}

// Login authenticates against POST /api/v1/auth/login and returns a Client
// configured to send the resulting session on every subsequent request as
// `Cookie: sess=<signed_cookie>`, instead of a Bearer token — the JSON login
// endpoint returns the session in the response body, not via Set-Cookie.
// Used by `kissops-cli login` to establish a session before any `kops_` API key
// exists (so it can mint one via CreateAPIKey).
func Login(ctx context.Context, baseURL, email, password string) (*Client, error) {
	c := New(baseURL, "")
	var r struct {
		SignedCookie string `json:"signed_cookie"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/login",
		map[string]string{"email": email, "password": password}, &r); err != nil {
		return nil, err
	}
	if r.SignedCookie == "" {
		return nil, fmt.Errorf("login: server returned no session cookie")
	}
	c.SessionCookie = r.SignedCookie
	return c, nil
}

// Logout revokes the session a prior Login established.
func (c *Client) Logout(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/auth/logout", nil, nil)
}
