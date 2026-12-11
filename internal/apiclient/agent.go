// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// agentMaxBody caps an agent API response at 8 MB. A tool result carries the
// body twice — once as TextContent, once as StructuredContent — so the two
// together must still fit under the MCP stdio transport's 16 MB line limit.
const agentMaxBody = 8 << 20

// AgentCall names who a request to the agent API is made for. Both values are
// display-only hints the server stores in its agent audit log; the route it
// executed stays the source of truth.
type AgentCall struct {
	Tool   string // sent as X-KissOPS-Tool, e.g. kissops_logs_search
	Client string // sent as X-KissOPS-Client, e.g. claude-code/2.1.0
}

// AgentError is an error answer of the agent API: the HTTP status, the
// server's error code and message, the signal a 403 signal_not_granted names,
// and the Retry-After seconds of a 429.
type AgentError struct {
	Status            int    `json:"status"`
	Code              string `json:"error"`
	Message           string `json:"message"`
	Signal            string `json:"signal,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
}

// Error is "HTTP <status> <code>: <message>", with the retry delay of a 429.
func (e *AgentError) Error() string {
	s := fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
	if e.RetryAfterSeconds > 0 {
		s += fmt.Sprintf(" (retry after %ds)", e.RetryAfterSeconds)
	}
	return s
}

// AgentGet GETs /api/v1/agent/{path}?{query} with the client's agent key and
// returns the response body exactly as the server sent it. An HTTP error
// status is an *AgentError; a redirect or a body that is not JSON is an
// error naming the likely cause.
func (c *Client) AgentGet(ctx context.Context, call AgentCall, path string, query url.Values) (json.RawMessage, error) {
	if err := checkAgentScheme(c.BaseURL); err != nil {
		return nil, err
	}
	u := c.BaseURL + "/api/v1/agent/" + path
	if enc := query.Encode(); enc != "" {
		u += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if call.Tool != "" {
		req.Header.Set("X-KissOPS-Tool", call.Tool)
	}
	if call.Client != "" {
		req.Header.Set("X-KissOPS-Client", call.Client)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, agentMaxBody+1))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, fmt.Errorf("HTTP %d: unexpected redirect to %s (wrong host, or http instead of https?)",
			resp.StatusCode, resp.Header.Get("Location"))
	case resp.StatusCode >= 400:
		return nil, agentErrorOf(resp, body)
	case len(body) > agentMaxBody:
		return nil, fmt.Errorf("the response to GET /api/v1/agent/%s is larger than %d MB", path, agentMaxBody>>20)
	case !json.Valid(body):
		return nil, fmt.Errorf("the response to GET /api/v1/agent/%s is not JSON (wrong host, or a server without the agent API?)", path)
	}
	return body, nil
}

// checkAgentScheme refuses to send an agent key to a plain-http base URL,
// unless the host is loopback (local dev or a test server): an agent key
// must never cross a real network in the clear. This is deliberately scoped
// to the agent API helpers in this file, not the shared do() in client.go
// that also serves `kissops-cli apply` — that older path is unchanged.
func checkAgentScheme(baseURL string) error {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || isLoopbackHost(u.Host) {
		return nil
	}
	return fmt.Errorf("refusing to send an agent key over plain http to %s; use https", u.Redacted())
}

// isLoopbackHost reports whether host (a URL's Host, optionally with a
// :port) names localhost or an address in 127.0.0.0/8 or ::1.
func isLoopbackHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// agentErrorOf reads the {"error","message","signal"} body of an error
// answer. A body that is not that JSON, such as a proxy's HTML page, becomes
// code http_<status> with the body, trimmed, as the message.
func agentErrorOf(resp *http.Response, body []byte) *AgentError {
	e := &AgentError{}
	if json.Unmarshal(body, e) != nil || e.Code == "" {
		msg := strings.ToValidUTF8(strings.TrimSpace(string(body)), "")
		if len(msg) > 200 {
			msg = msg[:200]
		}
		e = &AgentError{Code: "http_" + strconv.Itoa(resp.StatusCode), Message: msg}
	}
	e.Status = resp.StatusCode
	if resp.StatusCode == http.StatusTooManyRequests {
		e.RetryAfterSeconds = 1
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			e.RetryAfterSeconds = n
		}
	}
	return e
}

// valuesOf builds a query from name, value pairs, leaving out empty values.
func valuesOf(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	return v
}

// itoa is strconv.Itoa, with 0 as "" so valuesOf leaves it out.
func itoa(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// AgentProject is a project in a whoami answer.
type AgentProject struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// AgentWhoami mirrors GET /api/v1/agent/whoami: the key and what it can do
// now, after its owner's current rights are applied.
type AgentWhoami struct {
	KeyID     string         `json:"key_id"`
	Name      string         `json:"name"`
	Owner     string         `json:"owner"`
	Access    string         `json:"access"`
	Privacy   string         `json:"privacy"`
	Projects  []AgentProject `json:"projects"`
	Signals   []string       `json:"signals"`
	ExpiresAt time.Time      `json:"expires_at"`
}

// The query structs below mirror the agent routes' query parameters. Their
// json and jsonschema tags are also the input schemas of the kissops-cli mcp
// tools (internal/mcpserver): one struct per route, no translation layer.
// The server validates every value (D6); these types only carry them.

// AgentProjectQuery is the query of the routes that take only ?project=.
type AgentProjectQuery struct {
	Project string `json:"project,omitempty" jsonschema:"project slug or id; omit for every project in the key's scope"`
}

// AgentAlertsQuery is GET /api/v1/agent/alerts's query.
type AgentAlertsQuery struct {
	Project string `json:"project,omitempty" jsonschema:"project slug or id; omit for every project in the key's scope"`
	Status  string `json:"status,omitempty" jsonschema:"open, acked, resolved or any (default any)"`
	Since   string `json:"since,omitempty" jsonschema:"only alerts last fired at or after this: a duration back from now (90m, 24h, 7d) or an RFC3339 time"`
	Until   string `json:"until,omitempty" jsonschema:"only alerts last fired before this: a duration back from now or an RFC3339 time"`
	Cursor  string `json:"cursor,omitempty" jsonschema:"next_cursor from the previous page"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, 1 to 200 (default 50)"`
}

// AgentAlertQuery names one alert.
type AgentAlertQuery struct {
	ID string `json:"id" jsonschema:"alert id, from kissops_alerts_list or kissops_status"`
}

// AgentGroupsQuery is GET /api/v1/agent/groups's query.
type AgentGroupsQuery struct {
	Project string `json:"project,omitempty" jsonschema:"project slug or id; omit for every project in the key's scope"`
	Status  string `json:"status,omitempty" jsonschema:"open, resolved, muted or any (default: every status)"`
	Q       string `json:"q,omitempty" jsonschema:"text to search in group titles"`
	Since   string `json:"since,omitempty" jsonschema:"only groups seen at or after this: a duration back from now (90m, 24h, 7d) or an RFC3339 time"`
	Cursor  string `json:"cursor,omitempty" jsonschema:"next_cursor from the previous page"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, 1 to 200 (default 50)"`
}

// AgentGroupQuery names one error group.
type AgentGroupQuery struct {
	GroupKey string `json:"group_key" jsonschema:"group_key from kissops_errors_list or kissops_status"`
	Project  string `json:"project,omitempty" jsonschema:"project slug or id, to narrow the lookup"`
	Events   int    `json:"events,omitempty" jsonschema:"how many latest events to include, 1 to 20 (default 5)"`
}

// AgentLogsQuery is GET /api/v1/agent/logs's query.
type AgentLogsQuery struct {
	Project  string `json:"project,omitempty" jsonschema:"project slug or id; omit for every project in the key's scope"`
	Category string `json:"category,omitempty" jsonschema:"app, access or audit; omit for every category the key can read"`
	Level    string `json:"level,omitempty" jsonschema:"log level, e.g. error"`
	Q        string `json:"q,omitempty" jsonschema:"text to search in log lines"`
	Since    string `json:"since,omitempty" jsonschema:"a duration back from now (90m, 24h, 7d) or an RFC3339 time (default 24h)"`
	Until    string `json:"until,omitempty" jsonschema:"a duration back from now or an RFC3339 time"`
	Cursor   string `json:"cursor,omitempty" jsonschema:"next_cursor from the previous page"`
	Limit    int    `json:"limit,omitempty" jsonschema:"page size, 1 to 200 (default 50)"`
}

// AgentLogContextQuery is GET /api/v1/agent/logs/context's query.
type AgentLogContextQuery struct {
	Project  string `json:"project" jsonschema:"project slug or id of the log line"`
	Category string `json:"category" jsonschema:"app, access or audit: the log line's category"`
	Source   string `json:"source,omitempty" jsonschema:"the log line's source"`
	TS       string `json:"ts" jsonschema:"the log line's ts, an RFC3339 time"`
}

// AgentWhoami calls GET /api/v1/agent/whoami and returns the decoded answer
// and its body as sent.
func (c *Client) AgentWhoami(ctx context.Context, call AgentCall) (*AgentWhoami, json.RawMessage, error) {
	body, err := c.AgentGet(ctx, call, "whoami", nil)
	if err != nil {
		return nil, nil, err
	}
	var w AgentWhoami
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, nil, fmt.Errorf("the whoami answer is not the JSON this client expects: %w", err)
	}
	return &w, body, nil
}

// AgentStatus calls GET /api/v1/agent/status.
func (c *Client) AgentStatus(ctx context.Context, call AgentCall, q AgentProjectQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "status", valuesOf("project", q.Project))
}

// AgentAlerts calls GET /api/v1/agent/alerts.
func (c *Client) AgentAlerts(ctx context.Context, call AgentCall, q AgentAlertsQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "alerts", valuesOf("project", q.Project, "status", q.Status,
		"since", q.Since, "until", q.Until, "cursor", q.Cursor, "limit", itoa(q.Limit)))
}

// AgentAlert calls GET /api/v1/agent/alerts/{id}.
func (c *Client) AgentAlert(ctx context.Context, call AgentCall, q AgentAlertQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "alerts/"+url.PathEscape(q.ID), nil)
}

// AgentGroups calls GET /api/v1/agent/groups.
func (c *Client) AgentGroups(ctx context.Context, call AgentCall, q AgentGroupsQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "groups", valuesOf("project", q.Project, "status", q.Status,
		"q", q.Q, "since", q.Since, "cursor", q.Cursor, "limit", itoa(q.Limit)))
}

// AgentGroup calls GET /api/v1/agent/groups/{group_key}.
func (c *Client) AgentGroup(ctx context.Context, call AgentCall, q AgentGroupQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "groups/"+url.PathEscape(q.GroupKey), valuesOf("project", q.Project, "events", itoa(q.Events)))
}

// AgentLogs calls GET /api/v1/agent/logs.
func (c *Client) AgentLogs(ctx context.Context, call AgentCall, q AgentLogsQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "logs", valuesOf("project", q.Project, "category", q.Category, "level", q.Level,
		"q", q.Q, "since", q.Since, "until", q.Until, "cursor", q.Cursor, "limit", itoa(q.Limit)))
}

// AgentLogContext calls GET /api/v1/agent/logs/context.
func (c *Client) AgentLogContext(ctx context.Context, call AgentCall, q AgentLogContextQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "logs/context", valuesOf("project", q.Project, "category", q.Category,
		"source", q.Source, "ts", q.TS))
}

// AgentMonitors calls GET /api/v1/agent/monitors.
func (c *Client) AgentMonitors(ctx context.Context, call AgentCall, q AgentProjectQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "monitors", valuesOf("project", q.Project))
}

// AgentHosts calls GET /api/v1/agent/hosts.
func (c *Client) AgentHosts(ctx context.Context, call AgentCall, q AgentProjectQuery) (json.RawMessage, error) {
	return c.AgentGet(ctx, call, "hosts", valuesOf("project", q.Project))
}
