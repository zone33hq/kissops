// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/domain"
)

// addReadTools registers the read tools. kissops_whoami and kissops_status
// need no signal. Every other tool is listed only when the key holds its
// signal, which keeps the surface small and accurate. That is presentation,
// not enforcement: the server checks signal and project on every call (D6).
func addReadTools(s *mcp.Server, api *apiclient.Client, signals []string) {
	has := func(sig string) bool { return slices.Contains(signals, sig) }

	addRead(s, "kissops_whoami", "Agent key scope",
		"The agent key in use: its name, access, privacy (pseudonymize or raw), the projects and signals it can read now, and when it expires.",
		nil,
		func(ctx context.Context, call apiclient.AgentCall, _ struct{}) (json.RawMessage, error) {
			_, body, err := api.AgentWhoami(ctx, call)
			return body, err
		})
	addRead(s, "kissops_status", "Status overview",
		"Start here. One call to orient: open alerts (count and the 5 most recent), open error groups seen in the last 24h (new first, with events_24h and events_prev_24h), late or down monitors, hosts offline or with a disk above 90%, and the last release seen. Sections the key has no signal for are left out.",
		nil, api.AgentStatus)
	if has(domain.SignalAlerts) {
		addRead(s, "kissops_alerts_list", "List alerts",
			"Alerts, most recently fired first. Each has evidence to follow up: the monitor or the error group_key.",
			nil, api.AgentAlerts)
		addRead(s, "kissops_alert_get", "Get an alert",
			"One alert with its payload and timeline.",
			[]string{"id"}, api.AgentAlert)
	}
	if has(domain.SignalErrors) {
		addRead(s, "kissops_errors_list", "List error groups",
			"Error groups (grouped exceptions), newest activity first: title, culprit, status, first and last seen, event count.",
			nil, api.AgentGroups)
		addRead(s, "kissops_error_get", "Get an error group",
			"One error group with its latest events (exception, stack frames with code context and variables, breadcrumbs, request, tags, extra, user pseudonyms), the releases seen and its timeline.",
			[]string{"group_key"}, api.AgentGroup)
	}
	if cats := logCategories(signals); len(cats) > 0 {
		readable := " This key can read: " + strings.Join(cats, ", ") + "."
		addRead(s, "kissops_logs_search", "Search logs",
			"Log lines, newest first, from the last 24h unless since is given. Without category, every category the key can read."+readable,
			nil, api.AgentLogs)
		addRead(s, "kissops_logs_context", "Log context",
			"The 20 log lines before and after one line, from the same project, category and source."+readable,
			[]string{"project", "category", "ts"}, api.AgentLogContext)
	}
	if has(domain.SignalMonitors) {
		addRead(s, "kissops_monitors_list", "List monitors",
			"Uptime and cron monitors with their state (for example ok, late or down), last ping, next due time, last status and duration.",
			nil, api.AgentMonitors)
	}
	if has(domain.SignalHosts) {
		addRead(s, "kissops_hosts_list", "List hosts",
			"Hosts running the KissOPS agent with their latest vitals (CPU, memory, swap, disk, inodes, network, containers) and whether they are offline.",
			nil, api.AgentHosts)
	}
}

// addRead registers a read-only tool that sends its typed input to fetch and
// returns the server's JSON unchanged: as text, and as structuredContent. An
// error from the agent API becomes a tool error carrying the server's code
// and message (see errorResult).
//
// The SDK infers the input schema from In (fields without omitempty are
// required, undeclared arguments are refused) and validates every call
// against it before the handler runs. Out is any, so the SDK declares no
// output schema and leaves Content and StructuredContent as set here.
//
// minLen1 names required string properties of In that must additionally be
// non-empty (an id, a key: an empty value is never meaningful and would
// otherwise burn a call to the agent API only to be refused there) — see
// requireNonEmpty.
func addRead[In any](s *mcp.Server, name, title, description string, minLen1 []string,
	fetch func(context.Context, apiclient.AgentCall, In) (json.RawMessage, error)) {
	tool := &mcp.Tool{
		Name:        name,
		Title:       title,
		Description: description,
		Annotations: &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true},
	}
	if len(minLen1) > 0 {
		tool.InputSchema = requireNonEmpty[In](minLen1...)
	}
	mcp.AddTool(s, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		body, err := fetch(ctx, apiclient.AgentCall{Tool: name, Client: clientName(req)}, in)
		if err != nil {
			return errorResult(err), nil, nil
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(body)}},
			StructuredContent: body,
		}, nil, nil
	})
}

// requireNonEmpty infers In's JSON schema (the same inference mcp.AddTool
// would otherwise do on our behalf) and sets minLength:1 on each named
// property, so the SDK itself refuses {"id":""} with a clean "validating
// \"arguments\"" error before the handler runs — the go-sdk's "jsonschema"
// struct tag carries only a description (Minor 10), so this is the SDK's
// equivalent: a schema built the same way, patched with the one keyword the
// tag can't express. It panics on a name with no matching property: a bug
// in this package's call sites, never a value from an MCP client.
func requireNonEmpty[In any](names ...string) *jsonschema.Schema {
	sch, err := jsonschema.ForType(reflect.TypeFor[In](), &jsonschema.ForOptions{})
	if err != nil {
		panic(fmt.Sprintf("requireNonEmpty[%T]: %v", *new(In), err))
	}
	for _, name := range names {
		p, ok := sch.Properties[name]
		if !ok {
			panic(fmt.Sprintf("requireNonEmpty[%T]: no property %q in the inferred schema", *new(In), name))
		}
		p.MinLength = jsonschema.Ptr(1)
	}
	return sch
}

// clientName is the X-KissOPS-Client hint: the MCP client's name/version as
// it announced itself, or "unknown". The client's self-reported name and
// version are untrusted input, so the result is sanitized (Minor 5) before
// it ever reaches an HTTP header.
func clientName(req *mcp.CallToolRequest) string {
	ci := req.ClientInfo()
	switch {
	case ci == nil || ci.Name == "":
		return "unknown"
	case ci.Version == "":
		return sanitizeClientHeader(ci.Name)
	}
	return sanitizeClientHeader(ci.Name + "/" + ci.Version)
}

// sanitizeClientHeader strips control characters (CR, LF, and anything else
// below 0x20 or 0x7F) and caps the result at 100 bytes, so a malformed or
// oversized MCP client name/version can never break the X-KissOPS-Client
// header (net/http refuses a request whose header value has a CR or LF) or
// bloat every request and audit row.
func sanitizeClientHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 100 {
		out = strings.ToValidUTF8(out[:100], "")
	}
	return out
}

// errorResult is the tool error for err. An agent API answer becomes its
// apiclient.AgentError JSON (status, error, message, signal,
// retry_after_seconds), so the agent can act on the code. Anything else,
// such as a network failure, is its text.
func errorResult(err error) *mcp.CallToolResult {
	res := &mcp.CallToolResult{IsError: true}
	text := err.Error()
	var ae *apiclient.AgentError
	if errors.As(err, &ae) {
		if b, mErr := json.Marshal(ae); mErr == nil {
			text = string(b)
			res.StructuredContent = json.RawMessage(b)
		}
	}
	res.Content = []mcp.Content{&mcp.TextContent{Text: text}}
	return res
}

// logCategories returns the log categories among signals: "logs:app" gives "app".
func logCategories(signals []string) []string {
	var cats []string
	for _, sig := range signals {
		if c, ok := strings.CutPrefix(sig, "logs:"); ok {
			cats = append(cats, c)
		}
	}
	return cats
}
