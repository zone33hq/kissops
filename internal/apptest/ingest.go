// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

// Ingest drives the token-authenticated ingest endpoints (no session cookie —
// auth is the token in the request itself).
type Ingest struct {
	app *App
}

// Envelope POSTs a Sentry-format envelope to /api/{project_id}/envelope/,
// authenticated via X-Sentry-Auth. The {project_id} path segment is ignored
// by the handler — it resolves the org/project from the token — so it is
// always "1" here.
func (i *Ingest) Envelope(token string, raw []byte) *Resp {
	return i.sentryPost("/api/1/envelope/", token, raw)
}

// Store POSTs a legacy single-event Sentry payload to /api/{project_id}/store/.
func (i *Ingest) Store(token string, raw []byte) *Resp {
	return i.sentryPost("/api/1/store/", token, raw)
}

// Ping POSTs a cron-style heartbeat to /ping/{token}.
func (i *Ingest) Ping(token string) *Resp {
	req := httptest.NewRequest(http.MethodPost, "/ping/"+token, nil)
	return i.do(req)
}

// Deploy POSTs a deploy marker to /v1/deploys with the project's ingest token,
// form-encoded, exactly as a deploy script does. `snooze` opens a declared
// maintenance window.
func (i *Ingest) Deploy(token string, form url.Values) *Resp {
	req := httptest.NewRequest(http.MethodPost, "/v1/deploys", strings.NewReader(form.Encode()))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return i.do(req)
}

// Logs POSTs a batch of log events to /v1/logs/{category}, authenticated via
// a bearer token.
func (i *Ingest) Logs(token, category string, body []byte) *Resp {
	req := httptest.NewRequest(http.MethodPost, "/v1/logs/"+category, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return i.do(req)
}

func (i *Ingest) sentryPost(path, token string, raw []byte) *Resp {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_key="+token)
	req.Header.Set("Content-Type", "application/json")
	return i.do(req)
}

// do serves req through the real handler, then flushes whatever async
// aggregation ingest fed (the endpoint-perf TransactionAggregator) so the
// response, and every store read a journey makes right after, see the
// ingested data — no sleeps, no waiting on the flush worker.
func (i *Ingest) do(req *http.Request) *Resp {
	rec := httptest.NewRecorder()
	i.app.Srv.Handler.ServeHTTP(rec, req)
	i.app.FlushIngest()
	return &Resp{Code: rec.Code, Body: rec.Body.String(), Header: rec.Header(), t: i.app.T}
}
