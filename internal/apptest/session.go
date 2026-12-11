// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

// Session drives the real server as one principal: an already-signed "sess"
// cookie value (empty for an anonymous caller). There is no CSRF token to
// thread — the app guards cross-origin writes with http.CrossOriginProtection
// (Sec-Fetch-Site / Origin, not a token), and httptest.NewRequest sets
// neither header, which that guard passes through — so PostForm is a plain
// application/x-www-form-urlencoded POST.
type Session struct {
	app       *App
	cookie    string
	bearer    string // Authorization: Bearer, for App.Bearer sessions
	orgCookie string // already-signed "active_org" cookie value, if any
}

// Cookie returns the raw signed cookie value this Session presents, or "" for
// an anonymous session.
func (s *Session) Cookie() string { return s.cookie }

// WithOrgCookie returns a copy of s that also presents an already-signed
// "active_org" cookie value on every request — for driving a journey across
// a switch (the value is scraped from a Switch/Create response's Set-Cookie
// with setCookieValue and handed back in here).
func (s *Session) WithOrgCookie(v string) *Session {
	cp := *s
	cp.orgCookie = v
	return &cp
}

// Get issues a GET to path.
func (s *Session) Get(path string) *Resp {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	return s.Do(req)
}

// PostForm issues a POST to path with form encoded as the body.
func (s *Session) PostForm(path string, form url.Values) *Resp {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return s.Do(req)
}

// PostJSON issues a POST to path with body marshalled as JSON.
func (s *Session) PostJSON(path string, body any) *Resp {
	s.app.T.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		s.app.T.Fatalf("apptest: marshal JSON body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return s.Do(req)
}

// Do attaches this session's cookie (when non-empty) and serves req through
// the real handler, via httptest — no network, no goroutine.
func (s *Session) Do(req *http.Request) *Resp {
	if s.cookie != "" {
		req.AddCookie(&http.Cookie{Name: "sess", Value: s.cookie})
	}
	if s.orgCookie != "" {
		req.AddCookie(&http.Cookie{Name: "active_org", Value: s.orgCookie})
	}
	if s.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearer)
	}
	rec := httptest.NewRecorder()
	s.app.Srv.Handler.ServeHTTP(rec, req)
	return &Resp{Code: rec.Code, Body: rec.Body.String(), Header: rec.Header(), t: s.app.T}
}
