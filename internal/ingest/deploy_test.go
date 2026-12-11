// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

type fakeDeployStore struct {
	deploys  []domain.Deploy
	snoozes  []time.Time
	snoozeOK []domain.ProjectID
	orgCtx   []domain.OrgID
	err      error
}

func (f *fakeDeployStore) RecordDeploy(ctx context.Context, d *domain.Deploy) error {
	if f.err != nil {
		return f.err
	}
	f.deploys = append(f.deploys, *d)
	if o, ok := tenant.From(ctx); ok {
		f.orgCtx = append(f.orgCtx, o)
	}
	return nil
}

func (f *fakeDeployStore) ExtendProjectSnooze(_ context.Context, _ domain.OrgID, p domain.ProjectID, until time.Time) error {
	f.snoozes = append(f.snoozes, until)
	f.snoozeOK = append(f.snoozeOK, p)
	return nil
}

func deployReq(method, target, token string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func newDeployFixture() (*DeployHandler, *fakeDeployStore) {
	tok := &domain.IngestToken{Token: "tok-abc", OrgID: "o1", ProjectID: "p1"}
	st := &fakeDeployStore{}
	return NewDeployHandler(&fakePingTokens{tok: tok}, st), st
}

func TestDeploy_AuthFailures(t *testing.T) {
	revoked := time.Now()
	pub := &domain.IngestToken{Token: "pub", OrgID: "o1", ProjectID: "p1", Kind: domain.TokenKindPublic}
	rev := &domain.IngestToken{Token: "rev", OrgID: "o1", ProjectID: "p1", RevokedAt: &revoked}
	for name, c := range map[string]struct {
		tok    *domain.IngestToken
		bearer string
	}{
		"missing": {nil, ""},
		"invalid": {nil, "nope"},
		"revoked": {rev, "rev"},
		"public":  {pub, "pub"},
	} {
		st := &fakeDeployStore{}
		h := NewDeployHandler(&fakePingTokens{tok: c.tok}, st)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, deployReq("POST", "/v1/deploys?snooze=5m", c.bearer))
		if w.Code != http.StatusUnauthorized || len(st.deploys) != 0 || len(st.snoozes) != 0 {
			t.Errorf("%s: code=%d deploys=%d snoozes=%d", name, w.Code, len(st.deploys), len(st.snoozes))
		}
	}
}

func TestDeploy_MethodNotAllowed(t *testing.T) {
	h, st := newDeployFixture()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("GET", "/v1/deploys", "tok-abc"))
	if w.Code != http.StatusMethodNotAllowed || len(st.deploys) != 0 {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestDeploy_NoParams(t *testing.T) {
	h, st := newDeployFixture()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys", "tok-abc"))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "ok" {
		t.Fatalf("code=%d body=%q", w.Code, w.Body.String())
	}
	if len(st.deploys) != 1 || st.deploys[0].Release != "" || len(st.snoozes) != 0 {
		t.Fatalf("deploys=%+v snoozes=%v", st.deploys, st.snoozes)
	}
}

func TestDeploy_ReleaseAndSnooze(t *testing.T) {
	h, st := newDeployFixture()
	before := time.Now()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys?release=abc123&snooze=5m", "tok-abc"))
	if w.Code != http.StatusOK {
		t.Fatalf("code=%d", w.Code)
	}
	if len(st.deploys) != 1 {
		t.Fatalf("deploys=%d", len(st.deploys))
	}
	d := st.deploys[0]
	if d.OrgID != "o1" || d.ProjectID != "p1" || d.Release != "abc123" {
		t.Fatalf("deploy=%+v", d)
	}
	if len(st.orgCtx) != 1 || st.orgCtx[0] != "o1" {
		t.Fatalf("tenant scope not bound: %v", st.orgCtx)
	}
	if len(st.snoozes) != 1 || st.snoozeOK[0] != "p1" {
		t.Fatalf("snoozes=%v", st.snoozes)
	}
	if got := st.snoozes[0]; got.Before(before.Add(5*time.Minute)) || got.After(time.Now().Add(5*time.Minute)) {
		t.Fatalf("snooze until=%v", got)
	}
}

func TestDeploy_FormBodyAndBasicAuth(t *testing.T) {
	h, st := newDeployFixture()
	req := httptest.NewRequest("POST", "/v1/deploys", strings.NewReader("release=v9&snooze=1m"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("tok-abc", "")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || len(st.deploys) != 1 || st.deploys[0].Release != "v9" || len(st.snoozes) != 1 {
		t.Fatalf("code=%d deploys=%+v snoozes=%v", w.Code, st.deploys, st.snoozes)
	}
}

func TestDeploy_BadSnoozeRecordsNothing(t *testing.T) {
	for _, s := range []string{"31m", "0", "0s", "-1m", "abc", "1h"} {
		h, st := newDeployFixture()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, deployReq("POST", "/v1/deploys?release=x&snooze="+s, "tok-abc"))
		if w.Code != http.StatusBadRequest || len(st.deploys) != 0 || len(st.snoozes) != 0 {
			t.Errorf("snooze=%s code=%d deploys=%d snoozes=%d", s, w.Code, len(st.deploys), len(st.snoozes))
		}
	}
}

func TestDeploy_SnoozeBoundaryAccepted(t *testing.T) {
	h, st := newDeployFixture()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys?snooze=30m", "tok-abc"))
	if w.Code != http.StatusOK || len(st.snoozes) != 1 {
		t.Fatalf("code=%d", w.Code)
	}
}

func TestDeploy_ReleaseSanitised(t *testing.T) {
	h, st := newDeployFixture()
	long := strings.Repeat("é", 300)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys?release="+long, "tok-abc"))
	if got := []rune(st.deploys[0].Release); len(got) != 200 {
		t.Fatalf("len=%d want 200 runes", len(got))
	}

	h, st = newDeployFixture()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys?release=%20%20v1%0A%1b[31m.2%09%20", "tok-abc"))
	if got := st.deploys[0].Release; got != "v1[31m.2" {
		t.Fatalf("release=%q", got)
	}
}

func TestDeploy_StorageErrorIs500WithoutDetail(t *testing.T) {
	h, st := newDeployFixture()
	st.err = errors.New("secret sqlite detail")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deployReq("POST", "/v1/deploys?snooze=5m", "tok-abc"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "secret") || len(st.snoozes) != 0 {
		t.Fatalf("code=%d body=%q", w.Code, w.Body.String())
	}
}

func TestDeploy_OversizedBodyRefused(t *testing.T) {
	h, st := newDeployFixture()
	req := httptest.NewRequest("POST", "/v1/deploys", strings.NewReader("release="+strings.Repeat("a", 10000)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer tok-abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code < 400 || w.Code >= 500 || len(st.deploys) != 0 || len(st.snoozes) != 0 {
		t.Fatalf("code=%d deploys=%d", w.Code, len(st.deploys))
	}
}
