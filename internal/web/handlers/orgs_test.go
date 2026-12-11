// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
)

// fakeOrgsMeta is an in-memory OrgsMetaStore for handler-level tests: no
// storage engine, just enough behaviour to drive Create/Switch and observe
// what they did.
type fakeOrgsMeta struct {
	orgs         map[domain.UserID][]domain.OrgMembership
	countOwned   int
	countCreated int
	createErr    error
	created      *domain.Org
}

func (f *fakeOrgsMeta) ListOrgsForUser(_ context.Context, userID domain.UserID) ([]domain.OrgMembership, error) {
	return f.orgs[userID], nil
}
func (f *fakeOrgsMeta) CountOrgsOwned(_ context.Context, _ domain.UserID) (int, error) {
	return f.countOwned, nil
}
func (f *fakeOrgsMeta) CountOrgsCreatedSince(_ context.Context, _ domain.UserID, _ time.Time) (int, error) {
	return f.countCreated, nil
}
func (f *fakeOrgsMeta) CreateOrgWithOwner(_ context.Context, o *domain.Org, _ domain.UserID, _ *domain.RetentionPolicy) error {
	if f.createErr != nil {
		return f.createErr
	}
	cp := *o
	f.created = &cp
	return nil
}

// buildTestOrgsTemplates returns a minimal "org_new" template whose base
// surfaces .Error in the body, the way orgs_new.html/base.html do, so a test
// can assert on the exact error string a response renders.
func buildTestOrgsTemplates() map[string]*template.Template {
	const baseHTML = `{{define "base"}}<!DOCTYPE html><html><body>{{if .Error}}<div class="error">{{.Error}}</div>{{end}}{{block "content" .}}{{end}}</body></html>{{end}}`
	const orgNewHTML = `{{define "content"}}{{end}}`
	t, err := template.New("").Parse(baseHTML)
	if err != nil {
		panic(err)
	}
	t, err = t.Parse(orgNewHTML)
	if err != nil {
		panic(err)
	}
	return map[string]*template.Template{"org_new": t}
}

func newTestOrgsHandler(meta OrgsMetaStore) *OrgsHandler {
	return NewOrgsHandler(meta, auth.NewSigner([]byte("k")), buildTestOrgsTemplates())
}

func postOrgsCreate(t *testing.T, h *OrgsHandler, name string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/orgs", strings.NewReader(url.Values{"name": {name}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(auth.WithUserForTest(context.Background(), "u_1"))
	rec := httptest.NewRecorder()
	h.Create(rec, req)
	return rec
}

// TestCreate_StoreErrorNotLeaked pins finding #1: a raw store error (which,
// for CreateOrgWithOwner, can carry "compensating delete: …" — see
// sqlstore.MetaStore.CreateOrgWithOwner) must never reach the response body.
// The user gets a generic message; the detail is for the logs only.
func TestCreate_StoreErrorNotLeaked(t *testing.T) {
	meta := &fakeOrgsMeta{createErr: errors.New("compensating delete: sql: database disk image is malformed")}
	h := newTestOrgsHandler(meta)

	rec := postOrgsCreate(t, h, "Acme")

	body := rec.Body.String()
	if strings.Contains(body, "compensating delete") {
		t.Fatalf("response leaks raw store error: %s", body)
	}
	if !strings.Contains(body, "Could not create organization, try again") {
		t.Fatalf("response missing generic error message: %s", body)
	}
}

// TestCreate_NameValidation covers O10 plus finding #7: invalid UTF-8 and
// control runes are rejected with the same length-validation message, and a
// name of exactly 64 (multibyte) runes is the accepted boundary.
func TestCreate_NameValidation(t *testing.T) {
	const wantMsg = "Name must be 1 to 64 characters"

	cases := []struct {
		name    string
		orgName string
		wantErr bool
	}{
		{"empty", "", true},
		{"whitespace only", "   ", true},
		{"too long: 65 runes", strings.Repeat("é", 65), true},
		{"boundary ok: 64 multibyte runes", strings.Repeat("é", 64), false},
		{"invalid utf8", "Acme\xff\xfe", true},
		{"contains NUL", "Acme\x00Corp", true},
		{"contains newline", "Acme\nCorp", true},
		{"plain ok", "Acme", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := &fakeOrgsMeta{}
			h := newTestOrgsHandler(meta)

			rec := postOrgsCreate(t, h, tc.orgName)
			body := rec.Body.String()

			if tc.wantErr {
				if !strings.Contains(body, wantMsg) {
					t.Fatalf("want validation error %q, got body: %s", wantMsg, body)
				}
				if meta.created != nil {
					t.Fatalf("CreateOrgWithOwner called for an invalid name %q: %+v", tc.orgName, meta.created)
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (re-rendered form)", rec.Code)
				}
				return
			}

			if meta.created == nil {
				t.Fatalf("CreateOrgWithOwner not called for a valid name %q; body: %s", tc.orgName, body)
			}
			if meta.created.Name != strings.TrimSpace(tc.orgName) {
				t.Fatalf("created org Name = %q, want %q", meta.created.Name, strings.TrimSpace(tc.orgName))
			}
		})
	}
}
