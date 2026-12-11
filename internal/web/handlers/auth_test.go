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

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeAuthMeta struct {
	user *domain.User
	err  error
}

func (f *fakeAuthMeta) GetUserByEmail(_ context.Context, _ string) (*domain.User, error) {
	return f.user, f.err
}
func (f *fakeAuthMeta) CreateSession(_ context.Context, _ *domain.Session) error { return nil }
func (f *fakeAuthMeta) RevokeSession(_ context.Context, _ string) error          { return nil }

// loginTpl mirrors the parts of templates/login.html the test cares about:
// the email value attribute and the error paragraph.
const loginTpl = `{{define "base"}}{{template "content" .}}{{end}}` +
	`{{define "content"}}{{if .Error}}<p>{{.Error}}</p>{{end}}` +
	`<input name="email" value="{{.Email}}">{{end}}`

func newAuthDeps(meta AuthMetaStore) *AuthDeps {
	t := template.Must(template.New("login").Parse(loginTpl))
	return &AuthDeps{
		Meta:      meta,
		Templates: map[string]*template.Template{"login": t},
	}
}

func TestHandleLogin_PreservesEmailOnUnknownUser(t *testing.T) {
	deps := newAuthDeps(&fakeAuthMeta{err: errors.New("not found")})
	form := url.Values{"email": {"agency@example.com"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	deps.HandleLogin(w, req)

	body := w.Body.String()
	if !strings.Contains(body, `value="agency@example.com"`) {
		t.Fatalf("expected email preserved in form, got: %s", body)
	}
	if !strings.Contains(body, "Invalid email or password") {
		t.Fatalf("expected error message, got: %s", body)
	}
}

func TestHandleLogin_PreservesEmailOnBadPassword(t *testing.T) {
	hash := []byte("$2a$10$invalidbcrypthashwillfailcomparepad000000000000000000000000")
	deps := newAuthDeps(&fakeAuthMeta{user: &domain.User{PasswordHash: hash}})
	form := url.Values{"email": {"agency@example.com"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	deps.HandleLogin(w, req)

	body := w.Body.String()
	if !strings.Contains(body, `value="agency@example.com"`) {
		t.Fatalf("expected email preserved in form, got: %s", body)
	}
}
