// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestClient_ErrorStatusIsTyped checks that an HTTP error status comes back as
// a *StatusError holding the code and the server's message, and that its text
// stays "HTTP <code>: <message>".
func TestClient_ErrorStatusIsTyped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"insufficient role"}`))
	}))
	t.Cleanup(srv.Close)

	_, _, err := New(srv.URL, "kops_testtoken").CreateAPIKey(context.Background(), "ci")
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want a *StatusError", err, err)
	}
	if se.Code != http.StatusForbidden || se.Message != "insufficient role" {
		t.Errorf("StatusError = %+v, want code 403, message %q", *se, "insufficient role")
	}
	if want := "HTTP 403: insufficient role"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
}

// TestClient_MalformedResponseHidesBody checks that a 2xx body the client
// cannot decode is not echoed in the error: it may hold a session cookie or a
// plaintext token.
func TestClient_MalformedResponseHidesBody(t *testing.T) {
	const body = `{"token": "kops_plaintextsecret", "api_key": [`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	_, _, err := New(srv.URL, "kops_testtoken").CreateAPIKey(context.Background(), "ci")
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if strings.Contains(err.Error(), "kops_plaintextsecret") || strings.Contains(err.Error(), `"api_key"`) {
		t.Errorf("the error echoes the response body: %q", err)
	}
	if !strings.Contains(err.Error(), "HTTP 200") {
		t.Errorf("err = %q, want it to name the status (HTTP 200)", err)
	}
}
