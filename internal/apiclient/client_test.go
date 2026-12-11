// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apiclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

// TestClient_RedirectIsAnError verifies that New()'s CheckRedirect turns any
// 3xx response into a clear error instead of silently following it (a
// redirect usually means the wrong host, or a server too old to have this
// route).
func TestClient_RedirectIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://old.example.com/api/v1/projects")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, "kops_testtoken")
	_, err := c.ListProjects(context.Background())
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	want := "HTTP 302: unexpected redirect to https://old.example.com/api/v1/projects (wrong host, or a server too old for this CLI?)"
	if err.Error() != want {
		t.Errorf("err = %q, want %q", err.Error(), want)
	}
}

// TestClient_LoginUsesSessionCookie verifies Login posts credentials, then
// returns a Client that authenticates subsequent requests with
// `Cookie: sess=<signed_cookie>` instead of a Bearer token.
func TestClient_LoginUsesSessionCookie(t *testing.T) {
	var gotAuthHeader, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login":
			var body struct {
				Email    string `json:"email"`
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode login body: %v", err)
			}
			if body.Email != "jane@example.com" || body.Password != "hunter2" {
				t.Errorf("login body = %+v, want jane@example.com/hunter2", body)
			}
			if ct := r.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", ct)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"signed_cookie": "sess_1.sig123",
				"user_id":       "usr_1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/projects":
			gotAuthHeader = r.Header.Get("Authorization")
			if c, err := r.Cookie("sess"); err == nil {
				gotCookie = c.Value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": []Project{}})
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	cl, err := Login(context.Background(), srv.URL, "jane@example.com", "hunter2")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := cl.ListProjects(context.Background()); err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if gotCookie != "sess_1.sig123" {
		t.Errorf("sess cookie = %q, want %q", gotCookie, "sess_1.sig123")
	}
	if gotAuthHeader != "" {
		t.Errorf("Authorization header = %q, want empty (session client must not send a bearer token)", gotAuthHeader)
	}
}

// TestClient_LogoutSendsSessionCookie verifies Logout posts to the logout
// endpoint carrying the same session cookie.
func TestClient_LogoutSendsSessionCookie(t *testing.T) {
	var gotPath, gotMethod, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		if c, err := r.Cookie("sess"); err == nil {
			gotCookie = c.Value
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, "")
	c.SessionCookie = "sess_2.sig456"
	if err := c.Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/auth/logout" {
		t.Errorf("request = %s %s, want POST /api/v1/auth/logout", gotMethod, gotPath)
	}
	if gotCookie != "sess_2.sig456" {
		t.Errorf("sess cookie = %q, want %q", gotCookie, "sess_2.sig456")
	}
}

// TestClient_MonitorDecodesCapitalisedKeysAndNanoseconds verifies Monitor
// decodes the monitors API's actual wire shape: capitalised Go field names
// (domain.PingMonitor has no JSON tags) and durations as plain nanosecond
// integers.
func TestClient_MonitorDecodesCapitalisedKeysAndNanoseconds(t *testing.T) {
	const body = `{"monitors":[{"ID":"mon_1","ProjectID":"p_1","Name":"api","Kind":"uptime",` +
		`"Token":"tok_1","URL":"https://example.com/health","ExpectedEvery":60000000000,` +
		`"GraceWindow":30000000000,"ExpectedStatus":200,"TimeoutSeconds":10,"Method":"GET",` +
		`"BodyContains":"ok","CreatedAt":"2026-01-01T00:00:00Z"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/monitors" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer kops_tok" {
			t.Errorf("Authorization = %q, want Bearer kops_tok", auth)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, "kops_tok")
	mons, err := c.ListMonitors(context.Background())
	if err != nil {
		t.Fatalf("ListMonitors: %v", err)
	}
	if len(mons) != 1 {
		t.Fatalf("len(mons) = %d, want 1", len(mons))
	}
	m := mons[0]
	if m.ID != "mon_1" || m.ProjectID != "p_1" || m.Name != "api" || m.Kind != "uptime" || m.Token != "tok_1" || m.URL != "https://example.com/health" {
		t.Errorf("basic fields wrong: %+v", m)
	}
	if m.ExpectedEvery != 60*time.Second {
		t.Errorf("ExpectedEvery = %v, want 60s", m.ExpectedEvery)
	}
	if m.GraceWindow != 30*time.Second {
		t.Errorf("GraceWindow = %v, want 30s", m.GraceWindow)
	}
	if m.ExpectedStatus != 200 || m.TimeoutSeconds != 10 || m.Method != "GET" || m.BodyContains != "ok" {
		t.Errorf("extra fields wrong: %+v", m)
	}
	wantCreated := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !m.CreatedAt.Equal(wantCreated) {
		t.Errorf("CreatedAt = %v, want %v", m.CreatedAt, wantCreated)
	}
}

// TestClient_MonitorsUpdateAndDelete covers UpdateMonitor (PUT, full
// replacement body — except Config, whose asymmetric omit-vs-send contract
// is a server-side concern covered in internal/web/handlers/monitors_api_test.go,
// not exercised here since this req sets no Config) and DeleteMonitor
// (DELETE, 204).
func TestClient_MonitorsUpdateAndDelete(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	var gotBody MonitorReq
	deleteCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.Method {
		case http.MethodPut:
			gotMethod, gotPath = r.Method, r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
				t.Errorf("decode PUT body: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"monitor": Monitor{ID: "mon_1", ProjectID: "p_1", Name: gotBody.Name, Kind: "uptime"},
			})
		case http.MethodDelete:
			deleteCalled = true
			if r.URL.Path != "/api/v1/monitors/mon_1" {
				t.Errorf("DELETE path = %q, want /api/v1/monitors/mon_1", r.URL.Path)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected method %s", r.Method)
		}
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, "kops_tok")
	req := MonitorReq{
		ProjectID: "p_1", Name: "renamed", Kind: "uptime", URL: "https://example.com",
		ExpectedEverySeconds: 120, GraceWindowSeconds: 45, ExpectedStatus: 201,
		TimeoutSeconds: 15, Method: "HEAD", BodyContains: "healthy",
	}
	mon, err := c.UpdateMonitor(context.Background(), "mon_1", req)
	if err != nil {
		t.Fatalf("UpdateMonitor: %v", err)
	}
	if mon.Name != "renamed" {
		t.Errorf("mon.Name = %q, want renamed", mon.Name)
	}
	if gotMethod != http.MethodPut || gotPath != "/api/v1/monitors/mon_1" {
		t.Errorf("request = %s %s, want PUT /api/v1/monitors/mon_1", gotMethod, gotPath)
	}
	if gotAuth != "Bearer kops_tok" {
		t.Errorf("Authorization = %q, want Bearer kops_tok", gotAuth)
	}
	// MonitorReq now carries a Config map, so the struct is no longer
	// comparable with != — DeepEqual keeps the same "the client sends req
	// verbatim" intent. This only verifies the client's own wire encoding;
	// it says nothing about the server's asymmetric omit-vs-send handling
	// of Config, which req doesn't set here.
	if !reflect.DeepEqual(gotBody, req) {
		t.Errorf("PUT body = %+v, want %+v (client must send every field of req verbatim)", gotBody, req)
	}

	if err := c.DeleteMonitor(context.Background(), "mon_1"); err != nil {
		t.Fatalf("DeleteMonitor: %v", err)
	}
	if !deleteCalled {
		t.Error("DeleteMonitor never hit the server")
	}
}

// TestClient_RoutingKeys covers ListRoutingKeys, CreateRoutingKey and
// RevokeRoutingKey.
func TestClient_RoutingKeys(t *testing.T) {
	revoked := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/projects/{id}/routing-keys", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "p_1" {
			t.Errorf("project id = %q, want p_1", r.PathValue("id"))
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer kops_tok" {
			t.Errorf("Authorization = %q, want Bearer kops_tok", auth)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"routing_keys": []RoutingKey{{ID: "rk_1", ProjectID: "p_1", Name: "pagerduty", Token: "rk_tok_1"}},
		})
	})
	mux.HandleFunc("POST /api/v1/projects/{id}/routing-keys", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode POST body: %v", err)
		}
		if body.Name != "slack" {
			t.Errorf("name = %q, want slack", body.Name)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"routing_key": RoutingKey{ID: "rk_2", ProjectID: "p_1", Name: "slack", Token: "rk_tok_2"},
		})
	})
	mux.HandleFunc("DELETE /api/v1/projects/{id}/routing-keys/{rkid}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "p_1" || r.PathValue("rkid") != "rk_2" {
			t.Errorf("path values = %q/%q, want p_1/rk_2", r.PathValue("id"), r.PathValue("rkid"))
		}
		revoked = true
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")

	keys, err := c.ListRoutingKeys(context.Background(), "p_1")
	if err != nil {
		t.Fatalf("ListRoutingKeys: %v", err)
	}
	if len(keys) != 1 || keys[0].Name != "pagerduty" {
		t.Errorf("keys = %+v", keys)
	}

	rk, err := c.CreateRoutingKey(context.Background(), "p_1", "slack")
	if err != nil {
		t.Fatalf("CreateRoutingKey: %v", err)
	}
	if rk.ID != "rk_2" || rk.Token != "rk_tok_2" {
		t.Errorf("rk = %+v", rk)
	}

	if err := c.RevokeRoutingKey(context.Background(), "p_1", "rk_2"); err != nil {
		t.Fatalf("RevokeRoutingKey: %v", err)
	}
	if !revoked {
		t.Error("RevokeRoutingKey never hit the server")
	}
}

// TestClient_Policies covers ListPolicies and SetProjectPolicy (both setting
// and clearing an override).
func TestClient_Policies(t *testing.T) {
	var gotSetBody map[string]*string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"policies": []Policy{{ID: "pol_1", Name: "default", IsDefault: true}},
		})
	})
	mux.HandleFunc("PUT /api/v1/projects/{id}/policy", func(w http.ResponseWriter, r *http.Request) {
		gotSetBody = nil
		if err := json.NewDecoder(r.Body).Decode(&gotSetBody); err != nil {
			t.Errorf("decode PUT policy body: %v", err)
		}
		var pid *string
		if v, ok := gotSetBody["policy_id"]; ok {
			pid = v
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"project": Project{ID: "p_1", Slug: "demo", PolicyID: pid},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")

	pols, err := c.ListPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if len(pols) != 1 || pols[0].ID != "pol_1" || !pols[0].IsDefault {
		t.Errorf("pols = %+v", pols)
	}

	polID := "pol_1"
	proj, err := c.SetProjectPolicy(context.Background(), "p_1", &polID)
	if err != nil {
		t.Fatalf("SetProjectPolicy(set): %v", err)
	}
	if proj.PolicyID == nil || *proj.PolicyID != "pol_1" {
		t.Errorf("proj.PolicyID = %v, want pol_1", proj.PolicyID)
	}

	proj, err = c.SetProjectPolicy(context.Background(), "p_1", nil)
	if err != nil {
		t.Fatalf("SetProjectPolicy(clear): %v", err)
	}
	if proj.PolicyID != nil {
		t.Errorf("proj.PolicyID = %v, want nil after clearing", *proj.PolicyID)
	}
	if v, ok := gotSetBody["policy_id"]; !ok || v != nil {
		t.Errorf("PUT body policy_id = %v (present=%v), want explicit null", v, ok)
	}
}

// TestClient_BackupSchedules covers ListBackupSchedules and
// DeleteBackupSchedule (PutBackupSchedule + its escaping is covered
// separately by TestClient_PutBackupSchedule_EscapesSource).
func TestClient_BackupSchedules(t *testing.T) {
	deleted := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/projects/{id}/backup-schedules", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schedules": []BackupSchedule{{Source: "db", ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600}},
		})
	})
	mux.HandleFunc("DELETE /api/v1/projects/{id}/backup-schedules/{source}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("source") != "db" {
			t.Errorf("source = %q, want db", r.PathValue("source"))
		}
		deleted = true
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")

	scheds, err := c.ListBackupSchedules(context.Background(), "p_1")
	if err != nil {
		t.Fatalf("ListBackupSchedules: %v", err)
	}
	if len(scheds) != 1 || scheds[0].Source != "db" {
		t.Errorf("scheds = %+v", scheds)
	}

	if err := c.DeleteBackupSchedule(context.Background(), "p_1", "db"); err != nil {
		t.Fatalf("DeleteBackupSchedule: %v", err)
	}
	if !deleted {
		t.Error("DeleteBackupSchedule never hit the server")
	}
}

// TestClient_PutBackupSchedule_EscapesSource verifies PutBackupSchedule
// url.PathEscape's the source: a source containing "/" must arrive as one
// path segment server-side, not split the URL.
func TestClient_PutBackupSchedule_EscapesSource(t *testing.T) {
	const source = "daily/full backup"
	var gotSource string
	var gotBody struct {
		ExpectedEverySeconds int64 `json:"expected_every_seconds"`
		GraceWindowSeconds   int64 `json:"grace_window_seconds"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/projects/{id}/backup-schedules/{source}", func(w http.ResponseWriter, r *http.Request) {
		gotSource = r.PathValue("source")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode PUT body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schedule": BackupSchedule{Source: source, ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")

	sched, err := c.PutBackupSchedule(context.Background(), "p_1", source, 86400, 3600)
	if err != nil {
		t.Fatalf("PutBackupSchedule: %v", err)
	}
	if gotSource != source {
		t.Errorf("server saw source = %q, want %q (client must url.PathEscape it)", gotSource, source)
	}
	if gotBody.ExpectedEverySeconds != 86400 || gotBody.GraceWindowSeconds != 3600 {
		t.Errorf("PUT body = %+v, want 86400/3600", gotBody)
	}
	if sched.Source != source || sched.ExpectedEverySeconds != 86400 {
		t.Errorf("sched = %+v", sched)
	}
}

// TestClient_APIKeys covers ListAPIKeys, CreateAPIKey and RevokeAPIKey.
func TestClient_APIKeys(t *testing.T) {
	revoked := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/apikeys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_keys": []APIKey{{ID: "ak_1", Name: "ci", Prefix: "kops_abcdefghijk", CreatedAt: "2026-01-01T00:00:00Z"}},
		})
	})
	mux.HandleFunc("POST /api/v1/apikeys", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode POST body: %v", err)
		}
		if body.Name != "laptop" {
			t.Errorf("name = %q, want laptop", body.Name)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_key": APIKey{ID: "ak_2", Name: "laptop", Prefix: "kops_zzzzzzzzzzz", CreatedAt: "2026-01-02T00:00:00Z"},
			"token":   "kops_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		})
	})
	mux.HandleFunc("DELETE /api/v1/apikeys/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "ak_2" {
			t.Errorf("id = %q, want ak_2", r.PathValue("id"))
		}
		revoked = true
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(srv.URL, "kops_tok")

	keys, err := c.ListAPIKeys(context.Background())
	if err != nil {
		t.Fatalf("ListAPIKeys: %v", err)
	}
	if len(keys) != 1 || keys[0].ID != "ak_1" {
		t.Errorf("keys = %+v", keys)
	}

	token, key, err := c.CreateAPIKey(context.Background(), "laptop")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if token != "kops_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" {
		t.Errorf("token = %q", token)
	}
	if key.ID != "ak_2" || key.Name != "laptop" {
		t.Errorf("key = %+v", key)
	}

	if err := c.RevokeAPIKey(context.Background(), "ak_2"); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if !revoked {
		t.Error("RevokeAPIKey never hit the server")
	}
}
