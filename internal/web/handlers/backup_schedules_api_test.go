// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// fakeSchedProjects satisfies BackupSchedulesProjectStore.
type fakeSchedProjects struct {
	projects map[domain.ProjectID]domain.Project
}

func newFakeSchedProjects() *fakeSchedProjects {
	return &fakeSchedProjects{projects: map[domain.ProjectID]domain.Project{}}
}

func (f *fakeSchedProjects) GetProject(_ context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	p, ok := f.projects[id]
	if !ok || p.OrgID != orgID {
		return nil, domain.ErrNotFound
	}
	return &p, nil
}

// fakeSchedStore satisfies BackupSchedulesStore.
type fakeSchedStore struct {
	schedules map[string]domain.BackupSchedule
}

func newFakeSchedStore() *fakeSchedStore {
	return &fakeSchedStore{schedules: map[string]domain.BackupSchedule{}}
}

func schedKey(orgID domain.OrgID, projectID domain.ProjectID, source string) string {
	return string(orgID) + "/" + string(projectID) + "/" + source
}

func (f *fakeSchedStore) UpsertSchedule(_ context.Context, s *domain.BackupSchedule) error {
	f.schedules[schedKey(s.OrgID, s.ProjectID, s.Source)] = *s
	return nil
}

func (f *fakeSchedStore) DeleteSchedule(_ context.Context, orgID domain.OrgID, projectID domain.ProjectID, source string) error {
	delete(f.schedules, schedKey(orgID, projectID, source))
	return nil
}

func (f *fakeSchedStore) ListSchedules(_ context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.BackupSchedule, error) {
	var out []domain.BackupSchedule
	for _, s := range f.schedules {
		if s.OrgID == orgID && s.ProjectID == projectID {
			out = append(out, s)
		}
	}
	return out, nil
}

func newSchedAPI() (*BackupSchedulesAPI, *fakeSchedProjects, *fakeSchedStore) {
	projects := newFakeSchedProjects()
	projects.projects["p_1"] = domain.Project{ID: "p_1", OrgID: "org_1", Slug: "a", Name: "A"}
	store := newFakeSchedStore()
	return NewBackupSchedulesAPI(projects, store), projects, store
}

type scheduleListResponse struct {
	Schedules []backupScheduleJSON `json:"schedules"`
}

type scheduleResponse struct {
	Schedule backupScheduleJSON `json:"schedule"`
}

func putSchedule(t *testing.T, api *BackupSchedulesAPI, projectID, source, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/projects/"+projectID+"/backup-schedules/"+source,
		bytes.NewBufferString(body)).WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", projectID)
	req.SetPathValue("source", source)
	rec := httptest.NewRecorder()
	api.Put(rec, req)
	return rec
}

func listSchedules(t *testing.T, api *BackupSchedulesAPI, projectID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+projectID+"/backup-schedules", nil).
		WithContext(authedCtx(context.Background()))
	req.SetPathValue("id", projectID)
	rec := httptest.NewRecorder()
	api.List(rec, req)
	return rec
}

func TestBackupSchedulesAPI_PutListDelete(t *testing.T) {
	api, _, _ := newSchedAPI()

	rec := putSchedule(t, api, "p_1", "files", `{"expected_every_seconds":86400,"grace_window_seconds":3600}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put files status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var putOut scheduleResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &putOut); err != nil {
		t.Fatalf("decode put: %v", err)
	}
	if putOut.Schedule != (backupScheduleJSON{Source: "files", ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600}) {
		t.Fatalf("put response: %+v", putOut.Schedule)
	}

	rec = putSchedule(t, api, "p_1", "db", `{"expected_every_seconds":60,"grace_window_seconds":10}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("put db status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = listSchedules(t, api, "p_1")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listOut scheduleListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	want := []backupScheduleJSON{
		{Source: "db", ExpectedEverySeconds: 60, GraceWindowSeconds: 10},
		{Source: "files", ExpectedEverySeconds: 86400, GraceWindowSeconds: 3600},
	}
	if len(listOut.Schedules) != 2 || listOut.Schedules[0] != want[0] || listOut.Schedules[1] != want[1] {
		t.Fatalf("list (want sorted by source): %+v", listOut.Schedules)
	}

	// Re-PUT db with different values: upsert, not a duplicate row.
	rec = putSchedule(t, api, "p_1", "db", `{"expected_every_seconds":120,"grace_window_seconds":20}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-put db status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = listSchedules(t, api, "p_1")
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Schedules) != 2 || listOut.Schedules[0].ExpectedEverySeconds != 120 {
		t.Fatalf("upsert should replace, not duplicate: %+v", listOut.Schedules)
	}

	// DELETE db.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/p_1/backup-schedules/db", nil).
		WithContext(authedCtx(context.Background()))
	delReq.SetPathValue("id", "p_1")
	delReq.SetPathValue("source", "db")
	delRec := httptest.NewRecorder()
	api.Delete(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete status: want 204, got %d: %s", delRec.Code, delRec.Body.String())
	}

	rec = listSchedules(t, api, "p_1")
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Schedules) != 1 || listOut.Schedules[0].Source != "files" {
		t.Fatalf("after delete: %+v", listOut.Schedules)
	}
}

func TestBackupSchedulesAPI_Put_EveryMustBePositive(t *testing.T) {
	api, _, store := newSchedAPI()

	for _, body := range []string{
		`{"expected_every_seconds":0,"grace_window_seconds":10}`,
		`{"expected_every_seconds":-5,"grace_window_seconds":10}`,
	} {
		rec := putSchedule(t, api, "p_1", "db", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status want 400, got %d: %s", body, rec.Code, rec.Body.String())
		}
	}
	if len(store.schedules) != 0 {
		t.Fatalf("no schedule should have been stored, got %+v", store.schedules)
	}
}

func TestBackupSchedulesAPI_Put_NegativeGrace400(t *testing.T) {
	api, _, store := newSchedAPI()

	rec := putSchedule(t, api, "p_1", "db", `{"expected_every_seconds":60,"grace_window_seconds":-1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.schedules) != 0 {
		t.Fatalf("no schedule should have been stored, got %+v", store.schedules)
	}
}

func TestBackupSchedulesAPI_Put_ZeroGraceStoredAsZero(t *testing.T) {
	api, _, _ := newSchedAPI()

	rec := putSchedule(t, api, "p_1", "db", `{"expected_every_seconds":60,"grace_window_seconds":0}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out scheduleResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Must be stored exactly as sent: 0, not rewritten to the ingest
	// endpoint's 1h default (internal/ingest/backup_schedule.go).
	if out.Schedule.GraceWindowSeconds != 0 {
		t.Fatalf("grace_window_seconds: want 0, got %d", out.Schedule.GraceWindowSeconds)
	}

	rec = listSchedules(t, api, "p_1")
	var listOut scheduleListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Schedules) != 1 || listOut.Schedules[0].GraceWindowSeconds != 0 {
		t.Fatalf("listed schedule: %+v", listOut.Schedules)
	}
}

func TestBackupSchedulesAPI_UnknownProject404(t *testing.T) {
	api, _, _ := newSchedAPI()

	rec := listSchedules(t, api, "p_missing")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("list status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = putSchedule(t, api, "p_missing", "db", `{"expected_every_seconds":60,"grace_window_seconds":10}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("put status: want 404, got %d: %s", rec.Code, rec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/p_missing/backup-schedules/db", nil).
		WithContext(authedCtx(context.Background()))
	delReq.SetPathValue("id", "p_missing")
	delReq.SetPathValue("source", "db")
	delRec := httptest.NewRecorder()
	api.Delete(delRec, delReq)
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("delete status: want 404, got %d: %s", delRec.Code, delRec.Body.String())
	}
}

// TestBackupSchedulesAPI_Put_EscapedSourceWithSpace drives the handler
// through a real http.ServeMux — the same pattern registered in
// server.go — so the {source} wildcard is populated exactly the way
// production routing does: net/url's automatic percent-decoding, not a
// manual url.QueryUnescape in the handler (which would double-decode). The
// source itself carries a leading and trailing space (encoded as %20) to
// prove the handler's TrimSpace runs on the already-decoded value.
func TestBackupSchedulesAPI_Put_EscapedSourceWithSpace(t *testing.T) {
	api, _, _ := newSchedAPI()

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/v1/projects/{id}/backup-schedules/{source}", api.Put)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/projects/p_1/backup-schedules/%20nightly%20db%20",
		bytes.NewBufferString(`{"expected_every_seconds":60,"grace_window_seconds":10}`)).
		WithContext(authedCtx(context.Background()))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out scheduleResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Schedule.Source != "nightly db" {
		t.Fatalf("source: want %q (trimmed, internal space kept), got %q", "nightly db", out.Schedule.Source)
	}

	rec = listSchedules(t, api, "p_1")
	var listOut scheduleListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Schedules) != 1 || listOut.Schedules[0].Source != "nightly db" {
		t.Fatalf("listed schedule: %+v", listOut.Schedules)
	}
}
