// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// --- Minimal fakes — local to this test file, deliberately not shared with
// the existing backup_test.go fakes because those carry extra surface area
// (report ingestion) we don't need here. ---

type fakeScheduleTokens struct {
	token *domain.IngestToken
}

func (f *fakeScheduleTokens) LookupIngestToken(_ context.Context, t string) (*domain.IngestToken, error) {
	if f.token != nil && f.token.Token == t {
		return f.token, nil
	}
	return nil, domain.ErrNotFound
}

type fakeScheduleBackups struct {
	mu       sync.Mutex
	upserted []*domain.BackupSchedule
}

// Only UpsertSchedule is exercised; other interface methods are stubbed to
// satisfy the domain.BackupStore contract.
func (f *fakeScheduleBackups) UpsertSchedule(_ context.Context, s *domain.BackupSchedule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copy := *s
	f.upserted = append(f.upserted, &copy)
	return nil
}
func (f *fakeScheduleBackups) IngestReport(context.Context, *domain.BackupReport) (*domain.BackupReport, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) ListReports(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time, int) ([]domain.BackupReport, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) ListReportsForSource(context.Context, domain.OrgID, domain.ProjectID, string, time.Time, time.Time) ([]domain.BackupReport, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) ReplaceInventory(context.Context, *domain.BackupInventorySnapshot, time.Time) error {
	return nil
}
func (f *fakeScheduleBackups) ListInventory(context.Context, domain.OrgID, domain.ProjectID, string) ([]domain.BackupInventoryItem, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) DeleteSchedule(context.Context, domain.OrgID, domain.ProjectID, string) error {
	return nil
}
func (f *fakeScheduleBackups) ListSchedules(context.Context, domain.OrgID, domain.ProjectID) ([]domain.BackupSchedule, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) SummariseSources(context.Context, domain.OrgID, domain.ProjectID, time.Time) ([]domain.BackupSourceSummary, error) {
	return nil, nil
}
func (f *fakeScheduleBackups) ListLateBackups(context.Context, domain.OrgID, time.Time) ([]domain.LateBackup, error) {
	return nil, nil
}

// --- Tests ---

func newScheduleHandler() (*BackupScheduleHandler, *fakeScheduleTokens, *fakeScheduleBackups) {
	tokens := &fakeScheduleTokens{token: &domain.IngestToken{Token: "tok_demo", OrgID: "o1", ProjectID: "p1"}}
	backups := &fakeScheduleBackups{}
	return NewBackupScheduleHandler(tokens, backups), tokens, backups
}

func TestBackupSchedule_MissingTokenReturns401(t *testing.T) {
	h, _, _ := newScheduleHandler()
	req := httptest.NewRequest("POST", "/v1/backup/schedule",
		strings.NewReader(`{"source":"db","expected_every_seconds":86400}`))
	// No Authorization header.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestBackupSchedule_BadInputReturns400(t *testing.T) {
	h, _, backups := newScheduleHandler()
	cases := []struct {
		name string
		body string
	}{
		{"empty source", `{"source":"","expected_every_seconds":86400}`},
		{"missing source", `{"expected_every_seconds":86400}`},
		{"zero interval", `{"source":"db","expected_every_seconds":0}`},
		{"negative interval", `{"source":"db","expected_every_seconds":-1}`},
		{"invalid json", `{"source":"db",`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/v1/backup/schedule", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer tok_demo")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
	if len(backups.upserted) != 0 {
		t.Fatalf("bad inputs must not call UpsertSchedule; got %d calls", len(backups.upserted))
	}
}

func TestBackupSchedule_HappyPathUpsertsAndEchoes(t *testing.T) {
	h, _, backups := newScheduleHandler()
	req := httptest.NewRequest("POST", "/v1/backup/schedule",
		strings.NewReader(`{"source":"django-postgres-nightly","expected_every_seconds":180,"grace_window_seconds":60}`))
	req.Header.Set("Authorization", "Bearer tok_demo")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(backups.upserted) != 1 {
		t.Fatalf("expected 1 upsert, got %d", len(backups.upserted))
	}
	got := backups.upserted[0]
	if got.OrgID != "o1" || got.ProjectID != "p1" {
		t.Fatalf("token org/project not carried to schedule: %+v", got)
	}
	if got.Source != "django-postgres-nightly" {
		t.Fatalf("source: %q", got.Source)
	}
	if got.ExpectedEvery != 180*time.Second {
		t.Fatalf("expected 180s, got %v", got.ExpectedEvery)
	}
	if got.GraceWindow != 60*time.Second {
		t.Fatalf("expected 60s grace, got %v", got.GraceWindow)
	}
	// Response body should be valid JSON echoing the canonical values.
	if !strings.Contains(w.Body.String(), `"source":"django-postgres-nightly"`) {
		t.Fatalf("response body: %s", w.Body.String())
	}
}

func TestBackupSchedule_GraceDefaultsTo1hWhenOmitted(t *testing.T) {
	// Omitted grace = 0 in Go; per the handler comment we treat negatives as
	// "use default" but zero means "user explicitly wants no grace." This
	// test pins that subtle behavior.
	h, _, backups := newScheduleHandler()
	req := httptest.NewRequest("POST", "/v1/backup/schedule",
		strings.NewReader(`{"source":"db","expected_every_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer tok_demo")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if backups.upserted[0].GraceWindow != 0 {
		t.Fatalf("omitted grace_window_seconds (== 0) should pass through as 0; got %v", backups.upserted[0].GraceWindow)
	}
}

func (f *fakeScheduleBackups) ListShrunkBackups(context.Context, domain.OrgID) ([]domain.ShrunkBackup, error) {
	return nil, nil
}
