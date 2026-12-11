// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// reportCapture records the reports a handler hands to the store.
type reportCapture struct {
	*fakeScheduleBackups
	reports []domain.BackupReport
}

func (f *reportCapture) IngestReport(_ context.Context, r *domain.BackupReport) (*domain.BackupReport, error) {
	f.reports = append(f.reports, *r)
	out := *r
	out.ID = int64(len(f.reports))
	return &out, nil
}

func TestBackupReportShieldsOutputBeforeStore(t *testing.T) {
	awsKeyID := "AKIA" + "TESTONLY00000000"
	dbURL := "postgres://u:" + "pw-secret-1@db/x"
	cases := map[string]struct{ body, format, kept string }{
		"text": {
			body:   "pg_dump ok\nAWS_ACCESS_KEY_ID=" + awsKeyID + "\nrestore check " + dbURL + "\nsize 1.2 GiB",
			format: "text",
			kept:   "size 1.2 GiB",
		},
		"json": {
			body:   `{"source":"nightly","status":"ok","output":"AWS_ACCESS_KEY_ID=` + awsKeyID + ` url=` + dbURL + `"}`,
			format: "json",
			kept:   `"status": "ok"`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tokens := &fakeScheduleTokens{token: &domain.IngestToken{Token: "tok_demo", OrgID: "o1", ProjectID: "p1"}}
			store := &reportCapture{fakeScheduleBackups: &fakeScheduleBackups{}}
			h := NewBackupReportHandler(tokens, store)
			req := httptest.NewRequest(http.MethodPost, "/v1/backup/report", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer tok_demo")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusAccepted {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if len(store.reports) != 1 {
				t.Fatalf("want 1 stored report, got %d", len(store.reports))
			}
			rep := store.reports[0]
			for _, secret := range []string{awsKeyID, "pw-secret-1"} {
				if strings.Contains(rep.Body, secret) {
					t.Errorf("secret %q reached the report store: %s", secret, rep.Body)
				}
			}
			if rep.Format != tc.format || !strings.Contains(rep.Body, tc.kept) {
				t.Errorf("format=%q body=%s; want format %q keeping %q", rep.Format, rep.Body, tc.format, tc.kept)
			}
		})
	}
}

func TestBackupInventoryFallbackReportIsShielded(t *testing.T) {
	tokens := &fakeScheduleTokens{token: &domain.IngestToken{Token: "tok_demo", OrgID: "o1", ProjectID: "p1"}}
	store := &reportCapture{fakeScheduleBackups: &fakeScheduleBackups{}}
	h := NewBackupInventoryHandler(tokens, store)
	req := httptest.NewRequest(http.MethodPost, "/v1/backup/inventory", strings.NewReader("sync failed for postgres://u:"+"pw-secret-1@db/x"))
	req.Header.Set("Authorization", "Bearer tok_demo")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted || len(store.reports) != 1 {
		t.Fatalf("status=%d reports=%d", w.Code, len(store.reports))
	}
	if strings.Contains(store.reports[0].Body, "pw-secret-1") {
		t.Errorf("secret reached the report store: %s", store.reports[0].Body)
	}
}
