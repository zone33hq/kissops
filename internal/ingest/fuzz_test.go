// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func seedCorpus(f *testing.F) {
	files, _ := filepath.Glob("testdata/sdk/*.envelope")
	if len(files) == 0 {
		f.Fatal("no corpus; Task 3 must land first")
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(""))
	f.Add([]byte("{}\n"))
	f.Add([]byte("{}\n{\"type\":\"event\"}\n"))
	f.Add([]byte("{\"event_id\":\"x\"}\n{\"type\":\"event\",\"length\":999999}\n{"))
}

func FuzzExtractItemsFromEnvelope(f *testing.F) {
	seedCorpus(f)
	f.Fuzz(func(t *testing.T, body []byte) {
		payload, found, txs, err := extractItemsFromEnvelope(body)
		if err != nil {
			return
		}
		if found {
			ev := payload.toErrorEvent(domain.OrgID("o"), domain.ProjectID("p"))
			if ev == nil {
				t.Fatal("found=true but toErrorEvent returned nil")
			}
			if ev.Timestamp.IsZero() {
				t.Fatal("parsed event has zero timestamp")
			}
		}
		for _, tx := range txs {
			if te := tx.toTransactionEvent(domain.OrgID("o"), domain.ProjectID("p")); te == nil {
				t.Fatal("nil transaction from parsed payload")
			}
		}
	})
}

func FuzzParseSentryTimestamp(f *testing.F) {
	for _, s := range []string{"2026-09-10T08:00:00Z", "2026-09-10T08:00:00.123456+02:00", "1757491200", "1757491200.5", "", "garbage", "-1", "1e400"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = parseSentryTimestamp(s)
		var fl float64
		if _, err := fmt.Sscan(s, &fl); err == nil {
			_ = parseSentryTimestamp(fl)
		}
	})
}

func FuzzBackupInventoryParsers(f *testing.F) {
	f.Add("2026-09-10 08:00:00  1234567 backups/db-2026-09-10.sql.gz\n-rw-r--r-- 1 u g 1.2G Sep 10 08:00 db.sql.gz\n")
	f.Add("")
	f.Add("1.5K\n")
	f.Fuzz(func(t *testing.T, in string) {
		_ = parseInventoryText(in, time.Unix(0, 0))
		_, _ = parseS3Line(in)
		_, _ = parseLsLine(in, time.Unix(0, 0))
		_, _ = parseHumanSize(in)
	})
}

// FuzzLogsBody drives LogsHandler.ServeHTTP through httptest with a fake
// token lookup, since the body parsing (json.Unmarshal + per-event
// time.Parse) is inlined in ServeHTTP rather than split into a standalone
// function. The invariant: no panic, and the handler always resolves to one
// of the status codes it can legitimately write.
func FuzzLogsBody(f *testing.F) {
	f.Add([]byte(`{"events":[{"ts":"2026-05-13T20:00:00Z","level":"INFO","source":"web-1","raw":"home rendered"}]}`))
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte(`{"events":[{"raw":{"nested":"object"}}]}`))
	f.Add([]byte(`{"events":[{"ts":"garbage","level":"","source":"","raw":null}]}`))
	f.Add([]byte(`{"events":[{"ts":"2026-05-13T20:00:00Z","raw":"GET /static/app.css 200 3ms"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		h, _, _, _ := newLogsHandlerFixture(true)
		req := httptest.NewRequest("POST", "/v1/logs/app", bytes.NewReader(body))
		req.SetPathValue("category", "app")
		req.Header.Set("Authorization", "Bearer abc")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		switch w.Code {
		case http.StatusAccepted, http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError:
		default:
			t.Fatalf("unexpected status code %d", w.Code)
		}
	})
}

// FuzzPingBody drives PingHandler.ServeHTTP through httptest with a fake
// monitor lookup, since status/duration_ms parsing is inlined in ServeHTTP.
// The invariant: no panic, and — token always valid here — the handler
// always publishes a ping with a non-zero timestamp.
func FuzzPingBody(f *testing.F) {
	for _, s := range []string{"ok", "fail", "", "not-a-status", "'; DROP TABLE monitors;--"} {
		for _, d := range []string{"0", "-1", "999999999999999999999", "abc", "", "3.14", "0x10"} {
			f.Add(s, d)
		}
	}
	f.Fuzz(func(t *testing.T, status, duration string) {
		mon := &domain.PingMonitor{ID: "mon1", OrgID: "o1", ProjectID: "p1", Token: "tok-abc"}
		cap := &pingCapture{}
		h := NewPingHandler(&fakeMonitorLookup{mon: mon}, cap)

		q := url.Values{}
		if status != "" {
			q.Set("status", status)
		}
		if duration != "" {
			q.Set("duration_ms", duration)
		}
		target := "/ping/tok-abc"
		if enc := q.Encode(); enc != "" {
			target += "?" + enc
		}
		req := httptest.NewRequest("GET", target, nil)
		req.SetPathValue("token", "tok-abc")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status=%d", w.Code)
		}
		if cap.pinged == nil {
			t.Fatal("ping not published")
		}
		if cap.pinged.Timestamp.IsZero() {
			t.Fatal("published ping has zero timestamp")
		}
	})
}
