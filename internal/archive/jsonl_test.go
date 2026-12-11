// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func eventsSource(evts []domain.LogEvent) func() (domain.LogEvent, bool, error) {
	i := 0
	return func() (domain.LogEvent, bool, error) {
		if i >= len(evts) {
			return domain.LogEvent{}, false, nil
		}
		e := evts[i]
		i++
		return e, true, nil
	}
}

func sample() []domain.LogEvent {
	t0 := time.Date(2026, 9, 10, 13, 4, 11, 123456789, time.UTC)
	return []domain.LogEvent{
		{Timestamp: t0, Level: "info", Source: "auth", Raw: []byte(`{"actor":"alice@acme.example","action":"login"}`)},
		{Timestamp: t0.Add(time.Second), Level: "warning", Source: "billing", Raw: []byte("plain text with \"quotes\" and a\nnewline and ünïcödé")},
		{Timestamp: t0.Add(2 * time.Second), Level: "error", Source: "", Raw: bytes.Repeat([]byte("x"), 16*1024)},
		{Timestamp: t0.Add(3 * time.Second), Level: "info", Source: "auth", Raw: []byte(`not json {`)},
	}
}

func TestJSONL_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	res, err := WriteJSONL(&buf, eventsSource(sample()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows != 4 {
		t.Fatalf("rows %d", res.Rows)
	}
	if !res.MinTS.Equal(sample()[0].Timestamp) || !res.MaxTS.Equal(sample()[3].Timestamp) {
		t.Fatalf("min/max %v %v", res.MinTS, res.MaxTS)
	}

	var got []domain.LogEvent
	n, err := ScanJSONL(bytes.NewReader(buf.Bytes()), domain.RowFilter{}, func(e domain.LogEvent) bool {
		got = append(got, e)
		return true
	})
	if err != nil || n != 4 || len(got) != 4 {
		t.Fatalf("scan: n=%d len=%d err=%v", n, len(got), err)
	}
	for i, want := range sample() {
		if !got[i].Timestamp.Equal(want.Timestamp) || got[i].Level != want.Level || got[i].Source != want.Source {
			t.Errorf("row %d meta: got %+v", i, got[i])
		}
		if !bytes.Equal(got[i].Raw, want.Raw) {
			t.Errorf("row %d raw: got %q want %q", i, got[i].Raw, want.Raw)
		}
	}
}

// TestJSONL_ObjectRawIsEmbedded proves an object-valued raw is written as a
// JSON object, not a string, so DuckDB and jq see fields rather than text.
func TestJSONL_ObjectRawIsEmbedded(t *testing.T) {
	var buf bytes.Buffer
	if _, err := WriteJSONL(&buf, eventsSource(sample()[:1])); err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(&buf)
	line, _ := io.ReadAll(zr)
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil {
		t.Fatalf("line is not JSON: %v\n%s", err, line)
	}
	raw, ok := m["raw"].(map[string]any)
	if !ok || raw["actor"] != "alice@acme.example" {
		t.Fatalf("raw not embedded as object: %v", m["raw"])
	}
	if m["ts"] != "2026-09-10T13:04:11.123456789Z" {
		t.Fatalf("ts layout: %v", m["ts"])
	}
	if !strings.HasPrefix(string(line), `{"ts":`) {
		t.Fatalf("ts must be the first field for text scanning: %s", line[:20])
	}
}

func TestScanJSONL_FilterAndStop(t *testing.T) {
	var buf bytes.Buffer
	if _, err := WriteJSONL(&buf, eventsSource(sample())); err != nil {
		t.Fatal(err)
	}
	var got []domain.LogEvent
	n, err := ScanJSONL(bytes.NewReader(buf.Bytes()), domain.RowFilter{Level: "info"}, func(e domain.LogEvent) bool {
		got = append(got, e)
		return false // stop after first match
	})
	if err != nil || n != 1 || len(got) != 1 || got[0].Level != "info" {
		t.Fatalf("n=%d got=%+v err=%v", n, got, err)
	}
}

func TestScanJSONL_SubstringSearchesDecodedText(t *testing.T) {
	var buf bytes.Buffer
	if _, err := WriteJSONL(&buf, eventsSource(sample())); err != nil {
		t.Fatal(err)
	}
	// The plain-text row contains a literal double quote; the JSON encoding
	// escapes it, so the search must run on the decoded text.
	var hits int
	if _, err := ScanJSONL(bytes.NewReader(buf.Bytes()), domain.RowFilter{Search: `with "quotes"`}, func(domain.LogEvent) bool {
		hits++
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("hits %d", hits)
	}
}

func TestWriteJSONL_EmptyIsEmpty(t *testing.T) {
	var buf bytes.Buffer
	res, err := WriteJSONL(&buf, eventsSource(nil))
	if err != nil || res.Rows != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
