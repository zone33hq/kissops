// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/grouping"
)

// A Python logger.error() without an exception arrives with no top-level
// message and no exception: the text is in logentry and the logger name in
// logger (sentry-sdk 2.55.0, integrations/logging.py). Before this parsed,
// every such event was titled "(unknown)", had no culprit, and shared one
// group with every other message-only event of the project.
func TestSentryStorePayload_ToErrorEvent_LogEntry(t *testing.T) {
	raw := []byte(`{
		"event_id": "log1",
		"platform": "python",
		"level": "error",
		"logger": "sync.tasks",
		"logentry": {
			"message": "Failed to decrypt config for integration %s: %s",
			"formatted": "Failed to decrypt config for integration 12: Incorrect padding",
			"params": ["12", "Incorrect padding"]
		}
	}`)
	var p sentryStorePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	ev := p.toErrorEvent(domain.OrgID("org1"), domain.ProjectID("p1"))

	if want := "Failed to decrypt config for integration 12: Incorrect padding"; ev.Message != want {
		t.Errorf("Message = %q, want the rendered text %q", ev.Message, want)
	}
	if want := "Failed to decrypt config for integration %s: %s"; ev.MessageTemplate != want {
		t.Errorf("MessageTemplate = %q, want the format string %q", ev.MessageTemplate, want)
	}
	if ev.Logger != "sync.tasks" {
		t.Errorf("Logger = %q, want %q", ev.Logger, "sync.tasks")
	}
	if ev.ExcType != "" || len(ev.StackTrace) != 0 {
		t.Errorf("a log event must not grow an exception or frames: type=%q frames=%d", ev.ExcType, len(ev.StackTrace))
	}
}

// The protocol allows the top-level message as a string or as an object
// with formatted/message/params. Both must decode; the object form fills
// the template the same way logentry does.
func TestSentryStorePayload_MessageObjectAndString(t *testing.T) {
	var asString sentryStorePayload
	if err := json.Unmarshal([]byte(`{"event_id":"m1","message":"plain text"}`), &asString); err != nil {
		t.Fatalf("string message: %v", err)
	}
	ev := asString.toErrorEvent(domain.OrgID("org1"), domain.ProjectID("p1"))
	if ev.Message != "plain text" || ev.MessageTemplate != "" {
		t.Errorf("string form: Message=%q MessageTemplate=%q", ev.Message, ev.MessageTemplate)
	}

	var asObject sentryStorePayload
	if err := json.Unmarshal([]byte(`{"event_id":"m2","message":{"message":"user %s gone","formatted":"user 7 gone","params":["7"]}}`), &asObject); err != nil {
		t.Fatalf("object message: %v", err)
	}
	ev = asObject.toErrorEvent(domain.OrgID("org1"), domain.ProjectID("p1"))
	if ev.Message != "user 7 gone" || ev.MessageTemplate != "user %s gone" {
		t.Errorf("object form: Message=%q MessageTemplate=%q", ev.Message, ev.MessageTemplate)
	}
}

// End to end through the envelope path, on the synthetic corpus file. The
// corpus test skips it on purpose: it asserts frames, which a log event
// never has.
func TestSentryEnvelope_PythonLogEntry(t *testing.T) {
	raw, err := os.ReadFile("testdata/sdk/python_logentry.envelope")
	if err != nil {
		t.Fatal(err)
	}
	payload, found, _, err := extractItemsFromEnvelope(raw)
	if err != nil || !found {
		t.Fatalf("extract: found=%v err=%v", found, err)
	}
	ev := payload.toErrorEvent(domain.OrgID("self"), domain.ProjectID("p1"))

	if title := grouping.TitleText(ev.Message); title == "" {
		t.Error("title is empty: the event would be listed as (unknown)")
	}
	if got := grouping.Culprit(ev); got != "sync.tasks" {
		t.Errorf("culprit = %q, want the logger name", got)
	}
	if ev.Timestamp.IsZero() {
		t.Error("timestamp is zero")
	}
}
