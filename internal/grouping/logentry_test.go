// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// Log events group by their format string, the way Sentry does: the ids in
// the rendered text are already placeholders in the template, so two events
// from the same logger.error() call share a group whatever their params.
func TestNormalize_LogEventsGroupByTemplate(t *testing.T) {
	logEvent := func(template, formatted string) *domain.ErrorEvent {
		return &domain.ErrorEvent{Platform: "python", Logger: "sync.tasks", Message: formatted, MessageTemplate: template}
	}
	a := logEvent("Failed to decrypt config for integration %s: %s", "Failed to decrypt config for integration 12: Incorrect padding")
	b := logEvent("Failed to decrypt config for integration %s: %s", "Failed to decrypt config for integration 7: bad key")
	c := logEvent("Sync aborted for %s", "Sync aborted for acme")

	if string(Normalize(a)) != string(Normalize(b)) {
		t.Errorf("same template must normalize the same:\n%s\n%s", Normalize(a), Normalize(b))
	}
	if string(Normalize(a)) == string(Normalize(c)) {
		t.Errorf("different templates must not collide:\n%s", Normalize(a))
	}
	if !strings.Contains(string(Normalize(a)), "msg=Failed to decrypt config for integration") {
		t.Errorf("template not part of the key:\n%s", Normalize(a))
	}
}

func TestCulprit_FallsBackToLoggerWithoutFrames(t *testing.T) {
	e := &domain.ErrorEvent{Platform: "python", Logger: "sync.tasks", Message: "Failed to decrypt config"}
	if got := Culprit(e); got != "sync.tasks" {
		t.Errorf("Culprit = %q, want the logger name when there are no frames", got)
	}
	withFrames := &domain.ErrorEvent{Logger: "sync.tasks", StackTrace: []domain.StackFrame{{Function: "f", Filename: "a.py", InApp: true}}}
	if got := Culprit(withFrames); got == "sync.tasks" {
		t.Errorf("frames must still win over the logger, got %q", got)
	}
}
