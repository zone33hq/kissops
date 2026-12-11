// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestDeployMessage(t *testing.T) {
	if got := deployMessage(domain.ProjectRelease{Release: "deploy", Unnamed: true}); got != "deploy" {
		t.Errorf("unnamed = %q", got)
	}
	if got := deployMessage(domain.ProjectRelease{Release: "abc123"}); got != "release abc123 deployed" {
		t.Errorf("named = %q", got)
	}
}
