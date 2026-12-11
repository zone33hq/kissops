// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestAgentInputSummary(t *testing.T) {
	for in, want := range map[string]string{
		`{}`:       "",
		`not json`: "",
		`{"query":{"q":["timeout"],"project":["shop"]}}`:                "project=shop q=timeout",
		`{"query":{"status":["open","acked"]},"body":{"note":"on it"}}`: "status=open status=acked body",
	} {
		if got := agentInputSummary(in); got != want {
			t.Errorf("agentInputSummary(%s) = %q, want %q", in, got, want)
		}
	}
	long := agentInputSummary(`{"query":{"q":["` + strings.Repeat("é", 100) + `"]}}`)
	if !utf8.ValidString(long) || !strings.HasSuffix(long, "…") || len(long) > agentInputSummaryMax+len("…") {
		t.Errorf("a long input is not cut cleanly: %q", long)
	}
}

func TestAgentAuditCursorRoundTrip(t *testing.T) {
	c := domain.AgentAuditCursor{TS: time.Date(2026, 9, 14, 10, 0, 0, 123456789, time.UTC), ID: "aud_x-y_z"}
	got, err := decodeAgentAuditCursor(encodeAgentAuditCursor(c))
	if err != nil || !got.TS.Equal(c.TS) || got.ID != c.ID {
		t.Fatalf("round trip = %+v, %v; want %+v", got, err, c)
	}
	for _, bad := range []string{
		"%%%",
		base64.RawURLEncoding.EncodeToString([]byte("no separator")),
		base64.RawURLEncoding.EncodeToString([]byte("yesterday|aud_1")),
		base64.RawURLEncoding.EncodeToString([]byte("2026-09-14T10:00:00Z|")),
	} {
		if _, err := decodeAgentAuditCursor(bad); err == nil {
			t.Errorf("decodeAgentAuditCursor(%q) accepted a bad cursor", bad)
		}
	}
}

// D11: the key owner and owners/admins, filtered by the viewer's current
// project visibility.
func TestAgentViewerCanSeeCall(t *testing.T) {
	own := domain.AgentAuditRow{OwnerUserID: "u_dev", ProjectID: "p_a"}
	others := domain.AgentAuditRow{OwnerUserID: "u_ops", ProjectID: "p_a"}
	orgLevel := domain.AgentAuditRow{OwnerUserID: "u_dev"}
	inB := domain.AgentAuditRow{OwnerUserID: "u_dev", ProjectID: "p_b"}
	onlyA := []domain.Project{{ID: "p_a"}}
	member := agentViewer{UserID: "u_dev", Visible: []domain.Project{{ID: "p_a"}, {ID: "p_b"}}}
	scopedMember := agentViewer{UserID: "u_dev", Visible: onlyA, Restricted: true}
	scopedAdmin := agentViewer{UserID: "u_adm", Manager: true, Visible: onlyA, Restricted: true}
	for _, tc := range []struct {
		name string
		v    agentViewer
		row  domain.AgentAuditRow
		want bool
	}{
		{"member, own call", member, own, true},
		{"member, another member's call", member, others, false},
		{"member, own call naming no project", member, orgLevel, true},
		{"restricted member, own call in a visible project", scopedMember, own, true},
		{"restricted member, own call in a hidden project", scopedMember, inB, false},
		{"restricted member, own call naming no project", scopedMember, orgLevel, false},
		{"restricted admin, anyone's call in a visible project", scopedAdmin, others, true},
		{"restricted admin, a call in a hidden project", scopedAdmin, inB, false},
	} {
		if got := tc.v.canSeeCall(tc.row); got != tc.want {
			t.Errorf("%s: canSeeCall = %v, want %v", tc.name, got, tc.want)
		}
	}
	if scopedMember.visibleProjectIDs() == nil || member.visibleProjectIDs() != nil {
		t.Error("visibleProjectIDs: nil means every project, and only for an unrestricted viewer")
	}
}
