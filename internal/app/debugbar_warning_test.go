// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

type fixedOrgs struct {
	ids []domain.OrgID
	err error
}

func (f fixedOrgs) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return f.ids, f.err }

// onLineWant is the line that must appear, every time the flag is on,
// regardless of org count — it is what tells an operator the diagnostic is
// live, not just that it happens to span several orgs.
const onLineWant = "debug bar ON: per-request SQL capture and /debug pages are enabled for owners and admins; this is a diagnostic — turn KISSOPS_DEBUG_BAR off when done"

func TestWarnDebugBar(t *testing.T) {
	cases := []struct {
		name string
		on   bool
		orgs fixedOrgs
		want []string // substrings expected in the log, in order; nil = nothing logged
	}{
		{"off", false, fixedOrgs{ids: []domain.OrgID{"a", "b"}}, nil},
		{"one org", true, fixedOrgs{ids: []domain.OrgID{"a"}}, []string{onLineWant}},
		{"two orgs", true, fixedOrgs{ids: []domain.OrgID{"a", "b"}}, []string{onLineWant, "visible to the owners and admins of every org"}},
		{"count fails", true, fixedOrgs{err: errors.New("db down")}, []string{onLineWant, "db down"}},
	}
	for _, c := range cases {
		var got []string
		warnDebugBar(context.Background(), c.on, c.orgs, func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) })
		if len(got) != len(c.want) {
			t.Errorf("%s: logged %d line(s) %q, want %d line(s) matching %q", c.name, len(got), got, len(c.want), c.want)
			continue
		}
		for i, want := range c.want {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: line %d = %q, want substring %q", c.name, i, got[i], want)
			}
		}
	}
}
