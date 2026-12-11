// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// In a monitoring tool, "we have no data" must never render as "everything is
// fine" — that is precisely how an outage goes unnoticed. These pin the health
// rollup's side of that rule; the card builders' side is covered end-to-end in
// internal/app.
func TestRollupHealth_SetupIsNeutralNotAWarning(t *testing.T) {
	cards := []Card{
		{Title: "Errors", BadgeKind: "setup"},
		{Title: "Logs", BadgeKind: "ok"},
	}
	kind, label, sub := rollupHealth(cards, &domain.Project{Slug: "acme"})

	// "warn" here made the Warroom header read WARNING while the home grid
	// showed the same project as a neutral SETUP — the two views contradicting
	// each other on identical data.
	if kind != "setup" {
		t.Errorf("kind = %q, want setup: a project that is not wired yet is not degraded", kind)
	}
	if label != "SETUP IN PROGRESS" {
		t.Errorf("label = %q", label)
	}
	if !strings.Contains(sub, "Errors") {
		t.Errorf("subtitle should name the card that is not reporting, got %q", sub)
	}
}

// The header used to say "Something is on fire — see red cards below", which
// told the reader to go hunting and said nothing when the header and the cards
// disagreed. It now names the cards.
func TestRollupHealth_NamesTheFailingCards(t *testing.T) {
	cards := []Card{
		{Title: "Uptime", BadgeKind: "crit"},
		{Title: "Backups", BadgeKind: "crit"},
		{Title: "Errors", BadgeKind: "warn"},
		{Title: "Logs", BadgeKind: "ok"},
	}
	kind, label, sub := rollupHealth(cards, &domain.Project{Slug: "acme"})
	if kind != "crit" || label != "CRITICAL" {
		t.Fatalf("kind/label = %q/%q, want crit/CRITICAL", kind, label)
	}
	if !strings.Contains(sub, "Uptime") || !strings.Contains(sub, "Backups") {
		t.Errorf("subtitle must name every critical card, got %q", sub)
	}
	if strings.Contains(sub, "Errors") {
		t.Errorf("subtitle must not list merely-degraded cards as on fire, got %q", sub)
	}
}

func TestRollupHealth_AllGreen(t *testing.T) {
	cards := []Card{{Title: "Errors", BadgeKind: "ok"}, {Title: "Logs", BadgeKind: "ok"}}
	kind, label, _ := rollupHealth(cards, &domain.Project{Slug: "acme"})
	if kind != "ok" || label != "ALL SYSTEMS NOMINAL" {
		t.Fatalf("kind/label = %q/%q", kind, label)
	}
}

// Escalation order must stay crit > warn > setup > ok, and must match
// rollupCardStatus on the home grid so the two views never disagree.
func TestRollupHealth_AgreesWithHomeGrid(t *testing.T) {
	cases := [][]Card{
		{{Title: "a", BadgeKind: "crit"}, {Title: "b", BadgeKind: "warn"}, {Title: "c", BadgeKind: "setup"}},
		{{Title: "a", BadgeKind: "warn"}, {Title: "b", BadgeKind: "setup"}},
		{{Title: "a", BadgeKind: "setup"}, {Title: "b", BadgeKind: "ok"}},
		{{Title: "a", BadgeKind: "ok"}},
	}
	for _, cards := range cases {
		headerKind, _, _ := rollupHealth(cards, &domain.Project{Slug: "acme"})
		gridKind, _ := rollupCardStatus(cards)
		if headerKind != gridKind {
			t.Errorf("warroom header says %q, home grid says %q for the same cards %+v",
				headerKind, gridKind, cards)
		}
	}
}

func TestJoinCardTitles(t *testing.T) {
	cards := []Card{
		{Title: "Uptime", BadgeKind: "crit"},
		{Title: "Errors", BadgeKind: "ok"},
		{Title: "Backups", BadgeKind: "crit"},
	}
	if got := joinCardTitles(cards, "crit"); got != "Uptime, Backups" {
		t.Errorf("joinCardTitles = %q, want \"Uptime, Backups\"", got)
	}
	if got := joinCardTitles(cards, "warn"); got != "no cards" {
		t.Errorf("joinCardTitles with no match = %q", got)
	}
}
