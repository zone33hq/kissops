// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// The complaint that produced this: "titles embed values of unbounded
// cardinality [...] as a result, the list is unreadable."
func TestTitleText_StripsVaryingTokensButKeepsTheSentence(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{
			"KeyError: 'order 41e4ff44-5516-476a-bba8-00bdb2a0edbc missing in shard 1'",
			"KeyError: 'order <uuid> missing in shard <n>'",
		},
		{"segfault at 0x7ffe4a2b", "segfault at <hex>"},
		// Outside quotes the title collapses exactly what the group key
		// collapses and no more: four-plus digits go, a bare 3 stays — because
		// grouping treats "attempt 3" and "attempt 4" as different groups, and
		// a title that hid that would show them as duplicates.
		{"timeout after 12345 ms on attempt 3", "timeout after <int> ms on attempt 3"},
		{"OutOfStockError: product p-005 is out of stock", "OutOfStockError: product p-005 is out of stock"},
		// Nothing variable: untouched.
		{"DatabaseConnectionLost: server closed the connection", "DatabaseConnectionLost: server closed the connection"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := TitleText(tc.in); got != tc.want {
			t.Errorf("TitleText(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

// A title has to be identical for every event in a group, or the row's label
// flickers as new events arrive — the upsert now refreshes it on every event.
func TestTitleText_StableAcrossEventsOfOneGroup(t *testing.T) {
	// These two are one group: stripTokens collapses the whole quoted span,
	// so the group key is identical. The title must be identical too.
	a := TitleText("KeyError: 'order 41e4ff44-5516-476a-bba8-00bdb2a0edbc missing in shard 1'")
	b := TitleText("KeyError: 'order 9c2e1f30-aaaa-bbbb-cccc-1234567890ab missing in shard 7'")
	if a != b {
		t.Fatalf("two events of the same group produce different titles:\n  %q\n  %q", a, b)
	}
}

// Two events that grouping keeps APART must keep distinguishable titles, or
// the list shows one row twice. This is the failure mode in the other
// direction from flicker, and the reason TitleText is quote-aware.
func TestTitleText_DoesNotMergeGroupsGroupingKeptApart(t *testing.T) {
	a := &domain.ErrorEvent{ExcType: "OutOfStockError", Message: "product p-005 is out of stock"}
	b := &domain.ErrorEvent{ExcType: "OutOfStockError", Message: "product p-007 is out of stock"}
	if string(Normalize(a)) == string(Normalize(b)) {
		t.Skip("grouping merged these; the title is then allowed to merge too")
	}
	if TitleText(a.Message) == TitleText(b.Message) {
		t.Fatalf("distinct groups render the same title %q — they read as duplicates", TitleText(a.Message))
	}
}

// TitleText must stay gentler than the grouping normalizer. If someone ever
// "simplifies" the two into one, titles collapse to `KeyError: '<str>'` and the
// list becomes useless again.
func TestTitleText_IsGentlerThanTheGroupingNormalizer(t *testing.T) {
	const msg = "KeyError: 'order 41e4ff44-5516-476a-bba8-00bdb2a0edbc missing in shard 1'"
	title := TitleText(msg)
	if title == stripTokens(msg) {
		t.Fatal("TitleText collapsed to the grouping normalization; the title must keep the sentence readable")
	}
	if got := stripTokens(msg); got != "KeyError: '<str>'" {
		t.Fatalf("grouping normalization changed unexpectedly: %q", got)
	}
}

func TestCulprit(t *testing.T) {
	cases := []struct {
		name   string
		frames []domain.StackFrame
		want   string
	}{
		{
			name: "topmost in-app frame wins over library frames above it",
			frames: []domain.StackFrame{
				{Filename: "django/core/handlers.py", Function: "dispatch"},
				{Filename: "shop/views.py", Function: "checkout", InApp: true},
				{Filename: "urllib3/connection.py", Function: "send"},
			},
			want: "shop/views.py in checkout",
		},
		{
			name: "no in-app frame falls back to the deepest frame",
			frames: []domain.StackFrame{
				{Filename: "a.py", Function: "one"},
				{Filename: "b.py", Function: "two"},
			},
			want: "b.py in two",
		},
		{
			name:   "absolute paths collapse the same way grouping collapses them",
			frames: []domain.StackFrame{{AbsPath: "/srv/releases/2026/app/shop/views.py", Function: "pay", InApp: true}},
			want:   "app/shop/views.py in pay",
		},
		{
			name:   "function only",
			frames: []domain.StackFrame{{Function: "main", InApp: true}},
			want:   "main",
		},
		{name: "no frames", frames: nil, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Culprit(&domain.ErrorEvent{StackTrace: tc.frames})
			if got != tc.want {
				t.Errorf("Culprit = %q, want %q", got, tc.want)
			}
		})
	}
}

// The culprit exists to separate groups a normalized title cannot. Two events
// with the same message raised from different code paths must produce the same
// title and different culprits — that is the "duplicated rows" report.
func TestCulprit_SeparatesGroupsThatShareATitle(t *testing.T) {
	a := &domain.ErrorEvent{
		Message:    "FeatureFlagMisconfiguration: new_billing rolled out early",
		StackTrace: []domain.StackFrame{{Filename: "shop/account.py", Function: "view", InApp: true}},
	}
	b := &domain.ErrorEvent{
		Message:    "FeatureFlagMisconfiguration: new_billing rolled out early",
		StackTrace: []domain.StackFrame{{Filename: "shop/checkout.py", Function: "pay", InApp: true}},
	}
	if TitleText(a.Message) != TitleText(b.Message) {
		t.Fatal("precondition: these must share a title")
	}
	if Culprit(a) == Culprit(b) {
		t.Fatalf("both culprits are %q — the list would still read as duplicates", Culprit(a))
	}
}
