// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package debugbar

import (
	"sort"
	"time"
)

// NPlus1Threshold is the repeat count at which a statement group is flagged.
// Five is low enough to catch a loop over a short list and high enough that a
// handful of legitimately repeated lookups stays quiet.
const NPlus1Threshold = 5

// QueryGroup is one normalized statement and everything a request did with it.
type QueryGroup struct {
	Norm    string
	Count   int
	Total   time.Duration
	Rows    int
	Callers []string
	NPlus1  bool
}

// Group folds a request's statements by normalized SQL, sorted by total time
// descending.
//
// Sorting by Total rather than by per-query duration is deliberate: the
// pathology this tool exists to surface is 140 fast queries, which any
// per-query ordering hides beneath one slow-but-correct query.
func Group(qs []Query) []QueryGroup {
	idx := map[string]int{}
	var out []QueryGroup
	seen := map[string]map[string]bool{}

	for _, q := range qs {
		i, ok := idx[q.Norm]
		if !ok {
			i = len(out)
			idx[q.Norm] = i
			out = append(out, QueryGroup{Norm: q.Norm})
			seen[q.Norm] = map[string]bool{}
		}
		g := &out[i]
		g.Count++
		g.Total += q.Dur
		if q.Rows > 0 {
			g.Rows += q.Rows
		}
		if q.Caller != "" && !seen[q.Norm][q.Caller] {
			seen[q.Norm][q.Caller] = true
			g.Callers = append(g.Callers, q.Caller)
		}
	}

	for i := range out {
		out[i].NPlus1 = out[i].Count >= NPlus1Threshold
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Total > out[b].Total })
	return out
}
