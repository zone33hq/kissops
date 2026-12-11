// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package metrics

import "sync"

// Outcome categorises the fate of an ingest event.
type Outcome string

const (
	OutcomeReceived Outcome = "received"
	OutcomeRouted   Outcome = "routed"
	OutcomeDropped  Outcome = "dropped"
)

type key struct {
	Project, Category, Outcome string
}

// Registry holds per-(project, category, outcome) Counters in memory.
// Zero-initialised; safe for concurrent use.
type Registry struct {
	mu       sync.Mutex
	counters map[key]*Counter
}

func NewRegistry() *Registry { return &Registry{counters: map[key]*Counter{}} }

func (r *Registry) Inc(project, category string, o Outcome) {
	r.get(project, category, string(o)).Inc()
}

// Spark returns the oldest-first snapshot for one series.
func (r *Registry) Spark(project, category string, o Outcome) [bucketCount]uint32 {
	return r.get(project, category, string(o)).Snapshot()
}

// ProjectSnapshot returns one snapshot per (category, outcome) for the project.
type ProjectSnapshot struct {
	Category string
	Outcome  string
	Values   [bucketCount]uint32
}

func (r *Registry) ProjectSnapshots(project string, categories []string) []ProjectSnapshot {
	out := make([]ProjectSnapshot, 0, len(categories)*3)
	for _, cat := range categories {
		for _, o := range []Outcome{OutcomeReceived, OutcomeRouted, OutcomeDropped} {
			out = append(out, ProjectSnapshot{
				Category: cat, Outcome: string(o),
				Values: r.get(project, cat, string(o)).Snapshot(),
			})
		}
	}
	return out
}

func (r *Registry) get(project, category, outcome string) *Counter {
	k := key{Project: project, Category: category, Outcome: outcome}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.counters[k]
	if !ok {
		c = NewCounter()
		r.counters[k] = c
	}
	return c
}
