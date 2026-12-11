// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import "time"

// Status is a rule's verdict.
type Status string

// Rule verdicts.
//
// StatusUnknown is not a mild StatusOK. It means the rule did not run: its
// input file is absent from the bundle, or the input is present but says
// nothing in the mode this bundle was collected in. Reporting that as a pass
// is how a degraded bundle came to claim seven healthy checks — the one file
// an operator hands a vendor asserting an install is fine when nothing had
// been evaluated at all. Failed() deliberately ignores it: "not measured" is
// not "broken", and a bundle from an older build that predates a file must
// not fail a check that never had anything to read.
const (
	StatusOK      Status = "ok"
	StatusUnknown Status = "unknown"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
)

// Finding is one rule's answer about one bundle.
type Finding struct {
	Rule   string `json:"rule"`
	Status Status `json:"status"`
	// Detail says what was observed. It must quote only bundle values, which
	// are already redacted.
	Detail string `json:"detail,omitempty"`
	// Remedy says what to do about it, in one line an operator can act on.
	Remedy string `json:"remedy,omitempty"`
}

// Report is every rule's verdict.
type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	Findings    []Finding `json:"findings"`
}

// Rule is one diagnosis. A rule that cannot evaluate returns StatusUnknown
// with a Detail naming what was missing — never an error, and never
// StatusOK. The two cases are "the input file is absent from this bundle"
// and "the input is present but cannot mean anything in the mode this bundle
// was collected in" (worker heartbeats on a one-shot CLI bundle, a SQLite
// integrity_check on Postgres). Both must read as "not evaluated": an
// operator counting green lines cannot otherwise tell a healthy install from
// an uncollected one.
type Rule struct {
	Name string
	Fn   func(p *Parsed) Finding
}

// Analyze runs every rule. It never returns an error: a bundle that cannot be
// diagnosed still gets a report saying so, which is more useful to the
// operator than a stack trace.
func Analyze(p *Parsed, now time.Time) Report {
	r := Report{GeneratedAt: now}
	for _, rule := range Rules() {
		f := rule.Fn(p)
		f.Rule = rule.Name
		if f.Status == "" {
			f.Status = StatusOK
		}
		r.Findings = append(r.Findings, f)
	}
	return r
}

// Failed reports whether anything needs attention.
//
// StatusUnknown is deliberately not a failure. A rule that never ran has
// observed nothing, and a bundle from an older build that predates one of
// today's files would otherwise exit non-zero on every check for reasons
// that have nothing to do with the install.
func (r Report) Failed() bool {
	for _, f := range r.Findings {
		if f.Status == StatusFail {
			return true
		}
	}
	return false
}
