// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"errors"
	"strings"
)

// ExplainGuard is the one input check both engines' explainers run before
// handing a captured statement to EXPLAIN. Only a single SELECT (or WITH …
// SELECT) passes. EXPLAIN without ANALYZE never executes what it wraps on
// either engine, but a stacked second statement after an embedded ';' has no
// EXPLAIN of its own and would run for real — see DBStatProfiler.ExplainQueryPlan
// for the SQLite detail. One trailing ';' is allowed.
func ExplainGuard(query string) error {
	q := strings.TrimSpace(query)
	upper := strings.ToUpper(q)
	if !strings.HasPrefix(upper, "SELECT") && !strings.HasPrefix(upper, "WITH") {
		return errors.New("explain: only SELECT (or WITH ... SELECT) statements are supported")
	}
	if strings.ContainsRune(strings.TrimRight(q, "; \t\n"), ';') {
		return errors.New("explain: only a single statement is supported")
	}
	return nil
}
