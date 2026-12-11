// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import "testing"

func TestExplainGuard(t *testing.T) {
	ok := []string{
		"SELECT 1",
		"  select * from logs where org_id = ?",
		"WITH a AS (SELECT 1) SELECT * FROM a",
		"SELECT 1;",
		"SELECT 1 ;  \n",
	}
	for _, q := range ok {
		if err := ExplainGuard(q); err != nil {
			t.Errorf("ExplainGuard(%q) = %v, want nil", q, err)
		}
	}
	bad := []string{
		"INSERT INTO t VALUES (1)",
		"DELETE FROM logs",
		"SELECT 1; DELETE FROM logs",
		"WITH a AS (SELECT 1) SELECT 1; DROP TABLE logs",
		"",
	}
	for _, q := range bad {
		if err := ExplainGuard(q); err == nil {
			t.Errorf("ExplainGuard(%q) = nil, want an error", q)
		}
	}
}
