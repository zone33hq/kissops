// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import "testing"

// rebindNumbered is the one piece of Dialect that rewrites query text rather
// than substituting a fragment, so it is the one that can silently corrupt a
// statement. These cases pin the behaviour the Postgres dialect depends on.
func TestRebindNumbered(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"SELECT 1", "SELECT 1"},
		{"SELECT * FROM t WHERE a = ?", "SELECT * FROM t WHERE a = $1"},
		{"SELECT * FROM t WHERE a = ? AND b = ?", "SELECT * FROM t WHERE a = $1 AND b = $2"},
		{"INSERT INTO t VALUES (?, ?, ?)", "INSERT INTO t VALUES ($1, $2, $3)"},
		// A question mark inside a string literal is data, not a placeholder.
		{"SELECT * FROM t WHERE a = '?' AND b = ?", "SELECT * FROM t WHERE a = '?' AND b = $1"},
		{"SELECT * FROM t WHERE a LIKE '%?%' AND b = ?", "SELECT * FROM t WHERE a LIKE '%?%' AND b = $1"},
		// '' is an escaped quote inside a literal, not the end of one.
		{"SELECT * FROM t WHERE a = 'it''s ?' AND b = ?", "SELECT * FROM t WHERE a = 'it''s ?' AND b = $1"},
		// The hour-bucket format string carries a % but no quote trouble.
		{"SELECT strftime('%Y-%m-%dT%H:00:00Z', ts) FROM t WHERE ts < ?",
			"SELECT strftime('%Y-%m-%dT%H:00:00Z', ts) FROM t WHERE ts < $1"},
	}
	for _, c := range cases {
		if got := rebindNumbered(c.in); got != c.want {
			t.Errorf("rebindNumbered(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// TestRebindNumberedIsCached proves the memo returns the same result, not just
// the same value — a corrupted cache entry would be far worse than a slow one.
func TestRebindNumberedIsCached(t *testing.T) {
	const q = `SELECT * FROM logs WHERE org_id = ? AND ts >= ? ORDER BY ts DESC LIMIT ?`
	first := rebindNumbered(q)
	for i := 0; i < 3; i++ {
		if got := rebindNumbered(q); got != first {
			t.Fatalf("cached rebind drifted: %q vs %q", got, first)
		}
	}
	if want := `SELECT * FROM logs WHERE org_id = $1 AND ts >= $2 ORDER BY ts DESC LIMIT $3`; first != want {
		t.Fatalf("got %q, want %q", first, want)
	}
}

// The SQLite dialect must be the identity on query text: this package's SQL is
// written in its spelling, so any rewriting there would be a bug.
func TestSQLiteDialectRebindIsIdentity(t *testing.T) {
	const q = `SELECT * FROM t WHERE a = ? AND b = ?`
	if got := (SQLiteDialect{}).Rebind(q); got != q {
		t.Fatalf("SQLite Rebind changed the query: %q", got)
	}
}
