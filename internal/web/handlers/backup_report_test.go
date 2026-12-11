// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestVerifyChain_MatchesStorageInsertHash is the regression test for the bug
// where computeRowHash formatted the timestamp as "2006-01-02 15:04:05.000"
// while sqlite.hashBackupRow formatted it as time.RFC3339Nano. Every chain
// reported BROKEN on the very first verified row.
//
// We can't import the sqlite package from handlers without a cycle, so we
// inline a fake "insert path" that mirrors sqlite.hashBackupRow byte-for-byte.
// If anyone ever changes the insert hash formula they MUST update this test
// too; the asymmetric drift is what we're guarding against.
func TestVerifyChain_MatchesStorageInsertHash(t *testing.T) {
	// Build a synthetic 3-row chain the way the SQLite insert path would.
	now := time.Date(2026, 5, 17, 1, 19, 5, 621_456_789, time.UTC)
	rows := make([]domain.BackupReport, 3)
	var prev string
	for i := range rows {
		rows[i] = domain.BackupReport{
			ID:        int64(i + 1),
			Source:    "django-postgres-nightly",
			Body:      "pg_dump row " + strconv.Itoa(i),
			SizeBytes: int64(142_600_000 + i),
			// Important: round-trip through Format+Parse to simulate the
			// precision the verifier sees after a DB load. RFC3339Nano
			// normalises trailing zeros, so this is stable.
			Timestamp: roundTripThroughRFC3339Nano(t, now.Add(time.Duration(i)*time.Minute)),
			PrevHash:  prev,
		}
		rows[i].RowHash = mirrorOfHashBackupRow(rows[i])
		prev = rows[i].RowHash
	}

	a := verifyChain("django-postgres-nightly", rows)
	if a.Status != "VALID" {
		t.Fatalf("chain should be VALID, got %s (broke at row id %d). "+
			"This is the time-format-mismatch regression — check computeRowHash uses time.RFC3339Nano.",
			a.Status, a.BrokenAtID)
	}
	if a.RowsVerified != 3 {
		t.Fatalf("RowsVerified=%d, want 3", a.RowsVerified)
	}
	if a.FirstHash != rows[0].RowHash || a.LastHash != rows[2].RowHash {
		t.Fatalf("first/last hash not pinned to chain endpoints: %+v", a)
	}
}

func TestVerifyChain_DetectsTamperedBody(t *testing.T) {
	now := time.Date(2026, 5, 17, 1, 19, 5, 0, time.UTC)
	rows := []domain.BackupReport{
		{ID: 1, Body: "original", SizeBytes: 100, Timestamp: now, PrevHash: ""},
		{ID: 2, Body: "tampered", SizeBytes: 200, Timestamp: now.Add(time.Minute), PrevHash: ""},
	}
	// Compute valid hash for row 1, then tamper the body for row 2 AFTER hashing.
	rows[0].RowHash = mirrorOfHashBackupRow(rows[0])
	rows[1].PrevHash = rows[0].RowHash
	rows[1].RowHash = mirrorOfHashBackupRow(rows[1])
	rows[1].Body = "TAMPERED" // mutate after hashing

	a := verifyChain("any", rows)
	if a.Status != "BROKEN" {
		t.Fatalf("expected BROKEN after body tamper, got %s", a.Status)
	}
	if a.BrokenAtID != 2 {
		t.Fatalf("BrokenAtID=%d, want 2", a.BrokenAtID)
	}
	if a.RowsVerified != 1 {
		t.Fatalf("RowsVerified=%d, want 1 (only row 1 should have been validated)", a.RowsVerified)
	}
}

// roundTripThroughRFC3339Nano formats then re-parses the timestamp to model
// what comes back from SQLite after parseTime. Without this step the test
// timestamp has nanos that get truncated on first Format and the synthetic
// "insert hash" wouldn't match what a real load+verify would compute.
func roundTripThroughRFC3339Nano(t *testing.T, ts time.Time) time.Time {
	t.Helper()
	s := ts.UTC().Format(time.RFC3339Nano)
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("round-trip parse: %v", err)
	}
	return parsed
}

// mirrorOfHashBackupRow is a byte-for-byte copy of sqlite.hashBackupRow. If
// the storage layer changes its formula, this function MUST change in lockstep
// — and so must computeRowHash. Any drift is exactly the bug class this test
// suite exists to prevent.
func mirrorOfHashBackupRow(r domain.BackupReport) string {
	h := sha256.New()
	h.Write([]byte(r.PrevHash))
	h.Write([]byte(":"))
	h.Write([]byte(r.Timestamp.UTC().Format(time.RFC3339Nano)))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(r.SizeBytes, 10)))
	h.Write([]byte(":"))
	h.Write([]byte(r.Body))
	return hex.EncodeToString(h.Sum(nil))
}
