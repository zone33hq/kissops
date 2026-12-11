// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"database/sql/driver"

	"github.com/zone33hq/kissops/internal/storage/sqlstore"
)

// ConnTypesForTest returns zero-value instances of the RLS conn and of the
// recording conn wrapped around it, for interface-assertion tests only.
func ConnTypesForTest() (driver.Conn, driver.Conn) {
	return &rlsConn{}, sqlstore.DebugConnForTest(&rlsConn{})
}

// ExplainPrefixForTest exposes explainPrefix so a test can assert it never
// carries ANALYZE, without making the constant itself exported.
const ExplainPrefixForTest = explainPrefix

// ExplainErrorForTest exposes explainError so the GENERIC_PLAN wrapping can
// be unit-tested without a database — no pre-16 server is available to
// reproduce the real error against.
var ExplainErrorForTest = explainError

// PartitionParentsForTest exposes partitionParents so a conformance test can
// check it against kissops_partition_parents() (0035_baseline.sql) without
// making the Go slice itself exported production API.
var PartitionParentsForTest = partitionParents

// SetBeforeLeafDropForTest installs (or, passed nil, resets) the
// beforeLeafDrop hook DropExpiredPartitions calls just before each leaf's
// DROP TABLE. A test uses it to drop that same leaf out-of-band at exactly
// that point, deterministically reproducing "something else drops this leaf
// concurrently" instead of racing two real passes against each other.
func SetBeforeLeafDropForTest(fn func(leaf string)) { beforeLeafDrop = fn }
