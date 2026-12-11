// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// These stubs let *EventStore satisfy domain.EventStore today; the
// Parquet/cold-tier log partitioning lands with Phase 2 SaaS topology.

func (s *EventStore) ListSealedHotDays(ctx context.Context, orgID domain.OrgID, asOf time.Time) ([]domain.LogPartition, error) {
	return nil, domain.ErrNotImplemented
}
func (s *EventStore) DropHotPartition(ctx context.Context, p domain.LogPartition) error {
	return domain.ErrNotImplemented
}
