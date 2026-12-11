// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package bus

import (
	"context"

	"github.com/zone33hq/kissops/internal/domain"
)

// InMemory is the self-hosted EventBus: each Publish* synchronously calls the
// corresponding store method. Logs, pings, metrics, hardware, and inventory
// are wired via With* builder calls; unset stores return ErrNotImplemented.
type InMemory struct {
	errors    domain.ErrorStore
	logs      domain.LogStore
	pings     domain.PingStore
	txs       domain.TransactionStore
	metrics   domain.MetricStore
	hardware  domain.HardwareStore
	inventory inventoryUpserter
}

// inventoryUpserter is the narrow slice of MetaStore the bus needs to apply
// a HostInventory payload (no full MetaStore dep — that would be a cycle for
// downstream consumers).
type inventoryUpserter interface {
	UpsertHostInventory(ctx context.Context, inv *domain.HostInventory) error
}

func NewInMemory(errors domain.ErrorStore) *InMemory { return &InMemory{errors: errors} }

func (b *InMemory) WithLogStore(s domain.LogStore) *InMemory   { b.logs = s; return b }
func (b *InMemory) WithPingStore(s domain.PingStore) *InMemory { b.pings = s; return b }
func (b *InMemory) WithTransactionStore(s domain.TransactionStore) *InMemory {
	b.txs = s
	return b
}
func (b *InMemory) WithMetricStore(s domain.MetricStore) *InMemory     { b.metrics = s; return b }
func (b *InMemory) WithHardwareStore(s domain.HardwareStore) *InMemory { b.hardware = s; return b }
func (b *InMemory) WithInventoryStore(s inventoryUpserter) *InMemory   { b.inventory = s; return b }

func (b *InMemory) PublishError(ctx context.Context, e *domain.ErrorEvent) error {
	return b.errors.IngestError(ctx, e)
}
func (b *InMemory) PublishLogs(ctx context.Context, batch []domain.LogEvent) error {
	if b.logs == nil {
		return domain.ErrNotImplemented
	}
	return b.logs.IngestLogs(ctx, batch)
}
func (b *InMemory) PublishMetrics(ctx context.Context, batch []domain.SystemMetric) error {
	if b.metrics == nil {
		return domain.ErrNotImplemented
	}
	return b.metrics.IngestMetrics(ctx, batch)
}
func (b *InMemory) PublishHardware(ctx context.Context, h *domain.HardwareCheck) error {
	if b.hardware == nil {
		return domain.ErrNotImplemented
	}
	return b.hardware.IngestHardware(ctx, h)
}
func (b *InMemory) PublishInventory(ctx context.Context, inv *domain.HostInventory) error {
	if b.inventory == nil {
		return domain.ErrNotImplemented
	}
	return b.inventory.UpsertHostInventory(ctx, inv)
}
func (b *InMemory) PublishPing(ctx context.Context, p *domain.PingEvent) error {
	if b.pings == nil {
		return domain.ErrNotImplemented
	}
	return b.pings.RecordPing(ctx, p)
}
func (b *InMemory) PublishTransaction(ctx context.Context, t *domain.TransactionEvent) error {
	if b.txs == nil {
		return domain.ErrNotImplemented
	}
	return b.txs.IngestTransaction(ctx, t)
}

var _ domain.EventBus = (*InMemory)(nil)
