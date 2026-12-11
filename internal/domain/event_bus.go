// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import "context"

// EventBus decouples ingest from storage. Self-hosted: in-memory direct call.
// SaaS: NATS JetStream publish. Same call site.
type EventBus interface {
	PublishError(ctx context.Context, e *ErrorEvent) error
	PublishLogs(ctx context.Context, batch []LogEvent) error
	PublishMetrics(ctx context.Context, batch []SystemMetric) error
	PublishHardware(ctx context.Context, h *HardwareCheck) error
	PublishInventory(ctx context.Context, inv *HostInventory) error
	PublishPing(ctx context.Context, p *PingEvent) error
	PublishTransaction(ctx context.Context, t *TransactionEvent) error
}
