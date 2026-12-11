// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Command kissops-agent is the KissOPS system vitals agent for Linux hosts.
//
// It runs three concurrent loops:
//
//  1. Metrics  — every 60s — CPU, Mem, Swap, Disk%, Inodes%, Load, Net, Docker
//  2. Hardware — every 5m  — /proc/mdstat parse, zpool status -x
//  3. Inventory — on startup and every 12h — distro, kernel, CPU model, pending updates
//
// Each loop POSTs to a separate ingest endpoint with the project's bearer
// token. Failures are logged and dropped; the next tick carries fresh state.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/zone33hq/kissops/cmd/agent/collect"
	"github.com/zone33hq/kissops/cmd/agent/config"
	"github.com/zone33hq/kissops/cmd/agent/shipper"
	"github.com/zone33hq/kissops/internal/domain"
)

func main() {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		log.Fatalf("kissops-agent: %v", err)
	}
	agentID, err := shipper.ResolveID(cfg.AgentID, cfg.IDPath)
	if err != nil {
		log.Fatalf("kissops-agent: id: %v", err)
	}
	hostname := collect.Hostname()
	client := shipper.New(cfg.IngestURL, cfg.IngestToken, cfg.HTTPTimeout)

	log.Printf("kissops-agent %s starting · host=%s agent=%s ingest=%s",
		Version, hostname, agentID, cfg.IngestURL)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	metricsCol := collect.NewMetricsCollector(cfg.DiskPath)
	// Prime the net counters so the first sample doesn't show a giant
	// "bandwidth since boot" spike.
	metricsCol.Sample(ctx)

	// Inventory + updates check is slow (apt/yum can take 30s+); run on a
	// dedicated goroutine, serialized by inventoryLock so two ticks can't
	// overlap.
	var inventoryLock sync.Mutex
	sendInventory := func() {
		if !inventoryLock.TryLock() {
			return
		}
		defer inventoryLock.Unlock()
		inv := collect.Inventory(ctx, agentID, hostname, Version, cfg.DisableUpdates)
		client.Post(ctx, "/v1/agent/inventory", inv)
	}
	// First inventory on startup so the host shows up immediately.
	go sendInventory()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		tickerLoop(ctx, cfg.MetricsInterval, func() {
			batch := domain.MetricsBatch{
				AgentID:  agentID,
				Hostname: hostname,
				Metrics:  []domain.MetricSample{metricsCol.Sample(ctx)},
			}
			client.Post(ctx, "/v1/agent/metrics", batch)
		})
	}()
	go func() {
		defer wg.Done()
		tickerLoop(ctx, cfg.HardwareInterval, func() {
			hw := collect.Hardware(ctx, agentID, hostname)
			client.Post(ctx, "/v1/agent/hardware", hw)
		})
	}()
	go func() {
		defer wg.Done()
		tickerLoop(ctx, cfg.InventoryInterval, sendInventory)
	}()

	<-ctx.Done()
	log.Printf("kissops-agent: shutdown signal received, waiting for in-flight ticks…")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	doneCh := make(chan struct{})
	go func() { wg.Wait(); close(doneCh) }()
	select {
	case <-doneCh:
	case <-shutdownCtx.Done():
		log.Printf("kissops-agent: shutdown timed out")
	}
}

// tickerLoop runs fn at the given interval until ctx is canceled. The first
// fn invocation happens after the first tick, not immediately — callers that
// want an eager invocation should do that before calling tickerLoop.
func tickerLoop(ctx context.Context, interval time.Duration, fn func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}
