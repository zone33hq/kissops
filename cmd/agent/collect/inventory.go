// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/zone33hq/kissops/internal/domain"
)

// Hostname returns the os.Hostname() result with a fallback to "unknown".
func Hostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "unknown"
}

// Hardware collects MD + ZFS state for one tick.
func Hardware(ctx context.Context, agentID, hostname string) *domain.HardwareCheck {
	mdr, _ := MDRaids()
	zp, _ := ZPools(ctx)
	return &domain.HardwareCheck{
		AgentID:   agentID,
		Hostname:  hostname,
		Timestamp: time.Now().UTC(),
		MDRaids:   mdr,
		ZPools:    zp,
	}
}

// Inventory builds a HostInventory payload. The updates check can take tens
// of seconds; callers should run this on its own goroutine.
func Inventory(ctx context.Context, agentID, hostname, agentVersion string, disableUpdates bool) *domain.HostInventory {
	now := time.Now().UTC()
	inv := &domain.HostInventory{
		AgentID:                agentID,
		Hostname:               hostname,
		Timestamp:              now,
		AgentVersion:           agentVersion,
		SecurityUpdatesPending: -1,
		OtherUpdatesPending:    -1,
	}
	if f, err := os.Open("/etc/os-release"); err == nil {
		d := ParseOSRelease(f)
		f.Close()
		inv.DistroID = d.ID
		inv.DistroVersion = d.VersionID
	}
	if info, err := host.InfoWithContext(ctx); err == nil {
		inv.KernelVersion = info.KernelVersion
		if inv.DistroID == "" {
			inv.DistroID = info.Platform
			inv.DistroVersion = info.PlatformVersion
		}
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		inv.TotalMemBytes = vm.Total
	}
	if infos, err := cpu.InfoWithContext(ctx); err == nil && len(infos) > 0 {
		inv.CPUModel = strings.TrimSpace(infos[0].ModelName)
		// gopsutil v4 sums physical cores in the slice on linux; otherwise NumCPU is a safe upper bound.
		if c, err := cpu.CountsWithContext(ctx, true); err == nil {
			inv.CPUCores = c
		} else {
			inv.CPUCores = runtime.NumCPU()
		}
	}
	family := familyFromInventory(inv)
	if !disableUpdates {
		ur := Updates(ctx, family, false)
		inv.SecurityUpdatesPending = ur.Security
		inv.OtherUpdatesPending = ur.Other
		inv.UpdatesCheckedAt = ur.At
	}
	return inv
}

func familyFromInventory(inv *domain.HostInventory) string {
	d := Distro{ID: inv.DistroID, VersionID: inv.DistroVersion}
	return d.Family()
}
