// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

import (
	"context"
	"time"
)

// DockerContainer is the slice of container state the agent ships with each
// metrics batch. Stored as JSON alongside the metric row; never queried.
type DockerContainer struct {
	Name         string  `json:"name"`
	State        string  `json:"state"` // running | exited | restarting | dead | paused
	CPUPct       float64 `json:"cpu_pct"`
	MemPct       float64 `json:"mem_pct"`
	RestartCount int     `json:"restart_count"`
}

// MDRaid mirrors a single MD array's state parsed from /proc/mdstat.
type MDRaid struct {
	Name           string `json:"name"`            // e.g. md0
	Level          string `json:"level"`           // raid1 | raid5 | ...
	State          string `json:"state"`           // healthy | degraded
	HealthyDevices int    `json:"healthy_devices"` // count of "U" in [UU_]
	TotalDevices   int    `json:"total_devices"`   // total of "[..]"
}

// ZPool is the minimal slice of ZFS pool health needed for "is anything red".
type ZPool struct {
	Name          string `json:"name"`
	Health        string `json:"health"` // ONLINE | DEGRADED | FAULTED | UNAVAIL | OFFLINE
	ErrorsSummary string `json:"errors_summary,omitempty"`
}

// HardwareCheck is the payload for POST /v1/agent/hardware. Sent every 5 min.
// Either MDRaids or ZPools may be nil when the host lacks the corresponding
// subsystem.
type HardwareCheck struct {
	OrgID     OrgID     `json:"-"`
	ProjectID ProjectID `json:"-"`
	AgentID   string    `json:"agent_id"`
	Hostname  string    `json:"hostname"`
	Timestamp time.Time `json:"ts"`
	MDRaids   []MDRaid  `json:"mdraids,omitempty"`
	ZPools    []ZPool   `json:"zpools,omitempty"`
}

// Degraded returns true if any RAID or pool is in a non-healthy state. Used
// for the hosts-page status badge and for future alert triggers.
func (h *HardwareCheck) Degraded() bool {
	for _, r := range h.MDRaids {
		if r.State != "" && r.State != "healthy" {
			return true
		}
	}
	for _, p := range h.ZPools {
		if p.Health != "" && p.Health != "ONLINE" {
			return true
		}
	}
	return false
}

// HostInventory is the payload for POST /v1/agent/inventory. Sent on startup
// and every 12h. -1 in Security/Other counts means the check failed or was
// disabled, distinct from 0 (checked, none pending).
type HostInventory struct {
	OrgID                  OrgID     `json:"-"`
	ProjectID              ProjectID `json:"-"`
	AgentID                string    `json:"agent_id"`
	Hostname               string    `json:"hostname"`
	Timestamp              time.Time `json:"ts"`
	DistroID               string    `json:"distro_id"`
	DistroVersion          string    `json:"distro_version"`
	KernelVersion          string    `json:"kernel"`
	CPUModel               string    `json:"cpu_model"`
	CPUCores               int       `json:"cpu_cores"`
	TotalMemBytes          uint64    `json:"total_mem_bytes"`
	AgentVersion           string    `json:"agent_version"`
	SecurityUpdatesPending int       `json:"security_updates_pending"`
	OtherUpdatesPending    int       `json:"other_updates_pending"`
	UpdatesCheckedAt       time.Time `json:"updates_checked_at"`
}

// Host is the latest-state row for one agent installation. Volatile fields
// (CPU/Mem) live in system_metrics; this struct holds the slow-changing
// "what is this machine" inventory, plus first/last seen.
type Host struct {
	OrgID                  OrgID
	ProjectID              ProjectID
	AgentID                string
	Hostname               string
	FirstSeen              time.Time
	LastSeen               time.Time
	DistroID               string
	DistroVersion          string
	KernelVersion          string
	CPUModel               string
	CPUCores               int
	TotalMemBytes          uint64
	AgentVersion           string
	SecurityUpdatesPending int // -1 = unknown
	OtherUpdatesPending    int // -1 = unknown
	UpdatesCheckedAt       *time.Time
	LastHardware           *HardwareCheck // latest, nil if never checked
	// ReplacedBy is the agent id of the host that took this one's place after
	// a redeploy (same hostname, new agent id); "" means this row is a head
	// and shows in current-host listings. ReplacedAt is the successor's
	// first_seen, zero on a head.
	ReplacedBy string
	ReplacedAt time.Time
}

// Host liveness thresholds.
// A head silent for HostSupersedeAfter is replaced by a live host of the same
// hostname; one silent for HostOfflineAfter with no replacement pages.
const (
	HostSupersedeAfter = 5 * time.Minute
	HostOfflineAfter   = 15 * time.Minute
)

// HostInstance is one agent install in a host's redeploy lineage, as the
// host detail charts need it: whose metrics to stitch together, and where
// each redeploy happened.
type HostInstance struct {
	AgentID    string
	FirstSeen  time.Time
	LastSeen   time.Time
	ReplacedAt time.Time // zero on the head
}

// MetricsBatch is the wire payload for POST /v1/agent/metrics. The agent
// sends one batch per tick; a batch is typically one metric (the current
// sample) but the shape allows future buffering during outages.
type MetricsBatch struct {
	AgentID  string         `json:"agent_id"`
	Hostname string         `json:"hostname"`
	Metrics  []MetricSample `json:"metrics"`
}

// MetricSample is the per-tick sample inside a MetricsBatch. Container slice
// is per-sample so a paused docker daemon shows as "no containers" only on
// the affected tick.
type MetricSample struct {
	Timestamp  time.Time         `json:"ts"`
	CPUPct     float64           `json:"cpu_pct"`
	MemPct     float64           `json:"mem_pct"`
	SwapPct    float64           `json:"swap_pct"`
	DiskPct    float64           `json:"disk_pct"`
	InodesPct  float64           `json:"inodes_pct"`
	LoadAvg1   float64           `json:"load1"`
	LoadAvg5   float64           `json:"load5"`
	LoadAvg15  float64           `json:"load15"`
	NetRxBps   float64           `json:"net_rx_bps"`
	NetTxBps   float64           `json:"net_tx_bps"`
	Containers []DockerContainer `json:"containers,omitempty"`
}

// HardwareStore persists periodic hardware-health snapshots and exposes the
// most recent one per host (for the hosts page badge).
type HardwareStore interface {
	IngestHardware(ctx context.Context, h *HardwareCheck) error
	LatestHardwarePerHost(ctx context.Context, orgID OrgID, projectID ProjectID) (map[string]*HardwareCheck, error)
}
