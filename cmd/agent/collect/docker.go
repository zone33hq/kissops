// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// dockerSocketPath is the standard Linux Docker daemon socket. Override via
// DOCKER_HOST=unix:///custom/path when testing.
const dockerSocketPath = "/var/run/docker.sock"

// dockerFanOut limits how many simultaneous /containers/{id}/stats calls we
// make. Containerized hosts with 50+ containers shouldn't fork-bomb the
// daemon.
const dockerFanOut = 8

// dockerClient is a *http.Client speaking HTTP over the Docker unix socket.
// We construct it lazily so missing-socket hosts pay nothing.
// dockerDenied is set once the socket refused us (EACCES): the agent runs
// as a non-root user that is not in the socket's group. Reported once, then
// container metrics stay off instead of failing every cycle.
var dockerDenied atomic.Bool

var (
	dockerClientOnce sync.Once
	dockerClient     *http.Client
	dockerAvailable  bool
)

func ensureDockerClient() {
	dockerClientOnce.Do(func() {
		path := dockerSocketPath
		if v := os.Getenv("DOCKER_HOST"); strings.HasPrefix(v, "unix://") {
			path = strings.TrimPrefix(v, "unix://")
		}
		if _, err := os.Stat(path); err != nil {
			return
		}
		dockerClient = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _ /*network*/, _ /*addr*/ string) (net.Conn, error) {
					d := net.Dialer{}
					return d.DialContext(ctx, "unix", path)
				},
			},
		}
		dockerAvailable = true
	})
}

// Docker returns one DockerContainer entry per running-or-recent
// container on the host. Returns (nil, nil) when the Docker socket is not
// present or unreadable — this is the common case for non-Docker hosts and
// is not an error.
func Docker(ctx context.Context) ([]domain.DockerContainer, error) {
	ensureDockerClient()
	if !dockerAvailable || dockerDenied.Load() {
		return nil, nil
	}
	containers, err := listContainers(ctx)
	if err != nil {
		if errors.Is(err, os.ErrPermission) && !dockerDenied.Swap(true) {
			return nil, errors.New("docker: permission denied on the socket; container metrics are off until the agent runs with the socket's group (compose: group_add)")
		}
		return nil, err
	}
	if len(containers) == 0 {
		return nil, nil
	}

	// Fan out stats requests with a concurrency cap.
	sem := make(chan struct{}, dockerFanOut)
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out = make([]domain.DockerContainer, 0, len(containers))
	)
	for _, c := range containers {
		wg.Add(1)
		sem <- struct{}{}
		go func(c containerListItem) {
			defer wg.Done()
			defer func() { <-sem }()
			dc := domain.DockerContainer{
				Name:  c.displayName(),
				State: c.State,
			}
			// Only attempt stats for live containers — exited/dead won't have any.
			if c.State == "running" || c.State == "restarting" {
				if cpuPct, memPct, err := fetchStats(ctx, c.ID); err == nil {
					dc.CPUPct = cpuPct
					dc.MemPct = memPct
				}
			}
			dc.RestartCount = c.restartCount()
			mu.Lock()
			out = append(out, dc)
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	return out, nil
}

type containerListItem struct {
	ID     string   `json:"Id"`
	Names  []string `json:"Names"`
	State  string   `json:"State"`
	Status string   `json:"Status"` // free-form, e.g. "Restarting (1) 2 seconds ago"
}

func (c containerListItem) displayName() string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	if len(c.ID) >= 12 {
		return c.ID[:12]
	}
	return c.ID
}

func (c containerListItem) restartCount() int {
	// "Restarting (N) ..." — extract N if present.
	const marker = "Restarting ("
	if i := strings.Index(c.Status, marker); i >= 0 {
		rest := c.Status[i+len(marker):]
		if j := strings.IndexByte(rest, ')'); j > 0 {
			n := 0
			for _, r := range rest[:j] {
				if r < '0' || r > '9' {
					return 0
				}
				n = n*10 + int(r-'0')
			}
			return n
		}
	}
	return 0
}

func listContainers(ctx context.Context) ([]containerListItem, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	resp, err := dockerClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("docker: list containers status " + resp.Status)
	}
	var items []containerListItem
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// fetchStats calls /containers/{id}/stats?stream=0 and returns
// (cpu_pct, mem_pct) computed using Docker's canonical formula.
func fetchStats(ctx context.Context, id string) (float64, float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://unix/containers/"+id+"/stats?stream=0", nil)
	if err != nil {
		return 0, 0, err
	}
	resp, err := dockerClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, errors.New("docker: stats status " + resp.Status)
	}
	var s containerStats
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return 0, 0, err
	}
	cpuPct := dockerCPUPercent(s)
	var memPct float64
	if s.MemoryStats.Limit > 0 {
		memPct = float64(s.MemoryStats.Usage) / float64(s.MemoryStats.Limit) * 100.0
	}
	return cpuPct, memPct, nil
}

type containerStats struct {
	CPUStats    cpuStatsBlock    `json:"cpu_stats"`
	PreCPUStats cpuStatsBlock    `json:"precpu_stats"`
	MemoryStats memoryStatsBlock `json:"memory_stats"`
}
type cpuStatsBlock struct {
	CPUUsage struct {
		TotalUsage  uint64   `json:"total_usage"`
		PerCPUUsage []uint64 `json:"percpu_usage"`
	} `json:"cpu_usage"`
	SystemCPUUsage uint64 `json:"system_cpu_usage"`
	OnlineCPUs     uint32 `json:"online_cpus"`
}
type memoryStatsBlock struct {
	Usage uint64 `json:"usage"`
	Limit uint64 `json:"limit"`
}

// dockerCPUPercent applies Docker's canonical CPU-percent formula:
//
//	cpu_delta    = cpu_stats.cpu_usage.total_usage − precpu_stats.cpu_usage.total_usage
//	system_delta = cpu_stats.system_cpu_usage      − precpu_stats.system_cpu_usage
//	pct          = (cpu_delta / system_delta) * online_cpus * 100
func dockerCPUPercent(s containerStats) float64 {
	cpuDelta := float64(s.CPUStats.CPUUsage.TotalUsage) - float64(s.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(s.CPUStats.SystemCPUUsage) - float64(s.PreCPUStats.SystemCPUUsage)
	if sysDelta <= 0 || cpuDelta < 0 {
		return 0
	}
	cpus := float64(s.CPUStats.OnlineCPUs)
	if cpus == 0 {
		cpus = float64(len(s.CPUStats.CPUUsage.PerCPUUsage))
	}
	if cpus == 0 {
		cpus = 1
	}
	return (cpuDelta / sysDelta) * cpus * 100.0
}
