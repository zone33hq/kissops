// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// MDRaids reads and parses /proc/mdstat. Returns nil, nil when the
// file is absent (no MD subsystem) so callers can present "n/a" naturally.
func MDRaids() ([]domain.MDRaid, error) {
	f, err := os.Open("/proc/mdstat")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	return parseMDStat(f), nil
}

// parseMDStat extracts one MDRaid per active MD device from /proc/mdstat.
// Format reference:
//
//	md0 : active raid1 sdb1[1] sda1[0]
//	      488256064 blocks super 1.2 [2/2] [UU]
//
// The `[2/2]` is healthy/total, the `[UU]` shows per-device health (U or _).
func parseMDStat(r io.Reader) []domain.MDRaid {
	var (
		out     []domain.MDRaid
		current *domain.MDRaid
	)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "" {
			if current != nil {
				out = append(out, *current)
				current = nil
			}
			continue
		}
		// Header lines start at column 0 with an MD device name:
		//   md0 : active raid1 sdb1[1] sda1[0]
		// We require the first whitespace-separated token to start with "md"
		// so we don't accidentally match "Personalities : ..." or
		// "unused devices: <none>".
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.Contains(line, " : ") {
			parts := strings.Fields(line)
			if len(parts) >= 3 && strings.HasPrefix(parts[0], "md") {
				if current != nil {
					out = append(out, *current)
				}
				r := domain.MDRaid{Name: parts[0]}
				for i := 2; i < len(parts); i++ {
					if strings.HasPrefix(parts[i], "raid") || parts[i] == "linear" || parts[i] == "multipath" {
						r.Level = parts[i]
						break
					}
				}
				current = &r
				continue
			}
		}
		// Detail lines: indented; look for "[N/M] [UU_]".
		if current != nil {
			parseMDDetail(trim, current)
		}
	}
	if current != nil {
		out = append(out, *current)
	}
	for i := range out {
		if out[i].HealthyDevices > 0 && out[i].HealthyDevices < out[i].TotalDevices {
			out[i].State = "degraded"
		} else if out[i].TotalDevices > 0 && out[i].HealthyDevices == out[i].TotalDevices {
			out[i].State = "healthy"
		}
		// Anything else (e.g. "inactive") keeps the state mdstat reported.
	}
	return out
}

func parseMDDetail(line string, r *domain.MDRaid) {
	// We look for two bracketed groups: "[H/T]" and "[U_]" patterns.
	for {
		i := strings.IndexByte(line, '[')
		if i < 0 {
			return
		}
		j := strings.IndexByte(line[i:], ']')
		if j < 0 {
			return
		}
		inner := line[i+1 : i+j]
		// Numeric T/H pair: mdstat formats this as `[total/healthy]`.
		if slash := strings.IndexByte(inner, '/'); slash > 0 {
			total, ok1 := atoi(inner[:slash])
			healthy, ok2 := atoi(inner[slash+1:])
			if ok1 && ok2 {
				r.TotalDevices = total
				r.HealthyDevices = healthy
			}
		} else if isUnderscoreUMask(inner) {
			// Already covered by H/T, but if H/T missing we can derive total/healthy.
			if r.TotalDevices == 0 {
				healthy := 0
				for _, c := range inner {
					if c == 'U' {
						healthy++
					}
				}
				r.TotalDevices = len(inner)
				r.HealthyDevices = healthy
			}
		}
		line = line[i+j+1:]
	}
}

func atoi(s string) (int, bool) {
	n := 0
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

func isUnderscoreUMask(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c != 'U' && c != '_' {
			return false
		}
	}
	return true
}

// ZPools shells out to "zpool status -x" with a short timeout and
// parses the minimal slice we care about. Returns nil, nil when zpool is
// not installed (the common case for non-ZFS hosts).
func ZPools(ctx context.Context) ([]domain.ZPool, error) {
	if _, err := exec.LookPath("zpool"); err != nil {
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "zpool", "status", "-x").Output()
	if err != nil {
		return nil, err
	}
	return parseZpoolStatusX(string(out)), nil
}

// parseZpoolStatusX parses the output of `zpool status -x`.
//
// When all pools are healthy the only line is exactly:
//
//	all pools are healthy
//
// When at least one pool has issues, output is a per-pool block:
//
//	  pool: tank
//	 state: DEGRADED
//	status: ...
//	  ...
func parseZpoolStatusX(out string) []domain.ZPool {
	out = strings.TrimSpace(out)
	if out == "" || strings.Contains(out, "all pools are healthy") {
		return nil
	}
	var (
		pools   []domain.ZPool
		current *domain.ZPool
	)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "pool:"):
			if current != nil {
				pools = append(pools, *current)
			}
			current = &domain.ZPool{Name: strings.TrimSpace(strings.TrimPrefix(line, "pool:"))}
		case strings.HasPrefix(line, "state:") && current != nil:
			current.Health = strings.TrimSpace(strings.TrimPrefix(line, "state:"))
		case strings.HasPrefix(line, "errors:") && current != nil:
			current.ErrorsSummary = strings.TrimSpace(strings.TrimPrefix(line, "errors:"))
		}
	}
	if current != nil {
		pools = append(pools, *current)
	}
	return pools
}
