// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"strings"
	"testing"
)

func TestParseMDStatHealthy(t *testing.T) {
	body := `Personalities : [raid1]
md0 : active raid1 sdb1[1] sda1[0]
      488256064 blocks super 1.2 [2/2] [UU]
      bitmap: 0/4 pages [0KB], 65536KB chunk

unused devices: <none>
`
	got := parseMDStat(strings.NewReader(body))
	if len(got) != 1 {
		t.Fatalf("len=%d, want 1", len(got))
	}
	if got[0].Name != "md0" {
		t.Errorf("Name=%q", got[0].Name)
	}
	if got[0].Level != "raid1" {
		t.Errorf("Level=%q", got[0].Level)
	}
	if got[0].HealthyDevices != 2 || got[0].TotalDevices != 2 {
		t.Errorf("devices=%d/%d", got[0].HealthyDevices, got[0].TotalDevices)
	}
	if got[0].State != "healthy" {
		t.Errorf("State=%q", got[0].State)
	}
}

func TestParseMDStatDegraded(t *testing.T) {
	body := `Personalities : [raid1]
md0 : active raid1 sdb1[1]
      488256064 blocks super 1.2 [2/1] [_U]
`
	got := parseMDStat(strings.NewReader(body))
	if len(got) != 1 {
		t.Fatalf("len=%d", len(got))
	}
	if got[0].State != "degraded" {
		t.Errorf("State=%q, want degraded", got[0].State)
	}
	if got[0].HealthyDevices != 1 || got[0].TotalDevices != 2 {
		t.Errorf("devices=%d/%d, want 1/2", got[0].HealthyDevices, got[0].TotalDevices)
	}
}

func TestParseMDStatMultipleArrays(t *testing.T) {
	body := `Personalities : [raid1] [raid5]
md0 : active raid1 sdb1[1] sda1[0]
      blocks super 1.2 [2/2] [UU]

md1 : active raid5 sdc1[2] sdd1[1] sde1[0]
      blocks super 1.2 [3/3] [UUU]
`
	got := parseMDStat(strings.NewReader(body))
	if len(got) != 2 {
		t.Fatalf("len=%d, want 2", len(got))
	}
	if got[1].Level != "raid5" || got[1].TotalDevices != 3 {
		t.Errorf("md1=%+v", got[1])
	}
}

func TestParseZpoolStatusX(t *testing.T) {
	if pools := parseZpoolStatusX("all pools are healthy\n"); pools != nil {
		t.Errorf("healthy case returned %v, want nil", pools)
	}
	body := `  pool: tank
 state: DEGRADED
status: One or more devices could not be opened.
action: Attach the missing device and online it using 'zpool online'.
  scan: none requested
config:

	NAME        STATE     READ WRITE CKSUM
	tank        DEGRADED     0     0     0

errors: No known data errors
`
	pools := parseZpoolStatusX(body)
	if len(pools) != 1 {
		t.Fatalf("len=%d", len(pools))
	}
	if pools[0].Name != "tank" || pools[0].Health != "DEGRADED" {
		t.Errorf("got %+v", pools[0])
	}
	if !strings.Contains(pools[0].ErrorsSummary, "No known") {
		t.Errorf("ErrorsSummary=%q", pools[0].ErrorsSummary)
	}
}
