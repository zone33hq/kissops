// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfstat

import (
	"fmt"
	"sort"
	"time"
)

// Stall is one maintenance job that is not doing its work.
// Signal is a stable name used in
// the alert's dedup key; Summary is static text plus numbers, never an error
// message.
type Stall struct {
	Signal  string
	Summary string
}

// prunerPeriod is the pruner's period when no beat says otherwise: a server
// that has never completed a prune has no period_ms to read.
const prunerPeriod = 24 * time.Hour

// Stalls judges the latest heartbeats: a prune that failed or has not
// completed within twice its period, a failed compaction, a failed partition
// provisioning or rows in a default partition, and an uptime tick that took
// longer than its interval (ticks are being dropped). started is when this
// process began, so a server that just booted is not reported for a prune it
// has not had time to run. The result is ordered by signal.
func Stalls(beats []BeatRecord, started, now time.Time) []Stall {
	var out []Stall
	pruned := false
	for _, b := range beats {
		switch b.Name {
		case "pruner":
			pruned = true
			period := time.Duration(b.Fields["period_ms"]) * time.Millisecond
			if period <= 0 {
				period = prunerPeriod
			}
			if b.Fields["compact_failed"] == 1 {
				out = append(out, Stall{"compact", "The last compaction failed: the database file is not giving freed space back and its write-ahead log is not truncated."})
			}
			switch {
			case b.ErrType != "":
				out = append(out, Stall{"pruner", fmt.Sprintf("The last retention pass, at %s, ended with an error (%s). Old data may not be deleted.", b.At.UTC().Format("2006-01-02 15:04 UTC"), b.ErrType)})
			case now.Sub(b.At) > 2*period:
				out = append(out, Stall{"pruner", fmt.Sprintf("No retention pass has completed since %s. Old data is not being deleted.", b.At.UTC().Format("2006-01-02 15:04 UTC"))})
			}
		case "partitions":
			switch {
			case b.ErrType != "":
				out = append(out, Stall{"partitions", fmt.Sprintf("Creating the next days' partitions failed (%s). New rows land in the default partitions, which retention cannot drop.", b.ErrType)})
			case b.Fields["default_rows"] > 0:
				out = append(out, Stall{"partitions", fmt.Sprintf("%d rows are in a default partition: a day's partition was missing when they arrived, and retention cannot drop them by day.", b.Fields["default_rows"])})
			}
		case "uptime":
			period := b.Fields["period_ms"]
			if b.Fields["cancelled"] == 0 && period > 0 && b.Fields["duration_ms"] > period {
				out = append(out, Stall{"uptime", fmt.Sprintf("The last uptime pass took %ds, longer than its %ds interval: passes are being skipped and every monitor is checked late.", b.Fields["duration_ms"]/1000, period/1000)})
			}
		}
	}
	if !pruned && now.Sub(started) > 2*prunerPeriod {
		out = append(out, Stall{"pruner", fmt.Sprintf("No retention pass has completed since this server started on %s. Old data is not being deleted.", started.UTC().Format("2006-01-02 15:04 UTC"))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Signal < out[j].Signal })
	return out
}
