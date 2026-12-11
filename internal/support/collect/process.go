// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"bytes"
	"context"
	"runtime"
	"runtime/pprof"

	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

func processCollectors() []Collector {
	return []Collector{
		{Name: "version.json", Fn: collectVersion},
		{Name: "config.json", Fn: collectConfig},
		{Name: "runtime.json", Fn: collectRuntime},
		{Name: "goroutines.txt", Fn: collectGoroutines},
		{Name: "logs.json", Fn: collectLogs},
	}
}

func collectVersion(_ context.Context, d Deps) ([]byte, error) {
	return jsonFile(map[string]any{
		"generator":   d.Build,
		"go_version":  runtime.Version(),
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"deploy_mode": d.DeployMode,
		"dialect":     d.Dialect,
	})
}

func collectConfig(_ context.Context, d Deps) ([]byte, error) {
	return jsonFile(support.ClassifyEnv(d.Environ))
}

func collectRuntime(_ context.Context, d Deps) ([]byte, error) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return jsonFile(map[string]any{
		"goroutines":    runtime.NumGoroutine(),
		"gomaxprocs":    runtime.GOMAXPROCS(0),
		"num_cpu":       runtime.NumCPU(),
		"heap_alloc":    ms.HeapAlloc,
		"heap_sys":      ms.HeapSys,
		"num_gc":        ms.NumGC,
		"started_at":    selfstat.StartedAt(),
		"uptime_second": int64(d.now().Sub(selfstat.StartedAt()).Seconds()),
	})
}

// collectGoroutines writes the full goroutine dump. Profile mode 2 is the
// text form a panic prints: one stack per goroutine, as function names and
// source positions.
//
// Two things it does carry, stated exactly because the About page's trust
// copy rests on this being accurate rather than reassuring:
//
//   - Argument *words*, in hex after each frame's function name. debug=2
//     does print these — the older claim here that it does not was wrong. A
//     word is what the calling convention passed: a pointer address, a slice
//     or string length, or a small integer by value. Nothing is
//     dereferenced, so a string argument appears as its {address, length}
//     pair and never as its bytes:
//
//     main.holder({0x102674134, 0x1d}, 0x1092, 0x0?)
//
//     is a 29-byte string whose content does not appear, followed by the
//     integer 4242. Every customer-derived value in this codebase travels as
//     string, slice, map or struct content, so none of it escapes this way;
//     an integer argument's own value does.
//
//   - Source file paths from the machine that *built* the binary (/go/src/…
//     in the release image, a developer's home directory in a local build),
//     not from the machine running it. They describe our build, not the
//     operator's deployment.
func collectGoroutines(_ context.Context, _ Deps) ([]byte, error) {
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&buf, 2); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func collectLogs(_ context.Context, _ Deps) ([]byte, error) {
	return jsonFile(map[string]any{
		"counted_since": selfstat.StartedAt(),
		"sites":         selfstat.Log.Snapshot(),
		"workers":       selfstat.Beats(),
	})
}
