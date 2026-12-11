// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"testing"
	"time"
)

func workers(ws ...map[string]any) map[string]any {
	return map[string]any{"workers": ws}
}

func TestMaintenanceRules(t *testing.T) {
	day, minute := int64(86_400_000), int64(60_000)
	sqlite := map[string]any{"dialect": "sqlite", "max_open_conns": 1}
	pg := map[string]any{"dialect": "postgres", "max_open_conns": 25}

	for _, tc := range []struct {
		name, rule string
		files      map[string]any
		want       Status
	}{
		{"compact ok", "compact_failed", map[string]any{"logs.json": workers(
			map[string]any{"name": "pruner", "fields": map[string]int64{"period_ms": day}})}, StatusOK},
		{"compact failed", "compact_failed", map[string]any{"logs.json": workers(
			map[string]any{"name": "pruner", "err_type": "*errors.errorString", "fields": map[string]int64{"period_ms": day, "compact_failed": 1}})}, StatusFail},
		{"compact before first prune", "compact_failed", map[string]any{"logs.json": workers()}, StatusUnknown},

		{"partitions on sqlite", "partition_default_rows", map[string]any{"storage.json": sqlite, "logs.json": workers()}, StatusOK},
		{"partitions ok", "partition_default_rows", map[string]any{"storage.json": pg, "logs.json": workers(
			map[string]any{"name": "partitions", "fields": map[string]int64{"period_ms": 60 * minute}})}, StatusOK},
		{"partitions ensure failed", "partition_default_rows", map[string]any{"storage.json": pg, "logs.json": workers(
			map[string]any{"name": "partitions", "err_type": "*fmt.wrapError", "fields": map[string]int64{"period_ms": 60 * minute}})}, StatusFail},
		{"rows in default partition", "partition_default_rows", map[string]any{"storage.json": pg, "logs.json": workers(
			map[string]any{"name": "partitions", "fields": map[string]int64{"default_rows": 40}})}, StatusFail},

		{"uptime ok", "uptime_tick_overrun", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"period_ms": minute, "duration_ms": 5_300}})}, StatusOK},
		{"uptime close", "uptime_tick_overrun", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"period_ms": minute, "duration_ms": 41_000}})}, StatusWarn},
		{"uptime overran", "uptime_tick_overrun", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"period_ms": minute, "duration_ms": 68_000}})}, StatusFail},
		{"uptime cut short", "uptime_tick_overrun", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"period_ms": minute, "duration_ms": 68_000, "cancelled": 1}})}, StatusUnknown},

		{"no proxy", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"period_ms": minute}})}, StatusOK},
		{"proxy fine", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"proxied": 12, "proxy_refused": 0, "proxy_unreachable": 0}})}, StatusOK},
		{"proxy refused some", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"proxied": 12, "proxy_refused": 2, "proxy_unreachable": 0}})}, StatusWarn},
		{"proxy down", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"proxied": 12, "proxy_refused": 0, "proxy_unreachable": 12}})}, StatusWarn},
		{"proxy flaky once", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"proxied": 12, "proxy_refused": 0, "proxy_unreachable": 1}})}, StatusOK},
		{"proxy, no probes", "outbound_proxy", map[string]any{"logs.json": workers(
			map[string]any{"name": "uptime", "fields": map[string]int64{"proxied": 0, "proxy_refused": 0, "proxy_unreachable": 0}})}, StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := findingFor(Analyze(parsedWith(t, tc.files), time.Now()), tc.rule)
			if !ok || f.Status != tc.want {
				t.Fatalf("%s = %+v, want %s", tc.rule, f, tc.want)
			}
			if (f.Status == StatusFail || f.Status == StatusWarn) && f.Remedy == "" {
				t.Fatal("a failing or warning rule must say what to do")
			}
		})
	}
}

// A CLI bundle has no heartbeats: the rules must say so, not pass.
func TestMaintenanceRulesNotEvaluatedOnACLIBundle(t *testing.T) {
	m := testManifest()
	m.Source = "cli"
	p := &Parsed{Manifest: m, Files: map[string][]byte{
		"logs.json":    []byte(`{"workers":[]}`),
		"storage.json": []byte(`{"dialect":"postgres"}`),
	}}
	r := Analyze(p, time.Now())
	for _, rule := range []string{"compact_failed", "partition_default_rows", "uptime_tick_overrun", "outbound_proxy"} {
		if f, _ := findingFor(r, rule); f.Status != StatusUnknown {
			t.Errorf("%s on a CLI bundle = %+v, want unknown", rule, f)
		}
	}
}
