// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package domain

// Surface maps a user-visible product area to the tables holding its data and
// the routes that render it. Keyed by logical table name so the map survives
// tables moving from SQLite to ClickHouse in the SaaS topology.
//
// A table may belong to at most one surface (asserted by test). Tables absent
// from this map still appear in the raw per-table section of /usage, so
// forgetting to add one degrades the rollup rather than hiding data.
type Surface struct {
	Name   string
	Tables []string
	Routes []string
}

var Surfaces = []Surface{
	{
		Name:   "Endpoints",
		Tables: []string{"transaction_events", "transaction_rollup_hourly"},
		Routes: []string{"GET /endpoints"},
	},
	{
		Name:   "Logs",
		Tables: []string{"logs"},
		Routes: []string{"GET /logs"},
	},
	{
		Name:   "Errors",
		Tables: []string{"error_events", "error_groups", "error_group_timeline"},
		Routes: []string{"GET /errors", "GET /groups/{group_key}"},
	},
	{
		Name:   "Backups",
		Tables: []string{"backup_reports", "backup_inventory", "backup_schedules"},
		Routes: []string{"GET /backups"},
	},
	{
		Name:   "Hosts",
		Tables: []string{"system_metrics", "hardware_checks", "hosts", "host_project_links"},
		Routes: []string{"GET /hosts", "GET /hosts/{agent_id}/details"},
	},
	{
		Name:   "Monitors",
		Tables: []string{"ping_events", "ping_monitors"},
		Routes: []string{"GET /monitors"},
	},
	{
		Name:   "Alerts",
		Tables: []string{"alerts", "alert_timeline", "escalation_policies", "rotations", "rotation_overrides"},
		Routes: []string{"GET /alerts", "GET /alerts/{id}", "GET /policies", "GET /rotations", "GET /rotations/{id}"},
	},
	{
		Name:   "Status",
		Tables: []string{"status_pages", "status_incidents", "status_components", "status_incident_components", "status_incident_updates"},
		Routes: []string{"GET /projects/{id}/status"},
	},
	{
		Name:   "Channels",
		Tables: []string{"notification_channels", "routing_keys"},
		Routes: []string{"GET /channels"},
	},
	{
		Name:   "Archive",
		Tables: []string{"archive_destinations", "log_archive_objects", "archive_lease"},
		Routes: []string{"GET /settings/archive"},
	},
}

// SurfaceForTable returns the surface owning table, or "" when unmapped.
func SurfaceForTable(table string) string {
	for _, s := range Surfaces {
		for _, t := range s.Tables {
			if t == table {
				return s.Name
			}
		}
	}
	return ""
}
