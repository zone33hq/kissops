// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package web

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Pages maps each logical page name to (base layout, page template). Most
// pages use base.html (authenticated chrome); status_public uses
// base_public.html so a status page accidentally cached by a CDN can't leak
// session UI.
var Pages = map[string]struct{ Base, File string }{
	"login":                    {"templates/base.html", "templates/login.html"},
	"home":                     {"templates/base.html", "templates/home.html"},
	"home_onboarding":          {"templates/base.html", "templates/home_onboarding.html"},
	"errors_list":              {"templates/base.html", "templates/errors_list.html"},
	"error_detail":             {"templates/base.html", "templates/error_detail.html"},
	"projects_list":            {"templates/base.html", "templates/projects_list.html"},
	"project_new":              {"templates/base.html", "templates/project_new.html"},
	"org_new":                  {"templates/base.html", "templates/orgs_new.html"},
	"project_detail":           {"templates/base.html", "templates/project_detail.html"},
	"project_warroom":          {"templates/base.html", "templates/project_warroom.html"},
	"logs_list":                {"templates/base.html", "templates/logs_list.html"},
	"monitors_list":            {"templates/base.html", "templates/monitors_list.html"},
	"endpoints_list":           {"templates/base.html", "templates/endpoints_list.html"},
	"alerts_list":              {"templates/base.html", "templates/alerts_list.html"},
	"alert_detail":             {"templates/base.html", "templates/alert_detail.html"},
	"rotations_list":           {"templates/base.html", "templates/rotations_list.html"},
	"rotation_detail":          {"templates/base.html", "templates/rotation_detail.html"},
	"channels_list":            {"templates/base.html", "templates/channels_list.html"},
	"members_list":             {"templates/base.html", "templates/members_list.html"},
	"policies_list":            {"templates/base.html", "templates/policies_list.html"},
	"policy_edit":              {"templates/base.html", "templates/policy_edit.html"},
	"status_admin":             {"templates/base.html", "templates/status_admin.html"},
	"status_public":            {"templates/base_public.html", "templates/status_public.html"},
	"invite_accept":            {"templates/base.html", "templates/invite_accept.html"},
	"hosts_list":               {"templates/base.html", "templates/hosts_list.html"},
	"backups_list":             {"templates/base.html", "templates/backups_list.html"},
	"backup_report":            {"templates/base.html", "templates/backup_report.html"},
	"digest":                   {"templates/base.html", "templates/digest.html"},
	"usage":                    {"templates/base.html", "templates/usage.html"},
	"retention":                {"templates/base.html", "templates/retention.html"},
	"apikeys":                  {"templates/base.html", "templates/apikeys.html"},
	"settings_agents":          {"templates/base.html", "templates/settings_agents.html"},
	"settings_agents_new":      {"templates/base.html", "templates/settings_agents_new.html"},
	"settings_agents_created":  {"templates/base.html", "templates/settings_agents_created.html"},
	"settings_agents_activity": {"templates/base.html", "templates/settings_agents_activity.html"},
	"archive_settings":         {"templates/base.html", "templates/archive_settings.html"},
	"instance":                 {"templates/base.html", "templates/instance.html"},
	"debug_requests":           {"templates/base.html", "templates/debug_requests.html"},
	"debug_request_detail":     {"templates/base.html", "templates/debug_request_detail.html"},
	"debug_badge":              {"templates/debug_badge.html", "templates/debug_badge.html"},
}

// Templates returns one parsed *template.Template per page, each combined
// with its declared base layout so the {{template "base" .}} (or
// {{template "base_public" .}}) call in the page file resolves.
//
// We use a per-page set because Go's html/template flattens {{define}} blocks
// into a single namespace per *template.Template instance. Pages share block
// names "title" and "content"; parsing them all into one set causes whichever
// file is parsed last to silently shadow the others.
func Templates() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"icon":    Icon,
		"add":     func(a, b int) int { return a + b },
		"sub":     func(a, b int) int { return a - b },
		"mkslice": func(args ...string) []string { return args },
		"mulf":    func(a, b float64) float64 { return a * b },
		"min": func(a, b int) int {
			if a < b {
				return a
			}
			return b
		},
		// humanBytes / humanCount exist because /usage is a page about size,
		// and "370438144" is not a size a person can read. Base-10 units, to
		// match what disk tooling and cloud invoices report.
		"humanBytes": humanBytesFn,
		"humanCount": humanCountFn,
		// pctOf drives the proportional bars on /usage. Percentages are
		// clamped to [0,100] so a stale total can never produce a bar that
		// overflows its track.
		"pctOf": func(part, whole int64) int {
			if whole <= 0 || part <= 0 {
				return 0
			}
			p := int(float64(part) / float64(whole) * 100)
			if p > 100 {
				return 100
			}
			if p < 1 {
				return 1 // a non-zero surface always shows a sliver
			}
			return p
		},
		"humanizeDuration": func(d time.Duration) string { return humanizeDurationFn(d) },
		"humanDur":         domain.HumanDur,
		"ago":              func(t time.Time) string { return domain.HumanAgo(time.Since(t)) },
		"triggerLabel":     triggerLabelFn,
		// deref exists because html/template dereferences pointers for method
		// calls but not for function arguments — *time.Time fields (e.g.
		// monitor LastPing) need an explicit deref before they can be passed
		// to a func expecting time.Time, such as "ago". A nil pointer yields
		// the zero time (0001-01-01), not an error — deref never fails, so a
		// template that calls it on a possibly-nil field (e.g. LastPing)
		// must itself guard with {{if .LastPing}} or it will silently render
		// the zero time / "just now"-style nonsense instead of "never".
		"deref": func(t *time.Time) time.Time {
			if t == nil {
				return time.Time{}
			}
			return *t
		},
		// deref64 is deref for an optional float, used for a monitor's
		// SLOTarget. Nil yields 0, which every call site guards with an
		// {{if}} the same way deref's callers do.
		"deref64": func(f *float64) float64 {
			if f == nil {
				return 0
			}
			return *f
		},
		"assigneeInitials": assigneeInitialsFn,
		// dict builds an inline map for template invocation. Args are
		// alternating key/value pairs: {{template "card" (dict "K" "v" "N" 1)}}.
		// Used by the channels page to pass per-card data into a shared partial.
		"dict": func(args ...any) (map[string]any, error) {
			if len(args)%2 != 0 {
				return nil, fmt.Errorf("dict: odd number of args (%d)", len(args))
			}
			out := make(map[string]any, len(args)/2)
			for i := 0; i < len(args); i += 2 {
				k, ok := args[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict: key at index %d is not a string", i)
				}
				out[k] = args[i+1]
			}
			return out, nil
		},
	}
	out := make(map[string]*template.Template, len(Pages))
	for name, page := range Pages {
		t, err := template.New("").Funcs(funcs).ParseFS(assets, page.Base, page.File)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", page.File, err)
		}
		out[name] = t
	}
	return out, nil
}

// StaticFS returns the embedded static asset filesystem.
func StaticFS() (fs.FS, error) {
	return fs.Sub(assets, "static")
}

// assigneeInitialsFn turns a (nullable) UserID + an email lookup into 1-2
// uppercase letters for the list-view avatar. Returns "" when the user is
// unknown or unassigned — the template renders an em-dash in that case.
func assigneeInitialsFn(userID any, emails map[string]string) string {
	if userID == nil {
		return ""
	}
	// userID arrives as *domain.UserID from the template; we extract the
	// concrete string via reflection so we handle both the nil-pointer and
	// the dereferenced-string cases without depending on the domain package
	// (this is the web/embed layer).
	v := reflect.ValueOf(userID)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.String {
		return ""
	}
	key := v.String()
	if key == "" {
		return ""
	}
	email := emails[key]
	if email == "" {
		return ""
	}
	// Strip the domain; use the local part for initials.
	local := email
	if i := indexByte(email, '@'); i >= 0 {
		local = email[:i]
	}
	if local == "" {
		return ""
	}
	// First letter of first two dot/underscore/hyphen-separated tokens.
	parts := splitName(local)
	if len(parts) == 0 {
		return ""
	}
	out := []rune{}
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		r := []rune(p)[0]
		out = append(out, toUpperRune(r))
		if len(out) >= 2 {
			break
		}
	}
	return string(out)
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func splitName(s string) []string {
	var parts []string
	cur := ""
	for _, r := range s {
		if r == '.' || r == '-' || r == '_' || r == '+' {
			if cur != "" {
				parts = append(parts, cur)
				cur = ""
			}
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		parts = append(parts, cur)
	}
	return parts
}

func toUpperRune(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r - 32
	}
	return r
}

// humanizeDurationFn produces a short human-readable relative duration for templates.
func humanizeDurationFn(d time.Duration) string {
	if d <= 0 {
		return "expired"
	}
	hours := int(d.Hours())
	days := hours / 24
	switch {
	case days >= 2:
		return fmt.Sprintf("%d days", days)
	case days == 1:
		return "1 day"
	case hours >= 2:
		return fmt.Sprintf("%d hours", hours)
	case hours == 1:
		return "1 hour"
	default:
		mins := int(d.Minutes())
		if mins < 1 {
			return "< 1 minute"
		}
		return fmt.Sprintf("%d minutes", mins)
	}
}

// triggerLabelFn turns an internal trigger kind into words for display.
// Unknown kinds fall back to the kind with underscores as spaces, so a new
// trigger never renders as a raw identifier.
func triggerLabelFn(kind string) string {
	switch kind {
	case "uptime_down":
		return "Uptime probe failed"
	case "cron_missed":
		return "Missed heartbeat"
	case "backup_late":
		return "Backup late"
	case "backup_shrunk":
		return "Backup shrank"
	case "error_spike":
		return "Error spike"
	case "error_group_threshold":
		return "Error group over threshold"
	case "tls_expiring":
		return "TLS certificate expiring"
	case "dsn_exposed":
		return "Server DSN exposed"
	case "host_offline":
		return "Host offline"
	case "":
		return ""
	}
	return strings.ReplaceAll(kind, "_", " ")
}

// humanBytesFn renders a byte count for people: 370438144 -> "370 MB".
//
// Base-10 (kB = 1000), not base-2, because the figures on /usage are compared
// against disk sizes and hosting quotas, which are quoted in base-10. One
// decimal place below 10 units keeps "1.8 GB" from collapsing to "1 GB".
func humanBytesFn(b int64) string {
	if b < 0 {
		return "—"
	}
	if b < 1000 {
		return fmt.Sprintf("%d B", b)
	}
	units := []string{"kB", "MB", "GB", "TB", "PB"}
	v := float64(b)
	var u string
	for _, name := range units {
		v /= 1000
		u = name
		if v < 1000 {
			break
		}
	}
	if v < 10 {
		return fmt.Sprintf("%.1f %s", v, u)
	}
	return fmt.Sprintf("%.0f %s", v, u)
}

// humanCountFn renders a row count compactly: 1825233 -> "1.8M".
//
// Row counts on /usage are for scanning relative magnitude, not for auditing
// exact values — the raw number is available in the underlying tables.
func humanCountFn(n int64) string {
	switch {
	case n < 0:
		return "—"
	case n < 1000:
		return strconv.FormatInt(n, 10)
	case n < 1_000_000:
		return trimZero(float64(n)/1000) + "k"
	case n < 1_000_000_000:
		return trimZero(float64(n)/1_000_000) + "M"
	default:
		return trimZero(float64(n)/1_000_000_000) + "B"
	}
}

// trimZero formats one decimal place, dropping it when it is zero so counts
// read "12k" rather than "12.0k".
func trimZero(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	return strings.TrimSuffix(s, ".0")
}
