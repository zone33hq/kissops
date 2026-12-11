// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// Op is what apply does with one object.
type Op string

const (
	OpCreate Op = "create"
	OpUpdate Op = "update"
	OpDelete Op = "delete"
	OpNoop   Op = "noop"
	// OpUndeclared reports a managed object kissops.yaml does not declare;
	// with --prune it is an OpDelete instead.
	OpUndeclared Op = "undeclared"
)

// Kind is the type of object a Change is about.
type Kind string

const (
	KindProject    Kind = "project"
	KindMonitor    Kind = "monitor"
	KindBackup     Kind = "backup"
	KindRoutingKey Kind = "routing_key"
	// KindPolicyLink is the project's escalation-policy override.
	KindPolicyLink Kind = "policy_link"
	// KindChannel is a notification channel alerts.notify manages, named
	// kissops:<slug>:<kind>:<sha8>.
	KindChannel Kind = "channel"
	// KindPolicy is the escalation policy alerts.notify manages, named
	// kissops:<slug>.
	KindPolicy Kind = "policy"
	// KindIngestToken is the project's ingest token, which KISSOPS_DSN
	// carries. Plan never emits it: Run adds an update when the token is to
	// be rotated, or minted for an existing project without an active one.
	KindIngestToken Kind = "ingest_token"
	// KindPublicKey is the public key browser.origins manages, named
	// kissops:browser, which KISSOPS_PUBLIC_DSN carries.
	KindPublicKey Kind = "public_key"
)

// Change is one step of a plan.
type Change struct {
	Op   Op
	Kind Kind
	// Name identifies the object: the project slug, monitor name, backup
	// source, routing-key name, channel name or policy name. An ingest_token
	// change is named after its project.
	Name string
	// Detail is for humans: the settings of a create, the changed fields of
	// an update ("url: https://a → https://b, grace: 30s → 1m"). It never
	// holds a token, URLs lose their user info, and a notify target shows as
	// its kind and hash, never its email address or webhook URL.
	Detail string
	// ID is the server id of the existing object of a noop, update, delete or
	// undeclared change. Backup schedules have none (their source, in Name,
	// is their key), nor do policy_link and ingest_token changes.
	ID string
	// Monitor is the complete desired monitor of a create or update, server
	// defaults included: the server's PUT replaces every field. ProjectID is
	// empty while the project is still to be created.
	Monitor *apiclient.MonitorReq
	// Backup is the desired schedule of a create or update.
	Backup *apiclient.BackupSchedule
	// PolicyID is the policy a policy_link links the project to; nil for
	// the managed policy of alerts.notify while it is still to be created.
	PolicyID *string
	// Channel is the channel a channel create makes. It holds the email
	// address or webhook URL, so, like Monitor, it is never written out.
	Channel *apiclient.ChannelReq
	// Stage is the stage a policy create or update gives the managed policy.
	Stage *NotifyStage
	// Origins is the desired allowed-origins list of a public_key create or
	// update, comma-separated as the server stores it; "" is any origin.
	Origins string
}

// Observed is the server state a plan starts from.
type Observed struct {
	Project *apiclient.Project // nil: the project does not exist yet
	// Monitors may hold the whole org's (GET /api/v1/monitors lists them
	// all): Plan ignores those of other projects.
	Monitors    []apiclient.Monitor
	Schedules   []apiclient.BackupSchedule
	RoutingKeys []apiclient.RoutingKey // revoked keys included; the plan skips them
	PublicKeys  []apiclient.PublicKey  // read only when browser is set; revoked keys included
	Policies    []apiclient.Policy     // read only when alerts.policy or alerts.notify is set
	// Channels and Rotations are the org's, read only when alerts.notify is
	// set; disabled channels are not listed.
	Channels  []apiclient.Channel
	Rotations []apiclient.Rotation
}

// Plan compares cfg with the server state and returns the changes that make
// the server match it, in the order they must run: the project; the declared
// monitors (uptime, then cron), backups and routing keys, in declaration
// order; the public key of browser; the policy link, or the channels, managed
// policy and policy link of alerts.notify; then the managed objects
// kissops.yaml does not declare, by name — undeclared, or with prune deleted,
// and so last. The channels notify no longer names are deleted even without
// prune, and other policies of the managed policy's name only ever reported.
//
// Only the kinds cfg has a section for are managed (see Config). Declared
// settings take the server's own defaults before they are compared, so a
// plan right after an apply is all noop. Of several objects sharing a name,
// the oldest is the declared one and the others are extras.
//
// cfg must be valid and fully resolved: Load without missing variables, then
// Validate. Plan does no I/O, and returns the same changes for the same
// state whatever order obs lists it in.
func Plan(cfg *Config, obs Observed, prune bool) ([]Change, error) {
	// Only this project's monitors are planned against, so an update or a
	// prune can never touch another project's. A project still to be created
	// has none.
	obs.Monitors = slices.DeleteFunc(slices.Clone(obs.Monitors), func(m apiclient.Monitor) bool {
		return obs.Project == nil || m.ProjectID != obs.Project.ID
	})
	p := &planner{obs: obs}
	if obs.Project == nil {
		p.declare(Change{Op: OpCreate, Kind: KindProject, Name: cfg.Project,
			Detail: fmt.Sprintf("name %q", cmp.Or(cfg.Name, cfg.Project))})
	} else {
		p.projectID = obs.Project.ID
		p.declare(Change{Op: OpNoop, Kind: KindProject, Name: cfg.Project, ID: obs.Project.ID})
	}
	if cfg.Monitors != nil {
		p.monitors(cfg.Monitors)
	}
	if cfg.Backups != nil {
		p.backups(*cfg.Backups)
	}
	if cfg.Alerts != nil && cfg.Alerts.RoutingKeys != nil {
		p.routingKeys(*cfg.Alerts.RoutingKeys)
	}
	if cfg.Browser != nil {
		p.browser(cfg.Browser)
	}
	if cfg.Alerts != nil && cfg.Alerts.Policy != "" {
		p.policyLink(cfg.Alerts.Policy)
	}
	if cfg.Alerts != nil && cfg.Alerts.Notify != nil {
		p.notify(cfg.Project, *cfg.Alerts.Notify)
	}
	if err := errors.Join(p.errs...); err != nil {
		return nil, err
	}

	op := OpUndeclared
	if prune {
		op = OpDelete
	}
	// Stable: objects of one kind that share a name stay oldest first.
	slices.SortStableFunc(p.extras, func(a, b Change) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(string(a.Kind), string(b.Kind)))
	})
	for i := range p.extras {
		if p.extras[i].Op == "" { // notify sets its own
			p.extras[i].Op = op
		}
	}
	return append(p.changes, p.extras...), nil
}

type planner struct {
	obs       Observed
	projectID string   // "" while the project is to be created
	changes   []Change // declared objects, in plan order
	extras    []Change // managed objects kissops.yaml does not declare; an unset Op is set last
	errs      []error
}

func (p *planner) declare(c Change) { p.changes = append(p.changes, c) }

func (p *planner) extra(kind Kind, name, id string) {
	p.extras = append(p.extras, Change{Kind: kind, Name: name, ID: id})
}

func (p *planner) fail(format string, args ...any) {
	p.errs = append(p.errs, fmt.Errorf(format, args...))
}

func (p *planner) monitors(m *Monitors) {
	var want []apiclient.MonitorReq
	if m.Uptime != nil {
		for _, u := range *m.Uptime {
			want = append(want, normaliseMonitor(apiclient.MonitorReq{
				ProjectID: p.projectID, Name: u.Name, Kind: "uptime", URL: u.URL,
				ExpectedStatus: u.ExpectedStatus, TimeoutSeconds: int(u.Timeout.Duration / time.Second),
				Method: u.Method, BodyContains: u.BodyContains,
			}))
		}
	}
	if m.Cron != nil {
		for _, c := range *m.Cron {
			want = append(want, normaliseMonitor(apiclient.MonitorReq{
				ProjectID: p.projectID, Name: c.Name, Kind: "cron",
				ExpectedEverySeconds: int(c.Every.Duration / time.Second),
				GraceWindowSeconds:   int(c.Grace.Duration / time.Second),
			}))
		}
	}
	// Kinds is a map, so its own key order is not meaningful; sorted here
	// only for a deterministic plan (which kind's monitors are considered
	// first never matters — they never share a name with another kind's).
	for _, kind := range slices.Sorted(maps.Keys(m.Kinds)) {
		for _, g := range m.Kinds[kind] {
			want = append(want, normaliseMonitor(apiclient.MonitorReq{
				ProjectID: p.projectID, Name: g.Name, Kind: kind,
				ExpectedEverySeconds: int(g.Every.Duration / time.Second),
				GraceWindowSeconds:   int(g.Grace.Duration / time.Second),
				Config:               g.Config,
			}))
		}
	}
	managed := map[string]bool{"uptime": m.Uptime != nil, "cron": m.Cron != nil}
	for kind := range m.Kinds {
		managed[kind] = true
	}

	observed, byName := byNameOldestFirst(p.obs.Monitors, func(o apiclient.Monitor) (string, time.Time, string) {
		return o.Name, o.CreatedAt, o.ID
	})
	declared := map[string]bool{}
	for _, req := range want {
		declared[req.Name] = true
		same := byName[req.Name]
		// A monitor cannot change kind, and two of one name would make pings
		// by name ambiguous.
		if i := slices.IndexFunc(same, func(o apiclient.Monitor) bool { return o.Kind != req.Kind }); i >= 0 {
			p.fail("monitor %q is %s monitor on the server but %s in kissops.yaml — rename it or delete it first",
				req.Name, withArticle(same[i].Kind), req.Kind)
			continue
		}
		if len(same) == 0 {
			p.declare(Change{Op: OpCreate, Kind: KindMonitor, Name: req.Name, Detail: monitorSettings(req), Monitor: &req})
			continue
		}
		c := Change{Op: OpNoop, Kind: KindMonitor, Name: req.Name, ID: same[0].ID}
		if diff := monitorDiff(same[0], req); diff != "" {
			c.Op, c.Detail, c.Monitor = OpUpdate, diff, &req
		}
		p.declare(c)
		for _, dup := range same[1:] {
			p.extra(KindMonitor, dup.Name, dup.ID)
		}
	}
	for _, o := range observed {
		if managed[o.Kind] && !declared[o.Name] {
			p.extra(KindMonitor, o.Name, o.ID)
		}
	}
}

// normaliseMonitor applies the defaults the server gives a monitor it creates
// or replaces (monitorBody.normalize in internal/web/handlers/monitors_api.go),
// so the request compares equal to what the server stores and can be sent
// whole. every and grace default the same way for every kind. url,
// expected_status, timeout and method are HTTP-probe settings: the server
// still defaults expected_status, timeout and method unconditionally, for
// uptime and cron alike (both predate the registry, and the server has
// always normalized every kind's request the same way) — but leaving a
// generic kind's Config out of that uniform treatment would either send
// nonsense HTTP settings a probe never reads, or, worse, make every apply of
// a generic-kind monitor look like an update: those fields are meaningless
// noise for tcp, dns and every kind after them, so this stays kind-aware
// there, and monitorDiff does not compare them for a generic kind either.
func normaliseMonitor(r apiclient.MonitorReq) apiclient.MonitorReq {
	if r.ExpectedEverySeconds <= 0 {
		r.ExpectedEverySeconds = 60
	}
	if r.GraceWindowSeconds <= 0 {
		r.GraceWindowSeconds = 30
	}
	if r.Kind != "uptime" && r.Kind != "cron" {
		// r.Config carries a generic kind's own fields instead; it is never
		// legitimately empty once k.Validate(r.Config) has passed
		// (probes.Register refuses a kind with no required field), which
		// matters because Config is an omitempty JSON field the server
		// treats specially: an update that sends no config keeps the
		// monitor's existing one rather than clearing it (see
		// GenericMonitor.Config and monitors_api.go's Update). A kind
		// without a required field could produce an empty Config a valid
		// monitor would have, making apply unable to ever clear it — closed
		// off at the source instead of worked around here.
		return r
	}
	if r.ExpectedStatus == 0 {
		r.ExpectedStatus = 200
	}
	if r.TimeoutSeconds <= 0 {
		r.TimeoutSeconds = 10
	}
	r.TimeoutSeconds = min(r.TimeoutSeconds, 30)
	if r.Method == "" {
		r.Method = "GET"
	}
	r.Method = strings.ToUpper(r.Method)
	return r
}

// monitorSettings is the Detail of a monitor create: what kissops.yaml can set
// for its kind.
func monitorSettings(r apiclient.MonitorReq) string {
	switch r.Kind {
	case "cron":
		return fmt.Sprintf("every %s, grace %s", formatSeconds(r.ExpectedEverySeconds), formatSeconds(r.GraceWindowSeconds))
	case "uptime":
		s := fmt.Sprintf("url %s, expected_status %d, timeout %s, method %s",
			displayURL(r.URL), r.ExpectedStatus, formatSeconds(r.TimeoutSeconds), r.Method)
		if r.BodyContains != "" {
			s += ", body_contains " + strconv.Quote(r.BodyContains)
		}
		return s
	default: // a generic kind: every, grace, then its own fields
		s := fmt.Sprintf("every %s, grace %s", formatSeconds(r.ExpectedEverySeconds), formatSeconds(r.GraceWindowSeconds))
		for _, k := range slices.Sorted(maps.Keys(r.Config)) {
			s += fmt.Sprintf(", %s %s", k, strconv.Quote(r.Config[k]))
		}
		return s
	}
}

// monitorDiff is the Detail of a monitor update, or "" when the server
// already stores want. every and grace are compared for every kind; the
// HTTP-probe fields (url, expected_status, timeout, method, body_contains)
// only for kind uptime, since the server gives every other kind the same
// inert defaults for them regardless of what apply sends, and comparing them
// would report a spurious diff forever; a generic kind's Config instead,
// key by key.
func monitorDiff(have apiclient.Monitor, want apiclient.MonitorReq) string {
	var d []string
	every := func() {
		diffField(&d, "every", have.ExpectedEvery, time.Duration(want.ExpectedEverySeconds)*time.Second, formatDuration)
	}
	grace := func() {
		diffField(&d, "grace", have.GraceWindow, time.Duration(want.GraceWindowSeconds)*time.Second, formatDuration)
	}
	switch want.Kind {
	case "uptime":
		if have.URL != want.URL && displayURL(have.URL) == displayURL(want.URL) {
			// What changed is hidden: say so rather than show the same URL twice.
			d = append(d, "url: (credentials or query changed)")
		} else {
			diffField(&d, "url", have.URL, want.URL, displayURL)
		}
		every()
		grace()
		diffField(&d, "expected_status", have.ExpectedStatus, want.ExpectedStatus, strconv.Itoa)
		diffField(&d, "timeout", have.TimeoutSeconds, want.TimeoutSeconds, formatSeconds[int])
		diffField(&d, "method", have.Method, want.Method, func(s string) string { return s })
		diffField(&d, "body_contains", have.BodyContains, want.BodyContains, strconv.Quote)
	case "cron":
		every()
		grace()
	default: // a generic kind
		every()
		grace()
		diffConfig(&d, have.Config, want.Config)
	}
	return strings.Join(d, ", ")
}

// diffConfig adds "key: from → to" to d for every key of have or want whose
// value differs, sorted by key. A key one side does not hold compares
// against "" — a generic kind's own Validate treats an absent optional field
// the same as an empty one.
func diffConfig(d *[]string, have, want map[string]string) {
	keys := map[string]bool{}
	for k := range have {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if have[k] != want[k] {
			*d = append(*d, fmt.Sprintf("%s: %s → %s", k, strconv.Quote(have[k]), strconv.Quote(want[k])))
		}
	}
}

func (p *planner) backups(backups []Backup) {
	observed := map[string]apiclient.BackupSchedule{} // the source is a schedule's key
	for _, s := range p.obs.Schedules {
		observed[s.Source] = s
	}
	declared := map[string]bool{}
	for _, b := range backups {
		if p.trimmedByServer("backup source", b.Source) {
			continue
		}
		declared[b.Source] = true
		want := apiclient.BackupSchedule{
			Source:               b.Source,
			ExpectedEverySeconds: int64(b.Every.Duration / time.Second),
			GraceWindowSeconds:   int64(b.Grace.Duration / time.Second),
		}
		have, found := observed[b.Source]
		var d []string
		diffField(&d, "every", have.ExpectedEverySeconds, want.ExpectedEverySeconds, formatSeconds[int64])
		diffField(&d, "grace", have.GraceWindowSeconds, want.GraceWindowSeconds, formatSeconds[int64])
		switch {
		case !found:
			p.declare(Change{Op: OpCreate, Kind: KindBackup, Name: b.Source, Backup: &want,
				Detail: fmt.Sprintf("every %s, grace %s", formatSeconds(want.ExpectedEverySeconds), formatSeconds(want.GraceWindowSeconds))})
		case len(d) > 0:
			p.declare(Change{Op: OpUpdate, Kind: KindBackup, Name: b.Source, Detail: strings.Join(d, ", "), Backup: &want})
		default:
			p.declare(Change{Op: OpNoop, Kind: KindBackup, Name: b.Source})
		}
	}
	for _, s := range p.obs.Schedules {
		if !declared[s.Source] {
			p.extra(KindBackup, s.Source, "")
		}
	}
}

// routingKeys never updates a key: one is created, kept or revoked. Revoked
// keys are history, not objects.
func (p *planner) routingKeys(names []string) {
	var active []apiclient.RoutingKey
	for _, k := range p.obs.RoutingKeys {
		if k.RevokedAt == nil {
			active = append(active, k)
		}
	}
	active, byName := byNameOldestFirst(active, func(k apiclient.RoutingKey) (string, time.Time, string) {
		return k.Name, k.CreatedAt, k.ID
	})
	declared := map[string]bool{}
	for _, name := range names {
		if p.trimmedByServer("routing key", name) {
			continue
		}
		declared[name] = true
		keys := byName[name]
		if len(keys) == 0 {
			p.declare(Change{Op: OpCreate, Kind: KindRoutingKey, Name: name})
			continue
		}
		p.declare(Change{Op: OpNoop, Kind: KindRoutingKey, Name: name, ID: keys[0].ID})
		for _, dup := range keys[1:] {
			p.extra(KindRoutingKey, dup.Name, dup.ID)
		}
	}
	for _, k := range active {
		if !declared[k.Name] {
			p.extra(KindRoutingKey, k.Name, k.ID)
		}
	}
}

// managedPublicKeyName is the one public key kissops.yaml manages per
// project. Keys with other names are made in the UI and left alone.
const managedPublicKeyName = "kissops:browser"

// browser keeps one active public key named kissops:browser with the
// declared origins. Of several, the oldest is the declared one.
func (p *planner) browser(b *Browser) {
	// The declared origins as the server stores them: one comma-separated,
	// lower-cased list (normalizeOrigins in internal/web/handlers). Without
	// the lower-casing, an origin written with a capital would differ from
	// the stored list on every apply.
	want := strings.ToLower(strings.Join(b.Origins, ","))
	var active []apiclient.PublicKey
	for _, k := range p.obs.PublicKeys {
		if k.RevokedAt == nil && k.Name == managedPublicKeyName {
			active = append(active, k)
		}
	}
	active, _ = byNameOldestFirst(active, func(k apiclient.PublicKey) (string, time.Time, string) {
		return k.Name, k.CreatedAt, k.ID
	})
	if len(active) == 0 {
		p.declare(Change{Op: OpCreate, Kind: KindPublicKey, Name: managedPublicKeyName, Origins: want,
			Detail: "origins " + cmp.Or(want, "(any)")})
		return
	}
	keep := active[0]
	if keep.AllowedOrigins == want {
		p.declare(Change{Op: OpNoop, Kind: KindPublicKey, Name: managedPublicKeyName, ID: keep.ID})
	} else {
		p.declare(Change{Op: OpUpdate, Kind: KindPublicKey, Name: managedPublicKeyName, ID: keep.ID, Origins: want,
			Detail: fmt.Sprintf("origins: %s → %s", cmp.Or(keep.AllowedOrigins, "(any)"), cmp.Or(want, "(any)"))})
	}
	for _, dup := range active[1:] {
		p.extra(KindPublicKey, dup.Name, dup.ID)
	}
}

// policyLink links the project to the one policy named name.
func (p *planner) policyLink(name string) {
	var matches []apiclient.Policy
	for _, pol := range p.obs.Policies {
		if pol.Name == name {
			matches = append(matches, pol)
		}
	}
	switch {
	case len(matches) == 0:
		p.fail("policy %q not found", name)
		return
	case len(matches) > 1:
		p.fail("policy name %q is ambiguous (%d policies)", name, len(matches))
		return
	}
	id := matches[0].ID
	var current *string
	if p.obs.Project != nil {
		current = p.obs.Project.PolicyID
	}
	c := Change{Op: OpNoop, Kind: KindPolicyLink, Name: name, PolicyID: &id}
	if current == nil || *current != id {
		c.Op = OpUpdate
		c.Detail = fmt.Sprintf("policy: %s → %s", p.policyName(current), name)
	}
	p.declare(c)
}

// policyName names the project's current policy in a Detail: "none" without
// an override, else the policy's name, or its id once no policy has it.
func (p *planner) policyName(id *string) string {
	if id == nil {
		return "none"
	}
	for _, pol := range p.obs.Policies {
		if pol.ID == *id {
			return pol.Name
		}
	}
	return *id
}

// trimmedByServer fails on a name the server stores without its surrounding
// spaces: kissops.yaml would never match the stored object, so every apply
// would create it again, and --prune delete the one before.
func (p *planner) trimmedByServer(what, name string) bool {
	if strings.TrimSpace(name) == name {
		return false
	}
	p.fail("%s %q has leading or trailing spaces, which the server strips — remove them", what, name)
	return true
}

// byNameOldestFirst sorts objects oldest first — by creation time, then id,
// so the plan does not depend on the server's list order — and groups them by
// name. The first of a group is the one kissops.yaml manages.
func byNameOldestFirst[T any](objs []T, key func(T) (name string, created time.Time, id string)) ([]T, map[string][]T) {
	sorted := slices.Clone(objs)
	slices.SortStableFunc(sorted, func(a, b T) int {
		_, createdA, idA := key(a)
		_, createdB, idB := key(b)
		return cmp.Or(createdA.Compare(createdB), strings.Compare(idA, idB))
	})
	byName := map[string][]T{}
	for _, o := range sorted {
		name, _, _ := key(o)
		byName[name] = append(byName[name], o)
	}
	return sorted, byName
}

// diffField adds "field: from → to" to d when the values differ. It compares
// the values themselves and only shows them through show: two URLs whose
// passwords differ are still different.
func diffField[T comparable](d *[]string, field string, from, to T, show func(T) string) {
	if from != to {
		*d = append(*d, field+": "+show(from)+" → "+show(to))
	}
}

func formatSeconds[T int | int64](n T) string { return formatDuration(time.Duration(n) * time.Second) }

// formatDuration writes d as kissops.yaml does, without zero units — 1m, 4h,
// 1h30m, 1h30s — rather than time.Duration's 1m0s, 4h0m0s, 1h30m0s, 1h0m30s.
// A duration that is not a positive whole number of seconds is written as
// time.Duration writes it.
func formatDuration(d time.Duration) string {
	if d <= 0 || d%time.Second != 0 {
		return d.String()
	}
	var b strings.Builder
	for _, u := range []struct {
		size time.Duration
		unit string
	}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := d / u.size; n > 0 {
			b.WriteString(strconv.FormatInt(int64(n), 10) + u.unit)
			d -= n * u.size
		}
	}
	return b.String()
}

// displayURL shows a URL without the parts that hold credentials and tokens:
// its user info as xxxxx, its query and its fragment as … —
// https://user:pass@host/x?token=y is shown as https://xxxxx@host/x?…. The
// authority is what net/url reads as one, the text after :// up to the first
// '/', '?' or '#', and only an '@' inside it ends user info: an '@' in a query
// or a fragment is a query or a fragment. When what is left of the authority
// is not a plain host[:port], or an '@' remains in the path — a password
// holding a '?', a '#' or a '/' does that — nothing past the scheme is shown.
func displayURL(s string) string {
	if s == "" {
		return `""`
	}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i+1] + "…"
		}
		return s
	}
	end := len(rest)
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		end = i
	}
	authority, tail := rest[:end], rest[end:]
	userinfo := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, authority = "xxxxx@", authority[at+1:]
	}
	path, hidden := tail, ""
	if i := strings.IndexAny(tail, "?#"); i >= 0 {
		path, hidden = tail[:i], tail[i:i+1]+"…"
	}
	if !displayHostRe.MatchString(authority) || strings.Contains(path, "@") {
		return scheme + "://…"
	}
	return scheme + "://" + userinfo + authority + path + hidden
}

// displayHostRe matches a plain host with an optional port: a name or an IPv4
// address, or a bracketed IPv6 literal.
var displayHostRe = regexp.MustCompile(`^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$`)

// withArticle puts "a" or "an" before a monitor kind: "a cron", "an uptime".
func withArticle(kind string) string {
	if kind != "" && strings.ContainsRune("aeiou", rune(kind[0])) {
		return "an " + kind
	}
	return "a " + kind
}
