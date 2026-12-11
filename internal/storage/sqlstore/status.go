// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// StatusStore implements domain.StatusStore against the same SQLite database
// used by MetaStore and EventStore. Live-signal derivation queries ping_events
// directly, which is safe because everything lives in one DB.
type StatusStore struct {
	db *DB
}

func NewStatusStore(db *DB) *StatusStore { return &StatusStore{db: db} }

const statusPageColumns = `id, org_id, project_id, slug, name, description,
    public_enabled, public_token, brand_logo_url, brand_color,
    custom_domain, custom_domain_verified_at,
    created_at, updated_at`

const statusComponentColumns = `id, org_id, status_page_id, name, description, position,
    monitor_id, status_mode, current_status, current_status_source,
    current_status_set_at, created_at`

func (s *StatusStore) CreateStatusPage(ctx context.Context, p *domain.StatusPage) error {
	now := time.Now().UTC().Format(timeFmt)
	if p.CreatedAt.IsZero() {
		p.CreatedAt, _ = parseTime(now)
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	_, err := s.db.SQL().ExecContext(ctx, `
        INSERT INTO status_pages (`+statusPageColumns+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(p.ID), string(p.OrgID), string(p.ProjectID),
		p.Slug, p.Name, p.Description,
		boolToInt(p.PublicEnabled), p.PublicToken, p.BrandLogoURL, p.BrandColor,
		p.CustomDomain, nullTimeStr(p.CustomDomainVerifiedAt),
		p.CreatedAt.UTC().Format(timeFmt),
		p.UpdatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateStatusPage: %w", err)
	}
	return nil
}

func (s *StatusStore) UpdateStatusPage(ctx context.Context, p *domain.StatusPage) error {
	p.UpdatedAt = time.Now().UTC()
	_, err := s.db.SQL().ExecContext(ctx, `
        UPDATE status_pages SET
            slug = ?, name = ?, description = ?,
            public_enabled = ?, brand_logo_url = ?, brand_color = ?,
            custom_domain = ?, custom_domain_verified_at = ?,
            updated_at = ?
        WHERE id = ? AND org_id = ?`,
		p.Slug, p.Name, p.Description,
		boolToInt(p.PublicEnabled), p.BrandLogoURL, p.BrandColor,
		p.CustomDomain, nullTimeStr(p.CustomDomainVerifiedAt),
		p.UpdatedAt.UTC().Format(timeFmt),
		string(p.ID), string(p.OrgID),
	)
	if err != nil {
		return fmt.Errorf("UpdateStatusPage: %w", err)
	}
	return nil
}

func (s *StatusStore) GetStatusPage(ctx context.Context, orgID domain.OrgID, id domain.StatusPageID) (*domain.StatusPage, error) {
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT `+statusPageColumns+` FROM status_pages WHERE id = ? AND org_id = ?`,
		string(id), string(orgID))
	return scanStatusPage(row.Scan)
}

func (s *StatusStore) GetStatusPageByProject(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (*domain.StatusPage, error) {
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT `+statusPageColumns+` FROM status_pages WHERE org_id = ? AND project_id = ?`,
		string(orgID), string(projectID))
	return scanStatusPage(row.Scan)
}

// GetStatusPageByPublicToken resolves the capability half of a public URL.
//
// Unscoped by design — pre-auth: an anonymous visitor carries no org, and this
// lookup is what says which tenant the page belongs to. The caller re-binds the
// scope from the result before reading anything else (see loadPage).
//
// Keyed on the token alone. The slug in the URL is cosmetic and is checked by
// the handler afterwards, so that renaming a page redirects rather than breaks.
func (s *StatusStore) GetStatusPageByPublicToken(ctx context.Context, token string) (*domain.StatusPage, error) {
	if token == "" {
		return nil, domain.ErrNotFound
	}
	row := s.db.Sys().QueryRowContext(ctx,
		`SELECT `+statusPageColumns+` FROM status_pages WHERE public_token = ?`, token)
	return scanStatusPage(row.Scan)
}

// RegeneratePublicToken mints a fresh capability for one page.
//
// Scoped by org in the WHERE clause as well as by policy: this is a write that
// invalidates every link already shared, and it must not be reachable for
// another tenant's page under any circumstances.
func (s *StatusStore) RegeneratePublicToken(ctx context.Context, orgID domain.OrgID, id domain.StatusPageID) (string, error) {
	token := domain.NewPublicToken()
	res, err := s.db.SQL().ExecContext(ctx,
		`UPDATE status_pages SET public_token = ?, updated_at = ? WHERE id = ? AND org_id = ?`,
		token, time.Now().UTC().Format(timeFmt), string(id), string(orgID))
	if err != nil {
		return "", fmt.Errorf("RegeneratePublicToken: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", domain.ErrNotFound
	}
	return token, nil
}

// SlugTakenInOrg reports whether another page in this org already holds slug.
// Tenant-scoped, unlike the global probe it replaces: slug uniqueness is a
// per-org question now, so answering it no longer reveals anything about
// another tenant.
func (s *StatusStore) SlugTakenInOrg(ctx context.Context, orgID domain.OrgID, slug string, excluding domain.StatusPageID) (bool, error) {
	var n int
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT count(*) FROM status_pages WHERE org_id = ? AND slug = ? AND id <> ?`,
		string(orgID), slug, string(excluding)).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("SlugTakenInOrg: %w", err)
	}
	return n > 0, nil
}

func scanStatusPage(scan func(...any) error) (*domain.StatusPage, error) {
	p := &domain.StatusPage{}
	var (
		publicEnabled int
		publicToken   string
		customDomain  string
		verifiedAtNS  sql.NullString
		createdStr    string
		updatedStr    string
	)
	err := scan(&p.ID, &p.OrgID, &p.ProjectID, &p.Slug, &p.Name, &p.Description,
		&publicEnabled, &publicToken, &p.BrandLogoURL, &p.BrandColor,
		&customDomain, &verifiedAtNS,
		&createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.PublicEnabled = publicEnabled != 0
	p.PublicToken = publicToken
	p.CustomDomain = customDomain
	verified, err := nullTimeToPtr(verifiedAtNS)
	if err != nil {
		return nil, err
	}
	p.CustomDomainVerifiedAt = verified
	p.CreatedAt, _ = parseTime(createdStr)
	p.UpdatedAt, _ = parseTime(updatedStr)
	return p, nil
}

// --- Components ---

func (s *StatusStore) CreateComponent(ctx context.Context, c *domain.StatusComponent) error {
	if c.StatusMode == "" {
		c.StatusMode = domain.StatusModeAuto
	}
	if c.CurrentStatus == "" {
		c.CurrentStatus = domain.StatusOperational
	}
	if c.CurrentStatusSource == "" {
		c.CurrentStatusSource = "auto"
	}
	if c.CurrentStatusSetAt.IsZero() {
		c.CurrentStatusSetAt = time.Now().UTC()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.SQL().ExecContext(ctx, `
        INSERT INTO status_components (`+statusComponentColumns+`)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(c.ID), string(c.OrgID), string(c.StatusPageID), c.Name, c.Description, c.Position,
		nullString(string(c.MonitorID)), c.StatusMode, c.CurrentStatus, c.CurrentStatusSource,
		c.CurrentStatusSetAt.UTC().Format(timeFmt),
		c.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateComponent: %w", err)
	}
	return nil
}

func (s *StatusStore) UpdateComponent(ctx context.Context, c *domain.StatusComponent) error {
	_, err := s.db.SQL().ExecContext(ctx, `
        UPDATE status_components SET
            name = ?, description = ?, position = ?, monitor_id = ?,
            status_mode = ?, current_status = ?, current_status_source = ?,
            current_status_set_at = ?
        WHERE org_id = ? AND id = ? AND status_page_id = ?`,
		c.Name, c.Description, c.Position, nullString(string(c.MonitorID)),
		c.StatusMode, c.CurrentStatus, c.CurrentStatusSource,
		c.CurrentStatusSetAt.UTC().Format(timeFmt),
		string(c.OrgID), string(c.ID), string(c.StatusPageID),
	)
	if err != nil {
		return fmt.Errorf("UpdateComponent: %w", err)
	}
	return nil
}

func (s *StatusStore) DeleteComponent(ctx context.Context, orgID domain.OrgID, pageID domain.StatusPageID, id domain.StatusComponentID) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`DELETE FROM status_components WHERE org_id = ? AND id = ? AND status_page_id = ?`,
		string(orgID), string(id), string(pageID))
	return err
}

func (s *StatusStore) ListComponents(ctx context.Context, orgID domain.OrgID, pageID domain.StatusPageID) ([]domain.StatusComponent, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT `+statusComponentColumns+` FROM status_components
         WHERE org_id = ? AND status_page_id = ? ORDER BY position, created_at`,
		string(orgID), string(pageID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.StatusComponent
	for rows.Next() {
		c, err := scanComponent(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *StatusStore) GetComponent(ctx context.Context, orgID domain.OrgID, pageID domain.StatusPageID, id domain.StatusComponentID) (*domain.StatusComponent, error) {
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT `+statusComponentColumns+` FROM status_components
         WHERE org_id = ? AND id = ? AND status_page_id = ?`,
		string(orgID), string(id), string(pageID))
	return scanComponent(row.Scan)
}

func scanComponent(scan func(...any) error) (*domain.StatusComponent, error) {
	c := &domain.StatusComponent{}
	var (
		monitorIDNS sql.NullString
		setAtStr    string
		createdStr  string
	)
	err := scan(&c.ID, &c.OrgID, &c.StatusPageID, &c.Name, &c.Description, &c.Position,
		&monitorIDNS, &c.StatusMode, &c.CurrentStatus, &c.CurrentStatusSource,
		&setAtStr, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if monitorIDNS.Valid {
		c.MonitorID = domain.PingMonitorID(monitorIDNS.String)
	}
	c.CurrentStatusSetAt, _ = parseTime(setAtStr)
	c.CreatedAt, _ = parseTime(createdStr)
	return c, nil
}

func (s *StatusStore) CountComponentsForMonitor(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID) (int, error) {
	var n int
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM status_components WHERE org_id = ? AND monitor_id = ?`,
		string(orgID), string(monitorID)).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// --- Live derivation ---

func (s *StatusStore) LiveSignalForComponent(ctx context.Context, c *domain.StatusComponent, asOf time.Time) (domain.LiveSignal, error) {
	if c.MonitorID == "" {
		return domain.LiveSignal{Status: "unknown", HasData: false}, nil
	}
	// Look up the monitor to learn its kind.
	var (
		kind             string
		expSec, graceSec int
		createdAtStr     string
	)
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT kind, expected_every_seconds, grace_window_seconds, created_at
         FROM ping_monitors WHERE org_id = ? AND id = ?`,
		string(c.OrgID), string(c.MonitorID),
	).Scan(&kind, &expSec, &graceSec, &createdAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.LiveSignal{Status: "unknown", HasData: false}, nil
	}
	if err != nil {
		return domain.LiveSignal{}, err
	}

	switch {
	// Every actively-probed kind (uptime, tcp, dns, ...) writes the same
	// generic ok/fail ping_events rows, so one derivation serves all of
	// them — it never needed to be uptime-specific.
	case domain.IsActiveMonitorKind(kind):
		return s.uptimeLiveSignal(ctx, c.OrgID, c.MonitorID, asOf)
	case kind == "cron":
		expected := time.Duration(expSec) * time.Second
		grace := time.Duration(graceSec) * time.Second
		createdAt, _ := parseTime(createdAtStr)
		return s.cronLiveSignal(ctx, c.OrgID, c.MonitorID, expected, grace, createdAt, asOf)
	default:
		return domain.LiveSignal{Status: "unknown", HasData: false}, nil
	}
}

// uptimeLiveSignal derives state from the last 5 ping events for an uptime
// monitor. all-ok → operational; all-fail → major_outage; mixed → degraded;
// no data → operational with HasData=false (we don't claim outage on silence).
func (s *StatusStore) uptimeLiveSignal(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID, asOf time.Time) (domain.LiveSignal, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT status, ts FROM ping_events
         WHERE org_id = ? AND monitor_id = ? ORDER BY ts DESC LIMIT 5`,
		string(orgID), string(monitorID))
	if err != nil {
		return domain.LiveSignal{}, err
	}
	defer rows.Close()
	var oks, fails int
	var lastSeen time.Time
	for rows.Next() {
		var status, ts string
		if err := rows.Scan(&status, &ts); err != nil {
			return domain.LiveSignal{}, err
		}
		t, _ := parseTime(ts)
		if lastSeen.IsZero() {
			lastSeen = t
		}
		switch status {
		case "ok":
			oks++
		case "fail":
			fails++
		}
	}
	if err := rows.Err(); err != nil {
		return domain.LiveSignal{}, err
	}
	if oks+fails == 0 {
		return domain.LiveSignal{Status: domain.StatusOperational, HasData: false}, nil
	}
	switch {
	case fails == 0:
		return domain.LiveSignal{Status: domain.StatusOperational, HasData: true, LastSeen: lastSeen}, nil
	case oks == 0:
		return domain.LiveSignal{Status: domain.StatusMajorOutage, HasData: true, LastSeen: lastSeen}, nil
	default:
		return domain.LiveSignal{Status: domain.StatusDegraded, HasData: true, LastSeen: lastSeen}, nil
	}
}

// cronLiveSignal mirrors the ListLatePings staleness rule (pings.go:78-87).
// On schedule → operational; ≤1× grace overdue → degraded; >1× grace overdue
// → major_outage. If no ping ever arrived but the monitor was created within
// expected+grace, we treat it as operational-not-yet-seen.
func (s *StatusStore) cronLiveSignal(ctx context.Context, orgID domain.OrgID, monitorID domain.PingMonitorID,
	expected, grace time.Duration, createdAt, asOf time.Time) (domain.LiveSignal, error) {

	var lastTS sql.NullString
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT MAX(ts) FROM ping_events WHERE org_id = ? AND monitor_id = ?`,
		string(orgID), string(monitorID),
	).Scan(&lastTS)
	if err != nil {
		return domain.LiveSignal{}, err
	}
	var last time.Time
	hasData := false
	if lastTS.Valid && lastTS.String != "" {
		last, _ = parseTime(lastTS.String)
		hasData = true
	} else {
		// Never pinged. Use created_at as the reference.
		last = createdAt
	}
	overdue := asOf.Sub(last) - (expected + grace)
	switch {
	case overdue <= 0:
		return domain.LiveSignal{Status: domain.StatusOperational, HasData: hasData, LastSeen: last}, nil
	case overdue <= grace:
		return domain.LiveSignal{Status: domain.StatusDegraded, HasData: hasData, LastSeen: last}, nil
	default:
		return domain.LiveSignal{Status: domain.StatusMajorOutage, HasData: hasData, LastSeen: last}, nil
	}
}

// HistoryForComponent returns up to 90 daily history cells. For uptime
// monitors a cell is colored from ok/fail counts; for cron monitors a cell is
// colored from whether any ping arrived that day (cron's failure mode is
// silence — there are no fail events, only absent ones). Components with no
// monitor return an empty slice.
func (s *StatusStore) HistoryForComponent(ctx context.Context, c *domain.StatusComponent,
	monitor *domain.PingMonitor, asOf time.Time) ([]domain.HistoryCell, error) {

	if c.MonitorID == "" || monitor == nil {
		return nil, nil
	}
	const days = 90
	since := asOf.UTC().AddDate(0, 0, -days+1).Truncate(24 * time.Hour)

	// Read from the daily rollup, not from ping_events: raw probe results are
	// pruned at PingsDays (7 by default), so a 90-cell bar built from them was
	// grey for everything older than a week on any instance that had been
	// running a while.
	rollup, err := NewEventStore(s.db).UptimeDaysForMonitor(
		ctx, c.OrgID, c.MonitorID, since, asOf.UTC())
	if err != nil {
		return nil, err
	}
	byDay := make(map[string]domain.HistoryCell, days)
	for _, d := range rollup {
		if !d.HasData() {
			continue
		}
		byDay[d.Day.Format(dayFmt)] = domain.HistoryCell{
			OKs:    int(d.OKs),
			Fails:  int(d.Fails),
			Window: d.UptimeWindow,
		}
	}

	out := make([]domain.HistoryCell, 0, days)
	for i := 0; i < days; i++ {
		bucket := since.AddDate(0, 0, i)
		key := bucket.Format("2006-01-02")
		cell := domain.HistoryCell{Bucket: bucket}
		if existing, ok := byDay[key]; ok {
			cell.OKs = existing.OKs
			cell.Fails = existing.Fails
			cell.Window = existing.Window
			cell.Status = classifyDay(monitor.Kind, cell.OKs, cell.Fails)
		} else {
			// No events. For cron monitors, "no ping" before today is a missed
			// day (only if the monitor existed). For uptime, no data is grey.
			cell.Status = "no_data"
			if monitor.Kind == "cron" && bucket.After(monitor.CreatedAt.UTC().Truncate(24*time.Hour).Add(-time.Second)) && bucket.Before(asOf.UTC()) {
				cell.Status = "fail"
			}
		}
		out = append(out, cell)
	}
	return out, nil
}

func classifyDay(kind string, oks, fails int) string {
	// Every actively-probed kind (uptime, tcp, dns, ...) classifies the same
	// way from generic ok/fail counts; only cron's heartbeat semantics
	// differ.
	if domain.IsActiveMonitorKind(kind) {
		switch {
		case oks > 0 && fails == 0:
			return "ok"
		case oks == 0 && fails > 0:
			return "fail"
		case oks > 0 && fails > 0:
			return "mixed"
		default:
			return "no_data"
		}
	}
	// Cron events are heartbeats; absence = missed. The ELSE branch in the
	// caller handles missing-day rows, so here we only see days that had
	// at least one event — which means at least one heartbeat arrived.
	if oks > 0 || fails > 0 {
		return "ok"
	}
	return "no_data"
}

// --- helpers ---

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullTimeStr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(timeFmt)
}

// Compile-time check that *StatusStore satisfies domain.StatusStore.
var _ domain.StatusStore = (*StatusStore)(nil)
