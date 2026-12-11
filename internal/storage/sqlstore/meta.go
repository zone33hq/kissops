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
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// MetaStore implements domain.MetaStore against a SQLite database.
type MetaStore struct {
	db *DB
}

// NewMetaStore wires a DB into a MetaStore.
func NewMetaStore(db *DB) *MetaStore {
	return &MetaStore{db: db}
}

// timeFmt is the canonical timestamp format written to TEXT columns.
//
// Fixed width, deliberately. It used to be time.RFC3339Nano, which trims
// trailing zeros from the fraction — so the stored width varied, and TEXT
// comparison is what every ts range predicate in this package relies on:
//
//	'2026-01-01T00:00:00.5Z' < '2026-01-01T00:00:00Z'    // '.' 0x2E < 'Z' 0x5A
//	'2026-01-01T00:00:00.5Z' > '2026-01-01T00:00:00.55Z' // 'Z' 0x5A > '5' 0x35
//
// Whole-second values are common (Truncate, hourBucketFmt, fixtures), so every
// whole-second row sorted after every fractional row in the same second. That
// is not only a display-order wart: prune compares `ts < cutoff` and SearchLogs
// compares `ts >= since`, so rows within the affected second landed on the
// wrong side of the window.
//
// Rows written before this change keep their old width. Within a single second
// they still order imprecisely against each other; they age out under
// retention. No history rewrite — see specs for the Postgres port, where the
// column becomes a real timestamptz and the problem disappears.
const timeFmt = "2006-01-02T15:04:05.000000000Z"

// TimeFmt is exported for engine packages that build their own statements.
const TimeFmt = timeFmt

// parseTime stays lenient on purpose: it must read both the fixed-width form
// written now and the variable-width RFC3339Nano form written before. The
// RFC3339Nano layout's `.999999999` accepts any fractional width, including
// none, so it parses both. Parsing with timeFmt would reject every pre-change
// whole-second row in the database.
func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}

func nullTimeToPtr(nt sql.NullString) (*time.Time, error) {
	if !nt.Valid {
		return nil, nil
	}
	t, err := parseTime(nt.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func mapErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	return err
}

// --- Orgs ---

func (s *MetaStore) CreateOrg(ctx context.Context, o *domain.Org) error {
	// Unscoped by design — bootstrap/signup: the org does not exist yet.
	_, err := s.db.Sys().ExecContext(ctx,
		`INSERT INTO orgs(id, name, plan, created_at) VALUES (?, ?, ?, ?)`,
		string(o.ID), o.Name, o.Plan, o.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateOrg: %w", err)
	}
	return nil
}

func (s *MetaStore) GetOrg(ctx context.Context, id domain.OrgID) (*domain.Org, error) {
	var o domain.Org
	var createdStr string
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT id, name, plan, created_at FROM orgs WHERE id = ?`, string(id))
	if err := row.Scan(&o.ID, &o.Name, &o.Plan, &createdStr); err != nil {
		return nil, mapErr(err)
	}
	t, err := parseTime(createdStr)
	if err != nil {
		return nil, fmt.Errorf("parse created_at: %w", err)
	}
	o.CreatedAt = t
	return &o, nil
}

// ListOrgsForUser returns every org userID belongs to, joined to the org's
// name, ordered by JoinedAt then Name (O5).
//
// Unscoped by design — pre-auth: this decides which orgs are available to
// switch into. Under Postgres row-level security, orgs carries its own
// tenant_isolation policy (id = the caller's current org), so running this
// join on the tenant pool would hide every org but the one already active —
// exactly the information this method exists to return.
func (s *MetaStore) ListOrgsForUser(ctx context.Context, userID domain.UserID) ([]domain.OrgMembership, error) {
	rows, err := s.db.Sys().QueryContext(ctx,
		`SELECT m.org_id, o.name, m.role, m.joined_at
		 FROM memberships m JOIN orgs o ON o.id = m.org_id
		 WHERE m.user_id = ?
		 ORDER BY m.joined_at, o.name`,
		string(userID))
	if err != nil {
		return nil, fmt.Errorf("ListOrgsForUser: %w", err)
	}
	defer rows.Close()
	var out []domain.OrgMembership
	for rows.Next() {
		var om domain.OrgMembership
		var joinedStr string
		if err := rows.Scan(&om.OrgID, &om.Name, &om.Role, &joinedStr); err != nil {
			return nil, err
		}
		t, err := parseTime(joinedStr)
		if err != nil {
			return nil, err
		}
		om.JoinedAt = t
		out = append(out, om)
	}
	return out, rows.Err()
}

// CountOrgsOwned returns how many orgs userID owns, any source (O9).
//
// Unscoped by design — a quota check ahead of creating a new org, which by
// definition userID is not yet a member of: it must see every org on the
// instance, not the one tenant a bound context would restrict it to.
func (s *MetaStore) CountOrgsOwned(ctx context.Context, userID domain.UserID) (int, error) {
	var n int
	if err := s.db.Sys().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM memberships WHERE user_id = ? AND role = ?`,
		string(userID), domain.RoleOwner,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("CountOrgsOwned: %w", err)
	}
	return n, nil
}

// CountOrgsCreatedSince returns how many orgs userID created
// (MembershipSourceCreated) at or after since (O9).
//
// Unscoped by design — same reason as CountOrgsOwned.
func (s *MetaStore) CountOrgsCreatedSince(ctx context.Context, userID domain.UserID, since time.Time) (int, error) {
	var n int
	if err := s.db.Sys().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM memberships WHERE user_id = ? AND source = ? AND joined_at >= ?`,
		string(userID), domain.MembershipSourceCreated, since.UTC().Format(timeFmt),
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("CountOrgsCreatedSince: %w", err)
	}
	return n, nil
}

// CreateOrgWithOwner creates org, an owner membership for ownerID
// (domain.MembershipSourceCreated), and the org's retention policy.
//
// Two pools stand between "create the org" and "add the owner": CreateOrg
// runs on the privileged pool (the org does not exist yet, so nothing can be
// tenant-scoped ahead of it), while the membership and retention rows are
// tenant-scoped writes on the app pool — on Postgres those are two different
// *sql.DB connections and cannot share one SQL transaction the way SQLite's
// single pool could. This is a create-then-compensate pair instead:
// membership and retention share one transaction, and if either fails the
// org row is deleted so nothing is left half-created.
//
// Unscoped by design — the compensating delete on failure runs on the
// privileged pool: by that point nothing has been written that any tenant
// scope could apply to, the same reason CreateOrg itself is unscoped.
func (s *MetaStore) CreateOrgWithOwner(ctx context.Context, o *domain.Org, ownerID domain.UserID, rp *domain.RetentionPolicy) (err error) {
	if err = s.CreateOrg(ctx, o); err != nil {
		return fmt.Errorf("CreateOrgWithOwner: %w", err)
	}
	defer func() {
		if err != nil {
			if _, delErr := s.db.Sys().ExecContext(context.WithoutCancel(ctx), `DELETE FROM orgs WHERE id = ?`, string(o.ID)); delErr != nil {
				err = errors.Join(err, fmt.Errorf("compensating delete: %w", delErr))
			}
		}
	}()

	orgCtx := tenant.With(ctx, o.ID)
	tx, err := s.db.SQL().BeginTx(orgCtx, nil)
	if err != nil {
		return fmt.Errorf("CreateOrgWithOwner: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err = tx.ExecContext(orgCtx,
		`INSERT INTO memberships(org_id, user_id, role, joined_at, source) VALUES (?, ?, ?, ?, ?)`,
		string(o.ID), string(ownerID), domain.RoleOwner, o.CreatedAt.UTC().Format(timeFmt), domain.MembershipSourceCreated,
	); err != nil {
		return fmt.Errorf("CreateOrgWithOwner: add owner: %w", err)
	}
	if _, err = tx.ExecContext(orgCtx, `
		INSERT INTO retention_policies(
			org_id, errors_days, metrics_days, pings_days,
			hot_log_days, cold_log_days,
			app_log_days, access_log_days, audit_log_days,
			transactions_raw_days, transactions_rollup_days,
			ping_rollup_days, agent_audit_days, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(rp.OrgID), rp.ErrorsDays, rp.MetricsDays, rp.PingsDays,
		rp.HotLogDays, rp.ColdLogDays,
		rp.AppLogDays, rp.AccessLogDays, rp.AuditLogDays,
		rp.TransactionsRawDays, rp.TransactionsRollupDays,
		rp.PingRollupDays, rp.AgentAuditRetentionDays(), rp.UpdatedAt.UTC().Format(timeFmt),
	); err != nil {
		return fmt.Errorf("CreateOrgWithOwner: retention: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("CreateOrgWithOwner: commit: %w", err)
	}
	return nil
}

// --- Users ---

func (s *MetaStore) CreateUser(ctx context.Context, u *domain.User) error {
	// Unscoped by design — pre-auth: users are global, resolved before an org is chosen.
	_, err := s.db.Sys().ExecContext(ctx,
		`INSERT INTO users(id, email, password_hash, created_at) VALUES (?, ?, ?, ?)`,
		string(u.ID), u.Email, u.PasswordHash, u.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateUser: %w", err)
	}
	return nil
}

func (s *MetaStore) GetUserByEmail(ctx context.Context, email string) (*domain.User, error) {
	return s.scanUser(ctx, `SELECT id, email, password_hash, created_at FROM users WHERE email = ?`, email)
}

func (s *MetaStore) GetUserByID(ctx context.Context, id domain.UserID) (*domain.User, error) {
	return s.scanUser(ctx, `SELECT id, email, password_hash, created_at FROM users WHERE id = ?`, string(id))
}

// UpdateUserEmail changes a user's primary email. The unique index on
// users.email enforces no collisions; this method returns ErrAlreadyExists
// when the target email is already taken by another user. Sessions remain
// valid (they're keyed by user_id, not email); future logins must use the
// new address.
func (s *MetaStore) UpdateUserEmail(ctx context.Context, id domain.UserID, newEmail string) error {
	// Unscoped by design — users are global; the handler has already authorised the actor.
	res, err := s.db.Sys().ExecContext(ctx,
		`UPDATE users SET email = ? WHERE id = ?`,
		newEmail, string(id))
	if err != nil {
		// Classification is the dialect's job: modernc.org/sqlite only exposes
		// a unique violation in the message text, Postgres has SQLSTATE 23505.
		if s.db.Dialect().IsUniqueViolation(err) {
			return fmt.Errorf("UpdateUserEmail: %w", domain.ErrAlreadyExists)
		}
		return fmt.Errorf("UpdateUserEmail: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// UpdateUserPasswordHash replaces the bcrypt hash for an existing user.
// Callers must bcrypt the plaintext before invoking. Returns ErrNotFound
// if no row matches the user_id. Sessions remain valid across the change.
func (s *MetaStore) UpdateUserPasswordHash(ctx context.Context, id domain.UserID, hash []byte) error {
	// Unscoped by design — users are global; the handler has already authorised the actor.
	res, err := s.db.Sys().ExecContext(ctx,
		`UPDATE users SET password_hash = ? WHERE id = ?`,
		hash, string(id))
	if err != nil {
		return fmt.Errorf("UpdateUserPasswordHash: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// scanUser backs GetUserByEmail and GetUserByID.
//
// Unscoped by design — pre-auth: users are global and both callers resolve an
// identity before any org is chosen.
func (s *MetaStore) scanUser(ctx context.Context, query, arg string) (*domain.User, error) {
	var u domain.User
	var createdStr string
	row := s.db.Sys().QueryRowContext(ctx, query, arg)
	if err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &createdStr); err != nil {
		return nil, mapErr(err)
	}
	t, err := parseTime(createdStr)
	if err != nil {
		return nil, fmt.Errorf("parse created_at: %w", err)
	}
	u.CreatedAt = t
	return &u, nil
}

// --- Sessions ---

// CreateSession stores sess under the SHA-256 of its token; the plaintext
// token never reaches the database.
func (s *MetaStore) CreateSession(ctx context.Context, sess *domain.Session) error {
	// Unscoped by design — pre-auth: a session is minted at login, before an active org.
	_, err := s.db.Sys().ExecContext(ctx,
		`INSERT INTO sessions(token_hash, user_id, created_at, expires_at, user_agent, ip)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		domain.HashSessionToken(sess.Token), string(sess.UserID),
		sess.CreatedAt.UTC().Format(timeFmt),
		sess.ExpiresAt.UTC().Format(timeFmt),
		sess.UserAgent, sess.IP,
	)
	if err != nil {
		return fmt.Errorf("CreateSession: %w", err)
	}
	return nil
}

func (s *MetaStore) LookupSession(ctx context.Context, token string) (*domain.Session, error) {
	// Unscoped by design — pre-auth: resolves a cookie to a user.
	var sess domain.Session
	var createdStr, expiresStr string
	row := s.db.Sys().QueryRowContext(ctx,
		`SELECT user_id, created_at, expires_at, user_agent, ip FROM sessions
		 WHERE token_hash = ? AND expires_at > ?`, domain.HashSessionToken(token), time.Now().UTC().Format(timeFmt))
	sess.Token = token
	if err := row.Scan(&sess.UserID, &createdStr, &expiresStr, &sess.UserAgent, &sess.IP); err != nil {
		return nil, mapErr(err)
	}
	c, err := parseTime(createdStr)
	if err != nil {
		return nil, err
	}
	e, err := parseTime(expiresStr)
	if err != nil {
		return nil, err
	}
	sess.CreatedAt = c
	sess.ExpiresAt = e
	return &sess, nil
}

func (s *MetaStore) RevokeSession(ctx context.Context, token string) error {
	// Unscoped by design — pre-auth: logout, keyed on the session token.
	_, err := s.db.Sys().ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, domain.HashSessionToken(token))
	return err
}

// DeleteExpiredSessions removes every session past its expires_at. Called
// by the retention pruner once per tick; the lookup already refuses those
// rows, so this is hygiene, not enforcement.
func (s *MetaStore) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	// Unscoped by design — instance-wide: sessions belong to users, not orgs.
	res, err := s.db.Sys().ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.UTC().Format(timeFmt))
	if err != nil {
		return 0, fmt.Errorf("DeleteExpiredSessions: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DeleteExpiredLinks deletes magic links a day after they expired and
// invitations nobody accepted 30 days after they expired. Accepted
// invitations stay: they are the record of who invited whom. Without this both
// tables only ever grew.
func (s *MetaStore) DeleteExpiredLinks(ctx context.Context, now time.Time) (int64, error) {
	// Unscoped by design — instance-wide: magic links belong to users, and the
	// sweep covers every org's stale invitations at once.
	var total int64
	for _, q := range []struct {
		sql    string
		before time.Time
	}{
		{`DELETE FROM magic_links WHERE expires_at <= ?`, now.Add(-24 * time.Hour)},
		{`DELETE FROM invitations WHERE accepted_at IS NULL AND expires_at <= ?`, now.Add(-30 * 24 * time.Hour)},
	} {
		res, err := s.db.Sys().ExecContext(ctx, q.sql, q.before.UTC().Format(timeFmt))
		if err != nil {
			return total, fmt.Errorf("DeleteExpiredLinks: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// --- Memberships ---

func (s *MetaStore) AddMembership(ctx context.Context, m *domain.Membership) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO memberships(org_id, user_id, role, joined_at, source) VALUES (?, ?, ?, ?, ?)`,
		string(m.OrgID), string(m.UserID), m.Role,
		m.JoinedAt.UTC().Format(timeFmt), m.Source,
	)
	if err != nil {
		return fmt.Errorf("AddMembership: %w", err)
	}
	return nil
}

func (s *MetaStore) ListMembershipsForUser(ctx context.Context, userID domain.UserID) ([]domain.Membership, error) {
	// Unscoped by design — pre-auth: this is what decides which orgs are available.
	rows, err := s.db.Sys().QueryContext(ctx,
		`SELECT org_id, user_id, role, joined_at, source FROM memberships WHERE user_id = ?`,
		string(userID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Membership
	for rows.Next() {
		var m domain.Membership
		var joinedStr string
		if err := rows.Scan(&m.OrgID, &m.UserID, &m.Role, &joinedStr, &m.Source); err != nil {
			return nil, err
		}
		t, err := parseTime(joinedStr)
		if err != nil {
			return nil, err
		}
		m.JoinedAt = t
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *MetaStore) ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT org_id, user_id, role, joined_at, source FROM memberships WHERE org_id = ? ORDER BY joined_at`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Membership
	for rows.Next() {
		var m domain.Membership
		var joinedStr string
		if err := rows.Scan(&m.OrgID, &m.UserID, &m.Role, &joinedStr, &m.Source); err != nil {
			return nil, err
		}
		t, err := parseTime(joinedStr)
		if err != nil {
			return nil, err
		}
		m.JoinedAt = t
		out = append(out, m)
	}
	return out, rows.Err()
}

// RemoveMembership removes a member and, in the same transaction, revokes
// every live agent key they created in the org (revoke_reason
// member_removed): a key never outlives its owner's membership.
func (s *MetaStore) RemoveMembership(ctx context.Context, orgID domain.OrgID, userID domain.UserID) error {
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM memberships WHERE org_id = ? AND user_id = ?`,
		string(orgID), string(userID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE agent_keys SET revoked_at = ?, revoke_reason = ?
		 WHERE org_id = ? AND created_by = ? AND revoked_at IS NULL`,
		time.Now().UTC().Format(timeFmt), domain.AgentRevokeMemberRemoved,
		string(orgID), string(userID)); err != nil {
		return fmt.Errorf("RemoveMembership revoke agent keys: %w", err)
	}
	return tx.Commit()
}

// --- Projects ---

func (s *MetaStore) CreateProject(ctx context.Context, p *domain.Project) error {
	// dsn_id is assigned server-side, and how depends on the engine — see
	// Dialect.NextProjectDSN. SQLite keeps MAX(dsn_id)+1, serialised by its
	// one-connection pool. Postgres cannot: that subquery is tenant-scoped
	// under row-level security, so every org would start again at 1 and
	// collide on an index that is unique install-wide.
	res, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO projects(id, org_id, slug, name, created_at, dsn_id)
		 VALUES (?, ?, ?, ?, ?, `+s.db.Dialect().NextProjectDSN()+`)`,
		string(p.ID), string(p.OrgID), p.Slug, p.Name,
		p.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateProject: %w", err)
	}
	// Read back the assigned dsn_id so callers (and the JSON/CLI/UI layers)
	// can build a DSN immediately without an extra round-trip.
	_ = res
	var dsnID int64
	if err := s.db.SQL().QueryRowContext(ctx,
		`SELECT dsn_id FROM projects WHERE id = ?`, string(p.ID),
	).Scan(&dsnID); err != nil {
		return fmt.Errorf("read back dsn_id: %w", err)
	}
	p.DSNID = dsnID
	return nil
}

func (s *MetaStore) GetProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (*domain.Project, error) {
	var p domain.Project
	var createdStr string
	var policyID *string
	var snoozeStr *string
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT id, org_id, slug, name, created_at, dsn_id, policy_id, snoozed_until FROM projects WHERE org_id = ? AND id = ?`,
		string(orgID), string(id))
	if err := row.Scan(&p.ID, &p.OrgID, &p.Slug, &p.Name, &createdStr, &p.DSNID, &policyID, &snoozeStr); err != nil {
		return nil, mapErr(err)
	}
	t, err := parseTime(createdStr)
	if err != nil {
		return nil, err
	}
	p.CreatedAt = t
	if policyID != nil {
		pid := domain.EscalationPolicyID(*policyID)
		p.PolicyID = &pid
	}
	if snoozeStr != nil && *snoozeStr != "" {
		if sn, err := parseTime(*snoozeStr); err == nil {
			p.SnoozedUntil = &sn
		}
	}
	return &p, nil
}

func (s *MetaStore) ListProjects(ctx context.Context, orgID domain.OrgID) ([]domain.Project, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT id, org_id, slug, name, created_at, dsn_id, policy_id, snoozed_until FROM projects WHERE org_id = ? ORDER BY created_at`,
		string(orgID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProjects(rows)
}

// scanProjects drains a project SELECT that used the column list in
// ListProjects. Shared with ListProjectsForUser so the two cannot drift.
func scanProjects(rows *sql.Rows) ([]domain.Project, error) {
	var out []domain.Project
	for rows.Next() {
		var p domain.Project
		var createdStr string
		var policyID *string
		var snoozeStr *string
		if err := rows.Scan(&p.ID, &p.OrgID, &p.Slug, &p.Name, &createdStr, &p.DSNID, &policyID, &snoozeStr); err != nil {
			return nil, err
		}
		t, err := parseTime(createdStr)
		if err != nil {
			return nil, err
		}
		p.CreatedAt = t
		if policyID != nil {
			pid := domain.EscalationPolicyID(*policyID)
			p.PolicyID = &pid
		}
		if snoozeStr != nil && *snoozeStr != "" {
			if sn, err := parseTime(*snoozeStr); err == nil {
				p.SnoozedUntil = &sn
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SnoozeProject suppresses alert notification fanout for the given project
// until `until`. Pass a zero time to clear the snooze.
func (s *MetaStore) SnoozeProject(ctx context.Context, orgID domain.OrgID, id domain.ProjectID, until time.Time) error {
	if until.IsZero() {
		_, err := s.db.SQL().ExecContext(ctx,
			`UPDATE projects SET snoozed_until = NULL WHERE org_id = ? AND id = ?`,
			string(orgID), string(id))
		return err
	}
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE projects SET snoozed_until = ? WHERE org_id = ? AND id = ?`,
		until.UTC().Format(timeFmt), string(orgID), string(id))
	return err
}

// UpdateProjectPolicy sets or clears the project-level escalation policy
// override. Passing nil clears it (alerts fall through to org default).
func (s *MetaStore) UpdateProjectPolicy(ctx context.Context, orgID domain.OrgID, id domain.ProjectID, policyID *domain.EscalationPolicyID) error {
	var val any
	if policyID != nil {
		val = string(*policyID)
	}
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE projects SET policy_id = ? WHERE org_id = ? AND id = ?`,
		val, string(orgID), string(id))
	return err
}

// AccessDropStatic returns the access_drop_static flag for the given project.
// Defaults to true (drop) on any error so that absence of a row is safe.
func (s *MetaStore) AccessDropStatic(ctx context.Context, orgID domain.OrgID, id domain.ProjectID) (bool, error) {
	var v int
	err := s.db.SQL().QueryRowContext(ctx,
		`SELECT access_drop_static FROM projects WHERE org_id = ? AND id = ?`,
		string(orgID), string(id),
	).Scan(&v)
	if err != nil {
		return true, err // default ON on error
	}
	return v != 0, nil
}

// --- Ingest tokens ---

// ingestTokenCols is the single column list for every ingest-token SELECT;
// scanIngestToken is its matching scanner.
const ingestTokenCols = `id, org_id, project_id, token, kind, name, allowed_origins,
	browser_misuse_at, browser_misuse_origin, created_at, revoked_at`

func scanIngestToken(sc interface{ Scan(...any) error }) (domain.IngestToken, error) {
	var t domain.IngestToken
	var createdStr string
	var misuseNS, revokedNS sql.NullString
	if err := sc.Scan(&t.ID, &t.OrgID, &t.ProjectID, &t.Token, &t.Kind, &t.Name, &t.AllowedOrigins,
		&misuseNS, &t.BrowserMisuseOrigin, &createdStr, &revokedNS); err != nil {
		return t, err
	}
	if t.Kind == "" {
		t.Kind = domain.TokenKindServer
	}
	c, err := parseTime(createdStr)
	if err != nil {
		return t, err
	}
	t.CreatedAt = c
	if t.BrowserMisuseAt, err = nullTimeToPtr(misuseNS); err != nil {
		return t, err
	}
	if t.RevokedAt, err = nullTimeToPtr(revokedNS); err != nil {
		return t, err
	}
	return t, nil
}

func (s *MetaStore) CreateIngestToken(ctx context.Context, t *domain.IngestToken) error {
	kind := t.Kind
	if kind == "" {
		kind = domain.TokenKindServer
	}
	_, err := s.db.SQL().ExecContext(ctx,
		`INSERT INTO ingest_tokens(id, org_id, project_id, token, kind, name, allowed_origins, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		string(t.ID), string(t.OrgID), string(t.ProjectID), t.Token, kind, t.Name, t.AllowedOrigins,
		t.CreatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("CreateIngestToken: %w", err)
	}
	return nil
}

func (s *MetaStore) LookupIngestToken(ctx context.Context, token string) (*domain.IngestToken, error) {
	// Unscoped by design — pre-auth: the token is what yields the org.
	row := s.db.Sys().QueryRowContext(ctx,
		`SELECT `+ingestTokenCols+` FROM ingest_tokens WHERE token = ? AND revoked_at IS NULL`, token)
	tok, err := scanIngestToken(row)
	if err != nil {
		return nil, mapErr(err)
	}
	return &tok, nil
}

// --- Retention policy ---

func (s *MetaStore) UpsertRetentionPolicy(ctx context.Context, p *domain.RetentionPolicy) error {
	_, err := s.db.SQL().ExecContext(ctx, `
		INSERT INTO retention_policies(
			org_id, errors_days, metrics_days, pings_days,
			hot_log_days, cold_log_days,
			app_log_days, access_log_days, audit_log_days,
			transactions_raw_days, transactions_rollup_days,
			ping_rollup_days, agent_audit_days, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(org_id) DO UPDATE SET
			errors_days    = excluded.errors_days,
			metrics_days   = excluded.metrics_days,
			pings_days     = excluded.pings_days,
			hot_log_days   = excluded.hot_log_days,
			cold_log_days  = excluded.cold_log_days,
			app_log_days   = excluded.app_log_days,
			access_log_days = excluded.access_log_days,
			audit_log_days  = excluded.audit_log_days,
			transactions_raw_days    = excluded.transactions_raw_days,
			transactions_rollup_days = excluded.transactions_rollup_days,
			ping_rollup_days = excluded.ping_rollup_days,
			agent_audit_days = excluded.agent_audit_days,
			updated_at     = excluded.updated_at`,
		string(p.OrgID), p.ErrorsDays, p.MetricsDays, p.PingsDays,
		p.HotLogDays, p.ColdLogDays,
		p.AppLogDays, p.AccessLogDays, p.AuditLogDays,
		p.TransactionsRawDays, p.TransactionsRollupDays,
		p.PingRollupDays, p.AgentAuditRetentionDays(), p.UpdatedAt.UTC().Format(timeFmt),
	)
	if err != nil {
		return fmt.Errorf("UpsertRetentionPolicy: %w", err)
	}
	return nil
}

func (s *MetaStore) GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error) {
	var p domain.RetentionPolicy
	var updatedStr string
	row := s.db.SQL().QueryRowContext(ctx,
		`SELECT org_id, errors_days, metrics_days, pings_days,
		        hot_log_days, cold_log_days,
		        app_log_days, access_log_days, audit_log_days,
		        transactions_raw_days, transactions_rollup_days,
		        ping_rollup_days, agent_audit_days, updated_at
		 FROM retention_policies WHERE org_id = ?`, string(orgID))
	if err := row.Scan(
		&p.OrgID, &p.ErrorsDays, &p.MetricsDays, &p.PingsDays,
		&p.HotLogDays, &p.ColdLogDays,
		&p.AppLogDays, &p.AccessLogDays, &p.AuditLogDays,
		&p.TransactionsRawDays, &p.TransactionsRollupDays,
		&p.PingRollupDays,
		&p.AgentAuditDays, &updatedStr,
	); err != nil {
		return nil, mapErr(err)
	}
	t, err := parseTime(updatedStr)
	if err != nil {
		return nil, err
	}
	p.UpdatedAt = t
	return &p, nil
}

func (s *MetaStore) RevokeIngestToken(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID) error {
	now := time.Now().UTC().Format(timeFmt)
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE ingest_tokens SET revoked_at = ? WHERE org_id = ? AND id = ? AND revoked_at IS NULL`,
		now, string(orgID), string(id),
	)
	if err != nil {
		return fmt.Errorf("RevokeIngestToken: %w", err)
	}
	return nil
}

func (s *MetaStore) ListIngestTokens(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) ([]domain.IngestToken, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT `+ingestTokenCols+`
		 FROM ingest_tokens
		 WHERE org_id = ? AND project_id = ?
		 ORDER BY revoked_at IS NULL DESC, created_at DESC`,
		string(orgID), string(projectID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.IngestToken
	for rows.Next() {
		t, err := scanIngestToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateIngestTokenOrigins replaces a public token's allowed-origins list.
func (s *MetaStore) UpdateIngestTokenOrigins(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID, origins string) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE ingest_tokens SET allowed_origins = ? WHERE org_id = ? AND id = ?`,
		origins, string(orgID), string(id))
	if err != nil {
		return fmt.Errorf("UpdateIngestTokenOrigins: %w", err)
	}
	return nil
}

// RecordBrowserMisuse stamps the tripwire on a server token. Overwrites: the
// banner and the alert show the latest origin and time.
func (s *MetaStore) RecordBrowserMisuse(ctx context.Context, orgID domain.OrgID, id domain.IngestTokenID, origin string, at time.Time) error {
	_, err := s.db.SQL().ExecContext(ctx,
		`UPDATE ingest_tokens SET browser_misuse_at = ?, browser_misuse_origin = ? WHERE org_id = ? AND id = ?`,
		at.UTC().Format(timeFmt), origin, string(orgID), string(id))
	if err != nil {
		return fmt.Errorf("RecordBrowserMisuse: %w", err)
	}
	return nil
}

// ListMisusedIngestTokens lists the org's ACTIVE server tokens that a browser
// has presented. Revoked tokens are excluded on purpose: rotation is the
// remedy, and the evaluator resolves the alert when the token drops out.
func (s *MetaStore) ListMisusedIngestTokens(ctx context.Context, orgID domain.OrgID) ([]domain.IngestToken, error) {
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT `+ingestTokenCols+` FROM ingest_tokens
		 WHERE org_id = ? AND kind = ? AND revoked_at IS NULL AND browser_misuse_at IS NOT NULL
		 ORDER BY browser_misuse_at DESC`, string(orgID), domain.TokenKindServer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.IngestToken
	for rows.Next() {
		t, err := scanIngestToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (m *MetaStore) ListOrgIDs(ctx context.Context) ([]domain.OrgID, error) {
	// Unscoped by design — instance-wide: drives every worker's per-org fan-out.
	rows, err := m.db.Sys().QueryContext(ctx, `SELECT id FROM orgs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.OrgID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, domain.OrgID(s))
	}
	return out, rows.Err()
}

// Compile-time check that *MetaStore satisfies domain.MetaStore.
var _ domain.MetaStore = (*MetaStore)(nil)
