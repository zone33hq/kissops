// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
)

// ensureAppRoleLogin makes the tenant role usable with the credentials the app
// was configured with.
//
// Migration 0035 creates kissops_app and kissops_admin as NOLOGIN with no
// password, because a password is a deployment secret and does not belong in a
// migration checked into a public repository. But that leaves first boot
// broken: the app pool cannot connect as a role that cannot log in.
//
// So the admin connection — which just ran the migrations and therefore has the
// privilege — grants exactly that: LOGIN, with the password already present in
// the URL the operator configured. Nothing new is revealed; the secret came
// from the deployment either way. This runs only when a separate admin URL is
// configured, i.e. when the operator has actually asked for the two-role split.
func ensureAppRoleLogin(ctx context.Context, admin *sql.DB, appURL string) error {
	u, err := url.Parse(appURL)
	if err != nil {
		return fmt.Errorf("parse app url: %w", err)
	}
	if u.User == nil {
		return nil
	}
	role := u.User.Username()
	pass, hasPass := u.User.Password()
	if role == "" || !hasPass {
		return nil
	}
	// Only ever touches the role the app itself connects as, and only when
	// that role is one this migration created. A deployment pointing at some
	// pre-existing role is the operator's business, not ours.
	if role != "kissops_app" {
		return nil
	}

	// The role name is a fixed literal above, so format() with a quoted
	// identifier is safe; the password goes through quote_literal rather than
	// a bind parameter because ALTER ROLE takes neither.
	var stmt string
	if err := admin.QueryRowContext(ctx,
		`SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)`,
		role, pass).Scan(&stmt); err != nil {
		return fmt.Errorf("build role statement: %w", err)
	}
	if _, err := admin.ExecContext(ctx, stmt); err != nil {
		// A managed Postgres may not let us ALTER ROLE. That is survivable —
		// the operator has presumably provisioned the role themselves — so say
		// so clearly rather than refusing to start.
		if strings.Contains(err.Error(), "permission denied") ||
			strings.Contains(err.Error(), "must be superuser") {
			return fmt.Errorf("cannot grant LOGIN to %s (%w); provision it manually: "+
				"ALTER ROLE %s LOGIN PASSWORD '<the password in KISSOPS_PG_URL>'", role, err, role)
		}
		return fmt.Errorf("grant login to %s: %w", role, err)
	}
	return nil
}
