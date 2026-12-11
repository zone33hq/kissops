// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/web/handlers"
)

// instanceOnly adds the instance-operator gate (I10b) to a route that
// routeRoles already restricts to owners. requireRole runs first, so by the
// time this executes the caller is an owner; this decides whether that owner
// is also an operator of the instance itself. 404, not 403: a SaaS customer
// learns nothing about routes that are not theirs.
func instanceOnly(c *Container, h http.HandlerFunc) http.HandlerFunc {
	saas := c.Cfg.DeployMode == "saas"
	return func(w http.ResponseWriter, r *http.Request) {
		email, _ := auth.UserEmailFromContext(r.Context())
		if !handlers.IsInstanceOperator(saas, c.Cfg.InstanceAdmins, email) {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}
}

// instanceHealthTimeout bounds the Health panel. Collection takes the single
// SQLite connection, and a page that hangs behind a prune is worse than one
// that says "timed out" and offers the bundle.
const instanceHealthTimeout = 5 * time.Second

// instanceHealth runs the support-bundle pipeline and returns only its
// diagnosis: the same rules and the same input as a downloaded bundle's
// checks.json, so the page and the bundle cannot disagree.
//
// The goroutine plus select bounds the call even when a collector ignores
// ctx. The buffered channel lets a late result land and be discarded instead
// of leaking a blocked goroutine.
func instanceHealth(build handlers.BundleBuilder, timeout time.Duration) handlers.HealthFunc {
	type result struct {
		rep support.Report
		err error
	}
	return func(ctx context.Context) (support.Report, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ch := make(chan result, 1)
		go func() {
			// The Manifest return is discarded: the page renders only
			// checks.json, and Manifest carries nothing else it needs.
			files, _, err := build(ctx)
			if err != nil {
				ch <- result{err: err}
				return
			}
			body, ok := files["checks.json"]
			if !ok || len(body) == 0 {
				ch <- result{err: errors.New("support bundle carried no checks.json")}
				return
			}
			var rep support.Report
			if err := json.Unmarshal(body, &rep); err != nil {
				ch <- result{err: fmt.Errorf("decode checks.json: %w", err)}
				return
			}
			ch <- result{rep: rep}
		}()
		select {
		case r := <-ch:
			return r.rep, r.err
		case <-ctx.Done():
			return support.Report{}, ctx.Err()
		}
	}
}
