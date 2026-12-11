// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package storage_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The two ways out of the tenant boundary, made countable.
//
// DB.Sys() runs a statement on the privileged pool, which is BYPASSRLS: no
// policy applies and nothing scopes the query but the SQL itself.
// tenant.AsSystem marks a context as deliberately unscoped, which turns off the
// strict-mode guard as well. Both are necessary — a session cookie has to be
// resolved before any org is known, and enumerating orgs for a worker fan-out
// belongs to no tenant — and both are exactly what an attacker would reach for.
//
// Today the discipline is a comment convention: every call site carries
// "Unscoped by design — <reason>". Conventions decay silently. These tests turn
// the convention into an inventory, so adding an escape hatch is a failing
// build and a one-line diff a reviewer has to approve, rather than a line
// nobody notices in a large change.
//
// go/parser and go/ast only — no new dependency, and written as a test so
// `go test ./...` and CI already gate it without a separate lint step.

const unscopedMarker = "Unscoped by design"

// sysCallSites is every function that may reach the privileged pool.
//
// To change this list: add the call, run the test, and paste the line it prints.
// The point is not that the list is hard to update — it is that updating it
// shows up in the diff.
var sysCallSites = map[string][]string{
	"internal/storage/postgres/drop.go": {"EventStore.DropExpiredPartitions"},
	"internal/storage/postgres/maintenance.go": {
		"PartitionMaintainer.Ensure",
		"PartitionMaintainer.defaultPartitionRows",
	},
	// Catalog sizes for /usage and the Instance page: instance-wide, no tenant rows.
	"internal/storage/postgres/profiler.go": {"StorageProfiler.ProfileStorage"},
	"internal/storage/sqlstore/db.go": {
		"DB.appliedVersions",
	},
	"internal/storage/sqlstore/meta.go": {
		"MetaStore.CountOrgsCreatedSince",
		"MetaStore.CountOrgsOwned",
		"MetaStore.CreateOrg",
		"MetaStore.CreateOrgWithOwner",
		"MetaStore.CreateSession",
		"MetaStore.CreateUser",
		"MetaStore.DeleteExpiredLinks",
		"MetaStore.DeleteExpiredSessions",
		"MetaStore.ListMembershipsForUser",
		"MetaStore.ListOrgIDs",
		"MetaStore.ListOrgsForUser",
		"MetaStore.LookupIngestToken",
		"MetaStore.LookupSession",
		"MetaStore.RevokeSession",
		"MetaStore.UpdateUserEmail",
		"MetaStore.UpdateUserPasswordHash",
		"MetaStore.scanUser",
	},
	"internal/storage/sqlstore/meta_alerts.go":    {"MetaStore.LookupRoutingKey"},
	"internal/storage/sqlstore/meta_agentkeys.go": {"MetaStore.LookupAgentKeyByHash"},
	"internal/storage/sqlstore/meta_apikeys.go":   {"MetaStore.LookupAPIKeyByHash"},
	"internal/storage/sqlstore/meta_instance_events.go": {
		"MetaStore.CountInstanceErrorsSince",
		"MetaStore.ListInstanceEvents",
		"MetaStore.RecordInstanceEvents",
	},
	"internal/storage/sqlstore/meta_invitations.go": {
		"MetaStore.AcceptInvitation",
		"MetaStore.ConsumeMagicLink",
		"MetaStore.CreateMagicLink",
		"MetaStore.LookupInvitationByToken",
	},
	"internal/storage/sqlstore/meta_monitors.go": {"MetaStore.LookupPingMonitorByToken"},
	"internal/storage/sqlstore/meta_route_timings.go": {
		"MetaStore.PruneRouteTimings",
		"MetaStore.UpsertRouteTimings",
	},
	"internal/storage/sqlstore/meta_storage_profile.go": {
		"MetaStore.InsertStorageProfile",
		"MetaStore.LatestStorageProfile",
		"MetaStore.PruneStorageProfiles",
	},
	"internal/storage/sqlstore/status.go":       {"StatusStore.GetStatusPageByPublicToken"},
	"internal/storage/sqlstore/transactions.go": {"EventStore.RollupTransactionsBetween"},
}

// asSystemCallSites is every function that may declare a context unscoped.
var asSystemCallSites = map[string][]string{
	// rollup-pings enumerates every org before recomputing each one's uptime
	// rollup under its own scope. Listing the tenants is the one step that
	// cannot belong to a tenant, exactly like the uptime runner's own fan-out.
	"cmd/kissops/main.go":            {"main"},
	"internal/alerting/escalator.go": {"Escalator.Tick"},
	"internal/alerting/evaluator.go": {"Evaluator.Tick"},
	// The uptime-rollup boot backfill enumerates tenants before recomputing
	// each one under its own scope — the same shape as the probe runner's
	// fan-out.
	"internal/app/ping_backfill.go":            {"BackfillPingRollups"},
	"internal/app/wire.go":                     {"warnDebugBar"},
	"internal/apptest/app.go":                  {"App.Ctx"},
	"internal/archive/worker.go":               {"Worker.Tick"},
	"internal/probes/uptime.go":                {"Uptime.Tick"},
	"internal/retention/pruner.go":             {"Pruner.Tick"},
	"internal/storage/postgres/maintenance.go": {"PartitionMaintainer.tick"},
}

type callSite struct {
	file string // repo-relative
	fn   string // Receiver.Method, or Function
	line int
	// marked reports whether the enclosing function carries the convention
	// comment anywhere in its doc or body.
	marked bool
}

// TestSysIsConfinedToTheStorageLayer keeps the privileged pool out of reach of
// handlers and workers. Sys() is a method on the storage DB; a caller outside
// internal/storage that got hold of one could run any statement it liked with
// row-level security switched off.
func TestSysIsConfinedToTheStorageLayer(t *testing.T) {
	for _, c := range findCalls(t, isSysCall) {
		if !strings.HasPrefix(c.file, "internal/storage/") {
			t.Errorf("%s:%d (%s) calls Sys() outside internal/storage — "+
				"the privileged pool is not reachable from application code",
				c.file, c.line, c.fn)
		}
	}
}

// TestEveryEscapeHatchStatesWhy enforces the comment convention. A reason at
// the call site is what lets a reviewer judge whether the hatch is one of the
// two legitimate kinds (pre-auth credential lookup, instance-wide maintenance)
// or a scoping bug wearing a disguise.
func TestEveryEscapeHatchStatesWhy(t *testing.T) {
	for _, c := range append(findCalls(t, isSysCall), findCalls(t, isAsSystemCall)...) {
		if !c.marked {
			t.Errorf("%s:%d (%s) leaves the tenant boundary with no justification — "+
				"add a %q comment saying which kind it is: a pre-auth lookup that "+
				"cannot know the org yet, or instance-wide work that has no tenant",
				c.file, c.line, c.fn, unscopedMarker+" — …")
		}
	}
}

// TestSysCallSitesMatchTheInventory is the one that actually holds the line.
//
// The two tests above pass for a well-commented new escape hatch in the right
// package. This one fails for it, because the set changed — which is the point.
// Widening the tenant boundary should be a decision somebody made on purpose.
func TestSysCallSitesMatchTheInventory(t *testing.T) {
	compareInventory(t, "Sys()", sysCallSites, findCalls(t, isSysCall), "sysCallSites")
}

// TestAsSystemCallSitesMatchTheInventory is the same guard for the context
// marker. It is the more dangerous of the two: AsSystem also disables the
// strict-mode check, so a context marked here is invisible to every other
// safeguard in this package.
func TestAsSystemCallSitesMatchTheInventory(t *testing.T) {
	compareInventory(t, "tenant.AsSystem()", asSystemCallSites, findCalls(t, isAsSystemCall), "asSystemCallSites")
}

func compareInventory(t *testing.T, what string, want map[string][]string, got []callSite, varName string) {
	t.Helper()

	actual := map[string]map[string]bool{}
	for _, c := range got {
		if actual[c.file] == nil {
			actual[c.file] = map[string]bool{}
		}
		actual[c.file][c.fn] = true
	}

	var added, removed []string
	for file, fns := range actual {
		allowed := map[string]bool{}
		for _, fn := range want[file] {
			allowed[fn] = true
		}
		for fn := range fns {
			if !allowed[fn] {
				added = append(added, file+" → "+fn)
			}
		}
	}
	for file, fns := range want {
		for _, fn := range fns {
			if !actual[file][fn] {
				removed = append(removed, file+" → "+fn)
			}
		}
	}
	sort.Strings(added)
	sort.Strings(removed)

	if len(added) > 0 {
		t.Errorf("new %s call sites that are not in %s:\n  %s\n\n"+
			"Each one widens the tenant boundary. Confirm it is a pre-auth lookup or "+
			"instance-wide work, then add it to the inventory in this file.\n\n%s",
			what, varName, strings.Join(added, "\n  "), renderInventory(actual))
	}
	if len(removed) > 0 {
		t.Errorf("%s lists call sites that no longer exist:\n  %s\n\n"+
			"Good news, but prune the list or it stops meaning anything.\n\n%s",
			varName, strings.Join(removed, "\n  "), renderInventory(actual))
	}
}

// renderInventory prints the current set as Go source, so updating the
// allowlist is a copy-paste rather than a transcription exercise.
func renderInventory(actual map[string]map[string]bool) string {
	var b strings.Builder
	b.WriteString("current set:\n")
	files := make([]string, 0, len(actual))
	for f := range actual {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		fns := make([]string, 0, len(actual[f]))
		for fn := range actual[f] {
			fns = append(fns, fn)
		}
		sort.Strings(fns)
		fmt.Fprintf(&b, "\t%q: {\n", f)
		for _, fn := range fns {
			fmt.Fprintf(&b, "\t\t%q,\n", fn)
		}
		b.WriteString("\t},\n")
	}
	return b.String()
}

func isSysCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Sys" && len(call.Args) == 0
}

func isAsSystemCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "AsSystem" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "tenant"
}

// findCalls walks every non-test .go file in the repository.
//
// Test files are excluded on purpose: a test that seeds two tenants has to
// write both, and holding fixtures to the production convention would produce
// noise nobody reads rather than signal anybody acts on.
func findCalls(t *testing.T, match func(ast.Node) bool) []callSite {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	var out []callSite
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "website", "examples":
				return filepath.SkipDir
			}
			// Nested checkouts (.claude/worktrees, .superpowers) carry their own
			// copy of the tree; scanning them reports every Sys() call twice.
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", path, perr)
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)

		cmap := ast.NewCommentMap(fset, f, f.Comments)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			// The convention comment may sit on the function's doc comment or
			// immediately above the statement. Both are legitimate and both are
			// in scope for the reader, so accept either.
			marked := fn.Doc != nil && strings.Contains(fn.Doc.Text(), unscopedMarker)
			if !marked {
				for _, groups := range cmap.Filter(fn).Comments() {
					if strings.Contains(groups.Text(), unscopedMarker) {
						marked = true
						break
					}
				}
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if n == nil || !match(n) {
					return true
				}
				out = append(out, callSite{
					file:   rel,
					fn:     funcName(fn),
					line:   fset.Position(n.Pos()).Line,
					marked: marked,
				})
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A floor, so a walk that silently found nothing cannot make every test
	// above pass by default.
	if len(out) == 0 {
		t.Fatal("no call sites found at all — the walk is not reaching the source tree")
	}
	return out
}

func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}
