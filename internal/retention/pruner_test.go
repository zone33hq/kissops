// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package retention

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/storage/tenant"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// pruneCall records one Prune invocation: which org it was scoped to, the
// exact policy handed in, and the clock it ran at. All three matter to the
// worker-level tests below — the store-level tests already cover that Prune
// itself does the right thing with a correct call; these tests cover that
// Tick constructs that call correctly per org.
type pruneCall struct {
	org domain.OrgID
	pol domain.RetentionPolicy
	now time.Time
}

type fakeStore struct {
	calls    int
	last     domain.RetentionPolicy
	lastNow  time.Time
	orgs     []domain.OrgID
	compacts int

	history    []pruneCall
	compactNow time.Time
	// order records the interleaving of Prune/Compact calls, e.g.
	// ["prune:o1", "prune:o2", "compact"], so tests can assert Compact runs
	// once, after every org's Prune.
	order []string
	// errFor makes Prune fail for a given org, so tests can assert Tick keeps
	// going rather than aborting the pass.
	errFor map[domain.OrgID]error

	// dropCalls records every DropExpiredPartitions invocation: the exact
	// ceilings/holds maps Tick computed and the clock it ran at. dropOut and
	// dropErr configure what the call returns, so tests can drive both the
	// "partitions dropped" and "drop failed" paths.
	dropCalls []dropCall
	dropOut   int
	dropErr   error
}

// dropCall records one DropExpiredPartitions invocation.
type dropCall struct {
	ceilings map[string]int
	holds    map[string]time.Time
	now      time.Time
}

func (f *fakeStore) Prune(_ context.Context, p domain.RetentionPolicy, now time.Time) (int64, error) {
	f.calls++
	f.last = p
	f.lastNow = now
	f.orgs = append(f.orgs, p.OrgID)
	f.history = append(f.history, pruneCall{org: p.OrgID, pol: p, now: now})
	f.order = append(f.order, "prune:"+string(p.OrgID))
	if err := f.errFor[p.OrgID]; err != nil {
		return 0, err
	}
	return 0, nil
}

func (f *fakeStore) Compact(_ context.Context, now time.Time) (int64, error) {
	f.compacts++
	f.compactNow = now
	f.order = append(f.order, "compact")
	return 0, nil
}

// DropExpiredPartitions records the call (order included, alongside
// Prune/Compact, so tests can assert the drop runs before any Prune) and
// returns the configured dropOut/dropErr. Defaults to (0, nil), SQLite's
// real no-op signature, so every pre-Task-5 test that never sets dropOut or
// dropErr keeps behaving exactly as before.
func (f *fakeStore) DropExpiredPartitions(_ context.Context, ceilings map[string]int, holds map[string]time.Time, now time.Time) (int, error) {
	f.dropCalls = append(f.dropCalls, dropCall{ceilings: ceilings, holds: holds, now: now})
	f.order = append(f.order, "drop")
	return f.dropOut, f.dropErr
}

// fakePolicies serves one policy for every org by default (pol). Tests that
// need per-org policies set byOrg; tests that need an org with no configured
// policy yet (GetRetentionPolicy's real nil-nil case) list it in missing.
// calls records the context and org of every GetRetentionPolicy invocation,
// so tests can assert the read is scoped to its org before Prune ever runs.
type fakePolicies struct {
	pol     domain.RetentionPolicy
	byOrg   map[domain.OrgID]domain.RetentionPolicy
	missing map[domain.OrgID]bool
	// errFor makes GetRetentionPolicy fail for a given org — the "policy
	// cannot be read" case (distinct from missing, the legitimate "no policy
	// row yet" case), which must fail the partition drop closed for the pass.
	errFor map[domain.OrgID]error

	calls []policyCall
}

// policyCall records one GetRetentionPolicy invocation: the exact context it
// ran on and the org it was asked for.
type policyCall struct {
	ctx context.Context
	org domain.OrgID
}

func (f *fakePolicies) GetRetentionPolicy(ctx context.Context, org domain.OrgID) (*domain.RetentionPolicy, error) {
	f.calls = append(f.calls, policyCall{ctx: ctx, org: org})
	if err := f.errFor[org]; err != nil {
		return nil, err
	}
	if f.missing[org] {
		return nil, nil
	}
	if p, ok := f.byOrg[org]; ok {
		return &p, nil
	}
	p := f.pol
	return &p, nil
}

type fakeOrgs struct{ ids []domain.OrgID }

func (f *fakeOrgs) ListOrgIDs(context.Context) ([]domain.OrgID, error) { return f.ids, nil }

// orgGuard is a PruneGuard whose Floors result (or failure) varies per org —
// pruner_guard_test.go's fixedGuard/failingGuard apply to every org alike,
// which can't exercise "one org's floors fail, the rest don't."
type orgGuard struct {
	errFor map[domain.OrgID]error
	floors map[domain.OrgID]map[string]time.Time
}

func (g *orgGuard) Floors(_ context.Context, org domain.OrgID, _ domain.RetentionPolicy, _ time.Time) (map[string]time.Time, error) {
	if err := g.errFor[org]; err != nil {
		return nil, err
	}
	return g.floors[org], nil
}

// fakeSessions is a stand-in for SessionSource. calls counts invocations; n
// and err configure what DeleteExpiredSessions returns, so tests can drive
// both the success path (n folds into the tick's total) and the failure path
// (err surfaces as lastErr without aborting the rest of Tick).
type fakeSessions struct {
	calls int
	n     int64
	err   error
}

func (f *fakeSessions) DeleteExpiredSessions(context.Context, time.Time) (int64, error) {
	f.calls++
	return f.n, f.err
}

// beatFor returns the most recent selfstat.Beat recorded under name, if any.
func beatFor(name string) (selfstat.BeatRecord, bool) {
	for _, b := range selfstat.Beats() {
		if b.Name == name {
			return b, true
		}
	}
	return selfstat.BeatRecord{}, false
}

func TestPrunerTickPassesPolicy(t *testing.T) {
	store := &fakeStore{}
	pol := domain.RetentionPolicy{AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30, ErrorsDays: 14, PingsDays: 14}
	p := &Pruner{store: store, policies: &fakePolicies{pol: pol}, orgs: &fakeOrgs{ids: []domain.OrgID{"o1"}}, period: time.Hour, now: time.Now}
	p.Tick(context.Background(), time.Now())
	if store.calls != 1 {
		t.Fatalf("calls=%d want 1", store.calls)
	}
	if store.last.AppLogDays != 7 || store.last.AuditLogDays != 30 {
		t.Fatalf("policy not passed through: %+v", store.last)
	}
}

// TestPrunerTickScopesEveryOrg is the regression test for the bug this split
// fixes: the worker looped orgs but the store deleted globally, so the shortest
// retention policy on the instance applied to every tenant. The worker's half
// of the contract is that each Prune call names its org.
func TestPrunerTickScopesEveryOrg(t *testing.T) {
	store := &fakeStore{}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{AppLogDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"o1", "o2", "o3"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	if got := len(store.orgs); got != 3 {
		t.Fatalf("Prune called %d times, want one per org (3)", got)
	}
	for i, want := range []domain.OrgID{"o1", "o2", "o3"} {
		if store.orgs[i] != want {
			t.Fatalf("Prune call %d scoped to %q, want %q", i, store.orgs[i], want)
		}
	}
}

// TestPrunerTickCompactsOnce guards the other half: instance-wide maintenance
// (diagnostics retention, incremental_vacuum, WAL truncate) is not tenant work
// and must not run once per org.
func TestPrunerTickCompactsOnce(t *testing.T) {
	store := &fakeStore{}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{AppLogDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"o1", "o2", "o3"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	if store.compacts != 1 {
		t.Fatalf("Compact called %d times, want exactly 1 for a 3-org pass", store.compacts)
	}
}

// TestTickPrunesEachOrgWithItsOwnPolicyAtNow is the sibling of
// TestPrunerTickScopesEveryOrg: that test proves the store gets called once
// per org, this one proves each of those calls carries THAT org's own
// policy (not the last-loaded one) and the exact `now` Tick was given, then
// that Compact runs once, after both Prune calls.
func TestTickPrunesEachOrgWithItsOwnPolicyAtNow(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{byOrg: map[domain.OrgID]domain.RetentionPolicy{
		"org_a": {ErrorsDays: 7},
		"org_b": {ErrorsDays: 90},
	}}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org_a", "org_b"}},
		period:   time.Hour,
		now:      time.Now,
	}

	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	p.Tick(context.Background(), now)

	if store.calls != 2 {
		t.Fatalf("Prune calls=%d want 2", store.calls)
	}
	byOrg := make(map[domain.OrgID]pruneCall, len(store.history))
	for _, c := range store.history {
		byOrg[c.org] = c
	}
	a, ok := byOrg["org_a"]
	if !ok {
		t.Fatal("org_a was never pruned")
	}
	if a.pol.OrgID != "org_a" || a.pol.ErrorsDays != 7 {
		t.Fatalf("org_a policy = %+v, want OrgID=org_a ErrorsDays=7", a.pol)
	}
	if !a.now.Equal(now) {
		t.Fatalf("org_a now = %v, want %v", a.now, now)
	}
	b, ok := byOrg["org_b"]
	if !ok {
		t.Fatal("org_b was never pruned")
	}
	if b.pol.OrgID != "org_b" || b.pol.ErrorsDays != 90 {
		t.Fatalf("org_b policy = %+v, want OrgID=org_b ErrorsDays=90", b.pol)
	}
	if !b.now.Equal(now) {
		t.Fatalf("org_b now = %v, want %v", b.now, now)
	}

	// "drop" leads: Task 5 added the partition-drop phase ahead of every
	// org's Prune (R6/R12) — both orgs here have a readable policy, so the
	// drop runs once before either org's delete.
	wantOrder := []string{"drop", "prune:org_a", "prune:org_b", "compact"}
	if len(store.order) != len(wantOrder) {
		t.Fatalf("call order = %v, want %v", store.order, wantOrder)
	}
	for i := range wantOrder {
		if store.order[i] != wantOrder[i] {
			t.Fatalf("call order = %v, want %v", store.order, wantOrder)
		}
	}
	if !store.compactNow.Equal(now) {
		t.Fatalf("compact now = %v, want %v", store.compactNow, now)
	}
}

// TestTickSkipsOrgWithoutPolicyAndContinues covers GetRetentionPolicy's
// (nil, nil) case — an org that exists but has no retention policy row yet.
// Tick must skip it without aborting the pass, and Compact must still run.
func TestTickSkipsOrgWithoutPolicyAndContinues(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{
		pol:     domain.RetentionPolicy{ErrorsDays: 7},
		missing: map[domain.OrgID]bool{"org1": true},
	}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2"}},
		period:   time.Hour,
		now:      time.Now,
	}

	p.Tick(context.Background(), time.Now())

	if store.calls != 1 {
		t.Fatalf("Prune calls=%d want 1 (org1 has no policy and must be skipped)", store.calls)
	}
	if len(store.orgs) != 1 || store.orgs[0] != "org2" {
		t.Fatalf("pruned orgs = %v, want [org2]", store.orgs)
	}
	if store.compacts != 1 {
		t.Fatalf("Compact called %d times, want 1 — skipping an org must not skip compaction", store.compacts)
	}
}

// TestTickContinuesAfterOneOrgFails covers the other failure path: Prune
// itself erroring for one org (e.g. a locked table) must not stop the pass
// for the rest, and Compact must still run.
func TestTickContinuesAfterOneOrgFails(t *testing.T) {
	store := &fakeStore{errFor: map[domain.OrgID]error{"org1": errors.New("db is locked")}}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{ErrorsDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2"}},
		period:   time.Hour,
		now:      time.Now,
	}

	p.Tick(context.Background(), time.Now())

	if store.calls != 2 {
		t.Fatalf("Prune calls=%d want 2 — a failing org must not stop the pass", store.calls)
	}
	if len(store.orgs) != 2 || store.orgs[0] != "org1" || store.orgs[1] != "org2" {
		t.Fatalf("pruned orgs = %v, want [org1 org2]", store.orgs)
	}
	if store.compacts != 1 {
		t.Fatalf("Compact called %d times, want 1", store.compacts)
	}
}

// TestTickReadsPolicyUnderTheOrgScope is the regression test for the bug the
// retention journey found: GetRetentionPolicy ran on the tick's bare
// context. Under Postgres RLS an unscoped context can't see any org's
// policy row, so the read comes back empty, every org is silently skipped,
// and retention never runs at all on the SaaS topology. The Prune call was
// already scoped per org (see TestTickPrunesEachOrgWithItsOwnPolicyAtNow);
// this covers the policy read that happens before it.
func TestTickReadsPolicyUnderTheOrgScope(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{byOrg: map[domain.OrgID]domain.RetentionPolicy{
		"org_a": {ErrorsDays: 7},
		"org_b": {ErrorsDays: 90},
	}}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org_a", "org_b"}},
		period:   time.Hour,
		now:      time.Now,
	}

	p.Tick(context.Background(), time.Now())

	if len(policies.calls) != 2 {
		t.Fatalf("GetRetentionPolicy calls=%d want 2", len(policies.calls))
	}
	for _, c := range policies.calls {
		org, ok := tenant.From(c.ctx)
		if !ok {
			t.Fatalf("GetRetentionPolicy(org=%q) ran on a context with no org bound", c.org)
		}
		if org != c.org {
			t.Fatalf("GetRetentionPolicy(org=%q) ran on a context bound to %q", c.org, org)
		}
	}
}

// TestTickPrunesExpiredSessionsOnce covers the session-pruning branch added
// to Tick for D7: DeleteExpiredSessions runs exactly once per tick — not
// once per org, sessions have no org column — after Compact, and its count
// folds into the same total the pruner's heartbeat reports.
func TestTickPrunesExpiredSessionsOnce(t *testing.T) {
	store := &fakeStore{}
	sessions := &fakeSessions{n: 5}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{ErrorsDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"o1", "o2", "o3"}},
		period:   time.Hour,
		now:      time.Now,
		sessions: sessions,
	}

	p.Tick(context.Background(), time.Now())

	if sessions.calls != 1 {
		t.Fatalf("DeleteExpiredSessions called %d times, want exactly 1 for a 3-org pass", sessions.calls)
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.Fields["rows_pruned"] != 5 {
		t.Fatalf("rows_pruned = %d, want 5 (the session count folded into the total)", beat.Fields["rows_pruned"])
	}
}

// TestTickSessionErrorDoesNotAbortTheRest mirrors
// TestTickContinuesAfterOneOrgFails for the session-pruning branch: a
// failing DeleteExpiredSessions must not stop Compact from having already
// run (it runs first), and the error must still surface as the pass's
// lastErr via the heartbeat.
func TestTickSessionErrorDoesNotAbortTheRest(t *testing.T) {
	store := &fakeStore{}
	sessions := &fakeSessions{err: errors.New("db is locked")}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{ErrorsDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2"}},
		period:   time.Hour,
		now:      time.Now,
		sessions: sessions,
	}

	p.Tick(context.Background(), time.Now())

	if sessions.calls != 1 {
		t.Fatalf("DeleteExpiredSessions called %d times, want 1", sessions.calls)
	}
	if store.compacts != 1 {
		t.Fatalf("Compact called %d times, want 1 — a session-prune error must not undo compaction", store.compacts)
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.ErrType == "" {
		t.Fatal("pruner beat has no ErrType, want the session-prune error to surface as lastErr")
	}
}

// TestTickDropsPartitionsOnceBeforeAnyPrune is the core Task 5 case: two
// orgs, both readable, no guard. The drop runs exactly once, before either
// org's Prune, with ceilings computed as the max over both orgs' policies
// (Ceilings is tested in isolation in ceilings_test.go; this only proves
// Tick wires the real per-org numbers into the one call) and an empty holds
// map, since no guard is configured.
func TestTickDropsPartitionsOnceBeforeAnyPrune(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{byOrg: map[domain.OrgID]domain.RetentionPolicy{
		"org_a": {ErrorsDays: 7, AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30, MetricsDays: 14, PingsDays: 14, TransactionsRawDays: 2},
		"org_b": {ErrorsDays: 14, AppLogDays: 10, AccessLogDays: 5, AuditLogDays: 60, MetricsDays: 30, PingsDays: 7, TransactionsRawDays: 5},
	}}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org_a", "org_b"}},
		period:   time.Hour,
		now:      time.Now,
	}
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	p.Tick(context.Background(), now)

	if len(store.dropCalls) != 1 {
		t.Fatalf("DropExpiredPartitions called %d times, want 1", len(store.dropCalls))
	}
	d := store.dropCalls[0]
	if !d.now.Equal(now) {
		t.Fatalf("drop now = %v, want %v", d.now, now)
	}
	wantCeil := map[string]int{
		"error_events":       14,
		"transaction_events": 5,
		"system_metrics":     30,
		"hardware_checks":    30,
		"ping_events":        14,
		"logs_app":           10,
		"logs_access":        5,
		"logs_audit":         60,
		"logs_other":         60,
	}
	if !reflect.DeepEqual(d.ceilings, wantCeil) {
		t.Fatalf("ceilings = %+v, want %+v", d.ceilings, wantCeil)
	}
	if len(d.holds) != 0 {
		t.Fatalf("holds = %+v, want empty (no guard configured)", d.holds)
	}

	wantOrder := []string{"drop", "prune:org_a", "prune:org_b", "compact"}
	if !reflect.DeepEqual(store.order, wantOrder) {
		t.Fatalf("call order = %v, want %v", store.order, wantOrder)
	}
}

// TestTickSkipsDropWhenAnyPolicyReadFails covers the recorded spec deviation:
// a policy read failure for even one org fails the drop closed for the whole
// pass, because Ceilings/Holds need every org's numbers to be a safe
// maximum — a partial set could drop a day the unreadable org still needed.
// The readable org's own Prune still runs, and lastErr is set.
func TestTickSkipsDropWhenAnyPolicyReadFails(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{
		pol:    domain.RetentionPolicy{ErrorsDays: 7, AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30},
		errFor: map[domain.OrgID]error{"org1": errors.New("db is locked")},
	}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	if len(store.dropCalls) != 0 {
		t.Fatalf("DropExpiredPartitions called %d times, want 0 (one org's policy was unreadable)", len(store.dropCalls))
	}
	if store.calls != 1 || len(store.orgs) != 1 || store.orgs[0] != "org2" {
		t.Fatalf("pruned orgs = %v, want [org2] (org1's Prune never runs either: its policy never read)", store.orgs)
	}
	if store.compacts != 1 {
		t.Fatalf("Compact called %d times, want 1 — a policy-read failure must not skip compaction", store.compacts)
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.ErrType == "" {
		t.Fatal("pruner beat has no ErrType, want the policy-read error to surface as lastErr")
	}
}

// TestTickSkipsDropWhenAnOrgHasNoPolicy covers the other GetRetentionPolicy
// outcome: (nil, nil), an org that exists but has no policy row configured
// yet. The pruner still skips that org's own Prune — its data is simply
// kept, see TestTickSkipsOrgWithoutPolicyAndContinues — but the partition
// drop is instance-wide, shared by every org's rows: dropping by the OTHER
// orgs' ceiling could delete days this org's (unknown) policy would have
// required keeping. The plan's global fail-closed rule holds the drop back
// for the whole pass exactly as a policy READ error does.
func TestTickSkipsDropWhenAnOrgHasNoPolicy(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{
		pol:     domain.RetentionPolicy{ErrorsDays: 7, AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30},
		missing: map[domain.OrgID]bool{"org1": true},
	}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	if len(store.dropCalls) != 0 {
		t.Fatalf("DropExpiredPartitions called %d times, want 0 (org1 has no policy: the drop must fail closed for the whole pass)", len(store.dropCalls))
	}
	if store.calls != 1 || len(store.orgs) != 1 || store.orgs[0] != "org2" {
		t.Fatalf("pruned orgs = %v, want [org2] (org2's own Prune is unaffected by org1 having no policy)", store.orgs)
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.ErrType == "" {
		t.Fatal("pruner beat has no ErrType, want the missing-policy case to surface as lastErr too")
	}
}

// TestTickHoldsLogsWhenOneOrgsFloorsFail covers the other recorded ruling: an
// archive-floor failure for one org is NOT a policy-read failure. That org
// still joins the drop pass with domain.HoldLogs() as its floors (every log
// parent held for the pass), while non-log parents keep dropping on the
// other org's real numbers.
func TestTickHoldsLogsWhenOneOrgsFloorsFail(t *testing.T) {
	store := &fakeStore{}
	policies := &fakePolicies{byOrg: map[domain.OrgID]domain.RetentionPolicy{
		"org_a": {ErrorsDays: 7, AppLogDays: 7, AccessLogDays: 3, AuditLogDays: 30},
		"org_b": {ErrorsDays: 14, AppLogDays: 10, AccessLogDays: 5, AuditLogDays: 60},
	}}
	guard := &orgGuard{errFor: map[domain.OrgID]error{"org_a": errors.New("statement timeout")}}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org_a", "org_b"}},
		period:   time.Hour,
		now:      time.Now,
		guard:    guard,
	}
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	p.Tick(context.Background(), now)

	if len(store.dropCalls) != 1 {
		t.Fatalf("DropExpiredPartitions called %d times, want 1 (a floor failure is not a policy-read failure)", len(store.dropCalls))
	}
	holds := store.dropCalls[0].holds
	for _, cat := range []string{"app", "access", "audit"} {
		got, ok := holds[cat]
		if !ok || !got.Equal(domain.HoldAll) {
			t.Fatalf("%s hold = %v, ok=%v, want HoldAll (org_a's floor lookup failed)", cat, got, ok)
		}
	}
	ceil := store.dropCalls[0].ceilings
	if ceil["error_events"] != 14 {
		t.Fatalf("error_events ceiling = %d, want 14 (non-log parents still drop on the readable numbers)", ceil["error_events"])
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.ErrType == "" {
		t.Fatal("pruner beat has no ErrType, want the floor-lookup error to surface as lastErr")
	}
}

// TestTickBeatRecordsPartitionsDropped covers the heartbeat field Task 5
// adds: partitions_dropped carries DropExpiredPartitions's count alongside
// the existing rows_pruned. Per the controller ruling, rows_pruned keeps its
// existing meaning (the delete-side total) and no rows_deleted field is
// added.
func TestTickBeatRecordsPartitionsDropped(t *testing.T) {
	store := &fakeStore{dropOut: 3}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{ErrorsDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"o1"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.Fields["partitions_dropped"] != 3 {
		t.Fatalf("partitions_dropped = %d, want 3", beat.Fields["partitions_dropped"])
	}
	if _, ok := beat.Fields["rows_deleted"]; ok {
		t.Fatal("rows_deleted must not be added per the controller ruling; rows_pruned already covers the bundle total")
	}
}

// TestTickDropFailureDoesNotAbortPrune covers DropExpiredPartitions itself
// erroring: the pass must continue to Phase B's deletes (the brief: "the
// pass continues to the deletes") and lastErr must be set.
func TestTickDropFailureDoesNotAbortPrune(t *testing.T) {
	store := &fakeStore{dropErr: errors.New("lock_not_available")}
	p := &Pruner{
		store:    store,
		policies: &fakePolicies{pol: domain.RetentionPolicy{ErrorsDays: 7}},
		orgs:     &fakeOrgs{ids: []domain.OrgID{"o1", "o2"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	if store.calls != 2 {
		t.Fatalf("Prune calls=%d want 2 — a drop failure must not stop the pass", store.calls)
	}
	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	if beat.ErrType == "" {
		t.Fatal("pruner beat has no ErrType, want the drop error to surface as lastErr")
	}
}

// TestTickOrgsFailedCountsPolicyFailuresToo covers the heartbeat's
// orgs_failed field (fix round 1, review point 2): it used to count only
// Prune failures, but an org whose policy could not be read, or that has no
// policy configured yet, is just as surely an org this pass failed for —
// its data (and the shared partition drop) are both at risk, same as a
// Prune failure. All three kinds must count.
func TestTickOrgsFailedCountsPolicyFailuresToo(t *testing.T) {
	store := &fakeStore{errFor: map[domain.OrgID]error{"org3": errors.New("db is locked")}}
	policies := &fakePolicies{
		pol:     domain.RetentionPolicy{ErrorsDays: 7},
		missing: map[domain.OrgID]bool{"org1": true},
		errFor:  map[domain.OrgID]error{"org2": errors.New("statement timeout")},
	}
	p := &Pruner{
		store:    store,
		policies: policies,
		orgs:     &fakeOrgs{ids: []domain.OrgID{"org1", "org2", "org3", "org4"}},
		period:   time.Hour,
		now:      time.Now,
	}
	p.Tick(context.Background(), time.Now())

	beat, ok := beatFor("pruner")
	if !ok {
		t.Fatal("no pruner beat recorded")
	}
	// org1: no policy yet (phase A). org2: policy read failed (phase A).
	// org3: policy read fine, its own Prune failed (phase B). org4: pruned
	// clean. Three failures, one of each kind.
	if beat.Fields["orgs_failed"] != 3 {
		t.Fatalf("orgs_failed = %d, want 3 (org1 missing + org2 policy error + org3 prune error)", beat.Fields["orgs_failed"])
	}
}
