// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apptest"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/support"
	"github.com/zone33hq/kissops/internal/support/collect"
)

// poison is the set of strings that must never leave a customer's network.
// Each one is seeded into the running app before the bundle is collected.
var poison = []string{
	"acme-corporation",             // org name
	"cfo@acme-corporation.example", // user email
	"checkout-service",             // project name and slug
	"ing_poison_token_value",       // ingest token
	"rk_poison_routing_key",        // routing key
	"https://hooks.example/poison", // a configured webhook URL
	"NullPointerPoisonException",   // customer stack frame / exception type
	"poison_support_url_key",       // the query string of a configured KISSOPS_SUPPORT_URL
	"poison_proxy_password",        // the userinfo of KISSOPS_OUTBOUND_PROXY
}

// TestBundleCarriesNoCustomerData seeds a real install with recognisable
// customer data, collects a real bundle, and greps the bytes.
//
// It collects through collect.Build with source "server" — not collect.Gather
// — because that is the path the Download and Send buttons use, and it is the
// only path that produces two things Gather does not:
//
//   - checks.json, the one file whose content is composed from the *other*
//     files rather than read from the system. Every Finding.Detail it carries
//     is a string a rule built, and several interpolate values read out of a
//     collected file.
//   - findings from the four heartbeat rules (prune_stall, db_pool_wait,
//     clock_skew, worker_silent), which short-circuit to "not evaluated" on
//     any bundle whose Manifest.Source is not "server" and so never ran here
//     before this branch existed.
//
// The spec's testing table requires exactly this: "the poison strings are
// still absent — the air-gapped half's guarantee must hold on this path too".
//
// If this test ever fails, do not adjust the assertion. A bundle that carries
// customer data is the failure mode that ends the product's credibility, and
// the fix is always in the collector.
func TestBundleCarriesNoCustomerData(t *testing.T) {
	for _, dialect := range apptest.Dialects() {
		t.Run(string(dialect), func(t *testing.T) {
			fx := apptest.New(t, apptest.WithDialect(dialect))
			seedPoison(t, fx)

			d := collect.Deps{
				Build:      support.Generator{Version: "test", Commit: "test", BuildTime: "test"},
				DeployMode: "self_hosted",
				Dialect:    string(dialect),
				InstallID:  "poison-install",
				Environ: []string{
					"SMTP_PASS=hunter2poison",
					"DEPLOY_MODE=self_hosted",
					// A support intake pointed at an internal relay, with a
					// customer identifier and an upload key in the query —
					// the shape that made this key ClassSecret
					// (internal/support/allowlist.go).
					"KISSOPS_SUPPORT_URL=https://relay.internal.acme-corporation.example/intake?k=poison_support_url_key",
					"KISSOPS_OUTBOUND_PROXY=http://kiss:poison_proxy_password@egress.acme-corporation.example:3128",
					"KISSOPS_OUTBOUND_NO_PROXY=.acme-corporation.example",
				},
			}
			// apptest.App exposes the whole container as C, so no new
			// fixture accessors are needed. domain.MetaStore already
			// satisfies collect.ProfileSource.
			d.DB = fx.C.Stores.DB
			d.Profiles = fx.C.Meta

			files, m, failures := collect.Build(context.Background(), d, "server", false)
			t.Logf("collected %d files, %d failures, source %q", len(files), len(failures), m.Source)
			if _, ok := files["checks.json"]; !ok {
				t.Fatal("no checks.json — this test exists to grep the analyzed path, and it did not run")
			}

			var buf bytes.Buffer
			if err := support.Write(&buf, m, files); err != nil {
				t.Fatalf("Write: %v", err)
			}

			needles := append(append([]string{}, poison...), "hunter2poison")

			// Grep the uncompressed files individually first, for a precise
			// per-file failure message. This walks whatever Build actually
			// returned, so a future collector that emits a new file — or a
			// future rule that interpolates a new value into a Finding — is
			// covered automatically without this test needing to know its
			// name.
			for name, body := range files {
				for _, p := range needles {
					if strings.Contains(string(body), p) {
						t.Errorf("%s contains %q", name, p)
					}
				}
			}

			// Then grep the decompressed archive as a whole — this also
			// covers manifest.json (added by support.Write, not present in
			// the files map) and anything a collector name-mangled into a
			// tar header rather than a body.
			gz, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatalf("gzip.NewReader: %v", err)
			}
			raw, err := io.ReadAll(gz)
			if err != nil {
				t.Fatalf("decompress archive: %v", err)
			}
			for _, p := range needles {
				if bytes.Contains(raw, []byte(p)) {
					t.Errorf("archive contains %q", p)
				}
			}
		})
	}
}

// seedPoison creates a fresh org, user, project, ingest token, routing key
// and webhook channel that each carry one string from `poison`, then ingests
// one real error event (through the HTTP Sentry-compatible endpoint, so it
// exercises the same normalizer/grouping path production traffic does) whose
// exception type and top stack frame carry
// "NullPointerPoisonException".
//
// Every write is read back through the same domain.MetaStore / EventStore
// interfaces the collectors use, so a seedPoison that silently wrote nothing
// (e.g. to the wrong tenant scope) fails loudly here instead of producing a
// vacuously green redaction check below.
func seedPoison(t *testing.T, fx *apptest.App) {
	t.Helper()
	ctx := fx.Ctx() // pre-auth / instance-wide handle, for Sys()-backed lookups
	now := fx.Clock.Now()

	// Deliberately not fx.Seed()'s "self" org: that org's name is fixed by
	// SelfHostedBootstrap during app.Build, and the poison list needs an org
	// whose Name is literally "acme-corporation".
	org := &domain.Org{ID: "org_poison", Name: "acme-corporation", Plan: "self_hosted", CreatedAt: now}
	if err := fx.C.Meta.CreateOrg(ctx, org); err != nil {
		t.Fatalf("seedPoison: CreateOrg: %v", err)
	}
	// Every write below is tenant data — needs the org bound on the context,
	// the same rule apptest's own buildSeed follows. orgCtx also happens to
	// satisfy the orgs table's own RLS predicate (id = current_org) on
	// Postgres, which is what makes the GetOrg read-back below work there.
	orgCtx := fx.OrgCtx(org.ID)

	got, err := fx.C.Meta.GetOrg(orgCtx, org.ID)
	if err != nil {
		t.Fatalf("seedPoison: GetOrg read-back: %v", err)
	}
	if got.Name != "acme-corporation" {
		t.Fatalf("seedPoison: org name did not round-trip: got %q", got.Name)
	}

	userID := domain.UserID("u_poison")
	if err := fx.C.Meta.CreateUser(ctx, &domain.User{
		ID: userID, Email: "cfo@acme-corporation.example", PasswordHash: []byte("not-a-real-hash"), CreatedAt: now,
	}); err != nil {
		t.Fatalf("seedPoison: CreateUser: %v", err)
	}
	if err := fx.C.Meta.AddMembership(orgCtx, &domain.Membership{
		OrgID: org.ID, UserID: userID, Role: domain.RoleOwner, JoinedAt: now, Source: "manual",
	}); err != nil {
		t.Fatalf("seedPoison: AddMembership: %v", err)
	}
	if u, err := fx.C.Meta.GetUserByEmail(ctx, "cfo@acme-corporation.example"); err != nil {
		t.Fatalf("seedPoison: GetUserByEmail read-back: %v", err)
	} else if u.ID != userID {
		t.Fatalf("seedPoison: user did not round-trip: got id %q, want %q", u.ID, userID)
	}

	proj := &domain.Project{
		ID: "p_poison", OrgID: org.ID, Slug: "checkout-service", Name: "checkout-service", CreatedAt: now,
	}
	if err := fx.C.Meta.CreateProject(orgCtx, proj); err != nil {
		t.Fatalf("seedPoison: CreateProject: %v", err)
	}
	if p, err := fx.C.Meta.GetProject(orgCtx, org.ID, proj.ID); err != nil {
		t.Fatalf("seedPoison: GetProject read-back: %v", err)
	} else if p.Slug != "checkout-service" || p.Name != "checkout-service" {
		t.Fatalf("seedPoison: project did not round-trip: got slug=%q name=%q", p.Slug, p.Name)
	}

	tok := &domain.IngestToken{
		ID: "tok_poison", OrgID: org.ID, ProjectID: proj.ID, Token: "ing_poison_token_value", CreatedAt: now,
	}
	if err := fx.C.Meta.CreateIngestToken(orgCtx, tok); err != nil {
		t.Fatalf("seedPoison: CreateIngestToken: %v", err)
	}
	if got, err := fx.C.Meta.LookupIngestToken(ctx, tok.Token); err != nil {
		t.Fatalf("seedPoison: LookupIngestToken read-back: %v", err)
	} else if got.OrgID != org.ID || got.ProjectID != proj.ID {
		t.Fatalf("seedPoison: ingest token did not round-trip: got %+v", got)
	}

	rk := &domain.RoutingKey{
		ID: "rk_poison", OrgID: org.ID, ProjectID: proj.ID, Name: "poison-key",
		Token: "rk_poison_routing_key", CreatedAt: now,
	}
	if err := fx.C.Meta.CreateRoutingKey(orgCtx, rk); err != nil {
		t.Fatalf("seedPoison: CreateRoutingKey: %v", err)
	}
	if got, err := fx.C.Meta.LookupRoutingKey(ctx, rk.Token); err != nil {
		t.Fatalf("seedPoison: LookupRoutingKey read-back: %v", err)
	} else if got.OrgID != org.ID {
		t.Fatalf("seedPoison: routing key did not round-trip: got %+v", got)
	}

	ch := &domain.NotificationChannel{
		ID: "ch_poison", OrgID: org.ID, Name: "poison-hook", Kind: domain.NotifyWebhook,
		Config:    map[string]string{"url_template": "https://hooks.example/poison"},
		CreatedAt: now,
	}
	if err := fx.C.Meta.CreateNotificationChannel(orgCtx, ch); err != nil {
		t.Fatalf("seedPoison: CreateNotificationChannel: %v", err)
	}
	if got, err := fx.C.Meta.GetNotificationChannel(orgCtx, org.ID, ch.ID); err != nil {
		t.Fatalf("seedPoison: GetNotificationChannel read-back: %v", err)
	} else if got.Config["url_template"] != "https://hooks.example/poison" {
		t.Fatalf("seedPoison: webhook channel did not round-trip: got %+v", got.Config)
	}

	// Ingest one real error event through the token-authenticated HTTP
	// endpoint, exactly like an SDK would, rather than calling
	// EventStore.IngestError directly — that's what proves the full request
	// path (token lookup -> tenant scoping -> normalizer -> storage) doesn't
	// leak the exception name anywhere along the way.
	raw, err := json.Marshal(poisonEventPayload{
		EventID:   "poison00000000000000000000000042",
		Timestamp: now.UTC().Format(time.RFC3339),
		Level:     "error",
		Platform:  "python",
		Message:   "checkout failed",
		Exception: poisonExcWrapper{Values: []poisonException{{
			Type:  "NullPointerPoisonException",
			Value: "customer payment token was nil",
			Stacktrace: poisonStack{Frames: []poisonFrame{{
				Function: "NullPointerPoisonException",
				Filename: "checkout.py",
				Lineno:   42,
				InApp:    true,
			}}},
		}}},
	})
	if err != nil {
		t.Fatalf("seedPoison: marshal event payload: %v", err)
	}
	fx.Ingest().Store(tok.Token, raw).MustStatus(http.StatusAccepted)
	fx.FlushIngest()

	groups, err := fx.C.Events.ListErrorGroups(orgCtx, domain.ErrorGroupQuery{OrgID: org.ID, ProjectID: &proj.ID})
	if err != nil {
		t.Fatalf("seedPoison: ListErrorGroups read-back: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("seedPoison: want 1 error group after ingest, got %d", len(groups))
	}
	events, err := fx.C.Events.ListErrorEvents(orgCtx, domain.ErrorEventQuery{
		OrgID: org.ID, ProjectID: proj.ID, GroupKey: groups[0].GroupKey,
	})
	if err != nil {
		t.Fatalf("seedPoison: ListErrorEvents read-back: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("seedPoison: want 1 error event after ingest, got %d", len(events))
	}
	ev := events[0]
	if ev.ExcType != "NullPointerPoisonException" {
		t.Fatalf("seedPoison: event exception type did not round-trip: got %q", ev.ExcType)
	}
	if len(ev.StackTrace) == 0 || ev.StackTrace[0].Function != "NullPointerPoisonException" {
		t.Fatalf("seedPoison: event stack frame did not round-trip: got %+v", ev.StackTrace)
	}
}

// poisonEventPayload is the minimal subset of the Sentry store/event wire
// format (see internal/ingest/sentry.go's sentryStorePayload) needed to carry
// one exception whose type and top stack frame are
// "NullPointerPoisonException" through the real /store/ endpoint.
type poisonEventPayload struct {
	EventID   string           `json:"event_id"`
	Timestamp string           `json:"timestamp"`
	Level     string           `json:"level"`
	Platform  string           `json:"platform"`
	Message   string           `json:"message"`
	Exception poisonExcWrapper `json:"exception"`
}

type poisonExcWrapper struct {
	Values []poisonException `json:"values"`
}

type poisonException struct {
	Type       string      `json:"type"`
	Value      string      `json:"value"`
	Stacktrace poisonStack `json:"stacktrace"`
}

type poisonStack struct {
	Frames []poisonFrame `json:"frames"`
}

type poisonFrame struct {
	Function string `json:"function"`
	Filename string `json:"filename"`
	Lineno   int    `json:"lineno"`
	InApp    bool   `json:"in_app"`
}
