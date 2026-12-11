// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/web"
)

// TestArchiveSettings_TestConnectionFailsClosedWithoutOpenBucket covers the
// fail-closed default in NewArchiveSettingsHandler: a caller that does not
// wire OpenBucket (the mistake the production wiring in internal/app/server.go
// must not make) still cannot use Test connection to probe a private address,
// because the default policy refuses everything AllowPrivate would let
// through. The destination here is loopback — an httptest server — which is
// exactly the kind of address an admin-entered endpoint could resolve to.
func TestArchiveSettings_TestConnectionFailsClosedWithoutOpenBucket(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()

	tmpls, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	meta := &fakeArchiveMetaStore{org: &domain.Org{ID: "o1", Plan: "saas_agency"}}
	env := &domain.ArchiveDest{
		Enabled: true, Endpoint: srv.URL, Bucket: "tb", PathStyle: true, AccessKey: "AK", SecretKey: "SK",
	}
	h := NewArchiveSettingsHandler(ArchiveSettingsDeps{
		Meta:     meta,
		Resolver: archive.NewResolver(nil, env, nil),
		// OpenBucket intentionally left nil — this is what fails closed.
	}, tmpls)

	req := httptest.NewRequest(http.MethodPost, "/settings/archive/test", nil)
	ctx := auth.WithActiveOrgForTest(req.Context(), "o1")
	ctx = auth.WithUserForTest(ctx, "u1")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	h.TestConnection(rec, req)

	if !strings.Contains(rec.Body.String(), "blocked destination") {
		t.Fatalf("want the blocked-destination message in the response, got: %s", rec.Body.String())
	}
}

func TestParseArchiveDestForm(t *testing.T) {
	form := url.Values{
		"provider": {"scaleway"}, "endpoint": {" https://s3.fr-par.scw.cloud "}, "region": {"fr-par"},
		"bucket": {"acme-audit"}, "prefix": {"/kissops/"}, "access_key": {"AK"}, "secret_key": {"SK"},
		"cat_access": {"on"}, "sse": {"AES256"},
	}
	d, err := parseArchiveDestForm(form)
	if err != nil {
		t.Fatal(err)
	}
	if d.Endpoint != "https://s3.fr-par.scw.cloud" || d.Prefix != "kissops" || d.Region != "fr-par" || d.Bucket != "acme-audit" {
		t.Fatalf("fields: %+v", d)
	}
	if len(d.Categories) != 1 || d.Categories[0] != "access" || d.PathStyle {
		t.Fatalf("categories/path: %+v", d)
	}
	if d.SecretKey != "SK" {
		t.Fatalf("secret: %q", d.SecretKey)
	}
	if _, err := parseArchiveDestForm(url.Values{"bucket": {"x"}}); err == nil {
		t.Fatal("missing endpoint must be refused")
	}
	if _, err := parseArchiveDestForm(url.Values{"endpoint": {"ftp://x"}, "bucket": {"x"}, "access_key": {"a"}}); err == nil {
		t.Fatal("non-https endpoint must be refused")
	}
}

func TestProviderPreset(t *testing.T) {
	p := providerPreset("scaleway", "fr-par")
	if p.Endpoint != "https://s3.fr-par.scw.cloud" || p.PathStyle {
		t.Fatalf("scaleway: %+v", p)
	}
	if p := providerPreset("minio", ""); !p.PathStyle {
		t.Fatalf("minio path-style: %+v", p)
	}
	if p := providerPreset("aws", "eu-west-3"); p.Endpoint != "https://s3.eu-west-3.amazonaws.com" {
		t.Fatalf("aws: %+v", p)
	}
}

func TestArchiveSettings_StatusLine(t *testing.T) {
	now := mustTime("2026-09-10T12:00:00Z")
	ok := mustTime("2026-09-10T11:46:00Z")
	fourHoursAgo := now.Add(-4 * time.Hour)
	sevenHoursAgo := now.Add(-7 * time.Hour)
	dest := &domain.ArchiveDest{Source: "org", Endpoint: "https://s3.fr-par.scw.cloud", Bucket: "acme"}
	cases := []struct {
		name string
		h    *domain.ArchiveHealth
		dest *domain.ArchiveDest
		err  error
		want string
		tone string
	}{
		{name: "no destination", dest: nil, h: nil, want: "Not archiving", tone: "grey"},
		{name: "healthy env", h: &domain.ArchiveHealth{LastSuccessAt: &ok}, dest: &domain.ArchiveDest{Source: "env", Endpoint: "https://s3.fr-par.scw.cloud", Bucket: "managed"}, want: "KissOPS managed storage", tone: "green"},
		{name: "one failure", h: &domain.ArchiveHealth{LastSuccessAt: &ok, ConsecutiveFailures: 1, LastError: "x"}, dest: dest, want: "s3.fr-par.scw.cloud / acme", tone: "amber"},
		{name: "stalled by failures", h: &domain.ArchiveHealth{ConsecutiveFailures: 3, LastError: "403"}, dest: dest, want: "stalled: 403", tone: "red"},
		{name: "catching up", dest: dest, h: &domain.ArchiveHealth{LastSuccessAt: &ok, BehindSince: &fourHoursAgo},
			want: "catching up: behind since", tone: "amber"},
		{name: "stalled by age", dest: dest, h: &domain.ArchiveHealth{BehindSince: &sevenHoursAgo},
			want: "stalled since", tone: "red"},
		{name: "unknown", dest: dest, err: errors.New("statement timeout"),
			want: "Archive status unknown: statement timeout", tone: "red"},
		{name: "lost hours", dest: dest, h: &domain.ArchiveHealth{LastSuccessAt: &ok, LostHours: 12},
			want: "Up to 12 log hours were pruned before they were archived", tone: "red"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line, tone := archiveStatusLine(c.dest, c.h, c.err, now)
			if !strings.Contains(line, c.want) || tone != c.tone {
				t.Errorf("%s: got %q %s, want contains %q tone %s", c.name, line, tone, c.want, c.tone)
			}
		})
	}
	_ = httptest.NewRecorder
	_ = http.StatusOK
}

// TestArchiveSettings_StatusLine_ErrorDoesNotHideHealth: a health error used
// to short-circuit the strip, so an operator debugging a 403 would see only
// "status unknown" and lose the detail that would have told them why. Both
// must render, and the tone must stay red regardless of what the health
// counters alone would have picked.
func TestArchiveSettings_StatusLine_ErrorDoesNotHideHealth(t *testing.T) {
	now := mustTime("2026-09-10T12:00:00Z")
	dest := &domain.ArchiveDest{Source: "org", Endpoint: "https://s3.fr-par.scw.cloud", Bucket: "acme"}
	h := &domain.ArchiveHealth{ConsecutiveFailures: 4, LastError: "403 AccessDenied"}
	line, tone := archiveStatusLine(dest, h, errors.New("statement timeout"), now)
	if !strings.Contains(line, "Archive status unknown: statement timeout") {
		t.Errorf("line = %q, missing the unknown-state part", line)
	}
	if !strings.Contains(line, "403 AccessDenied") {
		t.Errorf("line = %q, missing the health-derived part", line)
	}
	if tone != "red" {
		t.Errorf("tone = %s, want red", tone)
	}
}

func mustTime(s string) time.Time { t, _ := time.Parse(time.RFC3339, s); return t }

func TestChainStateFor(t *testing.T) {
	if got := chainStateFor(nil); got != "nothing archived yet" {
		t.Fatalf("empty: %q", got)
	}
	if got := chainStateFor([]domain.ArchiveObject{}); got != "nothing archived yet" {
		t.Fatalf("empty slice: %q", got)
	}

	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)

	// Two objects in the same (org, project, category) chain, correctly
	// linked: intact, newest hour wins the "through" timestamp.
	intact := []domain.ArchiveObject{
		{HourPartition: domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 11}, SHA256: "aa", PrevSHA256: ""},
		{HourPartition: domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 12}, SHA256: "bb", PrevSHA256: "aa"},
	}
	if got, want := chainStateFor(intact), "intact through 2026-09-10 13:00 UTC · 2 objects"; got != want {
		t.Fatalf("intact: got %q, want %q", got, want)
	}

	// Second object's prev_sha256 does not match the first's sha256.
	broken := []domain.ArchiveObject{
		{HourPartition: domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 11}, SHA256: "aa", PrevSHA256: ""},
		{HourPartition: domain.HourPartition{OrgID: "o1", ProjectID: "p1", Category: "audit", Day: day, Hour: 12}, SHA256: "bb", PrevSHA256: "zz"},
	}
	if got, want := chainStateFor(broken), "broken at 2026-09-10 12:00 (audit)"; got != want {
		t.Fatalf("broken: got %q, want %q", got, want)
	}
}

// TestArchivedThruByCategory: panel 3's "archived through" comes from the
// objects the page already fetched, per category, across every project. The
// old LastArchiveObject(org, "", cat) lookup asked for project "" — the id of
// the org-default destination row, which owns no objects — so the cell was
// permanently empty.
func TestArchivedThruByCategory(t *testing.T) {
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
	at := func(pid domain.ProjectID, cat string, hour int) domain.ArchiveObject {
		return domain.ArchiveObject{HourPartition: domain.HourPartition{
			OrgID: "o1", ProjectID: pid, Category: cat, Day: day, Hour: hour}}
	}
	got := archivedThruByCategory([]domain.ArchiveObject{
		at("p1", "audit", 11),
		at("p2", "audit", 13), // newest audit hour, on another project
		at("p1", "audit", 12),
		at("p1", "access", 9),
	})
	if len(got) != 2 {
		t.Fatalf("categories: %+v", got)
	}
	if want := day.Add(14 * time.Hour); !got["audit"].Equal(want) {
		t.Fatalf("audit = %v, want %v", got["audit"], want)
	}
	if want := day.Add(10 * time.Hour); !got["access"].Equal(want) {
		t.Fatalf("access = %v, want %v", got["access"], want)
	}
	if _, ok := got["app"]; ok {
		t.Fatal("a category with no objects must have no archived-through time")
	}
	if len(archivedThruByCategory(nil)) != 0 {
		t.Fatal("no objects, no entries")
	}
}

// TestArchiveSettingsTemplate_ImmutabilityAndCategoryPanels renders the real
// template: the bucket-policy snippets a DPO or an ops engineer copies out,
// the per-category 30-day bytes, and the static-asset sentence under access.
// Parsing is covered elsewhere; this executes, which is what catches a field
// that no longer exists or a snippet that silently lost its bucket name.
func TestArchiveSettingsTemplate_ImmutabilityAndCategoryPanels(t *testing.T) {
	tmpls, err := web.Templates()
	if err != nil {
		t.Fatal(err)
	}
	tmpl, ok := tmpls["archive_settings"]
	if !ok {
		t.Fatal("archive_settings template not registered")
	}
	data := &archivePageData{
		Available: true, CanArchive: true, CanBYOB: true, CanManage: true, CanStoreSecret: true,
		StatusLine: "Archiving to s3.fr-par.scw.cloud / acme-audit", StatusTone: "green",
		Dest: &domain.ArchiveDest{Source: "org", Provider: "scaleway", Endpoint: "https://s3.fr-par.scw.cloud",
			Bucket: "acme-audit", Prefix: "kissops", Enabled: true},
		HasRow: true,
		Categories: []archiveCategoryRow{
			{Name: "audit", Locked: true, On: true, RetentionDays: 30, ArchivedThru: "2026-09-10 13:00", Bytes30d: 4 << 20},
			{Name: "access", On: true, RetentionDays: 7, Bytes30d: 1500000000},
			{Name: "app", RetentionDays: 7},
		},
		ChainState: "intact through 2026-09-10 13:00 UTC · 2 objects",
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "content", map[string]any{"Page": data}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	body := buf.String()
	for _, want := range []string{
		"Bucket policy for a key that cannot delete",
		"ObjectStorageObjectsWrite",
		"ObjectStorageObjectsDelete",
		"arn:aws:s3:::acme-audit/kissops/*",
		"arn:aws:s3:::acme-audit",
		"s3:PutObject",
		"s3:ListBucket",
		"Static-asset access lines",
		"compressed, last 30 days",
		"archived through 2026-09-10 13:00",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered page is missing %q", want)
		}
	}
	if strings.Contains(body, "s3:DeleteObject") {
		t.Error("the policy snippets must never grant a delete")
	}

	// A saved destination with no prefix archives to the whole bucket. Emitting
	// the PREFIX placeholder there would hand over a policy that denies every
	// Put the worker makes, which is worse than saying nothing.
	data.Dest.Prefix = ""
	buf.Reset()
	if err := tmpl.ExecuteTemplate(&buf, "content", map[string]any{"Page": data}); err != nil {
		t.Fatalf("execute with an empty prefix: %v", err)
	}
	body = buf.String()
	if strings.Contains(body, "PREFIX") {
		t.Error("an empty prefix must not emit the PREFIX placeholder")
	}
	if want := `"Resource": "arn:aws:s3:::acme-audit/*"`; !strings.Contains(body, want) {
		t.Errorf("AWS snippet is missing %s", want)
	}
	if want := `"Resource": ["arn:aws:s3:::acme-audit/*"]`; !strings.Contains(body, want) {
		t.Errorf("MinIO snippet is missing %s", want)
	}
	if want := `"Resource": "arn:aws:s3:::acme-audit"`; !strings.Contains(body, want) {
		t.Errorf("the bucket ARN for ListBucket must stay as is: missing %s", want)
	}

	// Placeholders only when no destination is saved yet.
	data.Dest, data.HasRow = nil, false
	buf.Reset()
	if err := tmpl.ExecuteTemplate(&buf, "content", map[string]any{"Page": data}); err != nil {
		t.Fatalf("execute without a destination: %v", err)
	}
	if !strings.Contains(buf.String(), "arn:aws:s3:::BUCKET/PREFIX/*") {
		t.Error("with no destination the snippets must fall back to BUCKET/PREFIX placeholders")
	}
}

func TestResolveSecret(t *testing.T) {
	sealer, err := archive.NewSealer("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	// (a) no existing row, empty form secret -> refused.
	if enc, _, err := resolveSecret(nil, "", sealer); err == nil {
		t.Fatalf("want error, got enc=%v", enc)
	}

	// (b) existing row, empty form secret -> keeps the existing blob and
	// created_at untouched.
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	existing := &domain.ArchiveDest{SecretKeyEnc: []byte{1, 2, 3}, CreatedAt: t0}
	enc, createdAt, err := resolveSecret(existing, "", sealer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(enc) != string([]byte{1, 2, 3}) {
		t.Fatalf("enc = %v, want existing blob", enc)
	}
	if !createdAt.Equal(t0) {
		t.Fatalf("createdAt = %v, want %v", createdAt, t0)
	}

	// (c) a new secret -> sealed with the same sealer, unseals back to the
	// plaintext, and created_at is left zero (the caller/store sets it).
	enc, createdAt, err = resolveSecret(nil, "SK", sealer)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !createdAt.IsZero() {
		t.Fatalf("createdAt = %v, want zero", createdAt)
	}
	got, err := sealer.Unseal(enc)
	if err != nil {
		t.Fatalf("unseal: %v", err)
	}
	if got != "SK" {
		t.Fatalf("unsealed = %q, want SK", got)
	}
}

// fakeArchiveMetaStore satisfies domain.MetaStore for Save's two calls
// (GetOrg, ListMembershipsForOrg via manager()) and panics on anything else,
// which is the point: a test that accidentally depends on more of the
// interface should fail loudly rather than silently return zero values.
type fakeArchiveMetaStore struct {
	domain.MetaStore
	org *domain.Org
	ms  []domain.Membership
}

func (f *fakeArchiveMetaStore) GetOrg(ctx context.Context, id domain.OrgID) (*domain.Org, error) {
	return f.org, nil
}

func (f *fakeArchiveMetaStore) ListMembershipsForOrg(ctx context.Context, orgID domain.OrgID) ([]domain.Membership, error) {
	return f.ms, nil
}

// fakeArchiveDestStore records whether Save reached UpsertArchiveDest, so the
// refusal test can assert the write never happened rather than just that the
// HTTP status looked right.
type fakeArchiveDestStore struct {
	upserted bool
}

func (f *fakeArchiveDestStore) GetArchiveDest(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID) (*domain.ArchiveDest, error) {
	return nil, nil
}
func (f *fakeArchiveDestStore) ListArchiveDests(ctx context.Context) ([]domain.ArchiveDest, error) {
	return nil, nil
}
func (f *fakeArchiveDestStore) UpsertArchiveDest(ctx context.Context, d *domain.ArchiveDest) error {
	f.upserted = true
	return nil
}
func (f *fakeArchiveDestStore) RecordArchiveTest(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, cause error) error {
	return nil
}
func (f *fakeArchiveDestStore) RecordArchiveVerify(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, resultJSON string) error {
	return nil
}
func (f *fakeArchiveDestStore) RecordArchiveHealth(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, at time.Time, cause error) error {
	return nil
}

var _ domain.ArchiveDestStore = (*fakeArchiveDestStore)(nil)

// TestArchiveSettings_SaveRefusesEmptySecretOnNewDestination is the
// Save-level counterpart to TestResolveSecret's case (a): drives the real
// handler end to end (role gate, plan gate, form parse, resolveSecret) and
// asserts both the HTTP refusal and that the store was never written to.
func TestArchiveSettings_SaveRefusesEmptySecretOnNewDestination(t *testing.T) {
	sealer, err := archive.NewSealer("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	dests := &fakeArchiveDestStore{}
	meta := &fakeArchiveMetaStore{
		org: &domain.Org{ID: "o1", Plan: "saas_agency"},
		ms:  []domain.Membership{{OrgID: "o1", UserID: "u1", Role: domain.RoleOwner}},
	}
	h := NewArchiveSettingsHandler(ArchiveSettingsDeps{
		Meta:     meta,
		Dests:    dests,
		Resolver: archive.NewResolver(dests, nil, sealer),
		Sealer:   sealer,
	}, nil)

	form := url.Values{
		"endpoint": {"https://s3.fr-par.scw.cloud"}, "bucket": {"acme-audit"}, "access_key": {"AK"},
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/archive", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := auth.WithActiveOrgForTest(req.Context(), "o1")
	ctx = auth.WithUserForTest(ctx, "u1")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	h.Save(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
	}
	if dests.upserted {
		t.Fatal("UpsertArchiveDest was called despite the missing-secret refusal")
	}
}
