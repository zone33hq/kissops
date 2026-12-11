// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/archive"
	"github.com/zone33hq/kissops/internal/auth"
	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
	"github.com/zone33hq/kissops/internal/plan"
)

// ArchiveSettingsDeps is what the page reads and writes. Any nil field
// renders the page in its "archive unavailable" state.
type ArchiveSettingsDeps struct {
	Meta     domain.MetaStore
	Dests    domain.ArchiveDestStore
	Manifest domain.ArchiveManifest
	Source   domain.LogArchiveSource
	Resolver *archive.Resolver
	Health   domain.ArchiveHealthSource
	Policies interface {
		GetRetentionPolicy(ctx context.Context, orgID domain.OrgID) (*domain.RetentionPolicy, error)
	}
	Sealer     *archive.Sealer
	OpenBucket func(domain.ArchiveDest) (*archive.Bucket, error)
	SealLag    time.Duration
}

type ArchiveSettingsHandler struct {
	d    ArchiveSettingsDeps
	tmpl map[string]*template.Template
}

func NewArchiveSettingsHandler(d ArchiveSettingsDeps, tmpl map[string]*template.Template) *ArchiveSettingsHandler {
	if d.OpenBucket == nil {
		// The wired dependency (internal/app/server.go) carries the real
		// netguard policy from config. This default exists only so a caller
		// that forgets to set it — chiefly a test — cannot reach a private
		// address by accident; it fails closed rather than open.
		d.OpenBucket = func(dest domain.ArchiveDest) (*archive.Bucket, error) {
			return archive.NewBucketWithTransport(dest, netguard.Policy{AllowPrivate: false}.Transport())
		}
	}
	return &ArchiveSettingsHandler{d: d, tmpl: tmpl}
}

// providerPreset fills the fields people get wrong. Region is used where the
// provider's endpoint embeds it.
func providerPreset(provider, region string) domain.ArchiveDest {
	switch provider {
	case "scaleway":
		if region == "" {
			region = "fr-par"
		}
		return domain.ArchiveDest{Provider: provider, Endpoint: "https://s3." + region + ".scw.cloud", Region: region}
	case "aws":
		if region == "" {
			region = "eu-west-3"
		}
		return domain.ArchiveDest{Provider: provider, Endpoint: "https://s3." + region + ".amazonaws.com", Region: region}
	case "minio":
		return domain.ArchiveDest{Provider: provider, Region: "us-east-1", PathStyle: true}
	default:
		return domain.ArchiveDest{Provider: "other", Region: region}
	}
}

// parseArchiveDestForm validates the destination panel. The secret is
// optional on edit (empty keeps the stored one); the caller decides.
func parseArchiveDestForm(f url.Values) (*domain.ArchiveDest, error) {
	d := &domain.ArchiveDest{
		Provider:  strings.TrimSpace(f.Get("provider")),
		Endpoint:  strings.TrimRight(strings.TrimSpace(f.Get("endpoint")), "/"),
		Region:    strings.TrimSpace(f.Get("region")),
		Bucket:    strings.TrimSpace(f.Get("bucket")),
		Prefix:    strings.Trim(strings.TrimSpace(f.Get("prefix")), "/"),
		AccessKey: strings.TrimSpace(f.Get("access_key")),
		SecretKey: strings.TrimSpace(f.Get("secret_key")),
		PathStyle: f.Get("path_style") == "on",
		SSE:       strings.TrimSpace(f.Get("sse")),
		Enabled:   true,
	}
	if f.Get("cat_access") == "on" {
		d.Categories = append(d.Categories, "access")
	}
	if f.Get("cat_app") == "on" {
		d.Categories = append(d.Categories, "app")
	}
	if d.Provider == "" {
		d.Provider = "other"
	}
	if d.Endpoint == "" || d.Bucket == "" || d.AccessKey == "" {
		return nil, errors.New("endpoint, bucket and access key are required")
	}
	u, err := url.Parse(d.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("endpoint must be an https:// URL")
	}
	if d.SSE != "" && d.SSE != "AES256" {
		return nil, errors.New("sse must be empty or AES256")
	}
	return d, nil
}

// archiveStatusLine renders the strip at the top of the page. A health error
// (healthErr) does not short-circuit this: it is appended as its own part and
// forces the red tone, but whatever h itself says — last upload, stalled,
// catching up, failing — still renders too. Losing that detail is what used
// to turn a 403 into an undiagnosable "status unknown".
func archiveStatusLine(dest *domain.ArchiveDest, h *domain.ArchiveHealth, healthErr error, now time.Time) (line, tone string) {
	if dest == nil {
		return "Not archiving. No destination is configured for this organisation.", "grey"
	}
	where := "KissOPS managed storage"
	if dest.Source != "env" {
		host := dest.Endpoint
		// A stored endpoint that will not parse is still worth naming: the
		// status strip is how the operator finds out the row is wrong, and a
		// nil *url.URL here would take the whole page down with a panic.
		if u, err := url.Parse(dest.Endpoint); err == nil && u.Host != "" {
			host = u.Host
		}
		where = host + " / " + dest.Bucket
	}
	parts := []string{"Archiving to " + where}
	tone = "green"
	if h != nil {
		if h.LastSuccessAt != nil {
			parts = append(parts, "last upload "+archiveHumanAgo(now.Sub(*h.LastSuccessAt))+" ago")
		} else {
			parts = append(parts, "no upload yet")
		}
		switch behind := h.Behind(now); {
		case h.Stalled(now):
			tone = "red"
			parts = append(parts, "stalled"+stalledSince(*h)+": "+h.StallCause())
		case behind >= domain.ArchiveCatchingUpAge:
			tone = "amber"
			parts = append(parts, "catching up: behind since "+h.BehindSince.UTC().Format("2006-01-02 15:04 UTC"))
		case h.ConsecutiveFailures > 0:
			tone = "amber"
			parts = append(parts, "last attempt failed: "+h.LastError)
		default:
			parts = append(parts, "up to date")
		}
		// Same visibility as the /logs banner (spec's visibility table): lost
		// hours are independent of Stalled and must show on the settings strip
		// too, not just on /logs.
		if h.LostHours > 0 {
			tone = "red"
			parts = append(parts, lostHoursText(h.LostHours))
		}
	}
	if healthErr != nil {
		tone = "red"
		parts = append(parts, "Archive status unknown: "+healthErr.Error())
	}
	return strings.Join(parts, " · "), tone
}

// archiveHumanAgo is a local variant of the package's humanAgo (warroom.go)
// with coarser units ("X min"/"X h"/"X days") suited to an hourly upload
// cadence rather than warroom's second-by-second feed.
func archiveHumanAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "moments"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

type archivePageData struct {
	StatusLine, StatusTone string
	Available              bool
	CanArchive, CanBYOB    bool
	CanManage              bool
	CanStoreSecret         bool
	Dest                   *domain.ArchiveDest // resolved org default, plaintext secret blanked
	HasRow                 bool
	Health                 *domain.ArchiveHealth
	Verify                 *archive.ProtectionReport
	Categories             []archiveCategoryRow
	Stats                  []domain.ArchiveProjectStats
	TotalObjects           int64
	TotalBytes             int64
	ChainState             string
	Saved, Err             string
	EnvVars                []string
}

type archiveCategoryRow struct {
	Name          string
	Locked        bool
	On            bool
	RetentionDays int
	ArchivedThru  string
	// Bytes30d is what this category has written to the bucket in the last 30
	// days, compressed, from the manifest rows. No bucket calls.
	Bytes30d int64
}

// chainStateFor summarises the hash chain across every project's archive
// objects for the Immutability panel. Pure function over the manifest rows
// already fetched by load(); no bucket calls.
func chainStateFor(objs []domain.ArchiveObject) string {
	if len(objs) == 0 {
		return "nothing archived yet"
	}
	if breaks := archive.VerifyChain(objs); len(breaks) > 0 {
		return fmt.Sprintf("broken at %s %02d:00 (%s)", breaks[0].At.DayString(), breaks[0].At.Hour, breaks[0].At.Category)
	}
	newest := objs[0].End()
	for _, o := range objs[1:] {
		if o.End().After(newest) {
			newest = o.End()
		}
	}
	return fmt.Sprintf("intact through %s UTC · %d objects", newest.Format("2006-01-02 15:04"), len(objs))
}

func (h *ArchiveSettingsHandler) load(ctx context.Context, orgID domain.OrgID, uid domain.UserID) (*archivePageData, *domain.Org, error) {
	org, err := h.d.Meta.GetOrg(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	ms, _ := h.d.Meta.ListMembershipsForOrg(ctx, orgID)
	data := &archivePageData{
		Available:      h.d.Resolver != nil,
		CanArchive:     plan.CanArchive(org),
		CanBYOB:        plan.CanBYOB(org),
		CanManage:      domain.CanManageOrg(ms, orgID, uid),
		CanStoreSecret: h.d.Sealer != nil,
		EnvVars:        []string{"KISSOPS_ARCHIVE_ENABLED", "KISSOPS_ARCHIVE_ENDPOINT", "KISSOPS_ARCHIVE_REGION", "KISSOPS_ARCHIVE_BUCKET", "KISSOPS_ARCHIVE_PREFIX", "KISSOPS_ARCHIVE_CATEGORIES", "KISSOPS_ARCHIVE_ACCESS_KEY", "KISSOPS_ARCHIVE_SECRET_KEY"},
	}
	if !data.Available {
		data.StatusLine, data.StatusTone = "Log archive is not available on this storage backend.", "grey"
		return data, org, nil
	}
	dest, err := h.d.Resolver.Resolve(ctx, orgID, "")
	if err != nil {
		data.Err = err.Error()
	}
	if dest != nil {
		dest.SecretKey = ""
		data.Dest = dest
		data.HasRow = dest.Source != "env"
		if dest.VerifyJSON != "" {
			var rep archive.ProtectionReport
			if json.Unmarshal([]byte(dest.VerifyJSON), &rep) == nil {
				data.Verify = &rep
			}
		}
	}
	var healthErr error
	if h.d.Health != nil {
		rows, err := h.d.Health.ListArchiveHealth(ctx, orgID)
		healthErr = err
		// rows and err are not mutually exclusive (see the ArchiveHealthSource
		// doc comment): the destination rows can be read fine even when the
		// BehindSince gauge failed, so they still populate the page.
		if len(rows) > 0 {
			data.Health = &rows[0]
		}
	}
	now := time.Now().UTC()
	data.StatusLine, data.StatusTone = archiveStatusLine(dest, data.Health, healthErr, now)

	// One pass over the org's manifest rows serves three panels: the chain
	// state, each category's archived-through time, and the per-category bytes.
	// LastArchiveObject(orgID, "", cat) used to answer "archived through", but
	// project "" has no objects — only the org-default destination row uses
	// that id — so the cell could never populate.
	projects, _ := h.d.Meta.ListProjects(ctx, orgID)
	var chainObjs []domain.ArchiveObject
	for _, p := range projects {
		list, _ := h.d.Manifest.ListArchiveObjects(ctx, domain.ArchiveQuery{OrgID: orgID, ProjectID: p.ID})
		chainObjs = append(chainObjs, list...)
	}
	thru := archivedThruByCategory(chainObjs)
	bytes30d := bytesByCategorySince(chainObjs, now.AddDate(0, 0, -30))

	pol, _ := h.d.Policies.GetRetentionPolicy(ctx, orgID)
	days := map[string]int{}
	if pol != nil {
		days = map[string]int{"audit": pol.AuditLogDays, "access": pol.AccessLogDays, "app": pol.AppLogDays}
	}
	for _, c := range []string{"audit", "access", "app"} {
		row := archiveCategoryRow{Name: c, Locked: c == "audit", On: dest.ArchivesCategory(c), RetentionDays: days[c],
			Bytes30d: bytes30d[c]}
		if t, ok := thru[c]; ok {
			row.ArchivedThru = t.Format("2006-01-02 15:04")
		}
		data.Categories = append(data.Categories, row)
	}
	if stats, err := h.d.Manifest.ArchiveStats(ctx, orgID); err == nil {
		data.Stats = stats
		for _, s := range stats {
			data.TotalObjects += s.Objects
			data.TotalBytes += s.SizeBytes
		}
	}

	data.ChainState = chainStateFor(chainObjs)
	return data, org, nil
}

// bytesByCategorySince sums compressed object sizes per category for objects
// written at or after since — the panel's 30-day figure. Written-at, not the
// hour's own timestamp: this answers "what has the archive been costing
// lately", which is a question about uploads.
func bytesByCategorySince(objs []domain.ArchiveObject, since time.Time) map[string]int64 {
	out := map[string]int64{}
	for _, o := range objs {
		if o.WrittenAt.Before(since) {
			continue
		}
		out[o.Category] += o.SizeBytes
	}
	return out
}

// archivedThruByCategory is the newest archived hour per category: the end of
// the latest object of that category across every project. Pure function over
// the manifest rows load() already fetched.
func archivedThruByCategory(objs []domain.ArchiveObject) map[string]time.Time {
	out := map[string]time.Time{}
	for _, o := range objs {
		if end := o.End(); end.After(out[o.Category]) {
			out[o.Category] = end
		}
	}
	return out
}

func (h *ArchiveSettingsHandler) Show(w http.ResponseWriter, r *http.Request) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, _ := auth.UserFromContext(r.Context())
	data, _, err := h.load(r.Context(), orgID, uid)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data.Saved = r.URL.Query().Get("saved")
	h.render(w, r, data)
}

// Preset re-renders the destination fields for a provider selection, for the
// HTMX-driven "change provider" behaviour of the form.
func (h *ArchiveSettingsHandler) Preset(w http.ResponseWriter, r *http.Request) {
	p := providerPreset(r.URL.Query().Get("provider"), r.URL.Query().Get("region"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["archive_settings"].ExecuteTemplate(w, "_archive_dest_fields", struct {
		Dest   *domain.ArchiveDest
		HasRow bool
	}{Dest: &p, HasRow: false})
}

// resolveSecret decides what secret_key_enc a saved row carries: a new
// secret is sealed; an empty secret keeps the existing row's blob and
// created_at; an empty secret with no existing row is refused.
func resolveSecret(existing *domain.ArchiveDest, formSecret string, sealer *archive.Sealer) (enc []byte, createdAt time.Time, err error) {
	if formSecret != "" {
		enc, err := sealer.Seal(formSecret)
		if err != nil {
			return nil, time.Time{}, err
		}
		return enc, time.Time{}, nil
	}
	if existing != nil {
		return existing.SecretKeyEnc, existing.CreatedAt, nil
	}
	return nil, time.Time{}, errors.New("secret key is required the first time")
}

// Save writes the org default destination row. Empty secret on an existing
// row keeps the stored secret.
func (h *ArchiveSettingsHandler) Save(w http.ResponseWriter, r *http.Request) {
	orgID, uid, org, ok := h.manager(w, r)
	if !ok {
		return
	}
	if !plan.CanBYOB(org) {
		plan.WriteUpgradeRequired(w, r, "your own archive bucket")
		return
	}
	if h.d.Sealer == nil {
		http.Error(w, "ARCHIVE_SECRET_KEY is not set on this instance, so credentials cannot be stored. Configure the archive with KISSOPS_ARCHIVE_* environment variables instead.", http.StatusConflict)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	d, err := parseArchiveDestForm(r.Form)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.OrgID, d.ProjectID = orgID, ""
	existing, _ := h.d.Dests.GetArchiveDest(r.Context(), orgID, "")
	enc, createdAt, err := resolveSecret(existing, d.SecretKey, h.d.Sealer)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.SecretKeyEnc = enc
	d.CreatedAt = createdAt
	d.SecretKey = ""
	d.UpdatedAt = time.Now().UTC()
	if err := h.d.Dests.UpsertArchiveDest(r.Context(), d); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = uid
	http.Redirect(w, r, "/settings/archive?saved=1", http.StatusSeeOther)
}

// TestConnection is the HTMX partial behind the Test connection button.
func (h *ArchiveSettingsHandler) TestConnection(w http.ResponseWriter, r *http.Request) {
	orgID, _, _, ok := h.manager(w, r)
	if !ok {
		return
	}
	dest, err := h.d.Resolver.Resolve(r.Context(), orgID, "")
	if err != nil || dest == nil {
		h.toast(w, "No destination to test.", "amber")
		return
	}
	b, err := h.d.OpenBucket(*dest)
	if err != nil {
		h.toast(w, err.Error(), "red")
		return
	}
	start := time.Now()
	key := archive.ProbeKey(dest.Prefix)
	body := "kissops connection test"
	err = b.Put(r.Context(), key, strings.NewReader(body), int64(len(body)), sha256Hex(body), "text/plain")
	if err == nil {
		var rc interface{ Close() error }
		rc, _, err = b.Get(r.Context(), key)
		if rc != nil {
			rc.Close()
		}
	}
	if err == nil {
		_, err = b.List(r.Context(), strings.TrimSuffix(key, "/"))
	}
	if dest.Source != "env" {
		_ = h.d.Dests.RecordArchiveTest(r.Context(), orgID, "", time.Now().UTC(), err)
	}
	if err != nil {
		h.toast(w, "Failed: "+err.Error(), "red")
		return
	}
	h.toast(w, fmt.Sprintf("PUT, GET and LIST succeeded in %d ms.", time.Since(start).Milliseconds()), "green")
}

// VerifyProtections runs the four checks and stores the report.
func (h *ArchiveSettingsHandler) VerifyProtections(w http.ResponseWriter, r *http.Request) {
	orgID, _, _, ok := h.manager(w, r)
	if !ok {
		return
	}
	dest, err := h.d.Resolver.Resolve(r.Context(), orgID, "")
	if err != nil || dest == nil {
		h.toast(w, "No destination to verify.", "amber")
		return
	}
	b, err := h.d.OpenBucket(*dest)
	if err != nil {
		h.toast(w, err.Error(), "red")
		return
	}
	accessPrefix := domain.HourPartition{OrgID: orgID, ProjectID: "", Category: "access"}.ObjectKey(dest.Prefix)
	accessPrefix = accessPrefix[:strings.Index(accessPrefix, "/project_id=")+1]
	rep := archive.RunProtectionChecks(r.Context(), b, dest.Prefix, accessPrefix)
	if dest.Source != "env" {
		js, _ := json.Marshal(rep)
		_ = h.d.Dests.RecordArchiveVerify(r.Context(), orgID, "", rep.CheckedAt, string(js))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["archive_settings"].ExecuteTemplate(w, "_archive_verify", rep)
}

// VerifyChain walks the manifest and re-hashes a sample of up to 20 objects.
func (h *ArchiveSettingsHandler) VerifyChain(w http.ResponseWriter, r *http.Request) {
	orgID, _, _, ok := h.manager(w, r)
	if !ok {
		return
	}
	dest, err := h.d.Resolver.Resolve(r.Context(), orgID, "")
	if err != nil || dest == nil {
		h.toast(w, "No destination.", "amber")
		return
	}
	projects, _ := h.d.Meta.ListProjects(r.Context(), orgID)
	var objs []domain.ArchiveObject
	for _, p := range projects {
		list, _ := h.d.Manifest.ListArchiveObjects(r.Context(), domain.ArchiveQuery{OrgID: orgID, ProjectID: p.ID})
		objs = append(objs, list...)
	}
	breaks := archive.VerifyChain(objs)
	b, err := h.d.OpenBucket(*dest)
	if err != nil {
		h.toast(w, err.Error(), "red")
		return
	}
	sample := objs
	if len(sample) > 20 {
		sample = sample[:20]
	}
	bad := 0
	for _, o := range sample {
		if res := archive.VerifyObject(r.Context(), b, o); !res.OK {
			bad++
		}
	}
	switch {
	case len(breaks) > 0:
		h.toast(w, fmt.Sprintf("Chain broken at %s %02d:00 (%s). %d objects checked.", breaks[0].At.DayString(), breaks[0].At.Hour, breaks[0].At.Category, len(sample)), "red")
	case bad > 0:
		h.toast(w, fmt.Sprintf("%d of %d sampled objects do not match their manifest hash.", bad, len(sample)), "red")
	default:
		h.toast(w, fmt.Sprintf("Chain intact across %d objects; %d sampled objects match.", len(objs), len(sample)), "green")
	}
}

// manager loads the org and checks it is on a plan that can use the archive,
// with a resolver configured. The role gate lives in the route table now.
func (h *ArchiveSettingsHandler) manager(w http.ResponseWriter, r *http.Request) (domain.OrgID, domain.UserID, *domain.Org, bool) {
	orgID, ok := auth.ActiveOrgFromContext(r.Context())
	if !ok {
		http.Error(w, "no active org", http.StatusForbidden)
		return "", "", nil, false
	}
	uid, _ := auth.UserFromContext(r.Context())
	org, _ := h.d.Meta.GetOrg(r.Context(), orgID)
	if !plan.CanArchive(org) {
		plan.WriteUpgradeRequired(w, r, "the log archive")
		return "", "", nil, false
	}
	if h.d.Resolver == nil {
		http.Error(w, "archive unavailable on this backend", http.StatusNotImplemented)
		return "", "", nil, false
	}
	return orgID, uid, org, true
}

func (h *ArchiveSettingsHandler) toast(w http.ResponseWriter, msg, tone string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl["archive_settings"].ExecuteTemplate(w, "_archive_toast", map[string]string{"Msg": msg, "Tone": tone})
}

func (h *ArchiveSettingsHandler) render(w http.ResponseWriter, r *http.Request, data *archivePageData) {
	tmpl, ok := h.tmpl["archive_settings"]
	if !ok {
		http.Error(w, "template not found: archive_settings", http.StatusInternalServerError)
		return
	}
	// base.html's entire header (nav, project switcher, Settings dropdown,
	// identity/logout) is gated on .User -- every other page handler sets
	// User/UserEmail/OrgID before MergeChrome for the same reason.
	uid, _ := auth.UserFromContext(r.Context())
	email, _ := auth.UserEmailFromContext(r.Context())
	orgID, _ := auth.ActiveOrgFromContext(r.Context())
	m := map[string]any{"Page": data, "User": uid, "UserEmail": email, "OrgID": orgID}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", MergeChrome(r.Context(), m)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
