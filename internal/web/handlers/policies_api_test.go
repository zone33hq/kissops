// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

func buildPoliciesAPI(meta *fakePoliciesMeta) *PoliciesAPI {
	return NewPoliciesAPI(meta)
}

func TestPoliciesAPI_List(t *testing.T) {
	meta := newFakePoliciesMeta()
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_default", OrgID: "org_1", Name: "default", IsDefault: true,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, UserIDs: []domain.UserID{"u_alice"}},
		},
		CreatedAt: time.Now(),
	})
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_pager", OrgID: "org_1", Name: "pager-prod", IsDefault: false,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, UserIDs: []domain.UserID{"u_alice"}},
			{DelaySeconds: 300, ChannelIDs: []domain.NotificationChannelID{"ch_ops"}},
		},
		CreatedAt: time.Now(),
	})
	// Policy in a different org — must not appear.
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_other_org", OrgID: "org_2", Name: "other-org-policy", IsDefault: false,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: time.Now(),
	})

	api := buildPoliciesAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies", nil).
		WithContext(policiesTestCtx())
	rec := httptest.NewRecorder()
	api.List(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Policies []policyAPIJSON `json:"policies"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if len(resp.Policies) != 2 {
		t.Fatalf("want 2 policies (tenant-isolated), got %d: %+v", len(resp.Policies), resp.Policies)
	}

	byID := map[string]policyAPIJSON{}
	for _, p := range resp.Policies {
		byID[p.ID] = p
	}

	def, ok := byID["pol_default"]
	if !ok {
		t.Fatal("pol_default not in response")
	}
	if !def.IsDefault {
		t.Error("pol_default should have is_default=true")
	}
	if def.StageCount != 1 {
		t.Errorf("pol_default stage_count: want 1, got %d", def.StageCount)
	}

	pager, ok := byID["pol_pager"]
	if !ok {
		t.Fatal("pol_pager not in response")
	}
	if pager.IsDefault {
		t.Error("pol_pager should have is_default=false")
	}
	if pager.StageCount != 2 {
		t.Errorf("pol_pager stage_count: want 2, got %d", pager.StageCount)
	}
	if len(pager.Stages) != 2 {
		t.Fatalf("pol_pager stages: want 2, got %d", len(pager.Stages))
	}
	if pager.Stages[1].DelaySeconds != 300 {
		t.Errorf("pol_pager stage[1] delay: want 300, got %d", pager.Stages[1].DelaySeconds)
	}

	if _, ok := byID["pol_other_org"]; ok {
		t.Error("other org policy should not appear")
	}
}

func TestPoliciesAPI_Get(t *testing.T) {
	meta := newFakePoliciesMeta()
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_abc", OrgID: "org_1", Name: "my-policy", IsDefault: false,
		Stages: []domain.EscalationStage{
			{DelaySeconds: 0, UserIDs: []domain.UserID{"u_alice"}, ChannelIDs: []domain.NotificationChannelID{"ch_ops"}},
			{DelaySeconds: 600},
		},
		CreatedAt: time.Now(),
	})

	api := buildPoliciesAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/pol_abc", nil).
		WithContext(policiesTestCtx())
	req.SetPathValue("id", "pol_abc")
	rec := httptest.NewRecorder()
	api.Get(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Policy policyAPIJSON `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	p := resp.Policy
	if p.ID != "pol_abc" {
		t.Errorf("id: want pol_abc, got %s", p.ID)
	}
	if p.Name != "my-policy" {
		t.Errorf("name: want my-policy, got %s", p.Name)
	}
	if p.StageCount != 2 {
		t.Errorf("stage_count: want 2, got %d", p.StageCount)
	}
	if len(p.Stages) != 2 {
		t.Fatalf("stages: want 2, got %d", len(p.Stages))
	}
	if len(p.Stages[0].UserIDs) != 1 || p.Stages[0].UserIDs[0] != "u_alice" {
		t.Errorf("stage[0] user_ids: want [u_alice], got %v", p.Stages[0].UserIDs)
	}
	if len(p.Stages[0].ChannelIDs) != 1 || p.Stages[0].ChannelIDs[0] != "ch_ops" {
		t.Errorf("stage[0] channel_ids: want [ch_ops], got %v", p.Stages[0].ChannelIDs)
	}
	if p.Stages[1].DelaySeconds != 600 {
		t.Errorf("stage[1] delay: want 600, got %d", p.Stages[1].DelaySeconds)
	}
}

func TestPoliciesAPI_Get_NotFound(t *testing.T) {
	meta := newFakePoliciesMeta()

	api := buildPoliciesAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/pol_missing", nil).
		WithContext(policiesTestCtx())
	req.SetPathValue("id", "pol_missing")
	rec := httptest.NewRecorder()
	api.Get(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", rec.Code)
	}
}

func TestPoliciesAPI_Get_TenantIsolation(t *testing.T) {
	meta := newFakePoliciesMeta()
	// Policy belongs to org_2, but our context is org_1.
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_other_org", OrgID: "org_2", Name: "other-org-policy", IsDefault: false,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: time.Now(),
	})

	api := buildPoliciesAPI(meta)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/pol_other_org", nil).
		WithContext(policiesTestCtx()) // context is org_1
	req.SetPathValue("id", "pol_other_org")
	rec := httptest.NewRecorder()
	api.Get(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("want 404 for cross-tenant access, got %d", rec.Code)
	}
}

func TestPoliciesAPI_Create(t *testing.T) {
	meta := newFakePoliciesMeta()
	meta.addUser("u_alice", "alice@acme.com")
	meta.addMember("org_1", "u_alice")
	meta.addChannel("org_1", "ch_ops", "ops-prod", domain.NotifyWebhook)
	meta.addRotation("org_1", "rot_1", "primary")

	api := buildPoliciesAPI(meta)
	body := `{"name":"pager-prod","stages":[{"delay_seconds":0,"channel_ids":["ch_ops"],"user_ids":["u_alice"],"on_call_targets":[{"rotation_id":"rot_1","offset":0}],"min_severity":"error"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(body)).
		WithContext(policiesTestCtx())
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Policy policyAPIJSON `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	p := resp.Policy
	if !strings.HasPrefix(p.ID, "pol_") {
		t.Errorf("id format: want pol_ prefix, got %q", p.ID)
	}
	if p.Name != "pager-prod" {
		t.Errorf("name: want pager-prod, got %q", p.Name)
	}
	if p.IsDefault {
		t.Error("a newly created policy must not be default")
	}
	if len(p.Stages) != 1 {
		t.Fatalf("stages: want 1, got %d", len(p.Stages))
	}
	st := p.Stages[0]
	if len(st.ChannelIDs) != 1 || st.ChannelIDs[0] != "ch_ops" {
		t.Errorf("channel_ids: got %v", st.ChannelIDs)
	}
	if len(st.UserIDs) != 1 || st.UserIDs[0] != "u_alice" {
		t.Errorf("user_ids: got %v", st.UserIDs)
	}
	if len(st.OnCallTargets) != 1 || st.OnCallTargets[0].RotationID != "rot_1" || st.OnCallTargets[0].Offset != 0 {
		t.Errorf("on_call_targets: got %+v", st.OnCallTargets)
	}
	if st.MinSeverity != "error" {
		t.Errorf("min_severity: want error, got %q", st.MinSeverity)
	}

	if len(meta.upsertCalls) != 1 {
		t.Fatalf("want 1 upsert call, got %d", len(meta.upsertCalls))
	}
	saved := meta.upsertCalls[0]
	if saved.OrgID != "org_1" {
		t.Errorf("saved OrgID = %q, want org_1", saved.OrgID)
	}
	if saved.IsDefault {
		t.Error("saved policy must not be default")
	}

	// Unknown min_severity is rejected before anything is persisted.
	t.Run("unknown min_severity", func(t *testing.T) {
		meta2 := newFakePoliciesMeta()
		api2 := buildPoliciesAPI(meta2)
		badBody := `{"name":"bad","stages":[{"delay_seconds":0,"min_severity":"urgent"}]}`
		req2 := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(badBody)).
			WithContext(policiesTestCtx())
		rec2 := httptest.NewRecorder()
		api2.Create(rec2, req2)
		if rec2.Code != http.StatusBadRequest {
			t.Fatalf("want 400, got %d: %s", rec2.Code, rec2.Body.String())
		}
		if !strings.Contains(rec2.Body.String(), "unknown min_severity") {
			t.Errorf("expected 'unknown min_severity' in body, got: %s", rec2.Body.String())
		}
		if len(meta2.upsertCalls) != 0 {
			t.Error("upsert should not be called on validation failure")
		}
	})

	// Empty min_severity means "use the default" and is accepted.
	t.Run("empty min_severity accepted", func(t *testing.T) {
		meta3 := newFakePoliciesMeta()
		api3 := buildPoliciesAPI(meta3)
		okBody := `{"name":"ok","stages":[{"delay_seconds":0}]}`
		req3 := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(okBody)).
			WithContext(policiesTestCtx())
		rec3 := httptest.NewRecorder()
		api3.Create(rec3, req3)
		if rec3.Code != http.StatusCreated {
			t.Fatalf("want 201, got %d: %s", rec3.Code, rec3.Body.String())
		}
	})
}

func TestPoliciesAPI_UpdateKeepsDefaultFlag(t *testing.T) {
	meta := newFakePoliciesMeta()
	created := time.Now().Add(-24 * time.Hour).UTC()
	meta.addPolicy(&domain.EscalationPolicy{
		ID: "pol_abc", OrgID: "org_1", Name: "old-name", IsDefault: true,
		Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
		CreatedAt: created,
	})

	api := buildPoliciesAPI(meta)
	body := `{"name":"new-name","stages":[{"delay_seconds":300}]}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/policies/pol_abc", strings.NewReader(body)).
		WithContext(policiesTestCtx())
	req.SetPathValue("id", "pol_abc")
	rec := httptest.NewRecorder()
	api.Update(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Policy policyAPIJSON `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.Policy.IsDefault {
		t.Error("is_default should be preserved across update")
	}
	if resp.Policy.Name != "new-name" {
		t.Errorf("name: want new-name, got %q", resp.Policy.Name)
	}
	if len(resp.Policy.Stages) != 1 || resp.Policy.Stages[0].DelaySeconds != 300 {
		t.Errorf("stages not replaced: %+v", resp.Policy.Stages)
	}

	saved := meta.policies["pol_abc"]
	if saved == nil {
		t.Fatal("policy missing from store")
	}
	if !saved.CreatedAt.Equal(created) {
		t.Errorf("CreatedAt changed: got %v, want %v", saved.CreatedAt, created)
	}
	if !saved.IsDefault {
		t.Error("IsDefault flipped to false in the store")
	}

	t.Run("missing policy 404s", func(t *testing.T) {
		req2 := httptest.NewRequest(http.MethodPut, "/api/v1/policies/pol_missing", strings.NewReader(body)).
			WithContext(policiesTestCtx())
		req2.SetPathValue("id", "pol_missing")
		rec2 := httptest.NewRecorder()
		api.Update(rec2, req2)
		if rec2.Code != http.StatusNotFound {
			t.Errorf("want 404, got %d", rec2.Code)
		}
	})

	t.Run("cross-org policy 404s", func(t *testing.T) {
		meta.addPolicy(&domain.EscalationPolicy{
			ID: "pol_other_org", OrgID: "org_2", Name: "other-org-policy", IsDefault: false,
			Stages:    []domain.EscalationStage{{DelaySeconds: 0}},
			CreatedAt: time.Now(),
		})
		req2 := httptest.NewRequest(http.MethodPut, "/api/v1/policies/pol_other_org", strings.NewReader(body)).
			WithContext(policiesTestCtx()) // context is org_1
		req2.SetPathValue("id", "pol_other_org")
		rec2 := httptest.NewRecorder()
		api.Update(rec2, req2)
		if rec2.Code != http.StatusNotFound {
			t.Errorf("want 404 for cross-tenant update, got %d", rec2.Code)
		}
	})
}

func TestPoliciesAPI_DelayOutOfRange400(t *testing.T) {
	meta := newFakePoliciesMeta()
	api := buildPoliciesAPI(meta)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"too high", `{"name":"bad","stages":[{"delay_seconds":86401}]}`},
		{"negative", `{"name":"bad","stages":[{"delay_seconds":-1}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(tc.body)).
				WithContext(policiesTestCtx())
			rec := httptest.NewRecorder()
			api.Create(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
	if len(meta.upsertCalls) != 0 {
		t.Error("upsert should not have been called")
	}
}

func TestPoliciesAPI_UnknownChannel400(t *testing.T) {
	meta := newFakePoliciesMeta()
	// Channel exists, but in another org — must count as unknown for org_1.
	meta.addChannel("org_2", "ch_foreign", "foreign", domain.NotifyWebhook)
	meta.addUser("u_alice", "alice@acme.com")
	meta.addMember("org_2", "u_alice") // membership in another org
	meta.addRotation("org_2", "rot_foreign", "foreign")
	// A rotation that DOES belong to org_1, so the "negative offset" case
	// below fails on the offset check and nothing else — if it used
	// rot_foreign instead, deleting the offset check entirely would still
	// 400 via the unknown-rotation check, and the case would pass for the
	// wrong reason.
	meta.addRotation("org_1", "rot_1", "primary")

	api := buildPoliciesAPI(meta)

	for _, tc := range []struct {
		name       string
		body       string
		wantSubstr string // when set, the 400 body must contain this too
	}{
		{"unknown channel", `{"name":"bad","stages":[{"delay_seconds":0,"channel_ids":["ch_missing"]}]}`, "ch_missing"},
		{"cross-org channel", `{"name":"bad","stages":[{"delay_seconds":0,"channel_ids":["ch_foreign"]}]}`, "ch_foreign"},
		{"unknown rotation", `{"name":"bad","stages":[{"delay_seconds":0,"on_call_targets":[{"rotation_id":"rot_missing","offset":0}]}]}`, "rot_missing"},
		{"cross-org rotation", `{"name":"bad","stages":[{"delay_seconds":0,"on_call_targets":[{"rotation_id":"rot_foreign","offset":0}]}]}`, "rot_foreign"},
		{"unknown user", `{"name":"bad","stages":[{"delay_seconds":0,"user_ids":["u_missing"]}]}`, "u_missing"},
		{"cross-org user", `{"name":"bad","stages":[{"delay_seconds":0,"user_ids":["u_alice"]}]}`, "u_alice"},
		// rot_1 belongs to org_1 (known) so this can only 400 via the
		// offset check, not the unknown-rotation check — see the comment
		// on meta.addRotation("org_1", "rot_1", ...) above.
		{"negative offset", `{"name":"bad","stages":[{"delay_seconds":0,"on_call_targets":[{"rotation_id":"rot_1","offset":-1}]}]}`, "offset must be >= 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(tc.body)).
				WithContext(policiesTestCtx())
			rec := httptest.NewRecorder()
			api.Create(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("want 400, got %d: %s", rec.Code, rec.Body.String())
			}
			if tc.wantSubstr != "" {
				// Decode rather than substring-match the raw response body:
				// encoding/json HTML-escapes '>' as >, which would
				// otherwise break a literal ">=" match.
				var errResp struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
					t.Fatalf("decode error body: %v", err)
				}
				if !strings.Contains(errResp.Error, tc.wantSubstr) {
					t.Errorf("error message should contain %q, got: %q", tc.wantSubstr, errResp.Error)
				}
			}
		})
	}

	if len(meta.upsertCalls) != 0 {
		t.Error("upsert should not have been called on any of these")
	}

	// The error names the offending id.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies",
		strings.NewReader(`{"name":"bad","stages":[{"delay_seconds":0,"channel_ids":["ch_missing"]}]}`)).
		WithContext(policiesTestCtx())
	rec := httptest.NewRecorder()
	api.Create(rec, req)
	if !strings.Contains(rec.Body.String(), "ch_missing") {
		t.Errorf("error should name the offending id, got: %s", rec.Body.String())
	}
}

func TestPoliciesAPI_OnCallTargetsRoundTrip(t *testing.T) {
	meta := newFakePoliciesMeta()
	meta.addRotation("org_1", "rot_1", "primary")
	meta.addRotation("org_1", "rot_2", "secondary")

	api := buildPoliciesAPI(meta)
	body := `{"name":"oncall-policy","stages":[{"delay_seconds":0,"on_call_targets":[{"rotation_id":"rot_1","offset":0},{"rotation_id":"rot_2","offset":1}]}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(body)).
		WithContext(policiesTestCtx())
	rec := httptest.NewRecorder()
	api.Create(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Policy policyAPIJSON `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	targets := resp.Policy.Stages[0].OnCallTargets
	if len(targets) != 2 {
		t.Fatalf("on_call_targets: want 2, got %d: %+v", len(targets), targets)
	}
	if targets[0].RotationID != "rot_1" || targets[0].Offset != 0 {
		t.Errorf("target[0] = %+v", targets[0])
	}
	if targets[1].RotationID != "rot_2" || targets[1].Offset != 1 {
		t.Errorf("target[1] = %+v", targets[1])
	}

	// Read back through Get to confirm the persisted shape round-trips too.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/policies/"+resp.Policy.ID, nil).
		WithContext(policiesTestCtx())
	getReq.SetPathValue("id", resp.Policy.ID)
	getRec := httptest.NewRecorder()
	api.Get(getRec, getReq)
	var getResp struct {
		Policy policyAPIJSON `json:"policy"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if len(getResp.Policy.Stages[0].OnCallTargets) != 2 {
		t.Fatalf("round-tripped on_call_targets: got %+v", getResp.Policy.Stages[0].OnCallTargets)
	}

	// A stage with no channel_ids, user_ids, or on_call_targets serialises
	// [] for all three, never null.
	emptyBody := `{"name":"no-oncall","stages":[{"delay_seconds":0}]}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/policies", strings.NewReader(emptyBody)).
		WithContext(policiesTestCtx())
	rec2 := httptest.NewRecorder()
	api.Create(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec2.Code, rec2.Body.String())
	}
	for _, field := range []string{"on_call_targets", "channel_ids", "user_ids"} {
		if strings.Contains(rec2.Body.String(), `"`+field+`":null`) {
			t.Errorf("%s serialised as null, want []: %s", field, rec2.Body.String())
		}
	}
}
