// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// Fixtures: project "shop" notifying an email address, a Slack webhook and
// the "Backend Team" rotation, and the channels and managed policy an apply
// of that leaves on the server.

const (
	notifyEmail  = "oncall@acme.io"
	notifySlack  = "https://hooks.slack.com/services/T0/B0/SECRET-ONE"
	notifySlack2 = "https://hooks.slack.com/services/T0/B0/SECRET-TWO"
	managedName  = "kissops:shop"
)

var shopRotations = []apiclient.Rotation{
	{ID: "rot_backend", Name: "Backend Team"},
	{ID: "rot_ops", Name: "Ops"},
}

// notifyTag is "kind:sha8" of a notify target, computed apart from the code
// under test: the first 8 hex characters of sha256(kind + "\x00" + value).
func notifyTag(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return kind + ":" + hex.EncodeToString(sum[:])[:8]
}

func shopChannelName(kind, value string) string { return managedName + ":" + notifyTag(kind, value) }

func notifyOnly(targets ...NotifyTarget) *Config {
	return &Config{Project: "shop", Alerts: &Alerts{Notify: &targets}}
}

func emailTo(address string) NotifyTarget { return NotifyTarget{Kind: "email", Value: address} }
func slackTo(url string) NotifyTarget     { return NotifyTarget{Kind: "slack", Value: url} }
func oncallFor(name string) NotifyTarget  { return NotifyTarget{Kind: "oncall", Value: name} }

// serverChannel is a managed channel as GET /api/v1/channels lists it.
func serverChannel(id, kind, value string, created time.Time) apiclient.Channel {
	apiKind := "webhook"
	if kind == "email" {
		apiKind = "email"
	}
	return apiclient.Channel{ID: id, Name: shopChannelName(kind, value), Kind: apiKind, CreatedAt: created, Destination: "redacted"}
}

// serverManaged is a policy named kissops:shop as the server lists the one
// apply creates: one stage, delay 0, the channels and rotations at offset 0.
func serverManaged(id string, channelIDs []string, rotationIDs ...string) apiclient.Policy {
	stage := apiclient.PolicyStage{ChannelIDs: channelIDs, UserIDs: []string{}, OnCallTargets: []apiclient.OnCallTarget{}}
	for _, rid := range rotationIDs {
		stage.OnCallTargets = append(stage.OnCallTargets, apiclient.OnCallTarget{RotationID: rid})
	}
	return apiclient.Policy{ID: id, Name: managedName, Stages: []apiclient.PolicyStage{stage}}
}

func emailChannelReq() *apiclient.ChannelReq {
	name := shopChannelName("email", notifyEmail)
	return &apiclient.ChannelReq{Name: name, Kind: "email", ToAddress: notifyEmail}
}

func slackChannelReq(url string) *apiclient.ChannelReq {
	return &apiclient.ChannelReq{Name: shopChannelName("slack", url), Kind: "webhook", Preset: "slack", URL: url}
}

// mustPlanNotify plans a valid config, and checks that no change shows a
// notify email address or webhook URL outside its channel request. A params
// preset (ntfy, …) has no scalar Value to check this way — strings.Contains
// against "" would trivially match every change — so it is skipped here;
// none of its params are secrets in the fixtures that use it.
func mustPlanNotify(t *testing.T, cfg *Config, obs Observed, prune bool) []Change {
	t.Helper()
	changes := mustPlan(t, cfg, obs, prune)
	for _, target := range *cfg.Alerts.Notify {
		if target.Kind == "oncall" || target.Value == "" {
			continue
		}
		for _, c := range changes {
			if strings.Contains(strings.Join([]string{c.Name, c.Detail, c.ID}, " "), target.Value) {
				t.Errorf("change %s %s %q shows the %s value (detail %q)", c.Op, c.Kind, c.Name, target.Kind, c.Detail)
			}
		}
	}
	return changes
}

func TestPlan_NotifyChannelNames(t *testing.T) {
	for _, tc := range []struct{ slug, kind, value, want string }{
		{"shop", "email", "oncall@acme.io", "kissops:shop:email:1d01ab40"},
		{"shop", "webhook", "https://hooks.example.com/kissops", "kissops:shop:webhook:82947ed4"},
		{"shop-eu", "slack", "https://hooks.example.com/kissops", "kissops:shop-eu:slack:d977078a"},
	} {
		if got := managedChannelName(tc.slug, tc.kind, tc.value, nil); got != tc.want {
			t.Errorf("managedChannelName(%s, %s, …) = %q, want %q", tc.slug, tc.kind, got, tc.want)
		}
	}
}

// A params preset (ntfy, url_fixed) has no Value; channelTag must still tell
// two channels of the same kind apart by their params, in a stable order
// regardless of the map's insertion or iteration order.
func TestPlan_NotifyChannelTagIncludesParams(t *testing.T) {
	ops := map[string]string{"server": "https://ntfy.sh", "topic": "ops"}
	dev := map[string]string{"server": "https://ntfy.sh", "topic": "dev"}
	reordered := map[string]string{"topic": "ops", "server": "https://ntfy.sh"}
	if got, want := channelTag("ntfy", "", ops), channelTag("ntfy", "", dev); got == want {
		t.Errorf("channelTag(ntfy, ops) == channelTag(ntfy, dev) = %q, want a changed param to change the tag", got)
	}
	if got, want := channelTag("ntfy", "", ops), channelTag("ntfy", "", reordered); got != want {
		t.Errorf("channelTag(ntfy, …) = %q and %q, want the same params in another key order to tag the same", got, want)
	}
	if got, unparam := channelTag("email", "a@example.com", nil), channelTag("email", "a@example.com", map[string]string{}); got != unparam {
		t.Errorf("channelTag with nil vs. empty params = %q, %q, want them equal", got, unparam)
	}
}

// channelRequest carries a params preset's Params through to the API request,
// leaving URL empty: the server builds the URL itself from Params.
func TestPlan_NotifyChannelRequestCarriesParams(t *testing.T) {
	params := map[string]string{"server": "https://ntfy.sh", "topic": "ops"}
	got := channelRequest("kissops:shop:ntfy:aaaaaaaa", NotifyTarget{Kind: "ntfy", Params: params})
	want := apiclient.ChannelReq{Name: "kissops:shop:ntfy:aaaaaaaa", Kind: "webhook", Preset: "ntfy", Params: params}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("channelRequest = %+v, want %+v", got, want)
	}
}

func TestPlan_NotifyCreatesChannelsPolicyAndLink(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail), slackTo(notifySlack), oncallFor("Backend Team"))
	emailName, slackName := shopChannelName("email", notifyEmail), shopChannelName("slack", notifySlack)
	notifyChanges := []Change{
		{Op: OpCreate, Kind: KindChannel, Name: emailName, Channel: emailChannelReq()},
		{Op: OpCreate, Kind: KindChannel, Name: slackName, Channel: slackChannelReq(notifySlack)},
		{Op: OpCreate, Kind: KindPolicy, Name: managedName,
			Detail: fmt.Sprintf(`notify %s, %s, oncall "Backend Team"`, notifyTag("email", notifyEmail), notifyTag("slack", notifySlack)),
			Stage:  &NotifyStage{Channels: []string{emailName, slackName}, Rotations: []string{"rot_backend"}}},
		{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: none → kissops:shop"},
	}

	t.Run("new project", func(t *testing.T) {
		obs := Observed{Policies: []apiclient.Policy{defaultPolicy, backendPolicy}, Rotations: shopRotations}
		want := append([]Change{{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`}}, notifyChanges...)
		assertChanges(t, mustPlanNotify(t, cfg, obs, false), want)
	})
	t.Run("existing project, with prune, and channels of the UI and of other projects", func(t *testing.T) {
		obs := Observed{
			Project: shopProject(nil),
			Channels: []apiclient.Channel{
				{ID: "ch_ops", Name: "Ops Slack", Kind: "webhook", CreatedAt: planT0},
				{ID: "ch_eu", Name: "kissops:shop-eu:" + notifyTag("email", notifyEmail), Kind: "email", CreatedAt: planT0},
			},
			Policies:  []apiclient.Policy{defaultPolicy, backendPolicy},
			Rotations: shopRotations,
		}
		assertChanges(t, mustPlanNotify(t, cfg, obs, true), append([]Change{shopNoop}, notifyChanges...))
	})
	t.Run("every webhook kind", func(t *testing.T) {
		const discord, teams, hook = "https://discord.com/api/webhooks/1/SECRET", "https://acme.webhook.office.com/SECRET", "http://hooks.internal:8080/SECRET"
		cfg := notifyOnly(NotifyTarget{Kind: "discord", Value: discord}, NotifyTarget{Kind: "teams", Value: teams},
			NotifyTarget{Kind: "webhook", Value: hook}, NotifyTarget{Kind: "slack", Value: hook})
		var got []apiclient.ChannelReq
		for _, c := range mustPlanNotify(t, cfg, Observed{Project: shopProject(nil)}, false) {
			if c.Kind == KindChannel {
				got = append(got, *c.Channel)
			}
		}
		want := []apiclient.ChannelReq{
			{Name: shopChannelName("discord", discord), Kind: "webhook", Preset: "discord", URL: discord},
			{Name: shopChannelName("teams", teams), Kind: "webhook", Preset: "teams", URL: teams},
			{Name: shopChannelName("webhook", hook), Kind: "webhook", Preset: "custom", URL: hook},
			{Name: shopChannelName("slack", hook), Kind: "webhook", Preset: "slack", URL: hook},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("channel requests = %+v\nwant %+v", got, want)
		}
	})
	t.Run("a params preset", func(t *testing.T) {
		params := map[string]string{"server": "https://ntfy.sh", "topic": "ops"}
		cfg := notifyOnly(NotifyTarget{Kind: "ntfy", Params: params})
		name := managedChannelName("shop", "ntfy", "", params)
		want := []Change{
			{Op: OpCreate, Kind: KindProject, Name: "shop", Detail: `name "shop"`},
			{Op: OpCreate, Kind: KindChannel, Name: name, Channel: &apiclient.ChannelReq{Name: name, Kind: "webhook", Preset: "ntfy", Params: params}},
			{Op: OpCreate, Kind: KindPolicy, Name: managedName, Detail: "notify " + channelTag("ntfy", "", params), Stage: &NotifyStage{Channels: []string{name}}},
			{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: none → kissops:shop"},
		}
		assertChanges(t, mustPlanNotify(t, cfg, Observed{}, false), want)
	})
}

func TestPlan_NotifyValueChangeReplacesChannel(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail), slackTo(notifySlack2), oncallFor("Backend Team"))
	emailName, oldName, newName := shopChannelName("email", notifyEmail), shopChannelName("slack", notifySlack), shopChannelName("slack", notifySlack2)
	obs := Observed{
		Project:   shopProject(strPtr("pol_managed")),
		Channels:  []apiclient.Channel{serverChannel("ch_email", "email", notifyEmail, planT0), serverChannel("ch_slack", "slack", notifySlack, planT0)},
		Policies:  []apiclient.Policy{defaultPolicy, serverManaged("pol_managed", []string{"ch_email", "ch_slack"}, "rot_backend")},
		Rotations: shopRotations,
	}
	e, before, after := notifyTag("email", notifyEmail), notifyTag("slack", notifySlack), notifyTag("slack", notifySlack2)
	for _, prune := range []bool{false, true} {
		t.Run(fmt.Sprintf("prune=%v", prune), func(t *testing.T) {
			assertChanges(t, mustPlanNotify(t, cfg, obs, prune), []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpCreate, Kind: KindChannel, Name: newName, Channel: slackChannelReq(notifySlack2)},
				{Op: OpUpdate, Kind: KindPolicy, Name: managedName, ID: "pol_managed",
					Detail: fmt.Sprintf(`notify: %s, %s, oncall "Backend Team" → %s, %s, oncall "Backend Team"`, e, before, e, after),
					Stage:  &NotifyStage{Channels: []string{emailName, newName}, Rotations: []string{"rot_backend"}}},
				{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_managed")},
				{Op: OpDelete, Kind: KindChannel, Name: oldName, ID: "ch_slack"},
			})
		})
	}
}

func TestPlan_NotifyRelinksProjectFromUIPolicy(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail))
	emailName := shopChannelName("email", notifyEmail)
	emailChannel := serverChannel("ch_email", "email", notifyEmail, planT0)
	tests := []struct {
		name string
		obs  Observed
		want []Change
	}{
		{
			name: "the managed policy is still to be created",
			obs:  Observed{Project: shopProject(strPtr("pol_backend")), Policies: []apiclient.Policy{defaultPolicy, backendPolicy}},
			want: []Change{
				shopNoop,
				{Op: OpCreate, Kind: KindChannel, Name: emailName, Channel: emailChannelReq()},
				{Op: OpCreate, Kind: KindPolicy, Name: managedName, Detail: "notify " + notifyTag("email", notifyEmail),
					Stage: &NotifyStage{Channels: []string{emailName}}},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: Backend → kissops:shop"},
			},
		},
		{
			name: "the managed policy exists",
			obs: Observed{Project: shopProject(strPtr("pol_backend")), Channels: []apiclient.Channel{emailChannel},
				Policies: []apiclient.Policy{defaultPolicy, backendPolicy, serverManaged("pol_managed", []string{"ch_email"})}},
			want: []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpNoop, Kind: KindPolicy, Name: managedName, ID: "pol_managed"},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: Backend → kissops:shop", PolicyID: strPtr("pol_managed")},
			},
		},
		{
			name: "the project uses the org default",
			obs: Observed{Project: shopProject(nil), Channels: []apiclient.Channel{emailChannel},
				Policies: []apiclient.Policy{defaultPolicy, serverManaged("pol_managed", []string{"ch_email"})}},
			want: []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpNoop, Kind: KindPolicy, Name: managedName, ID: "pol_managed"},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: none → kissops:shop", PolicyID: strPtr("pol_managed")},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlanNotify(t, cfg, tt.obs, false), tt.want)
		})
	}
}

func TestPlan_NotifyUnknownRotationIsError(t *testing.T) {
	const notFound = `on-call rotation "Backend Team" not found`
	cfg := notifyOnly(emailTo(notifyEmail), oncallFor("Backend Team"))
	tests := []struct {
		name      string
		rotations []apiclient.Rotation
		wantErr   string
	}{
		{"no rotation has the name", []apiclient.Rotation{{ID: "rot_ops", Name: "Ops"}}, notFound},
		{"no rotation at all", nil, notFound},
		{"the name must match exactly", []apiclient.Rotation{{ID: "rot_lower", Name: "backend team"}, {ID: "rot_space", Name: "Backend Team "}}, notFound},
		{
			name:      "two rotations share the name",
			rotations: []apiclient.Rotation{{ID: "rot_1", Name: "Backend Team"}, {ID: "rot_ops", Name: "Ops"}, {ID: "rot_2", Name: "Backend Team"}},
			wantErr:   `on-call rotation name "Backend Team" is ambiguous (2 rotations)`,
		},
	}
	for _, tt := range tests {
		for _, prune := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prune=%v", tt.name, prune), func(t *testing.T) {
				obs := Observed{Project: shopProject(nil), Rotations: tt.rotations}
				if err := planError(t, cfg, obs, prune); err.Error() != tt.wantErr {
					t.Errorf("error = %q\nwant %q", err, tt.wantErr)
				}
			})
		}
	}
}

func TestPlan_NotifyNoopWhenUnchanged(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail), slackTo(notifySlack), oncallFor("Backend Team"))
	obs := Observed{
		Project: shopProject(strPtr("pol_managed")),
		Channels: []apiclient.Channel{
			serverChannel("ch_email", "email", notifyEmail, planT0),
			{ID: "ch_ops", Name: "Ops Slack", Kind: "webhook", CreatedAt: planT0},
			serverChannel("ch_slack", "slack", notifySlack, minutesAfterT0(1)),
		},
		// The stage lists its channels in another order than notify does.
		Policies:  []apiclient.Policy{defaultPolicy, backendPolicy, serverManaged("pol_managed", []string{"ch_slack", "ch_email"}, "rot_backend")},
		Rotations: shopRotations,
	}
	want := []Change{
		shopNoop,
		{Op: OpNoop, Kind: KindChannel, Name: shopChannelName("email", notifyEmail), ID: "ch_email"},
		{Op: OpNoop, Kind: KindChannel, Name: shopChannelName("slack", notifySlack), ID: "ch_slack"},
		{Op: OpNoop, Kind: KindPolicy, Name: managedName, ID: "pol_managed"},
		{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_managed")},
	}
	tests := []struct {
		name  string
		obs   Observed
		prune bool
	}{
		{"as listed", obs, false},
		{"listed in reverse order", reversed(obs), false},
		{"with prune", obs, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertChanges(t, mustPlanNotify(t, cfg, tt.obs, tt.prune), want)
		})
	}
}

// A disabled channel is not listed, and the server refuses a policy naming a
// channel it does not list: the plan replaces what is gone, and never keeps
// an id it cannot see.
func TestPlan_NotifyNeverKeepsAChannelItDoesNotList(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail), slackTo(notifySlack))
	emailName, slackName := shopChannelName("email", notifyEmail), shopChannelName("slack", notifySlack)
	e, s := notifyTag("email", notifyEmail), notifyTag("slack", notifySlack)
	slackChannel := serverChannel("ch_slack", "slack", notifySlack, planT0)
	tests := []struct {
		name     string
		channels []apiclient.Channel
		stage    []string
		want     []Change
	}{
		{
			name:     "a disabled managed channel",
			channels: []apiclient.Channel{slackChannel},
			stage:    []string{"ch_email_disabled", "ch_slack"},
			want: []Change{
				shopNoop,
				{Op: OpCreate, Kind: KindChannel, Name: emailName, Channel: emailChannelReq()},
				{Op: OpNoop, Kind: KindChannel, Name: slackName, ID: "ch_slack"},
				{Op: OpUpdate, Kind: KindPolicy, Name: managedName, ID: "pol_managed",
					Detail: fmt.Sprintf("notify: channel ch_email_disabled (gone), %s → %s, %s", s, e, s),
					Stage:  &NotifyStage{Channels: []string{emailName, slackName}}},
				{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_managed")},
			},
		},
		{
			name: "a channel added to the managed policy in the UI",
			channels: []apiclient.Channel{
				serverChannel("ch_email", "email", notifyEmail, planT0), slackChannel,
				{ID: "ch_ops", Name: "Ops Slack", Kind: "webhook", CreatedAt: planT0},
			},
			stage: []string{"ch_email", "ch_slack", "ch_ops"},
			want: []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpNoop, Kind: KindChannel, Name: slackName, ID: "ch_slack"},
				{Op: OpUpdate, Kind: KindPolicy, Name: managedName, ID: "pol_managed",
					Detail: fmt.Sprintf(`notify: %s, %s, "Ops Slack" → %s, %s`, e, s, e, s),
					Stage:  &NotifyStage{Channels: []string{emailName, slackName}}},
				{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_managed")},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := Observed{Project: shopProject(strPtr("pol_managed")), Channels: tt.channels,
				Policies: []apiclient.Policy{serverManaged("pol_managed", tt.stage)}}
			assertChanges(t, mustPlanNotify(t, cfg, obs, false), tt.want)
		})
	}
}

func TestPlan_NotifyStageShapeIsCompared(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail), oncallFor("Backend Team"))
	emailName, e := shopChannelName("email", notifyEmail), notifyTag("email", notifyEmail)
	managed := func(edit func(*apiclient.Policy)) apiclient.Policy {
		p := serverManaged("pol_managed", []string{"ch_email"}, "rot_backend")
		edit(&p)
		return p
	}
	tests := []struct {
		name   string
		policy apiclient.Policy
		have   string
	}{
		{"a second stage", managed(func(p *apiclient.Policy) {
			p.Stages = append(p.Stages, apiclient.PolicyStage{DelaySeconds: 300, ChannelIDs: []string{"ch_email"}})
		}), e + `, oncall "Backend Team"; after 5m: ` + e},
		{"no stage", managed(func(p *apiclient.Policy) { p.Stages = nil }), "no stage"},
		{"a delay", managed(func(p *apiclient.Policy) { p.Stages[0].DelaySeconds = 60 }), "after 1m: " + e + `, oncall "Backend Team"`},
		{"a user", managed(func(p *apiclient.Policy) { p.Stages[0].UserIDs = []string{"u_1"} }), e + `, oncall "Backend Team", user u_1`},
		{"a minimum severity", managed(func(p *apiclient.Policy) { p.Stages[0].MinSeverity = "critical" }), e + `, oncall "Backend Team" (critical and above)`},
		{"an on-call offset", managed(func(p *apiclient.Policy) { p.Stages[0].OnCallTargets[0].Offset = 1 }), e + `, oncall "Backend Team" +1`},
		{"a rotation no longer listed", managed(func(p *apiclient.Policy) { p.Stages[0].OnCallTargets[0].RotationID = "rot_gone" }), e + ", oncall rot_gone (gone)"},
		{"a channel listed twice", managed(func(p *apiclient.Policy) { p.Stages[0].ChannelIDs = []string{"ch_email", "ch_email"} }), e + ", " + e + `, oncall "Backend Team"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := Observed{
				Project:   shopProject(strPtr("pol_managed")),
				Channels:  []apiclient.Channel{serverChannel("ch_email", "email", notifyEmail, planT0)},
				Policies:  []apiclient.Policy{tt.policy},
				Rotations: shopRotations,
			}
			assertChanges(t, mustPlanNotify(t, cfg, obs, false), []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpUpdate, Kind: KindPolicy, Name: managedName, ID: "pol_managed",
					Detail: "notify: " + tt.have + " → " + e + `, oncall "Backend Team"`,
					Stage:  &NotifyStage{Channels: []string{emailName}, Rotations: []string{"rot_backend"}}},
				{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_managed")},
			})
		})
	}
}

// Ruling 21: of several policies named kissops:<slug>, the one linked to the
// project is managed, else the lowest id; the others are only reported, even
// with prune — the API cannot delete a policy. Of several channels of one
// managed name, the oldest is kept and the others deleted.
func TestPlan_NotifyDuplicatesAdoptOneAndReportPolicies(t *testing.T) {
	cfg := notifyOnly(emailTo(notifyEmail))
	emailName, e := shopChannelName("email", notifyEmail), notifyTag("email", notifyEmail)
	channels := []apiclient.Channel{
		serverChannel("ch_email_newer", "email", notifyEmail, minutesAfterT0(1)),
		serverChannel("ch_email", "email", notifyEmail, planT0),
	}
	matching := func(id string) apiclient.Policy { return serverManaged(id, []string{"ch_email"}) }
	stale := func(id string) apiclient.Policy { return serverManaged(id, []string{"ch_gone"}) }
	tests := []struct {
		name     string
		linked   *string
		policies []apiclient.Policy
		want     []Change
	}{
		{
			name:     "the policy linked to the project",
			linked:   strPtr("pol_b"),
			policies: []apiclient.Policy{stale("pol_a"), matching("pol_b"), stale("pol_c")},
			want: []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpNoop, Kind: KindPolicy, Name: managedName, ID: "pol_b"},
				{Op: OpNoop, Kind: KindPolicyLink, Name: managedName, PolicyID: strPtr("pol_b")},
				{Op: OpUndeclared, Kind: KindPolicy, Name: managedName, ID: "pol_a"},
				{Op: OpUndeclared, Kind: KindPolicy, Name: managedName, ID: "pol_c"},
				{Op: OpDelete, Kind: KindChannel, Name: emailName, ID: "ch_email_newer"},
			},
		},
		{
			name:     "else the lowest id",
			linked:   strPtr("pol_backend"),
			policies: []apiclient.Policy{matching("pol_b"), backendPolicy, stale("pol_a")},
			want: []Change{
				shopNoop,
				{Op: OpNoop, Kind: KindChannel, Name: emailName, ID: "ch_email"},
				{Op: OpUpdate, Kind: KindPolicy, Name: managedName, ID: "pol_a",
					Detail: "notify: channel ch_gone (gone) → " + e, Stage: &NotifyStage{Channels: []string{emailName}}},
				{Op: OpUpdate, Kind: KindPolicyLink, Name: managedName, Detail: "policy: Backend → kissops:shop", PolicyID: strPtr("pol_a")},
				{Op: OpUndeclared, Kind: KindPolicy, Name: managedName, ID: "pol_b"},
				{Op: OpDelete, Kind: KindChannel, Name: emailName, ID: "ch_email_newer"},
			},
		},
	}
	for _, tt := range tests {
		for _, prune := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/prune=%v", tt.name, prune), func(t *testing.T) {
				obs := Observed{Project: shopProject(tt.linked), Channels: channels, Policies: tt.policies}
				assertChanges(t, mustPlanNotify(t, cfg, obs, prune), tt.want)
			})
		}
	}
}

func TestPlan_NotifyAbsentLeavesChannelsAndPolicies(t *testing.T) {
	obs := Observed{
		Project:  shopProject(strPtr("pol_managed")),
		Channels: []apiclient.Channel{serverChannel("ch_email", "email", notifyEmail, planT0)},
		Policies: []apiclient.Policy{serverManaged("pol_managed", []string{"ch_email"})},
	}
	assertChanges(t, mustPlan(t, routingKeysOnly(), obs, true), []Change{shopNoop})
}
