// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// NotifyStage is the one stage alerts.notify gives the managed policy: delay
// 0, its channels, and whoever is on call in its rotations (offset 0).
// Channels are named, not identified: one created by the same run only gets
// its id then. Rotations are ids.
type NotifyStage struct {
	Channels  []string
	Rotations []string
}

// managedPolicyName is the policy alerts.notify manages for a project.
func managedPolicyName(slug string) string { return "kissops:" + slug }

// managedChannelName is the channel of a notify target:
// kissops:<slug>:<kind>:<sha8>. A changed value or param is a new channel,
// never an edited one.
func managedChannelName(slug, kind, value string, params map[string]string) string {
	return managedPolicyName(slug) + ":" + channelTag(kind, value, params)
}

// channelTag shows a notify target without its value or params, which may be
// a secret or an email address: its kind and the first 8 hex characters of
// sha256(kind + "\x00" + value + "\x00" + each param, key=value, sorted by
// key). A changed param — a url_fixed preset's topic or server, say — hashes
// to a different tag, so it is planned as a new channel rather than an edit.
func channelTag(kind, value string, params map[string]string) string {
	var b strings.Builder
	b.WriteString(kind)
	b.WriteByte(0)
	b.WriteString(value)
	for _, k := range slices.Sorted(maps.Keys(params)) {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(params[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return kind + ":" + hex.EncodeToString(sum[:4])
}

// channelRequest is the channel the API creates for an email or webhook
// target. Slack, Discord and Teams (and every other registered preset) are
// webhook presets of the same name; a plain webhook is the custom preset. A
// url_fixed preset (ntfy, pushover, …) builds its own URL from Params, which
// the server takes verbatim.
func channelRequest(name string, t NotifyTarget) apiclient.ChannelReq {
	switch t.Kind {
	case "email":
		return apiclient.ChannelReq{Name: name, Kind: "email", ToAddress: t.Value}
	case "webhook":
		return apiclient.ChannelReq{Name: name, Kind: "webhook", Preset: "custom", URL: t.Value}
	}
	return apiclient.ChannelReq{Name: name, Kind: "webhook", Preset: t.Kind, URL: t.Value, Params: t.Params}
}

// notify plans alerts.notify: a channel per email or webhook target, in
// declaration order, then the managed policy and the project's link to it.
//
// The managed channels are those named kissops:<slug>:…; of several of one
// name, the oldest is kept. Every other managed channel is deleted, whatever
// prune says — it belongs to notify — as an extra, so after the policy stops
// naming it.
func (p *planner) notify(slug string, targets []NotifyTarget) {
	prefix := managedPolicyName(slug) + ":"
	var managed []apiclient.Channel
	for _, ch := range p.obs.Channels {
		if strings.HasPrefix(ch.Name, prefix) {
			managed = append(managed, ch)
		}
	}
	managed, byName := byNameOldestFirst(managed, func(ch apiclient.Channel) (string, time.Time, string) {
		return ch.Name, ch.CreatedAt, ch.ID
	})

	var stage NotifyStage
	var want []string    // the targets as a Detail shows them
	var keptIDs []string // the ids of the listed channels the stage names
	creates := false
	for _, t := range targets {
		if t.Kind == "oncall" {
			if id, ok := p.rotationID(t.Value); ok {
				stage.Rotations = append(stage.Rotations, id)
			}
			want = append(want, "oncall "+strconv.Quote(t.Value))
			continue
		}
		tag := channelTag(t.Kind, t.Value, t.Params)
		name := prefix + tag
		stage.Channels = append(stage.Channels, name)
		want = append(want, tag)
		if same := byName[name]; len(same) > 0 {
			p.declare(Change{Op: OpNoop, Kind: KindChannel, Name: name, ID: same[0].ID})
			keptIDs = append(keptIDs, same[0].ID)
			continue
		}
		req := channelRequest(name, t)
		p.declare(Change{Op: OpCreate, Kind: KindChannel, Name: name, Channel: &req})
		creates = true
	}
	for _, ch := range managed {
		if !slices.Contains(stage.Channels, ch.Name) || byName[ch.Name][0].ID != ch.ID {
			p.extras = append(p.extras, Change{Op: OpDelete, Kind: KindChannel, Name: ch.Name, ID: ch.ID})
		}
	}

	p.managedPolicy(managedPolicyName(slug), stage, want, keptIDs, creates)
}

// managedPolicy plans the policy notify manages and the project's link to it.
// It is updated unless its stages already are stage: a channel still to be
// created is never among them. Of several policies of its name — the API
// lists no creation time, and deletes none — the one linked to the project is
// managed, else the lowest id; the others are reported undeclared, prune or
// not.
func (p *planner) managedPolicy(name string, stage NotifyStage, want, keptIDs []string, creates bool) {
	var linked *string
	if p.obs.Project != nil {
		linked = p.obs.Project.PolicyID
	}
	notLinked := func(pol apiclient.Policy) bool { return linked == nil || pol.ID != *linked }
	var same []apiclient.Policy
	for _, pol := range p.obs.Policies {
		if pol.Name == name {
			same = append(same, pol)
		}
	}
	slices.SortFunc(same, func(a, b apiclient.Policy) int {
		return cmp.Or(compareBool(notLinked(a), notLinked(b)), strings.Compare(a.ID, b.ID))
	})

	link := Change{Op: OpNoop, Kind: KindPolicyLink, Name: name}
	if len(same) == 0 {
		p.declare(Change{Op: OpCreate, Kind: KindPolicy, Name: name, Detail: "notify " + targetList(want), Stage: &stage})
	} else {
		pol := same[0]
		c := Change{Op: OpNoop, Kind: KindPolicy, Name: name, ID: pol.ID}
		if creates || !stageMatches(pol.Stages, keptIDs, stage.Rotations) {
			c.Op, c.Stage = OpUpdate, &stage
			c.Detail = "notify: " + p.describeStages(pol.Stages, name+":") + " → " + targetList(want)
		}
		p.declare(c)
		link.PolicyID = &pol.ID
		for _, dup := range same[1:] {
			p.extras = append(p.extras, Change{Op: OpUndeclared, Kind: KindPolicy, Name: name, ID: dup.ID})
		}
	}
	// A policy still to be created has no id yet: the run links the one it
	// creates.
	if link.PolicyID == nil || linked == nil || *linked != *link.PolicyID {
		link.Op = OpUpdate
		link.Detail = fmt.Sprintf("policy: %s → %s", p.policyName(linked), name)
	}
	p.declare(link)
}

// rotationID resolves an oncall target to the one rotation of that exact name.
func (p *planner) rotationID(name string) (string, bool) {
	var ids []string
	for _, r := range p.obs.Rotations {
		if r.Name == name {
			ids = append(ids, r.ID)
		}
	}
	switch len(ids) {
	case 0:
		p.fail("on-call rotation %q not found", name)
		return "", false
	case 1:
		return ids[0], true
	}
	p.fail("on-call rotation name %q is ambiguous (%d rotations)", name, len(ids))
	return "", false
}

// stageMatches reports whether stages are already the one stage notify
// wants: notifyShaped, with exactly channelIDs and rotationIDs, in any order.
// A channel the server no longer lists is not among channelIDs, so a stage
// naming one never matches.
func stageMatches(stages []apiclient.PolicyStage, channelIDs, rotationIDs []string) bool {
	if !notifyShaped(stages) {
		return false
	}
	var rotations []string
	for _, oc := range stages[0].OnCallTargets {
		rotations = append(rotations, oc.RotationID)
	}
	return sameElements(stages[0].ChannelIDs, channelIDs) && sameElements(rotations, rotationIDs)
}

// notifyShaped reports whether stages have the shape of the policy notify
// manages: one stage, delay 0, no user, no minimum severity, and every on-call
// target at offset 0.
func notifyShaped(stages []apiclient.PolicyStage) bool {
	if len(stages) != 1 {
		return false
	}
	st := stages[0]
	return st.DelaySeconds == 0 && len(st.UserIDs) == 0 && st.MinSeverity == "" &&
		!slices.ContainsFunc(st.OnCallTargets, func(oc apiclient.OnCallTarget) bool { return oc.Offset != 0 })
}

// sameElements reports whether a and b hold the same strings as many times
// each, in any order.
func sameElements(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// describeStages shows a policy's stages for the Detail of its update: this
// project's managed channels by tag, other channels by name, rotations by
// name, and what the server no longer lists by id.
func (p *planner) describeStages(stages []apiclient.PolicyStage, managedPrefix string) string {
	if len(stages) == 0 {
		return "no stage"
	}
	parts := make([]string, len(stages))
	for i, st := range stages {
		var targets []string
		for _, id := range st.ChannelIDs {
			targets = append(targets, p.channelLabel(id, managedPrefix))
		}
		for _, oc := range st.OnCallTargets {
			target := "oncall " + p.rotationLabel(oc.RotationID)
			if oc.Offset != 0 {
				target += fmt.Sprintf(" +%d", oc.Offset)
			}
			targets = append(targets, target)
		}
		for _, uid := range st.UserIDs {
			targets = append(targets, "user "+uid)
		}
		s := targetList(targets)
		if st.DelaySeconds != 0 {
			s = "after " + formatSeconds(st.DelaySeconds) + ": " + s
		}
		if st.MinSeverity != "" {
			s += " (" + st.MinSeverity + " and above)"
		}
		parts[i] = s
	}
	return strings.Join(parts, "; ")
}

func (p *planner) channelLabel(id, managedPrefix string) string {
	i := slices.IndexFunc(p.obs.Channels, func(ch apiclient.Channel) bool { return ch.ID == id })
	switch {
	case i < 0:
		return "channel " + id + " (gone)"
	case strings.HasPrefix(p.obs.Channels[i].Name, managedPrefix):
		return strings.TrimPrefix(p.obs.Channels[i].Name, managedPrefix)
	}
	return strconv.Quote(p.obs.Channels[i].Name)
}

func (p *planner) rotationLabel(id string) string {
	if i := slices.IndexFunc(p.obs.Rotations, func(r apiclient.Rotation) bool { return r.ID == id }); i >= 0 {
		return strconv.Quote(p.obs.Rotations[i].Name)
	}
	return id + " (gone)"
}

func targetList(targets []string) string {
	if len(targets) == 0 {
		return "nobody"
	}
	return strings.Join(targets, ", ")
}
