// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// demoPlaylist is the canonical roster of placeholder responders the seed
// reaches for. Order matters: rotations created by SeedDemoOrg use this
// order, so primary is always Alice, secondary Bob, etc.
var demoPlaylist = []struct {
	First string
	Last  string
}{
	{"Alice", "Anders"},
	{"Bob", "Bautista"},
	{"Charlie", "Choi"},
	{"Daniel", "Dubois"},
	{"Emma", "Eklund"},
	{"Felix", "Fernandez"},
	{"Grace", "Gonzalez"},
	{"Henry", "Haddad"},
	{"Iris", "Ivanov"},
	{"Jack", "Jansen"},
	{"Kate", "Kowalski"},
	{"Liam", "Lindgren"},
}

// DefaultSeedOrgID is the org the demo seed targets when none is given: the
// single implicit org a self-hosted install bootstraps. Exported so callers can
// bind the storage tenant scope before invoking the seed.
const DefaultSeedOrgID = domain.OrgID("self")

// SeedDemoOrgConfig parameterises the demo seed. Zero values fall back to
// sensible defaults (12 users in org "self", 6-person rotation named
// "Backend Team", weekly Monday 09:00 Europe/Paris).
type SeedDemoOrgConfig struct {
	OrgID        domain.OrgID
	TargetUsers  int
	RotationName string
	RotationSize int
	Cadence      string // "weekly" | "daily"
	HandoffDay   string // weekly only; "monday".."sunday"
	HandoffTime  string // "HH:MM"
	Timezone     string // IANA
	EmailDomain  string // for synthetic emails, e.g. "example.com"
}

func (c *SeedDemoOrgConfig) defaults() {
	if c.OrgID == "" {
		c.OrgID = DefaultSeedOrgID
	}
	if c.TargetUsers == 0 {
		c.TargetUsers = 12
	}
	if c.RotationName == "" {
		c.RotationName = "Backend Team"
	}
	if c.RotationSize == 0 {
		c.RotationSize = 6
	}
	if c.Cadence == "" {
		c.Cadence = domain.RotationCadenceWeekly
	}
	if c.HandoffDay == "" {
		c.HandoffDay = "monday"
	}
	if c.HandoffTime == "" {
		c.HandoffTime = "09:00"
	}
	if c.Timezone == "" {
		c.Timezone = "Europe/Paris"
	}
	if c.EmailDomain == "" {
		c.EmailDomain = "acme-agency.com"
	}
}

// SeedDemoOrg tops up an existing org's membership to TargetUsers
// (creating users as needed) and ensures a rotation named RotationName
// exists with the first RotationSize people in alphabetical order.
//
// Idempotent: re-running on a populated org adds only the missing users
// and reuses the existing rotation by name. Safe to run multiple times.
//
// Constraints respected:
//   - Roster membership is tenant-scoped (uses MetaStore.CreateRotation,
//     which calls IsOrgMember for every roster entry).
//   - Users are created with no password — they can only be logged into
//     via magic link (which is fine for demo content; we don't need to
//     authenticate as them programmatically).
func SeedDemoOrg(ctx context.Context, meta domain.MetaStore, cfg SeedDemoOrgConfig) error {
	cfg.defaults()

	org, err := meta.GetOrg(ctx, cfg.OrgID)
	if err != nil {
		return fmt.Errorf("seed: get org %s: %w", cfg.OrgID, err)
	}
	if cfg.TargetUsers > len(demoPlaylist) {
		return fmt.Errorf("seed: TargetUsers %d exceeds playlist size %d", cfg.TargetUsers, len(demoPlaylist))
	}
	if cfg.RotationSize > cfg.TargetUsers {
		return fmt.Errorf("seed: RotationSize %d exceeds TargetUsers %d", cfg.RotationSize, cfg.TargetUsers)
	}

	// Index existing members by lowercased email so we don't double-create.
	memberships, err := meta.ListMembershipsForOrg(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("seed: list memberships: %w", err)
	}
	existingByEmail := map[string]domain.UserID{}
	for _, m := range memberships {
		u, err := meta.GetUserByID(ctx, m.UserID)
		if err != nil || u == nil {
			continue
		}
		existingByEmail[strings.ToLower(u.Email)] = u.ID
	}

	// Walk the playlist; for each slot up to TargetUsers, ensure a user +
	// membership exists. Collect the final ordered UserID list for the
	// rotation roster.
	now := time.Now().UTC()
	rosterIDs := make([]domain.UserID, 0, cfg.TargetUsers)
	created := 0
	for i := 0; i < cfg.TargetUsers; i++ {
		p := demoPlaylist[i]
		email := fmt.Sprintf("%s@%s", strings.ToLower(p.First), cfg.EmailDomain)
		if uid, ok := existingByEmail[email]; ok {
			rosterIDs = append(rosterIDs, uid)
			continue
		}
		uid := domain.UserID("u_" + randHex8())
		if err := meta.CreateUser(ctx, &domain.User{
			ID:        uid,
			Email:     email,
			CreatedAt: now,
			// PasswordHash deliberately nil — demo users log in via magic
			// link only. No way for them to take over a real account.
		}); err != nil {
			return fmt.Errorf("seed: create user %s: %w", email, err)
		}
		if err := meta.AddMembership(ctx, &domain.Membership{
			OrgID:    org.ID,
			UserID:   uid,
			Role:     "responder",
			JoinedAt: now,
			Source:   "demo_seed",
		}); err != nil {
			return fmt.Errorf("seed: add membership %s: %w", email, err)
		}
		rosterIDs = append(rosterIDs, uid)
		created++
	}
	log.Printf("seed: org=%s users now=%d (created %d this run)", org.ID, len(rosterIDs), created)

	// Ensure rotation exists (matched by name, case-insensitive). If not,
	// create it with the first RotationSize users as roster.
	rotations, err := meta.ListRotations(ctx, org.ID)
	if err != nil {
		return fmt.Errorf("seed: list rotations: %w", err)
	}
	var existing *domain.Rotation
	for i := range rotations {
		if strings.EqualFold(rotations[i].Name, cfg.RotationName) {
			r := rotations[i]
			existing = &r
			break
		}
	}

	// Compute anchor_at in UTC from cfg.HandoffDay + HandoffTime + Timezone.
	anchor, err := seedComputeAnchor(cfg.Cadence, cfg.HandoffDay, cfg.HandoffTime, cfg.Timezone, now)
	if err != nil {
		return fmt.Errorf("seed: compute anchor: %w", err)
	}
	roster := rosterIDs[:cfg.RotationSize]

	if existing == nil {
		rot := &domain.Rotation{
			ID:          domain.RotationID("rot_" + randHex8()),
			OrgID:       org.ID,
			Name:        cfg.RotationName,
			Cadence:     cfg.Cadence,
			HandoffDay:  cfg.HandoffDay,
			HandoffTime: cfg.HandoffTime,
			Timezone:    cfg.Timezone,
			AnchorAt:    anchor,
			UserIDs:     roster,
			CreatedAt:   now,
		}
		if err := meta.CreateRotation(ctx, rot); err != nil {
			return fmt.Errorf("seed: create rotation: %w", err)
		}
		log.Printf("seed: created rotation %s with %d-person roster", rot.ID, len(roster))
	} else {
		existing.UserIDs = roster
		existing.Cadence = cfg.Cadence
		existing.HandoffDay = cfg.HandoffDay
		existing.HandoffTime = cfg.HandoffTime
		existing.Timezone = cfg.Timezone
		existing.AnchorAt = anchor
		if err := meta.UpdateRotation(ctx, existing); err != nil {
			return fmt.Errorf("seed: update rotation: %w", err)
		}
		log.Printf("seed: updated rotation %s roster to %d people", existing.ID, len(roster))
	}
	return nil
}

// seedComputeAnchor mirrors the handler-level computeAnchor logic but lives
// in the seed module so we don't import web/handlers from cmd/kissops.
func seedComputeAnchor(cadence, handoffDay, handoffTime, tzName string, now time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return time.Time{}, err
	}
	var hh, mm int
	if _, err := fmt.Sscanf(handoffTime, "%d:%d", &hh, &mm); err != nil {
		return time.Time{}, err
	}
	nowLocal := now.In(loc)
	if cadence == domain.RotationCadenceDaily {
		anchor := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), hh, mm, 0, 0, loc)
		if anchor.After(nowLocal) {
			anchor = anchor.AddDate(0, 0, -1)
		}
		return anchor.UTC(), nil
	}
	dows := map[string]time.Weekday{
		"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday,
		"wednesday": time.Wednesday, "thursday": time.Thursday,
		"friday": time.Friday, "saturday": time.Saturday,
	}
	target, ok := dows[handoffDay]
	if !ok {
		return time.Time{}, fmt.Errorf("unknown handoff_day %q", handoffDay)
	}
	diff := int(nowLocal.Weekday()) - int(target)
	if diff < 0 {
		diff += 7
	}
	day := nowLocal.AddDate(0, 0, -diff)
	anchor := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, loc)
	if anchor.After(nowLocal) {
		anchor = anchor.AddDate(0, 0, -7)
	}
	return anchor.UTC(), nil
}

func randHex8() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
