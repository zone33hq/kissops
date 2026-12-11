// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package bus

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

type fakeErrorStore struct{ ingested []domain.ErrorEvent }

func (f *fakeErrorStore) IngestError(ctx context.Context, e *domain.ErrorEvent) error {
	f.ingested = append(f.ingested, *e)
	return nil
}
func (f *fakeErrorStore) GetErrorGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey string) (*domain.ErrorGroup, error) {
	return nil, domain.ErrNotImplemented
}
func (f *fakeErrorStore) GetGroupByKey(context.Context, domain.OrgID, string, []domain.ProjectID) (*domain.ErrorGroup, error) {
	return nil, domain.ErrNotImplemented
}
func (f *fakeErrorStore) ListErrorGroups(ctx context.Context, q domain.ErrorGroupQuery) ([]domain.ErrorGroup, error) {
	return nil, domain.ErrNotImplemented
}
func (f *fakeErrorStore) ListErrorEvents(ctx context.Context, q domain.ErrorEventQuery) ([]domain.ErrorEvent, error) {
	return nil, domain.ErrNotImplemented
}
func (f *fakeErrorStore) CountErrorsInWindow(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since, until time.Time) (int64, error) {
	return 0, domain.ErrNotImplemented
}
func (f *fakeErrorStore) CountErrorsInWindowByPlatform(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, platform string, since, until time.Time) (int64, error) {
	return 0, domain.ErrNotImplemented
}
func (f *fakeErrorStore) UpdateGroupStatus(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKey, status string) error {
	return domain.ErrNotImplemented
}
func (f *fakeErrorStore) LastEventBeforePerGroup(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, groupKeys []string, cutoff time.Time) (map[string]time.Time, error) {
	return nil, nil
}
func (f *fakeErrorStore) ListProjectReleases(ctx context.Context, orgID domain.OrgID, projectID domain.ProjectID, since time.Time, limit int) ([]domain.ProjectRelease, error) {
	return nil, nil
}
func (f *fakeErrorStore) SetGroupAssignee(context.Context, domain.OrgID, domain.ProjectID, string, *domain.UserID) error {
	return domain.ErrNotImplemented
}
func (f *fakeErrorStore) SetGroupSnooze(context.Context, domain.OrgID, domain.ProjectID, string, *time.Time) error {
	return domain.ErrNotImplemented
}
func (f *fakeErrorStore) SetGroupIssueURL(context.Context, domain.OrgID, domain.ProjectID, string, string) error {
	return domain.ErrNotImplemented
}
func (f *fakeErrorStore) SetGroupAlertRule(context.Context, domain.OrgID, domain.ProjectID, string, *int, *int, *domain.RoutingKeyID) error {
	return domain.ErrNotImplemented
}
func (f *fakeErrorStore) ListGroupsWithThreshold(context.Context, domain.OrgID, time.Time) ([]domain.ErrorGroup, error) {
	return nil, nil
}
func (f *fakeErrorStore) CountGroupEventsSince(context.Context, domain.OrgID, domain.ProjectID, string, time.Time) (int64, error) {
	return 0, nil
}
func (f *fakeErrorStore) RecordErrorTimeline(context.Context, domain.OrgID, domain.ProjectID, string, string, *domain.UserID, *domain.UserID, string, time.Time) error {
	return nil
}
func (f *fakeErrorStore) ListErrorTimeline(context.Context, domain.OrgID, domain.ProjectID, string, int) ([]domain.ErrorGroupTimelineEntry, error) {
	return nil, nil
}

func TestInMemory_PublishError_CallsStore(t *testing.T) {
	es := &fakeErrorStore{}
	b := NewInMemory(es)
	e := &domain.ErrorEvent{ID: "evt_1", GroupKey: "g1"}
	if err := b.PublishError(context.Background(), e); err != nil {
		t.Fatalf("PublishError: %v", err)
	}
	if len(es.ingested) != 1 || es.ingested[0].ID != "evt_1" {
		t.Fatalf("store not called or called incorrectly: %+v", es.ingested)
	}
}

func TestInMemory_OtherPublishMethodsReturnNotImplemented(t *testing.T) {
	b := NewInMemory(&fakeErrorStore{})
	if err := b.PublishLogs(context.Background(), nil); !errors.Is(err, domain.ErrNotImplemented) {
		t.Fatalf("PublishLogs: want ErrNotImplemented, got %v", err)
	}
	if err := b.PublishMetrics(context.Background(), nil); !errors.Is(err, domain.ErrNotImplemented) {
		t.Fatalf("PublishMetrics: want ErrNotImplemented, got %v", err)
	}
	if err := b.PublishPing(context.Background(), nil); !errors.Is(err, domain.ErrNotImplemented) {
		t.Fatalf("PublishPing: want ErrNotImplemented, got %v", err)
	}
	if err := b.PublishTransaction(context.Background(), nil); !errors.Is(err, domain.ErrNotImplemented) {
		t.Fatalf("PublishTransaction: want ErrNotImplemented, got %v", err)
	}
}

func TestInMemory_PublishTransaction(t *testing.T) {
	store := &fakeTxStore{}
	b := NewInMemory(nil).WithTransactionStore(store)
	tx := &domain.TransactionEvent{ID: "t1", Name: "GET /x"}
	if err := b.PublishTransaction(context.Background(), tx); err != nil {
		t.Fatal(err)
	}
	if store.got == nil || store.got.ID != "t1" {
		t.Fatalf("not captured: %+v", store.got)
	}
}

type fakeTxStore struct{ got *domain.TransactionEvent }

func (f *fakeTxStore) IngestTransaction(_ context.Context, t *domain.TransactionEvent) error {
	f.got = t
	return nil
}
func (f *fakeTxStore) ListEndpointStats(context.Context, domain.EndpointStatQuery) ([]domain.EndpointStat, error) {
	return nil, nil
}
func (f *fakeTxStore) RollupTransactionsBefore(context.Context, time.Time) error { return nil }

func TestInMemory_PublishLogs(t *testing.T) {
	store := &fakeLogStore{}
	b := NewInMemory(nil).WithLogStore(store)
	if err := b.PublishLogs(context.Background(), []domain.LogEvent{{Raw: []byte("hi")}}); err != nil {
		t.Fatal(err)
	}
	if len(store.got) != 1 {
		t.Fatalf("len=%d", len(store.got))
	}
}

func TestInMemory_PublishPing(t *testing.T) {
	store := &fakePingStore{}
	b := NewInMemory(nil).WithPingStore(store)
	if err := b.PublishPing(context.Background(), &domain.PingEvent{MonitorID: "m1"}); err != nil {
		t.Fatal(err)
	}
	if store.got == nil || store.got.MonitorID != "m1" {
		t.Fatalf("not captured")
	}
}

type fakeLogStore struct{ got []domain.LogEvent }

func (f *fakeLogStore) IngestLogs(_ context.Context, b []domain.LogEvent) error {
	f.got = append(f.got, b...)
	return nil
}
func (f *fakeLogStore) SearchLogs(context.Context, domain.LogQuery) ([]domain.LogEvent, error) {
	return nil, nil
}
func (f *fakeLogStore) CountLogsInWindow(context.Context, domain.OrgID, domain.ProjectID, time.Time, time.Time) (int64, error) {
	return 0, nil
}
func (f *fakeLogStore) ContextLogs(context.Context, domain.ContextQuery) ([]domain.LogEvent, error) {
	return nil, nil
}
func (f *fakeLogStore) ListSealedHotDays(context.Context, domain.OrgID, time.Time) ([]domain.LogPartition, error) {
	return nil, nil
}
func (f *fakeLogStore) DropHotPartition(context.Context, domain.LogPartition) error { return nil }

type fakePingStore struct{ got *domain.PingEvent }

func (f *fakePingStore) RecordPing(_ context.Context, p *domain.PingEvent) error {
	f.got = p
	return nil
}
func (f *fakePingStore) LastPing(context.Context, domain.OrgID, domain.PingMonitorID) (*domain.PingEvent, error) {
	return nil, nil
}
func (f *fakePingStore) RecentPings(context.Context, domain.OrgID, domain.PingMonitorID, int) ([]domain.PingEvent, error) {
	return nil, nil
}
func (f *fakePingStore) UptimeWindowsForOrg(context.Context, domain.OrgID, time.Time, time.Time) (map[domain.PingMonitorID]domain.UptimeWindow, error) {
	return nil, nil
}
func (f *fakePingStore) UptimeDaysForMonitor(context.Context, domain.OrgID, domain.PingMonitorID, time.Time, time.Time) ([]domain.UptimeDay, error) {
	return nil, nil
}
func (f *fakePingStore) RollupPingsBetween(context.Context, time.Time, time.Time) error {
	return nil
}
func (f *fakePingStore) HasPingRollup(context.Context, domain.OrgID) (bool, error) {
	return false, nil
}
func (f *fakePingStore) ListPingEventsSince(context.Context, domain.OrgID, domain.PingMonitorID, time.Time) ([]domain.PingEvent, error) {
	return nil, nil
}
func (f *fakePingStore) ListLatePings(context.Context, domain.OrgID, time.Time) ([]domain.PingMonitor, error) {
	return nil, nil
}

func (f *fakeTxStore) RollupTransactionsBetween(context.Context, time.Time, time.Time) error {
	return nil
}

func (f *fakeTxStore) IngestTransactionBatch(context.Context, []*domain.TransactionEvent) error {
	return nil
}

func (f *fakeErrorStore) BucketErrorsForGroups(context.Context, domain.OrgID, domain.ProjectID, []string, time.Time, time.Time, int) (map[string][]uint32, error) {
	return nil, nil
}
