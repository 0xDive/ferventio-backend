//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestDeliveryRetryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		checkDeliveryRetryContract(t, memory.NewDeliveryStore())
	})
	t.Run("postgres", func(t *testing.T) {
		checkDeliveryRetryContract(t, openIntegrationStorage(t, ""))
	})
}

func checkDeliveryRetryContract(t *testing.T, store domain.DeliveryRepository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	installation := fmt.Sprintf("contract-retry-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := store.DeleteForInstallation(installation); err != nil {
			t.Errorf("clean deliveries: %v", err)
		}
	})
	newRecord := func(suffix string, attempts int, expiresAt time.Time) domain.DeliveryRecord {
		t.Helper()
		record, created, err := store.Enqueue(domain.DeliveryRecord{
			ID:             installation + "-" + suffix,
			EventID:        suffix,
			InstallationID: installation,
			Notification:   domain.Notification{Title: "test", Body: "test"},
			AttemptCount:   attempts,
			CreatedAt:      now,
			AvailableAt:    now,
			ExpiresAt:      expiresAt,
		})
		if err != nil || !created {
			t.Fatalf("enqueue %s: created=%v err=%v", suffix, created, err)
		}
		return record
	}
	load := func(id string) domain.DeliveryRecord {
		t.Helper()
		for _, record := range store.ListDeliveries(1000) {
			if record.ID == id {
				return record
			}
		}
		t.Fatalf("delivery not found: %s", id)
		return domain.DeliveryRecord{}
	}

	record := newRecord("failures", 0, now.Add(time.Hour))
	delays := []time.Duration{1, 2, 4, 8, 16, 32, 64}
	at := now
	for index, seconds := range delays {
		if err := store.MarkFailed(record.ID, errors.New("temporary"), at); err != nil {
			t.Fatal(err)
		}
		got := load(record.ID)
		next := at.Add(seconds * time.Second)
		if got.AttemptCount != index+1 || got.Status != domain.DeliveryStatusPending || !got.AvailableAt.Equal(next) {
			t.Fatalf("failure %d: got %+v, want available at %v", index+1, got, next)
		}
		if pending := store.PendingForInstallation(installation, 10, next.Add(-time.Millisecond)); len(pending) != 0 {
			t.Fatalf("retry became available early: %+v", pending)
		}
		if pending := store.PendingForInstallation(installation, 10, next); len(pending) != 1 || pending[0].ID != record.ID {
			t.Fatalf("retry missing at scheduled time: %+v", pending)
		}
		at = next
	}
	if err := store.MarkFailed(record.ID, nil, at); err != nil {
		t.Fatal(err)
	}
	got := load(record.ID)
	if got.Status != domain.DeliveryStatusDead || got.AttemptCount != 8 || got.LastError != "" || !got.AvailableAt.Equal(at) {
		t.Fatalf("terminal failure: %+v", got)
	}

	sent := newRecord("sent-without-ack", 35, now.Add(time.Hour))
	if err := store.MarkSent(sent.ID, now); err != nil {
		t.Fatalf("high attempt count must not overflow: %v", err)
	}
	got = load(sent.ID)
	if got.AttemptCount != 36 || got.Status != domain.DeliveryStatusSent || !got.AvailableAt.Equal(now.Add(64*time.Second)) {
		t.Fatalf("bounded sent retry: %+v", got)
	}
	if err := store.Ack(installation, sent.EventID, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got = load(sent.ID); got.Status != domain.DeliveryStatusAcked {
		t.Fatalf("acknowledgement: %+v", got)
	}

	expiring := newRecord("expiry", 0, now.Add(time.Second))
	if err := store.MarkFailed(expiring.ID, nil, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got = load(expiring.ID); got.Status != domain.DeliveryStatusDead || got.AttemptCount != 1 {
		t.Fatalf("failure at expiry: %+v", got)
	}
}

func TestEventSubRetryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		checkEventSubRetryContract(t, memory.NewDeliveryStore())
	})
	t.Run("postgres", func(t *testing.T) {
		checkEventSubRetryContract(t, openIntegrationStorage(t, ""))
	})
}

func checkEventSubRetryContract(t *testing.T, store domain.DeliveryRepository) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	id := fmt.Sprintf("contract-inbox-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = store.CompleteEventSub(id, time.Now().UTC())
		if err := store.ForgetEventSub(id); err != nil {
			t.Errorf("clean EventSub deduplication: %v", err)
		}
	})
	envelope := domain.EventSubEnvelope{Event: map[string]any{"broadcaster_user_id": "123"}}
	envelope.Subscription.Type = "stream.online"
	record, created, err := store.EnqueueEventSub(id, envelope, now)
	if err != nil || !created || record.Status != domain.EventSubInboxStatusPending {
		t.Fatalf("enqueue inbox: created=%v err=%v record=%+v", created, err, record)
	}
	if _, created, err := store.EnqueueEventSub(id, envelope, now); err != nil || created {
		t.Fatalf("duplicate inbox: created=%v err=%v", created, err)
	}
	load := func() domain.EventSubInboxRecord {
		t.Helper()
		for _, item := range store.ListEventSubInbox(1000) {
			if item.MessageID == id {
				return item
			}
		}
		t.Fatal("inbox record not found")
		return domain.EventSubInboxRecord{}
	}

	at := now
	for index, seconds := range []time.Duration{1, 2, 4, 8, 16, 32, 64} {
		if err := store.MarkEventSubFailed(id, errors.New("temporary"), at); err != nil {
			t.Fatal(err)
		}
		got := load()
		next := at.Add(seconds * time.Second)
		if got.AttemptCount != index+1 || got.Status != domain.EventSubInboxStatusPending || !got.AvailableAt.Equal(next) {
			t.Fatalf("inbox failure %d: %+v", index+1, got)
		}
		at = next
	}
	if err := store.MarkEventSubFailed(id, nil, at); err != nil {
		t.Fatal(err)
	}
	if got := load(); got.Status != domain.EventSubInboxStatusDead || got.AttemptCount != 8 || got.LastError != "" {
		t.Fatalf("terminal inbox failure: %+v", got)
	}
	if err := store.RetryEventSub(id, at); err != nil {
		t.Fatal(err)
	}
	if got := load(); got.Status != domain.EventSubInboxStatusPending || got.AttemptCount != 0 || !got.AvailableAt.Equal(at) {
		t.Fatalf("manual retry: %+v", got)
	}
	if err := store.CompleteEventSub(id, at); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteEventSub(id, at); err != nil {
		t.Fatalf("idempotent completion: %v", err)
	}
	if _, created, err := store.EnqueueEventSub(id, envelope, at); err != nil || created {
		t.Fatalf("completed message was not deduplicated: created=%v err=%v", created, err)
	}
	if err := store.ForgetEventSub(id); err != nil {
		t.Fatalf("release deduplication: %v", err)
	}
	if _, created, err := store.EnqueueEventSub(id, envelope, at); err != nil || !created {
		t.Fatalf("released message cannot be enqueued: created=%v err=%v", created, err)
	}
}

func TestChannelStateRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		checkChannelStateContract(t, memory.NewDeliveryStore(), "test-channel")
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, "")
		id := fmt.Sprintf("contract-channel-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := store.pool.Exec(ctx, "DELETE FROM channel_notification_states WHERE channel_id = $1", id); err != nil {
				t.Errorf("clean channel state: %v", err)
			}
		})
		checkChannelStateContract(t, store, id)
	})
}

func checkChannelStateContract(t *testing.T, store domain.DeliveryRepository, id string) {
	t.Helper()
	now := time.Now().UTC()
	title, game, initialized, err := store.ChannelStateChanges(id, "title", "game")
	if err != nil || title || game || !initialized {
		t.Fatalf("initial channel state: title=%v game=%v initialized=%v err=%v", title, game, initialized, err)
	}
	if err := store.SaveChannelState(id, "title", "game", now); err != nil {
		t.Fatalf("save channel state: %v", err)
	}
	title, game, initialized, err = store.ChannelStateChanges(id, "title", "new-game")
	if err != nil || title || !game || initialized {
		t.Fatalf("saved channel state: title=%v game=%v initialized=%v err=%v", title, game, initialized, err)
	}
	title, game, initialized, err = store.UpdateChannelState(id, "new-title", "game", now)
	if err != nil || !title || game || initialized {
		t.Fatalf("update channel state: title=%v game=%v initialized=%v err=%v", title, game, initialized, err)
	}
	title, game, initialized, err = store.ChannelStateChanges(id, "new-title", "game")
	if err != nil || title || game || initialized {
		t.Fatalf("updated channel state: title=%v game=%v initialized=%v err=%v", title, game, initialized, err)
	}
}
