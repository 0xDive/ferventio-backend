package eventinbox

import (
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func testInbox(store domain.EventSubInboxRepository, process func(string, domain.EventSubEnvelope) error) *Inbox {
	return New(store, process, func(domain.AuditRecord) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestAcceptPersistsEvenWhenQueueIsFull(t *testing.T) {
	store := memory.NewDeliveryStore()
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { return nil })
	inbox.queue = make(chan domain.EventSubInboxRecord, 1)
	envelope := domain.EventSubEnvelope{}
	if err := inbox.Accept("one", envelope, Webhook); err != nil {
		t.Fatal(err)
	}
	if err := inbox.Accept("two", envelope, UserChat); err != nil {
		t.Fatal(err)
	}
	if got := len(readInbox(t, inbox)); got != 2 || len(inbox.queue) != 1 {
		t.Fatalf("durable records=%d queued=%d", got, len(inbox.queue))
	}
	if _, reserved := inbox.inFlight["two"]; reserved {
		t.Fatal("queue-full record leaked a reservation")
	}
	inbox.handle(<-inbox.queue)
	inbox.drain()
	select {
	case record := <-inbox.queue:
		if record.MessageID != "two" {
			t.Fatalf("drainer scheduled %q instead of the waiting record", record.MessageID)
		}
	default:
		t.Fatal("durable waiting record was not recovered by the drainer")
	}
}

func TestDuplicateIngressCannotBypassBackoff(t *testing.T) {
	store := memory.NewDeliveryStore()
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { return errors.New("temporary") })
	envelope := domain.EventSubEnvelope{}
	if err := inbox.Accept("event", envelope, Webhook); err != nil {
		t.Fatal(err)
	}
	inbox.handle(<-inbox.queue)
	records := readInbox(t, inbox)
	if len(records) != 1 || records[0].AttemptCount != 1 || records[0].LastError != "temporary" {
		t.Fatalf("failed transition not saved: %+v", records)
	}
	// Use a future failure time so the cross-transport duplicate cannot become
	// eligible merely because the test runner was slow.
	if err := store.MarkEventSubFailed("event", errors.New("temporary"), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := inbox.Accept("event", envelope, UserChat); err != nil {
		t.Fatal(err)
	}
	if len(inbox.queue) != 0 || len(readInbox(t, inbox)) != 1 {
		t.Fatal("duplicate ingress bypassed persisted retry state")
	}
	record := readInbox(t, inbox)[0]
	if inbox.schedule(record, record.AvailableAt.Add(-time.Millisecond)) {
		t.Fatal("retry scheduled before available time")
	}
	if !inbox.schedule(record, record.AvailableAt) {
		t.Fatal("retry did not become available at the boundary")
	}
}

type blockingCompletionStore struct {
	domain.EventSubInboxRepository
	started chan struct{}
	release chan struct{}
}

func (s *blockingCompletionStore) CompleteEventSub(messageID string, completedAt time.Time) error {
	close(s.started)
	<-s.release
	return s.EventSubInboxRepository.CompleteEventSub(messageID, completedAt)
}

func TestReservationSurvivesDurableCompletion(t *testing.T) {
	store := &blockingCompletionStore{
		EventSubInboxRepository: memory.NewDeliveryStore(),
		started:                 make(chan struct{}),
		release:                 make(chan struct{}),
	}
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { return nil })
	envelope := domain.EventSubEnvelope{}
	if err := inbox.Accept("event", envelope, Webhook); err != nil {
		t.Fatal(err)
	}
	record := <-inbox.queue
	done := make(chan struct{})
	go func() {
		defer close(done)
		inbox.handle(record)
	}()
	<-store.started
	if inbox.schedule(record, time.Now().UTC()) {
		close(store.release)
		<-done
		t.Fatal("duplicate scheduled while completion was being persisted")
	}
	close(store.release)
	<-done
	if len(readInbox(t, inbox)) != 0 {
		t.Fatal("completed record remained durable")
	}
	if _, reserved := inbox.inFlight[record.MessageID]; reserved {
		t.Fatal("completed record retained its reservation")
	}
}

func TestProcessorPanicIsPersistedAsFailure(t *testing.T) {
	store := memory.NewDeliveryStore()
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { panic("test panic") })
	if err := inbox.Accept("event", domain.EventSubEnvelope{}, Webhook); err != nil {
		t.Fatal(err)
	}
	inbox.handle(<-inbox.queue)
	records := readInbox(t, inbox)
	if len(records) != 1 || records[0].LastError != "panic: test panic" || records[0].AttemptCount != 1 {
		t.Fatalf("panic transition not persisted: %+v", records)
	}
}

func TestManualRetryResetsAndSchedules(t *testing.T) {
	store := memory.NewDeliveryStore()
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { return errors.New("temporary") })
	if err := inbox.Accept("event", domain.EventSubEnvelope{}, UserChat); err != nil {
		t.Fatal(err)
	}
	inbox.handle(<-inbox.queue)
	if err := inbox.Retry("event"); err != nil {
		t.Fatal(err)
	}
	select {
	case record := <-inbox.queue:
		if record.AttemptCount != 0 || record.LastError != "" {
			t.Fatalf("retry was not reset: %+v", record)
		}
	default:
		t.Fatal("manual retry was not scheduled")
	}
}

type failingEnqueueStore struct {
	domain.EventSubInboxRepository
	err error
}

func (s failingEnqueueStore) EnqueueEventSub(string, domain.EventSubEnvelope, time.Time) (domain.EventSubInboxRecord, bool, error) {
	return domain.EventSubInboxRecord{}, false, s.err
}

func TestAcceptDoesNotScheduleWhenPersistenceFails(t *testing.T) {
	cause := errors.New("inbox unavailable")
	store := failingEnqueueStore{EventSubInboxRepository: memory.NewDeliveryStore(), err: cause}
	inbox := testInbox(store, nil)
	if err := inbox.Accept("event", domain.EventSubEnvelope{}, Webhook); !errors.Is(err, cause) {
		t.Fatalf("persistence error lost: %v", err)
	}
	if len(inbox.queue) != 0 || len(inbox.inFlight) != 0 {
		t.Fatal("unpersisted event was scheduled")
	}
}

func readInbox(t *testing.T, inbox *Inbox) []domain.EventSubInboxRecord {
	t.Helper()
	records, err := inbox.List(10)
	if err != nil {
		t.Fatal(err)
	}
	return records
}

type failingPendingStore struct {
	domain.EventSubInboxRepository
	err error
}

func (s *failingPendingStore) PendingEventSub(limit int, now time.Time) ([]domain.EventSubInboxRecord, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.EventSubInboxRepository.PendingEventSub(limit, now)
}

func TestDurableRetrySurvivesSchedulingReadFailure(t *testing.T) {
	store := &failingPendingStore{EventSubInboxRepository: memory.NewDeliveryStore()}
	inbox := testInbox(store, func(string, domain.EventSubEnvelope) error { return errors.New("temporary") })
	if err := inbox.Accept("event", domain.EventSubEnvelope{}, Webhook); err != nil {
		t.Fatal(err)
	}
	inbox.handle(<-inbox.queue)
	store.err = errors.New("read unavailable")
	if err := inbox.Retry("event"); err != nil {
		t.Fatalf("durable reset was reported as failed: %v", err)
	}
	inbox.drain()
	if len(inbox.queue) != 0 {
		t.Fatal("failed scan scheduled a record")
	}
	store.err = nil
	inbox.drain()
	select {
	case record := <-inbox.queue:
		if record.MessageID != "event" || record.AttemptCount != 0 {
			t.Fatalf("recovered retry: %+v", record)
		}
	default:
		t.Fatal("successful scan did not recover durable retry")
	}
}
