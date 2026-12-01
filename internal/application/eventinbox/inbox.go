// Package eventinbox owns durable EventSub ingestion, local scheduling and
// processing transitions. It knows neither HTTP nor the application's Server.
package eventinbox

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

const (
	queueCapacity = 1_024
	workerCount   = 4
	drainLimit    = 512
	drainInterval = 5 * time.Second
)

// Source identifies the ingress transport for the existing audit contract.
type Source uint8

const (
	Webhook Source = iota
	UserChat
)

type Inbox struct {
	store   domain.EventSubInboxRepository
	process func(string, domain.EventSubEnvelope) error
	audit   func(domain.AuditRecord)
	log     *slog.Logger

	queue    chan domain.EventSubInboxRecord
	mu       sync.Mutex
	inFlight map[string]struct{}
}

func New(
	store domain.EventSubInboxRepository,
	process func(string, domain.EventSubEnvelope) error,
	audit func(domain.AuditRecord),
	log *slog.Logger,
) *Inbox {
	return &Inbox{
		store:    store,
		process:  process,
		audit:    audit,
		log:      log,
		queue:    make(chan domain.EventSubInboxRecord, queueCapacity),
		inFlight: make(map[string]struct{}),
	}
}

// Accept persists before scheduling. A full local queue is not an ingestion
// failure: the durable drainer will schedule the record later.
func (i *Inbox) Accept(messageID string, envelope domain.EventSubEnvelope, source Source) error {
	record, created, err := i.store.EnqueueEventSub(messageID, envelope, time.Now().UTC())
	if err != nil {
		return err
	}
	action := "eventsub.enqueue"
	channelID := envelope.ChannelID()
	if source == UserChat {
		action = "eventsub.websocket.enqueue"
		channelID = envelope.BroadcasterID()
	}
	if created {
		i.audit(domain.AuditRecord{
			Action:    action,
			Status:    "persisted",
			EventID:   messageID,
			ChannelID: channelID,
			Detail:    envelope.Subscription.Type,
		})
	}
	if record.MessageID != "" && record.Status == domain.EventSubInboxStatusPending &&
		!i.schedule(record, time.Now().UTC()) && source == Webhook {
		i.audit(domain.AuditRecord{
			Action:  action,
			Status:  "persisted_waiting",
			EventID: messageID,
			Detail:  envelope.Subscription.Type,
		})
	}
	return nil
}

func (i *Inbox) List(limit int) ([]domain.EventSubInboxRecord, error) {
	return i.store.ListEventSubInbox(limit)
}

// Retry resets durable state before requesting local scheduling. A busy queue
// or an already active record does not make the persisted retry fail.
func (i *Inbox) Retry(messageID string) error {
	if err := i.store.RetryEventSub(messageID, time.Now().UTC()); err != nil {
		return err
	}
	i.audit(domain.AuditRecord{Action: "eventsub.retry", Status: "queued", EventID: messageID})
	now := time.Now().UTC()
	records, err := i.store.PendingEventSub(1_000, now)
	if err != nil {
		// The reset is durable; the next successful drainer scan will recover it.
		i.log.Warn("EventSub retry scheduling deferred", "event_id", messageID, "error", err)
		return nil
	}
	for _, record := range records {
		if record.MessageID == messageID {
			i.schedule(record, now)
			break
		}
	}
	return nil
}

// Run starts the bounded worker pool and drains persisted pending items until
// cancellation. Each worker holds its local reservation through the durable
// completion or failure transition.
func (i *Inbox) Run(ctx context.Context) {
	var workers sync.WaitGroup
	for range workerCount {
		workers.Go(func() { i.runWorker(ctx) })
	}
	workers.Go(func() { i.runDrainer(ctx) })
	workers.Wait()
}

func (i *Inbox) runWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case record := <-i.queue:
			i.handle(record)
		}
	}
}

func (i *Inbox) runDrainer(ctx context.Context) {
	ticker := time.NewTicker(drainInterval)
	defer ticker.Stop()
	i.drain()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			i.drain()
		}
	}
}

func (i *Inbox) drain() {
	now := time.Now().UTC()
	records, err := i.store.PendingEventSub(drainLimit, now)
	if err != nil {
		i.log.Warn("load pending EventSub inbox", "error", err)
		return
	}
	for _, record := range records {
		i.schedule(record, now)
	}
}

func (i *Inbox) schedule(record domain.EventSubInboxRecord, now time.Time) bool {
	if record.MessageID == "" || record.Status != domain.EventSubInboxStatusPending ||
		now.Before(record.AvailableAt) || !now.Before(record.ExpiresAt) {
		return false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, exists := i.inFlight[record.MessageID]; exists {
		return false
	}
	select {
	case i.queue <- record:
		i.inFlight[record.MessageID] = struct{}{}
		return true
	default:
		return false
	}
}

func (i *Inbox) release(messageID string) {
	i.mu.Lock()
	delete(i.inFlight, messageID)
	i.mu.Unlock()
}

func (i *Inbox) handle(record domain.EventSubInboxRecord) {
	defer i.release(record.MessageID)
	var processErr error
	defer func() {
		if recovered := recover(); recovered != nil {
			processErr = fmt.Errorf("panic: %v", recovered)
			i.log.Error("EventSub worker panic", "event_id", record.MessageID, "value", recovered)
		}
		if processErr != nil {
			if err := i.store.MarkEventSubFailed(record.MessageID, processErr, time.Now().UTC()); err != nil {
				i.log.Error("EventSub retry state was not saved", "event_id", record.MessageID, "error", err)
			}
			i.audit(domain.AuditRecord{
				Action:  "eventsub.process",
				Status:  "failed",
				EventID: record.MessageID,
				Detail:  processErr.Error(),
			})
			return
		}
		if err := i.store.CompleteEventSub(record.MessageID, time.Now().UTC()); err != nil {
			i.log.Error("EventSub completion was not saved", "event_id", record.MessageID, "error", err)
			i.audit(domain.AuditRecord{Action: "eventsub.process", Status: "completion_failed", EventID: record.MessageID, Detail: err.Error()})
		}
	}()
	processErr = i.process(record.MessageID, record.Envelope)
}
