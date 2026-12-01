package application

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

const eventSubReplayWindow = 10 * time.Minute

type queuedEventSub struct {
	MessageID string
	Envelope  domain.EventSubEnvelope
}

func (s *Server) eventSubWebhook(w http.ResponseWriter, r *http.Request) {
	if s.cfg.EventSubSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "EventSub webhook is not configured")
		return
	}
	messageID := strings.TrimSpace(r.Header.Get("Twitch-Eventsub-Message-Id"))
	messageTimestamp := strings.TrimSpace(r.Header.Get("Twitch-Eventsub-Message-Timestamp"))
	signature := strings.TrimSpace(r.Header.Get("Twitch-Eventsub-Message-Signature"))
	if err := validateEventSubVerificationHeaders(messageID, messageTimestamp, signature); err != nil {
		if !s.enforceInvalidEventSubRateLimit(w, r) {
			return
		}
		s.auditInvalidEventSubVerification(boundedEventSubMessageID(messageID), err)
		writeError(w, http.StatusForbidden, "invalid EventSub signature")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.RequestBodyMaxBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid EventSub body")
		return
	}
	if err := verifyEventSubMessage(s.cfg.EventSubSecret, messageID, messageTimestamp, signature, body, time.Now().UTC()); err != nil {
		if !s.enforceInvalidEventSubRateLimit(w, r) {
			return
		}
		s.auditInvalidEventSubVerification(boundedEventSubMessageID(messageID), err)
		writeError(w, http.StatusForbidden, "invalid EventSub signature")
		return
	}

	var envelope domain.EventSubEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		writeError(w, http.StatusBadRequest, "invalid EventSub JSON")
		return
	}
	messageType := r.Header.Get("Twitch-Eventsub-Message-Type")
	switch messageType {
	case "webhook_callback_verification":
		if envelope.Challenge == "" {
			writeError(w, http.StatusBadRequest, "missing EventSub challenge")
			return
		}
		s.auditRecord(domain.AuditRecord{
			Action:  "eventsub.challenge",
			Status:  "ok",
			EventID: messageID,
			Detail:  envelope.Subscription.Type,
		})
		challenge := []byte(envelope.Challenge)
		// Twitch requires a raw challenge body and an explicit Content-Length.
		// Set it ourselves so a reverse proxy cannot turn the response into an
		// indeterminate/chunked response during callback verification.
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(challenge)))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(challenge)
	case "notification":
		now := time.Now().UTC()
		record, created, err := s.deliveries.EnqueueEventSub(messageID, envelope, now)
		if err != nil {
			s.log.Error("EventSub inbox persistence failed", "event_id", messageID, "error", err)
			s.auditRecord(domain.AuditRecord{Action: "eventsub.enqueue", Status: "persist_failed", EventID: messageID, Detail: err.Error()})
			writeError(w, http.StatusServiceUnavailable, "EventSub inbox is unavailable")
			return
		}
		if created {
			s.auditRecord(domain.AuditRecord{
				Action:    "eventsub.enqueue",
				Status:    "persisted",
				EventID:   messageID,
				ChannelID: envelope.ChannelID(),
				Detail:    envelope.Subscription.Type,
			})
		}
		if record.MessageID != "" && record.Status == domain.EventSubInboxStatusPending && !s.scheduleEventSub(record) {
			s.auditRecord(domain.AuditRecord{
				Action:  "eventsub.enqueue",
				Status:  "persisted_waiting",
				EventID: messageID,
				Detail:  envelope.Subscription.Type,
			})
		}
		// The event is already durable, so Twitch can safely stop retrying even if
		// all in-memory workers are momentarily busy. The inbox drainer will pick it up.
		w.WriteHeader(http.StatusNoContent)
	case "revocation":
		_, _ = s.deliveries.SeenEventSub(messageID, time.Now().UTC(), 24*time.Hour)
		s.log.Warn(
			"EventSub subscription revoked",
			"subscription_id", envelope.Subscription.ID,
			"type", envelope.Subscription.Type,
			"status", envelope.Subscription.Status,
		)
		s.auditRecord(domain.AuditRecord{
			Action:  "eventsub.revocation",
			Status:  envelope.Subscription.Status,
			EventID: messageID,
			Detail:  envelope.Subscription.Type + ":" + envelope.Subscription.ID,
		})
		s.requestEventSubReconcile()
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusBadRequest, "unsupported EventSub message type")
	}
}

func validateEventSubVerificationHeaders(messageID, rawTimestamp, signature string) error {
	if messageID == "" || rawTimestamp == "" || signature == "" {
		return errors.New("missing EventSub verification headers")
	}
	if len(messageID) > 128 || len(rawTimestamp) > 64 || len(signature) != len("sha256=")+sha256.Size*2 {
		return errors.New("invalid EventSub verification header length")
	}
	if !strings.HasPrefix(signature, "sha256=") {
		return errors.New("invalid EventSub signature format")
	}
	return nil
}

func verifyEventSubMessage(secret, messageID, rawTimestamp, signature string, body []byte, now time.Time) error {
	if messageID == "" || rawTimestamp == "" || !strings.HasPrefix(signature, "sha256=") {
		return errors.New("missing EventSub verification headers")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, rawTimestamp)
	if err != nil {
		return fmt.Errorf("invalid EventSub timestamp: %w", err)
	}
	if delta := now.Sub(timestamp); delta > eventSubReplayWindow || delta < -eventSubReplayWindow {
		return errors.New("EventSub timestamp is outside replay window")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(messageID))
	_, _ = mac.Write([]byte(rawTimestamp))
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	provided, err := hex.DecodeString(strings.TrimPrefix(signature, "sha256="))
	if err != nil || !hmac.Equal(expected, provided) {
		return errors.New("EventSub signature mismatch")
	}
	return nil
}

func (s *Server) runEventSubWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case queued := <-s.eventQueue:
			s.handleQueuedEventSub(queued)
		}
	}
}

func (s *Server) runEventSubInboxDrainer(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	drain := func() {
		for _, record := range s.deliveries.PendingEventSub(512, time.Now().UTC()) {
			_ = s.scheduleEventSub(record)
		}
	}
	drain()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			drain()
		}
	}
}

func (s *Server) scheduleEventSub(record domain.EventSubInboxRecord) bool {
	if record.MessageID == "" || record.Status != domain.EventSubInboxStatusPending || !s.reserveEventSub(record.MessageID) {
		return false
	}
	queued := queuedEventSub{MessageID: record.MessageID, Envelope: record.Envelope}
	select {
	case s.eventQueue <- queued:
		return true
	default:
		s.releaseEventSub(record.MessageID)
		return false
	}
}

func (s *Server) handleQueuedEventSub(queued queuedEventSub) {
	var processErr error
	defer func() {
		if recovered := recover(); recovered != nil {
			processErr = fmt.Errorf("panic: %v", recovered)
			s.log.Error("EventSub worker panic", "event_id", queued.MessageID, "value", recovered)
		}
		s.releaseEventSub(queued.MessageID)
		if processErr != nil {
			if err := s.deliveries.MarkEventSubFailed(queued.MessageID, processErr, time.Now().UTC()); err != nil {
				s.log.Error("EventSub retry state was not saved", "event_id", queued.MessageID, "error", err)
			}
			s.auditRecord(domain.AuditRecord{
				Action:  "eventsub.process",
				Status:  "failed",
				EventID: queued.MessageID,
				Detail:  processErr.Error(),
			})
			return
		}
		if err := s.deliveries.CompleteEventSub(queued.MessageID, time.Now().UTC()); err != nil {
			s.log.Error("EventSub completion was not saved", "event_id", queued.MessageID, "error", err)
			s.auditRecord(domain.AuditRecord{Action: "eventsub.process", Status: "completion_failed", EventID: queued.MessageID, Detail: err.Error()})
		}
	}()
	processErr = s.processEventSubNotification(queued.MessageID, queued.Envelope)
}

func (s *Server) processEventSubNotification(messageID string, envelope domain.EventSubEnvelope) error {
	var (
		channelID        string
		channelTitle     string
		channelCategory  string
		saveChannelState bool
		unlockChannel    func()
	)
	if envelope.Subscription.Type == "channel.update" {
		channelID = envelope.BroadcasterID()
		channelTitle, channelCategory = envelope.ChannelUpdate()
		lock := s.channelStateLock(channelID)
		lock.Lock()
		unlockChannel = lock.Unlock
		defer unlockChannel()

		titleChanged, gameChanged, initialized, err := s.deliveries.ChannelStateChanges(
			channelID,
			channelTitle,
			channelCategory,
		)
		if err != nil {
			return fmt.Errorf("inspect channel notification state: %w", err)
		}
		if initialized {
			if err := s.deliveries.SaveChannelState(channelID, channelTitle, channelCategory, time.Now().UTC()); err != nil {
				return fmt.Errorf("initialize channel notification state: %w", err)
			}
			s.auditRecord(domain.AuditRecord{
				Action:    "eventsub.process",
				Status:    "state_initialized",
				EventID:   messageID,
				ChannelID: channelID,
				Detail:    envelope.Subscription.Type,
			})
			return nil
		}
		if !titleChanged && !gameChanged {
			s.auditRecord(domain.AuditRecord{
				Action:    "eventsub.process",
				Status:    "unchanged",
				EventID:   messageID,
				ChannelID: channelID,
				Detail:    envelope.Subscription.Type,
			})
			return nil
		}
		envelope.Event["_ferventio_title_changed"] = titleChanged
		envelope.Event["_ferventio_game_changed"] = gameChanged
		saveChannelState = true
	}

	matched := 0
	var deliveryErrors []error
	for _, registration := range s.store.List() {
		notification, ok := domain.RouteEventSubNotification(
			messageID,
			envelope,
			registration,
			time.Now().UTC(),
		)
		if !ok {
			continue
		}
		matched++
		if err := s.deliverToRegistration(context.Background(), registration, notification); err != nil {
			deliveryErrors = append(deliveryErrors, fmt.Errorf("%s: %w", registration.InstallationID, err))
			s.log.Warn(
				"EventSub push delivery failed",
				"event_id", messageID,
				"installation", registration.InstallationID,
				"error", err,
			)
		}
	}
	if len(deliveryErrors) > 0 {
		s.auditRecord(domain.AuditRecord{
			Action:  "eventsub.process",
			Status:  "retry_pending",
			EventID: messageID,
			Detail:  fmt.Sprintf("type=%s matched=%d failed=%d", envelope.Subscription.Type, matched, len(deliveryErrors)),
		})
		return errors.Join(deliveryErrors...)
	}
	if saveChannelState {
		if err := s.deliveries.SaveChannelState(channelID, channelTitle, channelCategory, time.Now().UTC()); err != nil {
			return fmt.Errorf("save channel notification state: %w", err)
		}
	}
	s.auditRecord(domain.AuditRecord{
		Action:  "eventsub.process",
		Status:  "processed",
		EventID: messageID,
		Detail:  fmt.Sprintf("type=%s matched=%d", envelope.Subscription.Type, matched),
	})
	return nil
}

func (s *Server) channelStateLock(channelID string) *sync.Mutex {
	value, _ := s.channelStateLocks.LoadOrStore(channelID, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func boundedEventSubMessageID(value string) string {
	const maximum = 256
	value = strings.TrimSpace(value)
	if len(value) <= maximum {
		return value
	}
	return value[:maximum]
}
