package application

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestVerifyEventSubMessage(t *testing.T) {
	now := time.Date(2026, 7, 25, 10, 0, 0, 0, time.UTC)
	timestamp := now.Format(time.RFC3339Nano)
	body := []byte(`{"subscription":{"type":"stream.online"},"event":{}}`)
	signature := signEventSub("secret-value-1234", "message-1", timestamp, body)
	if err := verifyEventSubMessage("secret-value-1234", "message-1", timestamp, signature, body, now); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyEventSubMessage("secret-value-1234", "message-1", timestamp, signature, append(body, 'x'), now); err == nil {
		t.Fatal("modified body was accepted")
	}
	oldTimestamp := now.Add(-eventSubReplayWindow - time.Second).Format(time.RFC3339Nano)
	oldSignature := signEventSub("secret-value-1234", "message-2", oldTimestamp, body)
	if err := verifyEventSubMessage("secret-value-1234", "message-2", oldTimestamp, oldSignature, body, now); err == nil {
		t.Fatal("replayed timestamp was accepted")
	}
}

func TestEventSubWebhookChallengeResponse(t *testing.T) {
	secret := "eventsub-secret-value"
	now := time.Now().UTC()
	body := `{"challenge":"raw-challenge-value","subscription":{"id":"sub-challenge","type":"stream.online","version":"1","status":"webhook_callback_verification_pending","condition":{"broadcaster_user_id":"channel-1"}}}`
	messageID := "message-challenge"
	timestamp := now.Format(time.RFC3339Nano)
	server := &Server{
		cfg:        config.Config{EventSubSecret: secret, RequestBodyMaxBytes: 64 << 10},
		deliveries: memory.NewDeliveryStore(),
		audit:      memory.NewAuditStore(),
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	request := httptest.NewRequest(http.MethodPost, "/v1/eventsub/webhook", strings.NewReader(body))
	request.Header.Set("Twitch-Eventsub-Message-Id", messageID)
	request.Header.Set("Twitch-Eventsub-Message-Timestamp", timestamp)
	request.Header.Set("Twitch-Eventsub-Message-Signature", signEventSub(secret, messageID, timestamp, []byte(body)))
	request.Header.Set("Twitch-Eventsub-Message-Type", "webhook_callback_verification")
	response := httptest.NewRecorder()

	server.eventSubWebhook(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("challenge status = %d, body=%q", response.Code, response.Body.String())
	}
	if response.Body.String() != "raw-challenge-value" {
		t.Fatalf("challenge body = %q", response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "text/plain" {
		t.Fatalf("challenge Content-Type = %q", got)
	}
	if got := response.Header().Get("Content-Length"); got != "19" {
		t.Fatalf("challenge Content-Length = %q", got)
	}
}

func TestEventSubWebhookPersistsBeforeAcknowledgement(t *testing.T) {
	secret := "eventsub-secret-value"
	now := time.Now().UTC()
	body := `{"subscription":{"id":"sub-1","type":"stream.online","version":"1","status":"enabled","condition":{"broadcaster_user_id":"channel-1"}},"event":{"broadcaster_user_id":"channel-1","broadcaster_user_login":"channel"}}`
	messageID := "message-persisted"
	timestamp := now.Format(time.RFC3339Nano)
	server := newTestServer(Dependencies{
		Config:     config.Config{EventSubSecret: secret, RequestBodyMaxBytes: 64 << 10},
		Deliveries: memory.NewDeliveryStore(),
		Audit:      memory.NewAuditStore(),
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	request := httptest.NewRequest(http.MethodPost, "/v1/eventsub/webhook", strings.NewReader(body))
	request.Header.Set("Twitch-Eventsub-Message-Id", messageID)
	request.Header.Set("Twitch-Eventsub-Message-Timestamp", timestamp)
	request.Header.Set("Twitch-Eventsub-Message-Signature", signEventSub(secret, messageID, timestamp, []byte(body)))
	request.Header.Set("Twitch-Eventsub-Message-Type", "notification")
	response := httptest.NewRecorder()
	server.eventSubWebhook(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("webhook status = %d, body=%s", response.Code, response.Body.String())
	}
	items := server.deliveries.ListEventSubInbox(10)
	if len(items) != 1 || items[0].MessageID != messageID {
		t.Fatalf("durable inbox = %#v", items)
	}
}

func TestDesiredEventSubSubscriptionsHonorsPerChannelRules(t *testing.T) {
	cfg := config.Config{EventSubCallbackURL: "https://example.com/v1/eventsub/webhook", EventSubSecret: "secret-value-1234"}
	registration := domain.Registration{
		UserID:              "viewer-1",
		ChannelIDs:          []string{"channel-1", "channel-2"},
		ModeratorChannelIDs: []string{"channel-1", "channel-2"},
		NotificationRules:   []string{"automod_hold"},
		NotificationChannelRules: map[string][]string{
			"channel-1": {"__disabled__"},
		},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{
			"channel-2": time.Now().UTC().Add(time.Hour).UnixMilli(),
		},
	}
	subscriptions := desiredEventSubSubscriptions(cfg, []domain.Registration{registration})
	keys := make(map[string]bool, len(subscriptions))
	for _, subscription := range subscriptions {
		keys[eventSubSpecKey(subscription.Type, subscription.Version, subscription.Condition)] = true
	}
	disabled := eventSubSpecKey(
		"automod.message.hold",
		"2",
		map[string]string{"broadcaster_user_id": "channel-1", "moderator_user_id": "viewer-1"},
	)
	enabled := eventSubSpecKey(
		"automod.message.hold",
		"2",
		map[string]string{"broadcaster_user_id": "channel-2", "moderator_user_id": "viewer-1"},
	)
	if keys[disabled] {
		t.Fatalf("disabled channel subscription was created: %s", disabled)
	}
	if !keys[enabled] {
		t.Fatalf("inherited channel subscription missing: %s", enabled)
	}
}

func TestDesiredEventSubSubscriptions(t *testing.T) {
	cfg := config.Config{EventSubCallbackURL: "https://example.com/v1/eventsub/webhook", EventSubSecret: "secret-value-1234"}
	registrations := []domain.Registration{
		{
			UserID: "viewer-1", ChannelIDs: []string{"channel-1"}, ModeratorChannelIDs: []string{"channel-1"},
			NotificationRules: []string{"mention", "automod_hold", "moderation_action", "stream_online"},
		},
		{
			UserID: "channel-2", ChannelIDs: []string{"channel-2"},
			NotificationRules: []string{"reward", "subscription"},
		},
	}
	registrations = append(registrations, domain.Registration{
		UserID: "viewer-3", ChannelIDs: []string{"channel-3"},
		NotificationRules: []string{"mention", "reply", "highlight"},
	})
	subscriptions := desiredEventSubSubscriptions(cfg, registrations)
	keys := make(map[string]bool, len(subscriptions))
	for _, subscription := range subscriptions {
		if subscription.Type == "channel.chat.message" {
			t.Fatalf("chat must use user-token WebSocket transport, got webhook %#v", subscription)
		}
		keys[eventSubSpecKey(subscription.Type, subscription.Version, subscription.Condition)] = true
	}
	expected := []string{
		eventSubSpecKey("automod.message.hold", "2", map[string]string{"broadcaster_user_id": "channel-1", "moderator_user_id": "viewer-1"}),
		eventSubSpecKey("channel.moderate", "2", map[string]string{"broadcaster_user_id": "channel-1", "moderator_user_id": "viewer-1"}),
		eventSubSpecKey("stream.online", "1", map[string]string{"broadcaster_user_id": "channel-1"}),
		eventSubSpecKey("channel.channel_points_custom_reward_redemption.add", "1", map[string]string{"broadcaster_user_id": "channel-2"}),
	}
	for _, key := range expected {
		if !keys[key] {
			t.Fatalf("missing desired subscription %s", key)
		}
	}
}

func signEventSub(secret, messageID, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(messageID))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestEventSubAppTokenKeepsClientSecretOutOfURL(t *testing.T) {
	var sawFormSecret bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/token" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.URL.Query().Get("client_secret") != "" {
			t.Fatal("client secret leaked into URL query")
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		sawFormSecret = r.Form.Get("client_secret") == "secret-value"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"app-token","expires_in":3600}`))
	}))
	defer server.Close()

	manager := newEventSubManager(config.Config{
		TwitchIDBaseURL:    server.URL,
		TwitchClientID:     "client-id",
		TwitchClientSecret: "secret-value",
	})
	token, err := manager.token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if token != "app-token" || !sawFormSecret {
		t.Fatalf("token=%q sawFormSecret=%v", token, sawFormSecret)
	}
}

type failIfReadReader struct {
	read bool
}

func (r *failIfReadReader) Read(_ []byte) (int, error) {
	r.read = true
	return 0, errors.New("body should not be read")
}

func TestEventSubMalformedHeadersRejectedBeforeBodyRead(t *testing.T) {
	body := &failIfReadReader{}
	server := newTestServer(Dependencies{
		Config: config.Config{EventSubSecret: "eventsub-secret-value", RequestBodyMaxBytes: 64 << 10},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/eventsub/webhook", body)
	request.Header.Set("Twitch-Eventsub-Message-Id", strings.Repeat("x", 129))
	request.Header.Set("Twitch-Eventsub-Message-Timestamp", time.Now().UTC().Format(time.RFC3339Nano))
	request.Header.Set("Twitch-Eventsub-Message-Signature", "sha256="+strings.Repeat("0", 64))
	response := httptest.NewRecorder()

	server.eventSubWebhook(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if body.read {
		t.Fatal("malformed EventSub headers caused request body to be read")
	}
}

func TestSubscriptionPlannerUsesRecipientRoleGate(t *testing.T) {
	cfg := config.Config{EventSubCallbackURL: "https://example.com/v1/eventsub/webhook", EventSubSecret: "test-secret"}
	registrations := []domain.Registration{
		{UserID: "viewer", ChannelIDs: []string{"channel"}},
		{ChannelIDs: []string{"channel"}, ModeratorChannelIDs: []string{"channel"}},
		{UserID: "moderator", ChannelIDs: []string{"channel"}, ModeratorChannelIDs: []string{"channel"}},
		{UserID: "channel", ChannelIDs: []string{"channel"}},
	}
	for _, registration := range registrations {
		for _, spec := range desiredEventSubSubscriptions(cfg, []domain.Registration{registration}) {
			channelID := spec.Condition["broadcaster_user_id"]
			if channelID == "" {
				channelID = spec.Condition["to_broadcaster_user_id"]
			}
			if !registration.AuthorizedEventSubChannel(spec.Type, channelID) {
				t.Fatalf("unauthorized subscription planned: user=%q type=%s", registration.UserID, spec.Type)
			}
			if spec.Type == "automod.message.hold" || spec.Type == "channel.moderate" {
				if spec.Condition["moderator_user_id"] != registration.UserID {
					t.Fatalf("moderator subscription lost authenticated identity: %+v", spec.Condition)
				}
			}
		}
	}
}

type registrationReadFailureStore struct {
	domain.RegistrationRepository
	err error
}

func (s registrationReadFailureStore) List() ([]domain.Registration, error) {
	return nil, s.err
}

func TestEventSubRegistrationReadFailureDoesNotReconcile(t *testing.T) {
	remoteCalls := make(chan struct{}, 10)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteCalls <- struct{}{}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer remote.Close()
	cause := errors.New("registration database unavailable")
	server := newTestServer(Dependencies{
		Config: config.Config{
			AdminToken:          "test-admin",
			TwitchClientID:      "client",
			TwitchClientSecret:  "client-secret",
			TwitchIDBaseURL:     remote.URL,
			TwitchHelixBaseURL:  remote.URL,
			EventSubSecret:      "test-secret",
			EventSubCallbackURL: "https://example.com/v1/eventsub/webhook",
		},
		Registrations: registrationReadFailureStore{RegistrationRepository: memory.NewRegistrationStore(), err: cause},
		Logger:        newDiscardLogger(),
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/eventsub/reconcile", nil)
	request.Header.Set("Authorization", "Bearer test-admin")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("reconcile status=%d body=%s", response.Code, response.Body.String())
	}
	if len(remoteCalls) != 0 {
		t.Fatal("reconciler contacted Twitch after registration read failure")
	}

	envelope := domain.EventSubEnvelope{Event: map[string]any{"broadcaster_user_id": "channel"}}
	envelope.Subscription.Type = "stream.online"
	if err := server.processEventSubNotification("event", envelope); !errors.Is(err, cause) {
		t.Fatalf("EventSub processor lost storage error: %v", err)
	}
}
