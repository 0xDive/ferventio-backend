package application

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/0xDive/ferventio-backend/internal/application/eventinbox"
	"github.com/0xDive/ferventio-backend/internal/config"
	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestAssignUserChatChannelsKeepsModeratedChannelsOnUserTransport(t *testing.T) {
	registrations := []domain.Registration{
		{
			UserID:              "user-a",
			ChannelIDs:          []string{"channel-1", "channel-2"},
			ModeratorChannelIDs: []string{"channel-2"},
			NotificationRules:   []string{"mention"},
		},
		{
			UserID:            "user-b",
			ChannelIDs:        []string{"channel-1", "channel-3"},
			NotificationRules: []string{"reply"},
		},
	}

	assigned := assignUserChatChannels(registrations)
	want := map[string][]string{
		"user-a": {"channel-1", "channel-2"},
		"user-b": {"channel-3"},
	}
	if !reflect.DeepEqual(assigned, want) {
		t.Fatalf("assigned = %#v, want %#v", assigned, want)
	}
}

func TestAssignUserChatChannelsKeepsViewerChannelsWithoutWebhook(t *testing.T) {
	registrations := []domain.Registration{
		{
			UserID:            "viewer",
			ChannelIDs:        []string{"channel-2", "channel-1"},
			NotificationRules: []string{"highlight"},
		},
	}
	assigned := assignUserChatChannels(registrations)
	want := map[string][]string{"viewer": {"channel-1", "channel-2"}}
	if !reflect.DeepEqual(assigned, want) {
		t.Fatalf("assigned = %#v, want %#v", assigned, want)
	}
}

func TestAssignUserChatChannelsHonorsPerChannelOverrides(t *testing.T) {
	registrations := []domain.Registration{
		{
			UserID:            "viewer",
			ChannelIDs:        []string{"channel-1", "channel-2"},
			NotificationRules: []string{"__disabled__"},
			NotificationChannelRules: map[string][]string{
				"channel-1": {"reply"},
				"channel-2": {"__disabled__"},
			},
			NotificationChannelMutedUntilEpochMillis: map[string]int64{
				"channel-1": 4102444800000,
			},
		},
	}

	assigned := assignUserChatChannels(registrations)
	want := map[string][]string{"viewer": {"channel-1"}}
	if !reflect.DeepEqual(assigned, want) {
		t.Fatalf("assigned = %#v, want %#v", assigned, want)
	}
}

func TestEnqueueUserChatEventDeduplicatesAcrossUserSessions(t *testing.T) {
	deliveries := memory.NewDeliveryStore()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	inbox := eventinbox.New(deliveries, nil, func(domain.AuditRecord) {}, logger)
	manager := newUserChatEventSubManager(config.Config{}, nil, nil, inbox, logger)
	message := userChatWebSocketMessage{}
	message.Metadata.MessageID = "transport-message-a"
	message.Metadata.SubscriptionType = "channel.chat.message"
	message.Metadata.SubscriptionVersion = "1"
	message.Payload.Subscription.ID = "subscription-a"
	message.Payload.Subscription.Type = "channel.chat.message"
	message.Payload.Subscription.Version = "1"
	message.Payload.Subscription.Status = "enabled"
	message.Payload.Event = map[string]any{
		"message_id":             "chat-message-1",
		"broadcaster_user_id":    "channel-1",
		"broadcaster_user_login": "channel",
		"message":                map[string]any{"text": "hello"},
	}
	if err := manager.enqueue(message); err != nil {
		t.Fatal(err)
	}
	message.Metadata.MessageID = "transport-message-b"
	message.Payload.Subscription.ID = "subscription-b"
	if err := manager.enqueue(message); err != nil {
		t.Fatal(err)
	}

	items, err := deliveries.ListEventSubInbox(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("inbox length = %d, want 1", len(items))
	}
	if items[0].MessageID != "chat:chat-message-1" {
		t.Fatalf("message ID = %q", items[0].MessageID)
	}
}

func TestCreateUserChatSubscriptionUsesUserTokenAndWebSocketTransport(t *testing.T) {
	var received userChatSubscriptionRequest
	var authorization string
	var clientID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/eventsub/subscriptions" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		authorization = r.Header.Get("Authorization")
		clientID = r.Header.Get("Client-Id")
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	manager := newUserChatEventSubManager(config.Config{
		TwitchClientID:     "client-id",
		TwitchHelixBaseURL: server.URL,
	}, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.createChatSubscription(
		t.Context(),
		"user-token",
		"viewer-id",
		"session-id",
		"channel-id",
	); err != nil {
		t.Fatal(err)
	}
	if authorization != "Bearer user-token" || clientID != "client-id" {
		t.Fatalf("authorization=%q clientID=%q", authorization, clientID)
	}
	if received.Type != "channel.chat.message" || received.Version != "1" {
		t.Fatalf("subscription = %#v", received)
	}
	if received.Condition["user_id"] != "viewer-id" ||
		received.Condition["broadcaster_user_id"] != "channel-id" {
		t.Fatalf("condition = %#v", received.Condition)
	}
	if received.Transport.Method != "websocket" || received.Transport.SessionID != "session-id" {
		t.Fatalf("transport = %#v", received.Transport)
	}
}

func TestValidateUserChatReconnectURL(t *testing.T) {
	if err := validateUserChatReconnectURL("wss://eventsub.wss.twitch.tv/ws?reconnect=token"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"https://eventsub.wss.twitch.tv/ws",
		"wss://example.com/ws",
		"wss://eventsub.wss.twitch.tv.evil.example/ws",
		"not a URL",
	} {
		if err := validateUserChatReconnectURL(raw); err == nil {
			t.Fatalf("accepted reconnect URL %q", raw)
		}
	}
}

func TestUserChatSessionSignatureIsStable(t *testing.T) {
	left := []string{"a", "b"}
	right := []string{"a", "b"}
	if userChatSessionSignature(left) != userChatSessionSignature(right) {
		t.Fatal("equal channel sets produced different signatures")
	}
	if strings.TrimSpace(userChatSessionSignature(left)) == "" {
		t.Fatal("empty signature")
	}
}

func TestChatSubscriptionsKeepAuthorizedChannels(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req userChatSubscriptionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Condition["broadcaster_user_id"] {
		case "denied":
			w.WriteHeader(http.StatusForbidden)
		case "expired":
			w.WriteHeader(http.StatusUnauthorized)
		case "unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer server.Close()
	manager := newUserChatEventSubManager(config.Config{TwitchClientID: "test", TwitchHelixBaseURL: server.URL}, nil, nil, nil, slog.Default())
	for _, tc := range []struct {
		name     string
		channels []string
		active   int
		wantErr  error
	}{
		{"first denied", []string{"denied", "ok", "other"}, 2, nil},
		{"later denied", []string{"ok", "denied", "other"}, 2, nil},
		{"all denied", []string{"denied"}, 0, errUserChatForbidden},
		{"expired", []string{"ok", "expired"}, 0, errUserChatUnauthorized},
		{"single", []string{"ok"}, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active, err := manager.createChatSubscriptions(t.Context(), "test", "user", "session", tc.channels)
			if active != tc.active || !errors.Is(err, tc.wantErr) {
				t.Fatalf("active=%d err=%v", active, err)
			}
		})
	}
	if _, err := manager.createChatSubscriptions(t.Context(), "test", "user", "session", []string{"ok", "unavailable"}); err == nil {
		t.Fatal("temporary service failure must be retried")
	}
}
