package domain

import (
	"testing"
	"time"
)

func testEnvelope(subscriptionType string, event map[string]any) EventSubEnvelope {
	envelope := EventSubEnvelope{Event: event}
	envelope.Subscription.Type = subscriptionType
	return envelope
}

func TestChatNotificationRouting(t *testing.T) {
	registration := Registration{
		UserID: "viewer-1", UserLogin: "viewer",
		ChannelIDs:         []string{"channel-1"},
		NotificationRules:  []string{"mention", "reply", "highlight", "selected_user"},
		HighlightPhrases:   []string{"important phrase"},
		SelectedUserLogins: []string{"chosen"},
	}
	baseEvent := map[string]any{
		"broadcaster_user_id":    "channel-1",
		"broadcaster_user_login": "channel",
		"chatter_user_id":        "author-1",
		"chatter_user_login":     "author",
		"chatter_user_name":      "Author",
		"message_id":             "message-1",
		"message":                map[string]any{"text": "hello @viewer"},
	}
	notification, ok := RouteEventSubNotification("event-1", testEnvelope("channel.chat.message", baseEvent), registration, time.Now().UTC())
	if !ok || notification.Type != "mention" || notification.Destination != "mentions" {
		t.Fatalf("mention notification = %#v, ok=%v", notification, ok)
	}
	if notification.ActorID != "author-1" || notification.ActorLogin != "author" || notification.ActorDisplayName != "Author" {
		t.Fatalf("mention actor metadata = %#v", notification)
	}

	replyEvent := cloneEvent(baseEvent)
	replyEvent["message"] = map[string]any{"text": "reply text"}
	replyEvent["reply"] = map[string]any{"parent_user_id": "viewer-1", "parent_user_login": "viewer"}
	notification, ok = RouteEventSubNotification("event-2", testEnvelope("channel.chat.message", replyEvent), registration, time.Now().UTC())
	if !ok || notification.Type != "reply" {
		t.Fatalf("reply notification = %#v, ok=%v", notification, ok)
	}

	wrongChannel := cloneEvent(baseEvent)
	wrongChannel["broadcaster_user_id"] = "other-channel"
	if _, ok := RouteEventSubNotification("event-3", testEnvelope("channel.chat.message", wrongChannel), registration, time.Now().UTC()); ok {
		t.Fatal("message from an unregistered channel was routed")
	}
}

func TestNotificationRoutingHonorsPerChannelRules(t *testing.T) {
	registration := Registration{
		UserID:            "viewer-1",
		UserLogin:         "viewer",
		ChannelIDs:        []string{"channel-1", "channel-2"},
		NotificationRules: []string{"mention"},
		NotificationChannelRules: map[string][]string{
			"channel-1": {"reply"},
		},
	}
	mention := map[string]any{
		"broadcaster_user_id": "channel-1",
		"chatter_user_id":     "author",
		"chatter_user_login":  "author",
		"message_id":          "m1",
		"message":             map[string]any{"text": "hello @viewer"},
	}
	if _, ok := RouteEventSubNotification("e1", testEnvelope("channel.chat.message", mention), registration, time.Now().UTC()); ok {
		t.Fatal("channel override leaked global mention rule")
	}

	reply := cloneEvent(mention)
	reply["message"] = map[string]any{"text": "reply"}
	reply["reply"] = map[string]any{"parent_user_id": "viewer-1"}
	notification, ok := RouteEventSubNotification("e2", testEnvelope("channel.chat.message", reply), registration, time.Now().UTC())
	if !ok || notification.Type != "reply" {
		t.Fatalf("reply notification = %#v, ok=%v", notification, ok)
	}

	inherited := cloneEvent(mention)
	inherited["broadcaster_user_id"] = "channel-2"
	notification, ok = RouteEventSubNotification("e3", testEnvelope("channel.chat.message", inherited), registration, time.Now().UTC())
	if !ok || notification.Type != "mention" {
		t.Fatalf("inherited notification = %#v, ok=%v", notification, ok)
	}
}

func TestNotificationRoutingHonorsTemporaryChannelMute(t *testing.T) {
	registration := Registration{
		UserID:            "viewer-1",
		UserLogin:         "viewer",
		ChannelIDs:        []string{"channel-1"},
		NotificationRules: []string{"mention"},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{
			"channel-1": time.Now().UTC().Add(time.Hour).UnixMilli(),
		},
	}
	event := map[string]any{
		"broadcaster_user_id": "channel-1",
		"chatter_user_id":     "author",
		"chatter_user_login":  "author",
		"message_id":          "muted-message",
		"message":             map[string]any{"text": "hello @viewer"},
	}
	if _, ok := RouteEventSubNotification("muted", testEnvelope("channel.chat.message", event), registration, time.Now().UTC()); ok {
		t.Fatal("temporarily muted channel routed a notification")
	}

	registration.NotificationChannelMutedUntilEpochMillis["channel-1"] = 1
	notification, ok := RouteEventSubNotification("resumed", testEnvelope("channel.chat.message", event), registration, time.Now().UTC())
	if !ok || notification.Type != "mention" {
		t.Fatalf("expired mute did not resume delivery: %#v, ok=%v", notification, ok)
	}
}

func cloneEvent(source map[string]any) map[string]any {
	result := make(map[string]any, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func TestContainsMentionRequiresLoginBoundary(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		login string
		want  bool
	}{
		{name: "exact", text: "hello @Dive", login: "dive", want: true},
		{name: "punctuation", text: "@dive, check this", login: "dive", want: true},
		{name: "case insensitive", text: "ping @DIVE!", login: "dive", want: true},
		{name: "prefix of another login", text: "hello @diver", login: "dive", want: false},
		{name: "underscore continuation", text: "hello @dive_test", login: "dive", want: false},
		{name: "digit continuation", text: "hello @dive2", login: "dive", want: false},
		{name: "empty", text: "hello @dive", login: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := containsMention(test.text, test.login); got != test.want {
				t.Fatalf("containsMention(%q, %q) = %v, want %v", test.text, test.login, got, test.want)
			}
		})
	}
}

func TestNotificationRulePolicyAtMuteBoundary(t *testing.T) {
	now := time.UnixMilli(123456)
	r := Registration{
		NotificationRules: []string{"mention"},
		NotificationChannelRules: map[string][]string{
			"override": {"reply"},
			"empty":    {},
		},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{"override": now.UnixMilli()},
	}
	if !r.AllowsNotificationRule("mention", "inherited", now) || r.ConfiguredNotificationRule("mention", "override") {
		t.Fatal("global and override precedence changed")
	}
	if r.ConfiguredNotificationRule("mention", "empty") || r.ConfiguredNotificationRule("reply", "empty") {
		t.Fatal("empty override must disable every rule")
	}
	if !r.AnyConfiguredNotificationRule("override", "mention", "reply") ||
		r.AllowsNotificationRule("reply", "override", now.Add(-time.Millisecond)) ||
		!r.AllowsNotificationRule("reply", "override", now) {
		t.Fatal("configured subscription must survive a mute; delivery resumes exactly at expiry")
	}
	if !(Registration{}).ConfiguredNotificationRule("highlight", "channel") {
		t.Fatal("empty global configuration must retain legacy all-rules default")
	}
}

func TestChatRoutingPrecedenceAndTimestamp(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	r := Registration{
		UserID:             "viewer-id",
		UserLogin:          "viewer",
		ChannelIDs:         []string{"channel"},
		SelectedUserLogins: []string{"author"},
		HighlightPhrases:   []string{"important"},
	}
	event := map[string]any{
		"broadcaster_user_id": "channel",
		"chatter_user_id":     "author-id",
		"chatter_user_login":  "author",
		"message":             map[string]any{"text": "@viewer important"},
		"reply":               map[string]any{"parent_user_id": "viewer-id"},
	}
	for _, rule := range []string{"reply", "mention", "selected_user", "highlight"} {
		r.NotificationRules = append(r.NotificationRules, rule)
	}
	for _, want := range []string{"reply", "mention", "selected_user", "highlight"} {
		got, ok := RouteEventSubNotification("event", testEnvelope("channel.chat.message", event), r, now)
		if !ok || got.Type != want || got.CreatedAtEpochMillis != now.UnixMilli() {
			t.Fatalf("want %s at the supplied time, got %+v, matched=%v", want, got, ok)
		}
		r.NotificationRules = r.NotificationRules[1:]
	}
	event["chatter_user_id"] = r.UserID
	if _, ok := RouteEventSubNotification("event", testEnvelope("channel.chat.message", event), r, now); ok {
		t.Fatal("self-authored message must not notify")
	}
}

func TestPrivilegedEventSubRecipientAuthorization(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	viewer := Registration{UserID: "viewer", ChannelIDs: []string{"channel"}}
	moderator := Registration{UserID: "mod", ChannelIDs: []string{"channel"}, ModeratorChannelIDs: []string{"channel"}}
	broadcaster := Registration{UserID: "channel", ChannelIDs: []string{"channel"}}
	unboundModerator := Registration{ChannelIDs: []string{"channel"}, ModeratorChannelIDs: []string{"channel"}}
	event := map[string]any{
		"broadcaster_user_id": "channel",
		"message":             map[string]any{"text": "test message"},
		"user_name":           "user",
		"action":              "test",
		"is_permanent":        true,
		"reward":              map[string]any{"title": "reward"},
	}
	cases := []struct {
		eventType string
		allowed   Registration
		denied    Registration
	}{
		{"automod.message.hold", moderator, viewer},
		{"channel.moderate", moderator, viewer},
		{"channel.ban", moderator, viewer},
		{"automod.message.hold", moderator, unboundModerator},
		{"channel.channel_points_custom_reward_redemption.add", broadcaster, moderator},
		{"channel.subscribe", broadcaster, viewer},
		{"channel.subscription.message", broadcaster, moderator},
		{"channel.subscription.gift", broadcaster, viewer},
	}
	for _, tc := range cases {
		t.Run(tc.eventType, func(t *testing.T) {
			envelope := testEnvelope(tc.eventType, event)
			if _, ok := RouteEventSubNotification("event", envelope, tc.denied, now); ok {
				t.Fatal("notification preference granted an unauthorized role")
			}
			if _, ok := RouteEventSubNotification("event", envelope, tc.allowed, now); !ok {
				t.Fatal("authorized registration did not receive notification")
			}
			muted := tc.allowed
			muted.NotificationChannelMutedUntilEpochMillis = map[string]int64{"channel": now.Add(time.Second).UnixMilli()}
			if _, ok := RouteEventSubNotification("event", envelope, muted, now); ok {
				t.Fatal("authorized role bypassed mute")
			}
		})
	}
	for _, eventType := range []string{"stream.online", "channel.chat.notification"} {
		if _, ok := RouteEventSubNotification("event", testEnvelope(eventType, event), viewer, now); !ok {
			t.Fatalf("public channel event %s unexpectedly restricted", eventType)
		}
	}
	for _, channelID := range []string{"", "unregistered"} {
		bad := cloneEvent(event)
		bad["broadcaster_user_id"] = channelID
		if _, ok := RouteEventSubNotification("event", testEnvelope("stream.online", bad), viewer, now); ok {
			t.Fatalf("event without a registered channel was routed: %q", channelID)
		}
	}
}
