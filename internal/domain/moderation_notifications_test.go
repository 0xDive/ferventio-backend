package domain

import (
	"testing"
	"time"
)

func TestModerationRecipientPerChannel(t *testing.T) {
	for _, event := range []struct {
		kind, rule string
	}{
		{"channel.moderate", "moderation_action"},
		{"automod.message.hold", "automod_hold"},
		{"channel.ban", "timeout"},
		{"channel.ban", "ban"},
	} {
		t.Run(event.rule, func(t *testing.T) {
			payload := map[string]any{
				"broadcaster_user_id": "a", "action": "delete", "is_permanent": event.rule == "ban",
				"message": map[string]any{"text": "held message"},
			}
			for _, tc := range []struct {
				name, user string
				moderated  []string
				want       bool
			}{
				{"viewer", "v", nil, false},
				{"other channel", "v", []string{"b"}, false},
				{"signed out", "", []string{"a"}, false},
				{"moderator", "m", []string{"a"}, true},
				{"owner", "a", nil, true},
			} {
				r := Registration{UserID: tc.user, ChannelIDs: []string{"a", "b"}, ModeratorChannelIDs: tc.moderated}
				for _, override := range []bool{false, true} {
					if override {
						r.NotificationChannelRules = map[string][]string{"a": {event.rule}}
					}
					n, ok := RouteEventSubNotification("e", testEnvelope(event.kind, payload), r, time.Now())
					if ok != tc.want || (ok && n.Type != event.rule) {
						t.Errorf("%s override=%v: got %q, matched=%v, want %v", tc.name, override, n.Type, ok, tc.want)
					}
				}
			}
			r := Registration{UserID: "m", ChannelIDs: []string{"a"}, ModeratorChannelIDs: []string{"a"}}
			r.NotificationChannelMutedUntilEpochMillis = map[string]int64{"a": time.Now().Add(time.Hour).UnixMilli()}
			if _, ok := RouteEventSubNotification("e", testEnvelope(event.kind, payload), r, time.Now()); ok {
				t.Error("muted channel delivered")
			}
			r.NotificationChannelMutedUntilEpochMillis = nil
			delete(payload, "broadcaster_user_id")
			if _, ok := RouteEventSubNotification("e", testEnvelope(event.kind, payload), r, time.Now()); ok {
				t.Error("missing channel delivered")
			}
		})
	}
}
