package domain

import (
	"slices"
	"strings"
	"testing"
)

func TestNormalizeNotificationChannelRulesKeepsOnlyRegisteredChannels(t *testing.T) {
	got := normalizeNotificationChannelRules(
		map[string][]string{
			" channel-1 ": {"reply", " reply ", "automod_hold"},
			"other":       {"mention"},
		},
		[]string{"channel-1", "channel-2"},
	)
	if len(got) != 1 {
		t.Fatalf("rules = %#v, want one channel", got)
	}
	want := []string{"reply", "automod_hold"}
	if current := got["channel-1"]; len(current) != len(want) ||
		current[0] != want[0] || current[1] != want[1] {
		t.Fatalf("channel-1 rules = %#v, want %#v", current, want)
	}
}

func TestNormalizeNotificationChannelMutesKeepsOnlyRegisteredPositiveValues(t *testing.T) {
	got := normalizeNotificationChannelMutedUntilEpochMillis(
		map[string]int64{
			" channel-1 ": 12345,
			"channel-2":   0,
			"other":       99999,
		},
		[]string{"channel-1", "channel-2"},
	)
	if len(got) != 1 || got["channel-1"] != 12345 {
		t.Fatalf("mutes = %#v, want channel-1 only", got)
	}
}


func TestNormalizeNotificationPreferencesPreservesClientContract(t *testing.T) {
	r := Registration{
		ChannelIDs:          []string{" Channel-1 ", "channel-1", "channel-2", strings.Repeat("x", 65)},
		ModeratorChannelIDs: []string{"channel-1", "unregistered"},
		NotificationRules:   []string{"mention", " MENTION ", "__disabled__", "future_rule"},
		NotificationChannelRules: map[string][]string{
			" channel-1 ": {},
			"channel-2":   {"reply", " REPLY ", "future_rule"},
			"other":       {"mention"},
		},
		NotificationChannelMutedUntilEpochMillis: map[string]int64{
			"channel-1": 1,
			"channel-2": 0,
			"other":     1000,
		},
		HighlightPhrases:   []string{" Phrase ", "phrase"},
		SelectedUserLogins: []string{" Author ", "author"},
	}
	r.NormalizeNotificationPreferences()
	if !slices.Equal(r.ChannelIDs, []string{"Channel-1", "channel-2"}) ||
		!slices.Equal(r.ModeratorChannelIDs, []string{"channel-1"}) {
		t.Fatalf("channel normalization changed: %+v", r)
	}
	if !slices.Equal(r.NotificationRules, []string{"mention", "__disabled__", "future_rule"}) ||
		!slices.Equal(r.NotificationChannelRules["channel-2"], []string{"reply", "future_rule"}) ||
		!slices.Equal(r.HighlightPhrases, []string{"Phrase"}) || !slices.Equal(r.SelectedUserLogins, []string{"Author"}) {
		t.Fatalf("rule normalization changed: %+v", r)
	}
	if disabled, exists := r.NotificationChannelRules["Channel-1"]; !exists || len(disabled) != 0 ||
		r.ConfiguredNotificationRule("mention", "Channel-1") {
		t.Fatal("explicit empty channel override was lost")
	}
	if len(r.NotificationChannelMutedUntilEpochMillis) != 1 || r.NotificationChannelMutedUntilEpochMillis["Channel-1"] != 1 {
		t.Fatal("mute normalization changed")
	}
}

func TestNormalizeChannelIDsRespectsCallerCapacity(t *testing.T) {
	got := NormalizeChannelIDs([]string{"a", " A ", "b", "c"}, 2)
	if !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("normalized channels = %v", got)
	}
}
