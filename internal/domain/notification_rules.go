package domain

import (
	"slices"
	"strings"
	"time"
)

// ConfiguredNotificationRule evaluates global defaults and per-channel overrides.
// An explicitly present empty override disables all rules for that channel.
// Muting is deliberately not consulted when deciding which subscriptions to keep.
func (r Registration) ConfiguredNotificationRule(rule, channelID string) bool {
	channelID = strings.TrimSpace(channelID)
	if channelID != "" {
		if rules, ok := r.NotificationChannelRules[channelID]; ok {
			return slices.Contains(rules, rule)
		}
	}
	return len(r.NotificationRules) == 0 || slices.Contains(r.NotificationRules, rule)
}

// AnyConfiguredNotificationRule reports whether at least one requested rule is
// configured. Both webhook subscription planning and user chat use this policy.
func (r Registration) AnyConfiguredNotificationRule(channelID string, rules ...string) bool {
	for _, rule := range rules {
		if r.ConfiguredNotificationRule(rule, channelID) {
			return true
		}
	}
	return false
}

// AllowsNotificationRule evaluates delivery eligibility at a specific instant.
// A mute is active strictly before its expiry; subscription planning ignores it.
func (r Registration) AllowsNotificationRule(rule, channelID string, now time.Time) bool {
	channelID = strings.TrimSpace(channelID)
	if channelID != "" && r.NotificationChannelMutedUntilEpochMillis[channelID] > now.UnixMilli() {
		return false
	}
	return r.ConfiguredNotificationRule(rule, channelID)
}
