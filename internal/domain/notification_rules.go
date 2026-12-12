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

// AuthorizedEventSubChannel is the shared channel/role gate for EventSub
// subscription planning and recipient routing. ModeratorChannelIDs and UserID
// originate from the server-verified registration, not a notification preference.
// Rules and temporary mutes are evaluated independently of authorization.
func (r Registration) AuthorizedEventSubChannel(subscriptionType, channelID string) bool {
	if channelID == "" || !slices.Contains(r.ChannelIDs, channelID) {
		return false
	}
	switch subscriptionType {
	case "automod.message.hold", "channel.moderate", "channel.ban":
		return strings.TrimSpace(r.UserID) != "" && (r.UserID == channelID || slices.Contains(r.ModeratorChannelIDs, channelID))
	case "channel.channel_points_custom_reward_redemption.add", "channel.subscribe",
		"channel.subscription.message", "channel.subscription.gift":
		return r.UserID == channelID
	default:
		// Chat notifications, ordinary chat, raids and stream metadata do not
		// acquire privileged broadcaster/moderator access merely by routing.
		return true
	}
}

// IsModeration reports whether a queued payload needs a fresh role check.
func (n Notification) IsModeration() bool {
	switch n.Type {
	case "automod_hold", "moderation_action", "ban", "timeout":
		return true
	}
	return n.Destination == "moderation"
}
