package domain

import "strings"

const (
	maxRegistrationChannels    = 100
	maxChannelIDLength         = 64
	maxNotificationRules       = 32
	maxNotificationRuleLength  = 64
	maxHighlightPhrases        = 100
	maxHighlightPhraseLength   = 200
	maxSelectedUserLogins      = 100
	maxSelectedUserLoginLength = 50
)

// NormalizeNotificationPreferences canonicalizes the client-supplied notification
// preferences before authorization and persistence. It does not grant privileges,
// filter future-compatible rule names, or discard expired positive mute values.
func (r *Registration) NormalizeNotificationPreferences() {
	r.ChannelIDs = NormalizeChannelIDs(r.ChannelIDs, maxRegistrationChannels)
	r.ModeratorChannelIDs = NormalizeChannelIDs(r.ModeratorChannelIDs, maxRegistrationChannels)
	r.ModeratorChannelIDs = IntersectChannelIDs(r.ModeratorChannelIDs, r.ChannelIDs)
	r.NotificationRules = normalizeLimitedStrings(r.NotificationRules, maxNotificationRules, maxNotificationRuleLength)
	r.NotificationChannelRules = normalizeNotificationChannelRules(r.NotificationChannelRules, r.ChannelIDs)
	r.NotificationChannelMutedUntilEpochMillis = normalizeNotificationChannelMutedUntilEpochMillis(
		r.NotificationChannelMutedUntilEpochMillis, r.ChannelIDs,
	)
	r.HighlightPhrases = normalizeLimitedStrings(r.HighlightPhrases, maxHighlightPhrases, maxHighlightPhraseLength)
	r.SelectedUserLogins = normalizeLimitedStrings(r.SelectedUserLogins, maxSelectedUserLogins, maxSelectedUserLoginLength)
}

// NormalizeChannelIDs applies the shared channel identifier length and
// case-insensitive deduplication rules at the caller's context-specific capacity.
func NormalizeChannelIDs(values []string, maxItems int) []string {
	if maxItems <= 0 {
		return nil
	}
	return normalizeLimitedStrings(values, maxItems, maxChannelIDLength)
}

// canonicalChannelIDs maps normalized channel keys to their registered spelling.
func canonicalChannelIDs(channelIDs []string) map[string]string {
	allowed := make(map[string]string, len(channelIDs))
	for _, channelID := range channelIDs {
		channelID = strings.TrimSpace(channelID)
		if channelID != "" {
			allowed[strings.ToLower(channelID)] = channelID
		}
	}
	return allowed
}

// IntersectChannelIDs retains the requested channel IDs permitted by the verified set.
// Matching remains case-insensitive, while original spelling and order are retained.
func IntersectChannelIDs(values, allowed []string) []string {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, value := range allowed {
		allowedSet[strings.ToLower(value)] = struct{}{}
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := allowedSet[strings.ToLower(value)]; ok {
			result = append(result, value)
		}
	}
	return result
}

func normalizeNotificationChannelRules(
	value map[string][]string,
	channelIDs []string,
) map[string][]string {
	if len(value) == 0 || len(channelIDs) == 0 {
		return nil
	}
	allowed := canonicalChannelIDs(channelIDs)
	if len(allowed) == 0 {
		return nil
	}
	result := make(map[string][]string, min(len(value), maxRegistrationChannels))
	for rawChannelID, rawRules := range value {
		channelID, ok := allowed[strings.ToLower(strings.TrimSpace(rawChannelID))]
		if !ok {
			continue
		}
		result[channelID] = normalizeLimitedStrings(rawRules, maxNotificationRules, maxNotificationRuleLength)
		if len(result) >= maxRegistrationChannels {
			break
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func normalizeNotificationChannelMutedUntilEpochMillis(
	value map[string]int64,
	channelIDs []string,
) map[string]int64 {
	if len(value) == 0 || len(channelIDs) == 0 {
		return nil
	}
	allowed := canonicalChannelIDs(channelIDs)
	if len(allowed) == 0 {
		return nil
	}
	result := make(map[string]int64, min(len(value), maxRegistrationChannels))
	for rawChannelID, mutedUntilEpochMillis := range value {
		channelID, ok := allowed[strings.ToLower(strings.TrimSpace(rawChannelID))]
		if !ok || mutedUntilEpochMillis <= 0 {
			continue
		}
		result[channelID] = mutedUntilEpochMillis
		if len(result) >= maxRegistrationChannels {
			break
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func normalizeLimitedStrings(values []string, maxItems, maxLength int) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, min(len(values), maxItems))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > maxLength {
			continue
		}
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
		if len(result) >= maxItems {
			break
		}
	}
	return result
}
