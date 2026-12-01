package domain

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// RouteEventSubNotification applies the same delivery policy to either EventSub
// transport. The supplied time governs the notification timestamp and mute check.
func RouteEventSubNotification(
	eventID string,
	envelope EventSubEnvelope,
	registration Registration,
	now time.Time,
) (Notification, bool) {
	event := envelope.Event
	subscriptionType := envelope.Subscription.Type
	channelID := envelope.ChannelID()
	if channelID != "" && !slices.Contains(registration.ChannelIDs, channelID) {
		return Notification{}, false
	}
	channelLogin := firstNonBlank(
		stringValue(event, "broadcaster_user_login"),
		stringValue(event, "to_broadcaster_user_login"),
	)
	channelName := firstNonBlank(
		stringValue(event, "broadcaster_user_name"),
		stringValue(event, "to_broadcaster_user_name"),
		channelLogin,
	)
	base := Notification{
		EventID:              eventID,
		ChannelID:            channelID,
		ChannelLogin:         channelLogin,
		CreatedAtEpochMillis: now.UnixMilli(),
	}

	switch subscriptionType {
	case "channel.chat.message":
		return chatMessageNotification(base, event, registration, now)
	case "automod.message.hold":
		if !registration.AllowsNotificationRule("automod_hold", channelID, now) {
			return Notification{}, false
		}
		base.Type = "automod_hold"
		base.Title = "AutoMod: " + firstNonBlank(stringValue(event, "user_name"), stringValue(event, "user_login"))
		base.Body = nestedString(event, "message", "text")
		base.MessageID = stringValue(event, "message_id")
		base.Destination = "moderation"
		return base, base.Body != ""
	case "channel.ban":
		typeName := "ban"
		if !boolValue(event, "is_permanent") || stringValue(event, "ends_at") != "" {
			typeName = "timeout"
		}
		if !registration.AllowsNotificationRule(typeName, channelID, now) {
			return Notification{}, false
		}
		base.Type = typeName
		base.Title = map[bool]string{true: "Блокировка", false: "Timeout"}[typeName == "ban"] + " в #" + channelName
		base.Body = firstNonBlank(stringValue(event, "user_name"), stringValue(event, "user_login"))
		base.Destination = "moderation"
		return base, true
	case "channel.moderate":
		if !registration.AllowsNotificationRule("moderation_action", channelID, now) {
			return Notification{}, false
		}
		base.Type = "moderation_action"
		base.Title = "Действие модерации в #" + channelName
		base.Body = firstNonBlank(stringValue(event, "action"), "Изменение модерации")
		base.Destination = "moderation"
		return base, true
	case "stream.online":
		if !registration.AllowsNotificationRule("stream_online", channelID, now) {
			return Notification{}, false
		}
		base.Type = "stream_online"
		base.Title = channelName + " начал трансляцию"
		base.Body = "Канал сейчас онлайн"
		return base, true
	case "channel.update":
		titleChanged := boolValue(event, "_ferventio_title_changed")
		gameChanged := boolValue(event, "_ferventio_game_changed")
		canTitle := titleChanged && registration.AllowsNotificationRule("title_change", channelID, now)
		canGame := gameChanged && registration.AllowsNotificationRule("game_change", channelID, now)
		if !canTitle && !canGame {
			return Notification{}, false
		}
		title := stringValue(event, "title")
		category := stringValue(event, "category_name")
		switch {
		case canTitle && canGame:
			base.Type = "title_change"
			base.Title = "Title и game изменены: " + channelName
			base.Body = strings.TrimSpace(strings.Join(nonBlank([]string{title, category}), " · "))
		case canTitle:
			base.Type = "title_change"
			base.Title = "Новый title: " + channelName
			base.Body = title
		case canGame:
			base.Type = "game_change"
			base.Title = "Новая категория: " + channelName
			base.Body = category
		}
		return base, base.Body != ""
	case "channel.raid":
		if !registration.AllowsNotificationRule("raid", channelID, now) {
			return Notification{}, false
		}
		base.Type = "raid"
		base.Title = "Raid на " + channelName
		base.Body = fmt.Sprintf(
			"%s · зрителей: %s",
			firstNonBlank(stringValue(event, "from_broadcaster_user_name"), stringValue(event, "from_broadcaster_user_login")),
			numberString(event["viewers"]),
		)
		return base, true
	case "channel.channel_points_custom_reward_redemption.add":
		if !registration.AllowsNotificationRule("reward", channelID, now) {
			return Notification{}, false
		}
		base.Type = "reward"
		base.Title = "Награда в #" + channelName
		base.Body = firstNonBlank(
			nestedString(event, "reward", "title"),
			stringValue(event, "user_input"),
			"Использована награда канала",
		)
		return base, true
	case "channel.subscribe", "channel.subscription.message", "channel.subscription.gift", "channel.chat.notification":
		if !registration.AllowsNotificationRule("subscription", channelID, now) {
			return Notification{}, false
		}
		base.Type = "subscription"
		base.Title = "Подписка в #" + channelName
		base.Body = firstNonBlank(
			stringValue(event, "user_name"),
			stringValue(event, "user_login"),
			nestedString(event, "message", "text"),
			"Новое событие подписки",
		)
		return base, true
	default:
		return Notification{}, false
	}
}

func chatMessageNotification(base Notification, event map[string]any, registration Registration, now time.Time) (Notification, bool) {
	text := nestedString(event, "message", "text")
	if text == "" {
		return Notification{}, false
	}
	authorID := stringValue(event, "chatter_user_id")
	authorLogin := stringValue(event, "chatter_user_login")
	authorName := firstNonBlank(stringValue(event, "chatter_user_name"), authorLogin)
	base.ActorID = authorID
	base.ActorLogin = authorLogin
	base.ActorDisplayName = authorName
	if registration.UserID != "" && authorID == registration.UserID {
		return Notification{}, false
	}
	base.MessageID = stringValue(event, "message_id")
	base.Body = text
	parentUserID := nestedString(event, "reply", "parent_user_id")
	parentUserLogin := nestedString(event, "reply", "parent_user_login")
	switch {
	case registration.AllowsNotificationRule("reply", base.ChannelID, now) && registration.UserID != "" && parentUserID == registration.UserID:
		base.Type = "reply"
		base.Title = "Ответ от " + authorName
		base.Destination = "mentions"
		return base, true
	case registration.AllowsNotificationRule("reply", base.ChannelID, now) && registration.UserLogin != "" && strings.EqualFold(parentUserLogin, registration.UserLogin):
		base.Type = "reply"
		base.Title = "Ответ от " + authorName
		base.Destination = "mentions"
		return base, true
	case registration.AllowsNotificationRule("mention", base.ChannelID, now) && containsMention(text, registration.UserLogin):
		base.Type = "mention"
		base.Title = "Упоминание от " + authorName
		base.Destination = "mentions"
		return base, true
	case registration.AllowsNotificationRule("selected_user", base.ChannelID, now) && containsFold(registration.SelectedUserLogins, authorLogin):
		base.Type = "selected_user"
		base.Title = "Сообщение от " + authorName
		base.Destination = "mentions"
		return base, true
	case registration.AllowsNotificationRule("highlight", base.ChannelID, now) && containsAnyPhrase(text, registration.HighlightPhrases):
		base.Type = "highlight"
		base.Title = "Highlight: " + authorName
		base.Destination = "mentions"
		return base, true
	default:
		return Notification{}, false
	}
}

func containsMention(text, login string) bool {
	login = strings.TrimSpace(login)
	if login == "" {
		return false
	}
	lowerText := strings.ToLower(text)
	needle := "@" + strings.ToLower(login)
	for offset := 0; offset < len(lowerText); {
		index := strings.Index(lowerText[offset:], needle)
		if index < 0 {
			return false
		}
		end := offset + index + len(needle)
		if end == len(lowerText) || !isTwitchLoginCharacter(lowerText[end]) {
			return true
		}
		offset = end
	}
	return false
}

func isTwitchLoginCharacter(value byte) bool {
	return value == '_' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}

func containsAnyPhrase(text string, phrases []string) bool {
	lower := strings.ToLower(text)
	for _, phrase := range phrases {
		if phrase = strings.TrimSpace(phrase); phrase != "" && strings.Contains(lower, strings.ToLower(phrase)) {
			return true
		}
	}
	return false
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func stringValue(value map[string]any, key string) string {
	if raw, ok := value[key].(string); ok {
		return strings.TrimSpace(raw)
	}
	return ""
}

func nestedString(value map[string]any, outer, inner string) string {
	nested, ok := value[outer].(map[string]any)
	if !ok {
		return ""
	}
	return stringValue(nested, inner)
}

func boolValue(value map[string]any, key string) bool {
	result, _ := value[key].(bool)
	return result
}

func numberString(value any) string {
	switch current := value.(type) {
	case float64:
		return fmt.Sprintf("%.0f", current)
	case json.Number:
		return current.String()
	case string:
		return current
	default:
		return "0"
	}
}

func firstNonBlank(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func nonBlank(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}
