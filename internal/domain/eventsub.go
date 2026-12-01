package domain

type EventSubEnvelope struct {
	Challenge    string `json:"challenge,omitempty"`
	Subscription struct {
		ID        string            `json:"id"`
		Type      string            `json:"type"`
		Version   string            `json:"version"`
		Status    string            `json:"status"`
		Condition map[string]string `json:"condition"`
	} `json:"subscription"`
	Event map[string]any `json:"event,omitempty"`
}

// BroadcasterID is the source broadcaster for non-raid events.
func (e EventSubEnvelope) BroadcasterID() string {
	return stringValue(e.Event, "broadcaster_user_id")
}

// ChannelID is the notification target, including the destination of a raid.
func (e EventSubEnvelope) ChannelID() string {
	return firstNonBlank(e.BroadcasterID(), stringValue(e.Event, "to_broadcaster_user_id"))
}

func (e EventSubEnvelope) ChatMessageID() string {
	return stringValue(e.Event, "message_id")
}

// ChannelUpdate returns the title and category used for channel-state comparison.
func (e EventSubEnvelope) ChannelUpdate() (title, category string) {
	return stringValue(e.Event, "title"), stringValue(e.Event, "category_name")
}
