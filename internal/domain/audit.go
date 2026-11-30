package domain

import (
	"strings"
	"time"
)

const MaxAuditRecords = 20_000

type AuditRecord struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	Action         string    `json:"action"`
	Status         string    `json:"status,omitempty"`
	InstallationID string    `json:"installationId,omitempty"`
	UserID         string    `json:"userId,omitempty"`
	ChannelID      string    `json:"channelId,omitempty"`
	EventID        string    `json:"eventId,omitempty"`
	Detail         string    `json:"detail,omitempty"`
}

type AuditDiskState struct {
	Version int           `json:"version"`
	Records []AuditRecord `json:"records"`
}

// NormalizeAuditRecord applies the durable audit text contract to new
// records. Both repositories use the same Unicode-aware field bounds.
// Legacy imports intentionally preserve their historical record format.
func NormalizeAuditRecord(record AuditRecord) AuditRecord {
	record.Action = truncateAuditText(record.Action, 128)
	record.Status = truncateAuditText(record.Status, 64)
	record.InstallationID = truncateAuditText(record.InstallationID, 256)
	record.UserID = truncateAuditText(record.UserID, 256)
	record.ChannelID = truncateAuditText(record.ChannelID, 256)
	record.EventID = truncateAuditText(record.EventID, 256)
	record.Detail = truncateAuditText(record.Detail, 1_000)
	return record
}

func truncateAuditText(value string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	value = strings.ToValidUTF8(value, "�")
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes])
}
