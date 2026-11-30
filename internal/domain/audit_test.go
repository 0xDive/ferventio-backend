package domain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateAuditTextBoundsAndRepairsUTF8(t *testing.T) {
	value := strings.Repeat("аб", 300) + string([]byte{0xff})
	got := truncateAuditText(value, 32)
	if !utf8.ValidString(got) {
		t.Fatalf("truncateAuditText returned invalid UTF-8: %q", got)
	}
	if count := utf8.RuneCountInString(got); count != 32 {
		t.Fatalf("rune count=%d want 32", count)
	}
}

func TestNormalizeAuditRecord(t *testing.T) {
	long := strings.Repeat("ж", 1100)
	got := NormalizeAuditRecord(AuditRecord{
		ID:             "id",
		Action:         long,
		Status:         long,
		InstallationID: long,
		UserID:         long,
		ChannelID:      long,
		EventID:        long,
		Detail:         string([]byte{0xff}) + long,
	})
	if got.ID != "id" {
		t.Fatal("normalization changed record identity")
	}
	cases := []struct {
		value string
		want  int
	}{
		{got.Action, 128},
		{got.Status, 64},
		{got.InstallationID, 256},
		{got.UserID, 256},
		{got.ChannelID, 256},
		{got.EventID, 256},
		{got.Detail, 1000},
	}
	for i, tc := range cases {
		if !utf8.ValidString(tc.value) || utf8.RuneCountInString(tc.value) != tc.want {
			t.Errorf("field %d did not normalize to %d valid runes", i, tc.want)
		}
	}
}
