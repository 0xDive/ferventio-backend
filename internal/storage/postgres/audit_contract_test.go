//go:build integration

package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func TestAuditRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		checkAuditContract(t, memory.NewAuditStore(), "audit-contract")
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, "")
		prefix := fmt.Sprintf("audit-contract-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := store.pool.Exec(ctx, "DELETE FROM audit_records WHERE id = ANY($1::text[])", []string{prefix + "-a", prefix + "-b", prefix + "-c"}); err != nil {
				t.Errorf("clean audit records: %v", err)
			}
		})
		checkAuditContract(t, store, prefix)
	})
}

func checkAuditContract(t *testing.T, store domain.AuditRepository, prefix string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	newest := domain.AuditRecord{
		ID:        prefix + "-c",
		Timestamp: now,
		Action:    strings.Repeat("ж", 129),
		Detail:    string([]byte{0xff}) + strings.Repeat("ж", 1100),
	}
	// Insert out of timestamp order and include an equal-timestamp tie.
	for _, record := range []domain.AuditRecord{
		newest,
		{ID: prefix + "-a", Timestamp: now.Add(-time.Hour), Action: "old"},
		{ID: prefix + "-b", Timestamp: now, Action: "second"},
	} {
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Append(newest); err == nil {
		t.Fatal("duplicate audit id was accepted")
	}
	got, err := store.ListAudit(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != prefix+"-c" || got[1].ID != prefix+"-b" {
		t.Fatalf("audit ordering or limit mismatch: %+v", got)
	}
	if utf8.RuneCountInString(got[0].Action) != 128 ||
		!utf8.ValidString(got[0].Detail) || utf8.RuneCountInString(got[0].Detail) != 1000 {
		t.Fatal("audit record did not obey the text contract")
	}
}
