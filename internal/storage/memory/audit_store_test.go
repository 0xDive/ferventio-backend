package memory

import (
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
)

func TestAuditStoreBoundsList(t *testing.T) {
	store := NewAuditStore()
	if err := store.Append(domain.AuditRecord{Action: "one", Timestamp: time.Unix(1, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(domain.AuditRecord{Action: "two", Timestamp: time.Unix(2, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	records, err := store.ListAudit(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Action != "two" {
		t.Fatalf("audit records = %#v", records)
	}
}
