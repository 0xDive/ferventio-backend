//go:build integration

package postgres

import (
	"testing"
	"time"
)

func TestSettingsReadErrorsAreNotEmptyResults(t *testing.T) {
	store := openIntegrationStorage(t, "")
	store.Close()
	if _, found, err := store.Current("user"); err == nil || found {
		t.Fatalf("closed database current: found=%v err=%v", found, err)
	}
	if history, err := store.History("user"); err == nil || len(history) != 0 {
		t.Fatalf("closed database history: %+v err=%v", history, err)
	}
}

func TestRegistrationListFailureIsNotAnEmptySnapshot(t *testing.T) {
	store := openIntegrationStorage(t, "")
	store.Close()
	if registrations, err := store.List(); err == nil || len(registrations) != 0 {
		t.Fatalf("closed database list: %+v err=%v", registrations, err)
	}
}

func TestInboxAndAuditReadFailuresAreNotEmptyResults(t *testing.T) {
	store := openIntegrationStorage(t, "")
	store.Close()
	now := time.Now().UTC()
	if records, err := store.PendingEventSub(10, now); err == nil || len(records) != 0 {
		t.Fatalf("closed database pending inbox: %+v err=%v", records, err)
	}
	if records, err := store.ListEventSubInbox(10); err == nil || len(records) != 0 {
		t.Fatalf("closed database inbox: %+v err=%v", records, err)
	}
	if seen, err := store.HasSeenEventSub("event", now, time.Hour); err == nil || seen {
		t.Fatalf("closed database seen state: seen=%v err=%v", seen, err)
	}
	if records, err := store.ListAudit(10); err == nil || len(records) != 0 {
		t.Fatalf("closed database audit: %+v err=%v", records, err)
	}
}

func TestDeliveryReadFailuresAreNotEmptyResults(t *testing.T) {
	store := openIntegrationStorage(t, "")
	store.Close()
	if records, err := store.ListDeliveries(10); err == nil || len(records) != 0 {
		t.Fatalf("closed database delivery history: %+v err=%v", records, err)
	}
	if records, err := store.PendingForInstallation("device", 10, time.Now().UTC()); err == nil || len(records) != 0 {
		t.Fatalf("closed database pending deliveries: %+v err=%v", records, err)
	}
}
