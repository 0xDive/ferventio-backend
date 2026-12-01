//go:build integration

package postgres

import "testing"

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
