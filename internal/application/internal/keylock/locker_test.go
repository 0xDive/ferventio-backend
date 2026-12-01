package keylock

import (
	"testing"
	"time"
)

func TestLockerSerializesWaitersAndReclaimsKeys(t *testing.T) {
	var locker Locker
	unlock := locker.Lock("channel")
	other := locker.Lock("other")
	other()
	done := make(chan struct{})
	go func() {
		release := locker.Lock("channel")
		release()
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		locker.mu.Lock()
		refs := locker.locks["channel"].refs
		locker.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			unlock()
			t.Fatal("waiter did not reserve the existing key")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		unlock()
		t.Fatal("same-key waiter entered before release")
	default:
	}
	unlock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("same-key waiter did not complete")
	}
	locker.mu.Lock()
	defer locker.mu.Unlock()
	if len(locker.locks) != 0 {
		t.Fatalf("idle keys leaked: %v", locker.locks)
	}
}
