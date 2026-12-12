package domain

import (
	"math"
	"testing"
	"time"
)

func TestDeliveryRetryPolicy(t *testing.T) {
	cases := []struct {
		attempt int
		seconds int
	}{
		{math.MinInt, 1},
		{0, 1},
		{1, 1},
		{2, 2},
		{3, 4},
		{4, 8},
		{5, 16},
		{6, 32},
		{7, 64},
		{8, 64},
		{35, 64},
		{math.MaxInt, 64},
	}
	for _, tc := range cases {
		if got, want := DeliveryRetryDelay(tc.attempt), time.Duration(tc.seconds)*time.Second; got != want {
			t.Errorf("attempt %d: delay=%v want %v", tc.attempt, got, want)
		}
	}
	schedule := DeliveryRetryScheduleSeconds()
	schedule[0] = 999
	if got := DeliveryRetryDelay(1); got != time.Second {
		t.Fatalf("caller mutated retry policy: %v", got)
	}
	if DeliveryFailureMaxAttempts != 8 {
		t.Fatalf("failure threshold changed: %d", DeliveryFailureMaxAttempts)
	}
}
