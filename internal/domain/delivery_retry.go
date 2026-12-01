package domain

import "time"

// DeliveryFailureMaxAttempts is the number of attempts after which a failed
// delivery or EventSub inbox record becomes dead. Successful sends may await
// acknowledgement and retry until expiry, independently of this threshold.
const DeliveryFailureMaxAttempts = 8

// DeliveryRetryScheduleSeconds returns the bounded backoff schedule, indexed
// by the number of attempts already made before the current attempt.
// A fresh slice keeps the policy immutable to callers and can be bound as a
// PostgreSQL integer array without duplicating the calculation in SQL.
func DeliveryRetryScheduleSeconds() []int32 {
	return []int32{1, 2, 4, 8, 16, 32, 64}
}

// DeliveryRetryDelay returns the delay after an attempt has been recorded.
// Counts below one use the initial delay; larger counts saturate at the cap.
func DeliveryRetryDelay(attemptCount int) time.Duration {
	schedule := DeliveryRetryScheduleSeconds()
	index := min(max(attemptCount, 1)-1, len(schedule)-1)
	return time.Duration(schedule[index]) * time.Second
}
