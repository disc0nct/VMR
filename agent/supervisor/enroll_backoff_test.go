package main

// #13: an enrollment retry must not hammer the per-IP limiter.
//
// A failed auto-enroll exits and is restarted by the supervisor, whose
// RestartSec is 5s in the shipped unit. Restarting immediately against a 429
// keeps the limiter saturated - including for the retry that would have
// succeeded. Retryable failures (429, 5xx, transport) wait; a 4xx (bad or
// expired token) does not, so the operator sees it at once.

import (
	"errors"
	"testing"
	"time"
)

func TestEnrollRetryDelayWaitsOnlyForRetryableFailures(t *testing.T) {
	if d := enrollRetryDelay(nil); d != 0 {
		t.Fatalf("nil error: got %v, want 0", d)
	}
	if d := enrollRetryDelay(errors.New("enroll: server refused (HTTP 401): invalid token")); d != 0 {
		t.Fatalf("401 must not wait (the token is wrong): got %v", d)
	}
	for _, msg := range []string{
		"enroll: server refused (HTTP 429): rate limited",
		"enroll: server refused (HTTP 503): starting up",
		"enroll: transport failed: dial tcp: connection refused",
	} {
		d := enrollRetryDelay(errors.New(msg))
		if d < 30*time.Second || d > 60*time.Second {
			t.Fatalf("%q: got %v, want 30-60s", msg, d)
		}
	}
}
