package main

// Unit test for the heartbeat reconnect-backoff ladder (reconnect hardening):
// fast-start 2s/5s/15s so a backend restart is noticed within seconds, then
// exponential 30s doubling (shift capped) clamped to a 480s maximum.
import (
	"testing"
	"time"
)
func TestHeartbeatBackoff(t *testing.T) {
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{1, 2 * time.Second},   // first failure: retry almost immediately
		{2, 5 * time.Second},
		{3, 15 * time.Second},
		{4, 30 * time.Second},  // exponential phase begins
		{5, 60 * time.Second},
		{6, 120 * time.Second},
		{7, 240 * time.Second},
		{8, 480 * time.Second}, // 30s<<4 = 480s, exactly the cap
		{9, 480 * time.Second}, // clamped
		{100, 480 * time.Second},
	}
	for _, c := range cases {
		if got := heartbeatBackoff(c.fails); got != c.want {
			t.Errorf("heartbeatBackoff(%d) = %v, want %v", c.fails, got, c.want)
		}
	}
	// Never returns zero or negative (overflow guard)
	for f := -5; f <= 40; f++ {
		if d := heartbeatBackoff(f); d <= 0 || d > 480*time.Second {
			t.Errorf("heartbeatBackoff(%d) = %v out of range (0, 480s]", f, d)
		}
	}
}
