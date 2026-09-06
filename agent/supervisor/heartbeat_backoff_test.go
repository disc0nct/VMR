package main

// Unit test for the heartbeat reconnect-backoff computation extracted for the
// reconnect-storm fix: 30s doubling per consecutive failure, shift capped at 5,
// result clamped to a 480s maximum.

import (
	"testing"
	"time"
)

func TestHeartbeatBackoff(t *testing.T) {
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, 30 * time.Second},
		{1, 60 * time.Second},
		{2, 120 * time.Second},
		{3, 240 * time.Second},
		{4, 480 * time.Second}, // 30s<<4 = 480s, exactly the cap
		{5, 480 * time.Second}, // 30s<<5 = 960s, clamped
		{6, 480 * time.Second},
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
