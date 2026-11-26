package main

// #5: a replayed queue file must never decide the device's identity.
//
// The shipped drainQueue called noteDeviceStatus() on a replayed payload's
// response. A queued file answered 401 wiped the enrolled identity and exited
// for a re-enroll; the fresh agent then replayed the SAME file and wiped the
// new identity too (three times on the live host). A replay is old by
// definition: 4xx quarantines the file, it does not revoke the identity.

import (
	"testing"
)

func TestQueueReplayVerdictQuarantines4xxInsteadOfStopping(t *testing.T) {
	for _, status := range []int{200, 201, 204} {
		if got := queueReplayVerdict(status); got != queueReplayRemove {
			t.Fatalf("status %d: got %v, want remove", status, got)
		}
	}
	// 401/403 are the identity-wipe statuses in the live path; 404/422 are
	// ordinary permanent rejections. All four must quarantine and CONTINUE.
	for _, status := range []int{400, 401, 403, 404, 409, 422} {
		if got := queueReplayVerdict(status); got != queueReplayQuarantine {
			t.Fatalf("status %d: got %v, want quarantine (never a re-enroll)", status, got)
		}
	}
	// A 5xx is the server having a bad day: preserve order and retry later.
	for _, status := range []int{500, 502, 503, 504} {
		if got := queueReplayVerdict(status); got != queueReplayStop {
			t.Fatalf("status %d: got %v, want stop", status, got)
		}
	}
}
