package main

// P1 Task 4 / BE-007 — agent half of the one-time enrollment claim.
//
// The server now consumes an enrollment token exactly once, durably: a second
// use of a spent token answers 409 and a failed enrollment transaction answers
// 503 with a bounded retry reference. Both are REFUSALS, and the agent's job on
// a refusal is to end up exactly where it started — no device key, no
// certificate, no pin.
//
// That is the failure this file locks. A device that persisted a certificate it
// received from a refused request, or worse, treated the refusal as success and
// ran with a stub identity, reports results the platform can never verify and
// looks enrolled in the console while being nothing of the sort. The agent
// already refuses to persist on any non-2xx; this makes the new refusal codes
// part of the tested contract instead of an accident of the status check.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// enrollmentRefusalServer answers every enrollment POST with the given status
// and body, and records the requests it saw.
func enrollmentRefusalServer(t *testing.T, status int, body string) (*httptest.Server, *int) {
	t.Helper()
	seen := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// deviceIdentityFiles are the artifacts that make a device look enrolled.
var deviceIdentityFiles = []string{"device.key", "device.crt", "ca.crt", "device_fingerprint"}

func assertNoDeviceIdentity(t *testing.T, dir string) {
	t.Helper()
	for _, name := range deviceIdentityFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Fatalf("refused enrollment must persist no %s (a half-enrolled device is worse than none)", name)
		}
	}
}

func TestEnrollmentClaimConflictPersistsNothing(t *testing.T) {
	isolateEnroll(t)
	// 409 ENROLLMENT_CLAIM_CONSUMED: this one-time token already enrolled a
	// device, so this request may not create a second identity.
	srv, seen := enrollmentRefusalServer(t, http.StatusConflict,
		`{"error":"enrollment token already consumed","code":"ENROLLMENT_CLAIM_CONSUMED"}`)
	dir := t.TempDir()
	id, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "one-time-token"})
	if err == nil {
		t.Fatal("a consumed enrollment token must fail the enrollment, never return nil error")
	}
	if !strings.Contains(err.Error(), "409") {
		t.Fatalf("the error must carry the refusal status for the operator log, got: %v", err)
	}
	if !isStubIdentity(id) {
		t.Fatalf("a refused enrollment must keep the stub identity marker, got %q", id)
	}
	if *seen != 1 {
		t.Fatalf("exactly one enrollment attempt must reach the server, got %d", *seen)
	}
	assertNoDeviceIdentity(t, dir)
}

func TestEnrollmentClaimRetryReferencePersistsNothing(t *testing.T) {
	isolateEnroll(t)
	// 503 + a bounded retryRef: the server's transaction did not commit, so the
	// device must be left un-enrolled and re-runnable rather than half-written.
	srv, _ := enrollmentRefusalServer(t, http.StatusServiceUnavailable,
		`{"error":"enrollment did not commit","code":"ENROLLMENT_PERSIST_FAILED","retryRef":"a1b2c3d4e5f6"}`)
	dir := t.TempDir()
	id, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "one-time-token"})
	if err == nil {
		t.Fatal("a failed enrollment transaction must fail the enrollment, never return nil error")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("the error must carry the refusal status, got: %v", err)
	}
	if isStubIdentity(id) == false {
		t.Fatalf("a refused enrollment must never return a real-looking device id, got %q", id)
	}
	assertNoDeviceIdentity(t, dir)
}

func TestEnrollmentRefusalLeavesARetryableAgent(t *testing.T) {
	isolateEnroll(t)
	// The device keypair is minted per attempt and never persisted on refusal,
	// so a later attempt with a FRESH token is a clean first enrollment rather
	// than a resume of a state the server never accepted.
	refused, _ := enrollmentRefusalServer(t, http.StatusConflict,
		`{"error":"enrollment token already consumed","code":"ENROLLMENT_CLAIM_CONSUMED"}`)
	dir := t.TempDir()
	if _, _, _, err := enroll(Config{ServerURL: refused.URL, DataDir: dir, EnrollToken: "spent-token"}); err == nil {
		t.Fatal("expected the refused enrollment to fail")
	}
	assertNoDeviceIdentity(t, dir)

	// The failover pool memoizes the first Config it ever sees, so the retry
	// needs a fresh pool to dial the accepting server at all.
	isolateEnroll(t)
	accepted, seen := enrollmentRefusalServer(t, http.StatusOK,
		`{"deviceId":"dev_retry_ok","hostId":"HOST-retry-12345678","serverPublicKey":"key","certFingerprint":"fp"}`)
	id, pub, fp, err := enroll(Config{ServerURL: accepted.URL, DataDir: dir, EnrollToken: "fresh-token"})
	if err != nil {
		t.Fatalf("a fresh token must still enroll after a refusal: %v", err)
	}
	if id != "dev_retry_ok" || pub != "key" || fp != "fp" {
		t.Fatalf("retry enrolled the wrong identity: %q %q %q", id, pub, fp)
	}
	if got := loadConfig(filepath.Join(dir, "config.json")); got.HostID != "HOST-retry-12345678" {
		t.Fatalf("enrollment must persist the server-issued Host ID, got %q", got.HostID)
	}
	if isStubIdentity(id) {
		t.Fatalf("a committed enrollment must not be a stub: %q", id)
	}
	if *seen != 1 {
		t.Fatalf("the retry must reach the server exactly once, got %d", *seen)
	}
	if _, err := os.Stat(filepath.Join(dir, "device.key")); err != nil {
		t.Fatalf("a committed enrollment must persist the device key: %v", err)
	}
}
