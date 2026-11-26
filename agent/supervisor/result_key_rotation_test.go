// A cloned host must be able to give itself a result key.
//
// THE DEFECT, AS MEASURED. A cloned VM image carries the source host's result
// key. The server refuses to bind the same public half to a second device
// (`DeviceResultKey.fingerprint` is unique across devices by design - the key IS
// the signing identity, and honouring it would let one host sign successful
// results for the other). The shipped agent logged a warning and carried on, so
// the clone enrolled but could never report a successful result; the live
// campaign had to move the key row between devices in the database by hand.
//
// WHAT IS ASSERTED. On the one refusal that means "already bound", the agent
// generates a FRESH key, persists it, and retries once - and the retry carries
// the new public half. The on-disk identity is read back, because a retry that
// left the old key on disk would fail again on the next boot.
//
// THE POSITIVE CONTROL is the second case: an immediate 200 makes exactly ONE
// request and leaves the stored key untouched, so the rotation cannot be a
// handler that always regenerates.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type resultKeyRequest struct {
	ResultKeyID        string `json:"resultKeyId"`
	ResultPublicKeyB64 string `json:"resultPublicKeyB64"`
}

func resultKeyServer(t *testing.T, statuses []int) (*httptest.Server, func() []resultKeyRequest) {
	t.Helper()
	// `defaultPool` is a PROCESS-GLOBAL that latches the first Config it ever
	// sees (see failover.go). Every network test must start from an empty pool,
	// or this one dials a previous test's closed httptest server and reports a
	// transport failure that has nothing to do with result-key rotation.
	prevPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = prevPool })
	var mu sync.Mutex
	var seen []resultKeyRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body resultKeyRequest
		_ = json.NewDecoder(req.Body).Decode(&body)
		mu.Lock()
		n := len(seen)
		seen = append(seen, body)
		mu.Unlock()
		status := http.StatusOK
		if n < len(statuses) {
			status = statuses[n]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusConflict {
			_, _ = w.Write([]byte(`{"error":"result key is already bound to another device (dev_other)","code":"RESULT_KEY_ALREADY_BOUND"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []resultKeyRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]resultKeyRequest(nil), seen...)
	}
}

func TestEnrollmentRotatesAResultKeyAlreadyBoundToAnotherDevice(t *testing.T) {
	srv, requests := resultKeyServer(t, []int{http.StatusConflict, http.StatusOK})
	cfg := Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: t.TempDir()}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	original := resultKeyBase64(pub)

	if err := registerResultKeyWithRotation(cfg, "dev_clone", "challenge.not-a-jwt", priv, pub); err != nil {
		t.Fatalf("enrollment did not recover from the collision: %v", err)
	}

	got := requests()
	if len(got) != 2 {
		t.Fatalf("the server saw %d result-key request(s), want 2 (the refusal, then the retry)", len(got))
	}
	if got[0].ResultPublicKeyB64 != original {
		t.Fatalf("the first request did not carry the host's existing key")
	}
	if got[1].ResultPublicKeyB64 == original {
		t.Fatalf("the retry re-sent the SAME public half, which the server had just refused")
	}

	// The rotation must be DURABLE: the next boot loads this file.
	_, diskPub, _, err := loadResultIdentity(cfg.DataDir)
	if err != nil {
		t.Fatalf("no result identity on disk after the rotation: %v", err)
	}
	if resultKeyBase64(diskPub) != got[1].ResultPublicKeyB64 {
		t.Fatalf("the key on disk does not match the key that was registered")
	}
}

func TestEnrollmentKeepsItsResultKeyWhenTheServerAcceptsIt(t *testing.T) {
	srv, requests := resultKeyServer(t, nil)
	cfg := Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: t.TempDir()}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	original := resultKeyBase64(pub)
	// Production persists the identity BEFORE registering it (enroll() does
	// this); seed the same state so the assertion below observes whether the
	// accepted key survived, not a keygen performed by the loader.
	if err := persistIdentitySet(cfg.DataDir, resultIdentityFiles(priv, pub)); err != nil {
		t.Fatalf("seed result identity: %v", err)
	}
	if err := registerResultKeyWithRotation(cfg, "dev_owner", "challenge.not-a-jwt", priv, pub); err != nil {
		t.Fatalf("a first-time registration failed: %v", err)
	}

	got := requests()
	if len(got) != 1 {
		t.Fatalf("the server saw %d request(s), want exactly 1 - an accepted key must not be rotated", len(got))
	}
	if got[0].ResultPublicKeyB64 != original {
		t.Fatalf("an accepted key was replaced: %q -> %q", original, got[0].ResultPublicKeyB64)
	}
	_, diskPub, _, err := loadResultIdentity(cfg.DataDir)
	if err != nil {
		t.Fatalf("the accepted key was not persisted: %v", err)
	}
	if resultKeyBase64(diskPub) != original {
		t.Fatalf("the key on disk changed although the server accepted it")
	}
}
