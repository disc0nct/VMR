package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"
)

func commandTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString("auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY")
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func signCommandEnvelopeForTest(t *testing.T, env CommandEnvelopeV1, key ed25519.PrivateKey) CommandEnvelopeV1 {
	t.Helper()
	body := canonicalEnvelopeBytes(env)
	hash := sha256.Sum256(body)
	env.PayloadHash = hex.EncodeToString(hash[:])
	env.Signature = "ed25519:" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body))
	return env
}

func signedEnvelopeFixture(t *testing.T) (CommandEnvelopeV1, ed25519.PublicKey) {
	t.Helper()
	privateKey := commandTestKey(t)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	env := CommandEnvelopeV1{Version: 1, TaskID: "task-1", DeviceID: "device-1", TenantID: "tenant-1", Action: "patch_install", DryRun: false, Nonce: "nonce-1", IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z", Artifacts: []CommandArtifactV1{{Kind: "msu", URL: "https://vmr.example/msu", SizeBytes: 4, SHA256: strings.Repeat("a", 64)}}}
	return signCommandEnvelopeForTest(t, env, privateKey), publicKey
}

func TestCommandEnvelopeRejectsEveryIndependentMutation(t *testing.T) {
	env, publicKey := signedEnvelopeFixture(t)
	if err := verifyCommandEnvelope(env, publicKey); err != nil {
		t.Fatalf("signed fixture must verify: %v", err)
	}
	for _, mutate := range []func(*CommandEnvelopeV1){
		func(e *CommandEnvelopeV1) { e.Action = "software_remove" },
		func(e *CommandEnvelopeV1) { e.DeviceID = "device-2" },
		func(e *CommandEnvelopeV1) { e.TaskID = "task-2" },
		func(e *CommandEnvelopeV1) { e.DryRun = true },
		func(e *CommandEnvelopeV1) { e.Artifacts[0].SHA256 = strings.Repeat("b", 64) },
		func(e *CommandEnvelopeV1) { e.Params = map[string]interface{}{"kb": "5066588"} },
		func(e *CommandEnvelopeV1) { e.Nonce = "nonce-2" },
		func(e *CommandEnvelopeV1) { e.TenantID = "tenant-2" },
	} {
		changed := env
		changed.Artifacts = append([]CommandArtifactV1(nil), env.Artifacts...)
		mutate(&changed)
		if err := verifyCommandEnvelope(changed, publicKey); err == nil {
			t.Fatal("mutated envelope verified")
		}
	}
}

// AG-001: the wire form is ONE canonical CommandEnvelopeV1. The legacy
// {id, action, params, payloadHash, signature} shape is unsigned by
// construction and must never decode into an executable command, and a
// duplicate or unsupported key must be refused before any lookup or download.
func TestCommandEnvelopeRejectsLegacyDuplicateAndUnsupportedForms(t *testing.T) {
	env, publicKey := signedEnvelopeFixture(t)
	legacy := `{"id":"task-1","action":"patch_install","params":{},"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `"}`
	if _, err := decodeCommandEnvelope([]byte(legacy)); err == nil {
		t.Fatal("legacy command shape decoded as an envelope")
	}
	for name, raw := range map[string]string{
		"duplicate key":   `{"version":1,"taskId":"task-1","taskId":"task-2","deviceId":"device-1","tenantId":"tenant-1","action":"patch_install","params":{},"dryRun":false,"nonce":"nonce-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[],"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `"}`,
		"unsupported key": `{"version":1,"extra":true,"taskId":"task-1","deviceId":"device-1","tenantId":"tenant-1","action":"patch_install","params":{},"dryRun":false,"nonce":"nonce-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[],"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `"}`,
		"wrong version":   `{"version":2,"taskId":"task-1","deviceId":"device-1","tenantId":"tenant-1","action":"patch_install","params":{},"dryRun":false,"nonce":"nonce-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[],"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `"}`,
		"unlisted action": `{"version":1,"taskId":"task-1","deviceId":"device-1","tenantId":"tenant-1","action":"definitely_not_an_action","params":{},"dryRun":false,"nonce":"nonce-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[],"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `"}`,
		"trailing field":  `{"version":1,"taskId":"task-1","deviceId":"device-1","tenantId":"tenant-1","action":"patch_install","params":{},"dryRun":false,"nonce":"nonce-1","issuedAt":"2026-09-25T00:00:00.000Z","expiresAt":"2026-09-25T00:05:00.000Z","artifacts":[],"payloadHash":"` + env.PayloadHash + `","signature":"` + env.Signature + `","surprise":1}`,
	} {
		if _, err := decodeCommandEnvelope([]byte(raw)); err == nil {
			t.Fatalf("%s: malformed envelope decoded", name)
		}
	}
	// The same valid bytes still verify through the wire decoder.
	decoded, err := decodeCommandEnvelope(canonicalWireEnvelopeBytes(env))
	if err != nil {
		t.Fatalf("wire decode failed: %v", err)
	}
	if err := verifyCommandEnvelope(decoded, publicKey); err != nil {
		t.Fatalf("decoded envelope must verify: %v", err)
	}
	if decoded.TaskID != env.TaskID || decoded.Nonce != env.Nonce || len(decoded.Artifacts) != 1 {
		t.Fatalf("wire round-trip lost fields: %+v", decoded)
	}
}

// Expiry is enforced where a command is ACCEPTED, never at signature time: a
// signature stays verifiable forever (audit), but it may only be EXECUTED
// inside its issue window.
func TestCommandEnvelopeRejectsExpiredAndUnissuedEnvelopes(t *testing.T) {
	env, publicKey := signedEnvelopeFixture(t)
	issued, err := time.Parse(time.RFC3339Nano, env.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	expires, err := time.Parse(time.RFC3339Nano, env.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCommandEnvelopeAt(env, publicKey, issued.Add(time.Minute)); err != nil {
		t.Fatalf("envelope inside its window must verify: %v", err)
	}
	if err := verifyCommandEnvelopeAt(env, publicKey, expires.Add(time.Second)); err == nil {
		t.Fatal("expired envelope verified")
	}
	if err := verifyCommandEnvelopeAt(env, publicKey, issued.Add(-time.Hour)); err == nil {
		t.Fatal("not-yet-issued envelope verified")
	}
	if err := verifyCommandEnvelope(env, publicKey); err != nil {
		t.Fatalf("structural verification must not depend on the wall clock: %v", err)
	}
}

// Non-finite numbers have no JSON representation: a params value that cannot
// round-trip byte-for-byte must be refused instead of signed.
func TestCommandEnvelopeRejectsNonFiniteParams(t *testing.T) {
	if _, err := canonicalJSONValue(math.Inf(1)); err == nil {
		t.Fatal("canonical JSON accepted +Inf")
	}
	if _, err := canonicalJSONValue(math.NaN()); err == nil {
		t.Fatal("canonical JSON accepted NaN")
	}
}
