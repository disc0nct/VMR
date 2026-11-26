package main

// C2 regression: the agent's uninstall result must be a real DEVICE-SIGNED
// proof.
//
// The uninstall result used to be `{exitCode, stdout, preHash, postHash,
// attestationSig: ""}` - no nonce, no resultProof, no resultKind, no
// kernelState. The server's mandatory device-proof gate
// (command-store acceptCommandResult) refuses exactly that with 401, so
// `deviceProven` stayed false and the irreversible device-row removal gated on
// it could never run: the agent uninstalled itself and the platform kept a dead
// device forever.
//
// These tests assert the payload the agent actually builds. They are
// behavioural - they go through the real signer (loadResultIdentity ->
// signResultProof) and the real Go verifier, not a source-text match.

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// enrolledResultIdentity writes the device-side result identity set (the same
// two files enrollment persists) and returns its public half.
func enrolledResultIdentity(t *testing.T, dir string) ed25519.PublicKey {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range resultIdentityFiles(privateKey, publicKey) {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return publicKey
}

func uninstallDelivery() commandDelivery {
	return commandDelivery{
		TaskID:   "task-uninstall-1",
		DeviceID: "dev-uninstall-1",
		TenantID: "t_default",
		Action:   "uninstall_agent",
		Nonce:    "nonce-uninstall-1",
	}
}

// The exact CommandEnvelopeV1 the server signed for this delivery, so the Go
// verifier can check the proof the way the server does. Verification never
// reads the clock here, but the instants still have to parse.
func uninstallEnvelope(d commandDelivery) CommandEnvelopeV1 {
	issued := time.Date(2026, 9, 25, 0, 0, 0, 0, time.UTC)
	return CommandEnvelopeV1{
		Version:   commandEnvelopeVersion,
		TaskID:    d.TaskID,
		DeviceID:  d.DeviceID,
		TenantID:  d.TenantID,
		Action:    d.Action,
		Params:    map[string]interface{}{"reason": "device removed by operator"},
		DryRun:    false,
		Nonce:     d.Nonce,
		IssuedAt:  resultProofInstant(issued),
		ExpiresAt: resultProofInstant(issued.Add(5 * time.Minute)),
		Artifacts: nil,
	}
}

func TestUninstallResultCarriesADeviceSignedProof(t *testing.T) {
	dir := t.TempDir()
	publicKey := enrolledResultIdentity(t, dir)
	delivery := uninstallDelivery()

	payload, signErr := buildUninstallResult(Config{DataDir: dir}, delivery.DeviceID, delivery.TaskID, delivery)
	if signErr != nil {
		t.Fatalf("an enrolled device must be able to sign its uninstall result: %v", signErr)
	}

	// The delivery identity travels with the result, from the ENVELOPE - never
	// from the result body.
	if got := payload["nonce"]; got != delivery.Nonce {
		t.Fatalf("uninstall result nonce = %v, want the delivery nonce %q", got, delivery.Nonce)
	}
	// An uninstall is real work, not a simulation, and claims nothing about the
	// running kernel.
	if got := payload["resultKind"]; got != ResultKindExecution {
		t.Fatalf("resultKind = %v, want %q", got, ResultKindExecution)
	}
	if got := payload["simulated"]; got != false {
		t.Fatalf("simulated = %v, want false", got)
	}
	if got := payload["dryRun"]; got != false {
		t.Fatalf("dryRun = %v, want false", got)
	}
	if got := payload["kernelState"]; got != "" {
		t.Fatalf("kernelState = %v, want \"\" (an uninstall is not a kernel removal)", got)
	}
	if got := payload["exitCode"]; got != 0 {
		t.Fatalf("exitCode = %v, want 0", got)
	}

	proof, ok := payload["resultProof"].(ResultProofV2)
	if !ok {
		t.Fatalf("resultProof missing or of the wrong type: %#v", payload["resultProof"])
	}
	if !strings.HasPrefix(proof.Signature, resultProofSignaturePrefix) {
		t.Fatalf("result proof signature is not an Ed25519 signature: %q", proof.Signature)
	}
	if raw, decErr := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(proof.Signature, resultProofSignaturePrefix)); decErr != nil || len(raw) != ed25519.SignatureSize {
		t.Fatalf("result proof signature is not a 64-byte Ed25519 signature (err=%v)", decErr)
	}
	// The real verifier, against the real signed envelope: this is the exact
	// check the server's acceptCommandResult performs.
	if err := verifyResultProofV2(proof, uninstallEnvelope(delivery), publicKey); err != nil {
		t.Fatalf("the server would refuse this uninstall result: %v", err)
	}
	// A proof is bound to ONE delivery.
	other := delivery
	other.Nonce = "nonce-uninstall-2"
	if err := verifyResultProofV2(proof, uninstallEnvelope(other), publicKey); err == nil {
		t.Fatal("an uninstall proof must not verify for a different delivery nonce")
	}
}

func TestUninstallResultDowngradesToFailureWhenItCannotBeSigned(t *testing.T) {
	// No result identity on disk: this device never enrolled one, so it cannot
	// prove anything. It must report a FAILURE, never an unproven success - the
	// same rule `execute` follows for every other action.
	dir := t.TempDir()
	delivery := uninstallDelivery()
	payload, signErr := buildUninstallResult(Config{DataDir: dir}, delivery.DeviceID, delivery.TaskID, delivery)
	if signErr == nil {
		t.Fatal("expected a signing error for a device with no enrolled result key")
	}
	if got := payload["exitCode"]; got == 0 {
		t.Fatalf("an unsignable uninstall must not report success, got exitCode=%v", got)
	}
	if _, present := payload["resultProof"]; present {
		t.Fatal("an unproven uninstall must carry no resultProof")
	}
	if got := payload["resultKind"]; got != ResultKindExecution {
		t.Fatalf("resultKind = %v, want %q", got, ResultKindExecution)
	}
}

func TestExecuteRoutesUninstallThroughTheProofBuilder(t *testing.T) {
	// The executor must hand handleUninstall the DELIVERY, not just a task id:
	// without the delivery's nonce there is nothing to bind a proof to.
	dir := t.TempDir()
	publicKey := enrolledResultIdentity(t, dir)
	delivery := uninstallDelivery()
	env := signCommandEnvelopeForTest(t, uninstallEnvelope(delivery), commandTestKey(t))

	// execute() on uninstall_agent reports and then exits the process, so the
	// seam under test is the delivery derivation the call site must use.
	got := deliveryFor(env, delivery.DeviceID)
	if got != delivery {
		t.Fatalf("deliveryFor = %+v, want %+v", got, delivery)
	}
	payload, signErr := buildUninstallResult(Config{DataDir: dir}, got.DeviceID, got.TaskID, got)
	if signErr != nil {
		t.Fatalf("sign: %v", signErr)
	}
	proof := payload["resultProof"].(ResultProofV2)
	if err := verifyResultProofV2(proof, env, publicKey); err != nil {
		t.Fatalf("proof must verify against the very envelope it answers: %v", err)
	}
}
