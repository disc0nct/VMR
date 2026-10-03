package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestOnlyInventoryBootstrapMayRunWithoutCommandKey(t *testing.T) {
	if !commandRequiresServerKey("run_scan") {
		t.Fatal("run_scan must not use the unsigned fallback")
	}
	if !commandRequiresServerKey("software_remove") {
		t.Fatal("mutating action bypassed key check")
	}
	if commandRequiresServerKey("collect_inventory") {
		t.Fatal("inventory bootstrap must remain available")
	}
}

// trustTestKey is the public half of the throwaway Ed25519 test keypair from the
// P0 plan. It is a test fixture only and is never used to sign anything real.
const trustTestKey = "FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M"

// trustTestKeyFingerprint pins the fixture key so a change to the fingerprint
// derivation fails loudly instead of silently weakening the comparison.
const trustTestKeyFingerprint = "ec1677f2cb1ace18e9d65989eb94025cb615c0487b2a09f1bda22014674feac0"

// TestServerKeyFingerprintRefusesSubstitutedKey is the agent half of the
// "trust is durable" contract: a manifest/installer pin that disagrees with
// the advertised key must refuse rather than fall back to TOFU.
func TestServerKeyFingerprintRefusesSubstitutedKey(t *testing.T) {
	if !serverKeyFingerprintMatches(trustTestKeyFingerprint, trustTestKey) {
		t.Fatal("matching pin must be accepted")
	}
	// Case/whitespace tolerance is deliberate: the fingerprint travels through
	// JSON config files and shell-quoted installer arguments.
	if !serverKeyFingerprintMatches("  "+strings.ToUpper(trustTestKeyFingerprint)+"  ", trustTestKey) {
		t.Fatal("fingerprint comparison must be case/whitespace insensitive")
	}
	if serverKeyFingerprintMatches(trustTestKeyFingerprint, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("a substituted public key must not satisfy a declared pin")
	}
	if serverKeyFingerprintMatches(hex.EncodeToString([]byte("short")), trustTestKey) {
		t.Fatal("a wrong-length pin must not match")
	}
	// An absent pin keeps the historical TOFU path for configs written by an
	// older installer; a present-but-wrong pin is always a refusal.
	if !serverKeyFingerprintMatches("", trustTestKey) {
		t.Fatal("an absent pin must not block legacy configs")
	}
	if !serverKeyFingerprintMatches("   ", trustTestKey) {
		t.Fatal("a blank pin must not block legacy configs")
	}
	// A pinned agent that has not yet received a key is not a match either; the
	// caller checks the key separately, and an empty key must never "verify".
	if serverKeyFingerprintMatches(trustTestKeyFingerprint, "") {
		t.Fatal("an empty advertised key must not satisfy a declared pin")
	}
	if serverKeyFingerprintMatches(trustTestKeyFingerprint, "not-base64url-$$$") {
		t.Fatal("a malformed advertised key must not satisfy a declared pin")
	}
}
