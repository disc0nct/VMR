package main

// AG-002 - a signed dry run must be decided BEFORE anything mutates.
//
// executeSignedEnvelope is the single execution seam. Its order is the control:
//   verify (shape -> canonical payloadHash -> Ed25519 -> issue window)
//     -> branch on the OUTER signed dryRun field
//       -> dry run: return a bounded simulation plan, never call the executor
//       -> otherwise: call the executor.
//
// The outer field is the only thing that can turn simulation off. A params key
// literally named "dryRun" is ordinary untrusted data: it can neither re-enable
// execution inside a signed dry run nor manufacture one for a real command.

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// dryRunFixture is the plan's PUBLISHED dry-run vector: the exact canonical
// bytes, payloadHash and signature both the TypeScript and the Go canonical
// form produce. If this stops verifying, the cross-language contract broke.
func dryRunFixture(t *testing.T) (CommandEnvelopeV1, ed25519.PublicKey) {
	t.Helper()
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString("FIrj6K8kYE_GRsZYe-WeDJVOCe2uOUVwz4sQdyFZB0M")
	if err != nil {
		t.Fatal(err)
	}
	env := CommandEnvelopeV1{Version: 1, TaskID: "task-dry-1", DeviceID: "device-dry-1", TenantID: "tenant-dry-1", Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package", "targetVersion": "1.0.0"}, DryRun: true, Nonce: "nonce-dry-1", IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z", PayloadHash: "6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c", Signature: "ed25519:Kb3VGa3EUCuomlK0n1jjUtoMg8cZWUuOr9rV5If_2MwbVNXFZ3VQ-By1f6wUGgFeLHHI3vA26M7q7KWtgKQMAQ"}
	return env, ed25519.PublicKey(publicKeyBytes)
}

func dryRunNow() time.Time {
	return time.Date(2026, 9, 25, 0, 1, 0, 0, time.UTC)
}

func TestSignedDryRunNeverInvokesMutatingExecutor(t *testing.T) {
	env, publicKey := dryRunFixture(t)
	now := dryRunNow()
	called := false
	got, err := executeSignedEnvelope(env, publicKey, now, func(string, map[string]any) error { called = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("mutating executor was invoked for signed dry-run")
	}
	if got.ResultKind != "dry_run" || !got.Simulated || got.ExitCode != 0 {
		t.Fatalf("result=%+v", got)
	}
}

// Every mutating action family the agent allow-list names must reach the dry-run
// branch with a bounded, allow-listed plan and zero executor calls. The plan is
// derived from the action ALONE: no param value is echoed into it, so a hostile
// params blob cannot smuggle text into a plan an operator reads as trusted.
var dryRunActionFamilies = []string{
	"patch_install", "pkg_update", "pip_update", "npm_update", "software_remove",
	"service_disable", "registry_set", "firewall_rule", "config_hardening",
	"script_run_sandboxed", "wua_update", "offline_pkg_install", "system_reboot",
	"snapshot_create", "uninstall_agent", "self_update", "rollback", "precheck",
	"postcheck", "posture_audit", "run_scan",
}

func TestSignedDryRunSimulatesEveryActionFamilyWithoutExecuting(t *testing.T) {
	privateKey := commandTestKey(t)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	for _, action := range dryRunActionFamilies {
		action := action
		t.Run(action, func(t *testing.T) {
			env := signCommandEnvelopeForTest(t, CommandEnvelopeV1{
				Version: 1, TaskID: "task-dry-family", DeviceID: "device-dry-1", TenantID: "tenant-dry-1",
				Action: action, DryRun: true, Nonce: "nonce-dry-family",
				IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z",
			}, privateKey)
			called := false
			got, err := executeSignedEnvelope(env, publicKey, dryRunNow(), func(string, map[string]any) error { called = true; return nil })
			if err != nil {
				t.Fatalf("%s: %v", action, err)
			}
			if called {
				t.Fatalf("%s: executor invoked for a signed dry run", action)
			}
			if got.ResultKind != "dry_run" || !got.Simulated || !got.DryRun || got.ExitCode != 0 {
				t.Fatalf("%s: result=%+v", action, got)
			}
			if len(got.Plan) == 0 || len(got.Plan) > maxSimulationPlanSteps {
				t.Fatalf("%s: plan must be bounded and non-empty, got %d steps", action, len(got.Plan))
			}
			for _, step := range got.Plan {
				if strings.TrimSpace(step) == "" {
					t.Fatalf("%s: plan contains an empty step", action)
				}
			}
		})
	}
}

// A params key named "dryRun" is ordinary data. It must not be able to re-enable
// execution inside a signed dry run...
func TestSignedDryRunCannotBeDisabledByAParamsKey(t *testing.T) {
	privateKey := commandTestKey(t)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	env := signCommandEnvelopeForTest(t, CommandEnvelopeV1{
		Version: 1, TaskID: "task-dry-param", DeviceID: "device-dry-1", TenantID: "tenant-dry-1",
		Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package", "dryRun": false},
		DryRun: true, Nonce: "nonce-dry-param",
		IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z",
	}, privateKey)
	called := false
	got, err := executeSignedEnvelope(env, publicKey, dryRunNow(), func(string, map[string]any) error { called = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("params.dryRun=false re-enabled execution inside a signed dry run")
	}
	if !got.Simulated || got.ResultKind != "dry_run" {
		t.Fatalf("result=%+v", got)
	}
}

// ...nor manufacture a simulation for a real, signed non-dry-run command.
func TestParamsKeyCannotFabricateADryRun(t *testing.T) {
	privateKey := commandTestKey(t)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	env := signCommandEnvelopeForTest(t, CommandEnvelopeV1{
		Version: 1, TaskID: "task-real-param", DeviceID: "device-dry-1", TenantID: "tenant-dry-1",
		Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package", "dryRun": true},
		DryRun: false, Nonce: "nonce-real-param",
		IssuedAt: "2026-09-25T00:00:00.000Z", ExpiresAt: "2026-09-25T00:05:00.000Z",
	}, privateKey)
	calls := 0
	got, err := executeSignedEnvelope(env, publicKey, dryRunNow(), func(string, map[string]any) error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("a real signed command must execute exactly once, got %d", calls)
	}
	if got.Simulated || got.ResultKind == "dry_run" {
		t.Fatalf("params.dryRun=true fabricated a simulation: %+v", got)
	}
}

// The real path still works: a verified, non-dry-run envelope calls the executor
// exactly once and reports a non-simulated result.
func TestVerifiedNonDryRunEnvelopeStillExecutes(t *testing.T) {
	env, publicKey := signedEnvelopeFixture(t)
	seen := ""
	calls := 0
	got, err := executeSignedEnvelope(env, publicKey, dryRunNow(), func(action string, params map[string]any) error {
		calls++
		seen = action
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || seen != "patch_install" {
		t.Fatalf("executor calls=%d action=%q", calls, seen)
	}
	if got.Simulated || got.DryRun || got.ExitCode != 0 || got.ResultKind == "dry_run" {
		t.Fatalf("result=%+v", got)
	}
}

// Verification happens BEFORE the dry-run branch, so a dry run is not a
// bypass: a tampered, expired, or unlisted envelope is refused outright and the
// executor is not reached either way.
func TestDryRunIsNotAVerificationBypass(t *testing.T) {
	env, publicKey := dryRunFixture(t)
	wrongKey := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	cases := []struct {
		name  string
		env   CommandEnvelopeV1
		key   ed25519.PublicKey
		now   time.Time
		allow bool
	}{
		{"wrong server key", env, wrongKey, dryRunNow(), false},
		{"expired", env, publicKey, time.Date(2026, 9, 25, 0, 30, 0, 0, time.UTC), false},
		{"tampered action", func() CommandEnvelopeV1 {
			bad := env
			bad.Action = "software_remove"
			return bad
		}(), publicKey, dryRunNow(), false},
		{"tampered params", func() CommandEnvelopeV1 {
			bad := env
			bad.Params = map[string]any{"pkg": "attacker-package"}
			return bad
		}(), publicKey, dryRunNow(), false},
		{"valid", env, publicKey, dryRunNow(), true},
	}
	for _, tc := range cases {
		called := false
		got, err := executeSignedEnvelope(tc.env, tc.key, tc.now, func(string, map[string]any) error { called = true; return nil })
		if tc.allow {
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if called {
				t.Fatalf("%s: executor invoked for a signed dry run", tc.name)
			}
			if !got.Simulated {
				t.Fatalf("%s: result=%+v", tc.name, got)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: unverified envelope was accepted", tc.name)
		}
		if called {
			t.Fatalf("%s: executor invoked for an unverified envelope", tc.name)
		}
	}
}

// An executor error is reported, never swallowed into a fake success, and never
// downgraded into a "simulated" result.
func TestExecutorFailureIsReportedNotSimulated(t *testing.T) {
	env, publicKey := signedEnvelopeFixture(t)
	got, err := executeSignedEnvelope(env, publicKey, dryRunNow(), func(string, map[string]any) error {
		return errCommandFailedForTest
	})
	if err == nil {
		t.Fatal("executor failure must surface as an error")
	}
	if got.Simulated || got.ExitCode == 0 {
		t.Fatalf("result=%+v", got)
	}
}

var errCommandFailedForTest = &commandTestError{"fixture executor failure"}

type commandTestError struct{ msg string }

func (e *commandTestError) Error() string { return e.msg }

// executeSignedEnvelope verifies the action against commandAllowedActions
// (command_envelope.go) and no longer re-checks main.go's own `allowList` map,
// because the dry-run branch has to come BEFORE the action lookup. That makes
// `allowList` test-only, and two maps that can drift is a hazard: if an action
// were ever added to `allowList` but not to the verified gate, main.go would
// believe it is dispatchable while the envelope verifier refuses it. Pin the
// subset direction - the security-relevant one - so a divergence fails loudly.
func TestAgentAllowListStaysASubsetOfTheVerifiedActionGate(t *testing.T) {
	for action := range allowList {
		if !commandAllowedActions[action] {
			t.Fatalf("action %q is in the agent allowList but not in the verified command gate", action)
		}
	}
	if len(commandAllowedActions) == 0 {
		t.Fatal("the verified command gate must not be empty")
	}
}
