package main

// C1 regression: an UNVERIFIED command must not be able to poison the dedup set.
//
// The heartbeat is unauthenticated on the LAN. An on-path attacker reads a
// genuine taskId from a real signed command and replays it inside a
// structurally valid envelope with a garbage signature. Before this fix the
// heartbeat called markExecuted(taskId) BEFORE the signature was checked (the
// check lived inside the execute goroutine), so the forged command burned the
// taskId and the genuine signed command was then skipped as a "duplicate" on
// every subsequent heartbeat - a silent, permanent denial of remediation.
//
// This test drives the real heartbeat handler over a real loopback server and
// asserts on OBSERVABLE BEHAVIOUR (what the agent executes on heartbeat #2),
// not on the source text. A source-text assertion passed while this bug was
// live, which is precisely why this one is behavioural.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func sha256Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestForgedEnvelopeCannotPoisonDedupSet(t *testing.T) {
	seed, err := base64.RawURLEncoding.DecodeString("auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY")
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Now()

	// The task id is UNIQUE PER RUN, and that is load-bearing rather than hygiene.
	//
	// The dedup set is process-global and never cleared, so a CONSTANT task id makes this test
	// order-dependent by construction: an earlier run in the same process marks the id executed,
	// and a later run then sees it as a duplicate and drops the GENUINE command - reported as
	// "a forged command had poisoned the dedup set", which is precisely the security regression
	// this test exists to catch. A guard that reports a regression when nothing regressed trains its
	// readers to ignore it, and the failure text names the exact property under test, so the
	// confusion is expensive.
	//
	// Measured on this tree before this line existed: `go test -count=2` FAILED while `-count=1`
	// passed. The sibling defect - `defaultPool` latching the first Config, fixed in this same file -
	// is independent; both are needed before the verdict depends on the code and nothing else.
	taskID := "dedup-poison-task-" + strconv.FormatInt(now.UnixNano(), 36)

	newEnvelope := func(signature string) map[string]any {
		env := CommandEnvelopeV1{
			Version: 1, TaskID: taskID, DeviceID: "device-1", TenantID: "tenant-1",
			Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package"},
			DryRun: false, Nonce: "nonce-1", Artifacts: []CommandArtifactV1{},
			IssuedAt:  now.UTC().Format(time.RFC3339Nano),
			ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339Nano),
		}
		body := canonicalEnvelopeBytes(env)
		sum := sha256Sum(body)
		env.PayloadHash = sum
		env.Signature = signature
		out, mErr := json.Marshal(map[string]any{
			"version": env.Version, "taskId": env.TaskID, "deviceId": env.DeviceID,
			"tenantId": env.TenantID, "action": env.Action, "params": env.Params,
			"dryRun": env.DryRun, "nonce": env.Nonce, "issuedAt": env.IssuedAt,
			"expiresAt": env.ExpiresAt, "artifacts": env.Artifacts,
			"payloadHash": env.PayloadHash, "signature": env.Signature,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	goodSig := "ed25519:" + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, canonicalEnvelopeBytes(func() CommandEnvelopeV1 {
		env := CommandEnvelopeV1{
			Version: 1, TaskID: taskID, DeviceID: "device-1", TenantID: "tenant-1",
			Action: "pkg_update", Params: map[string]any{"pkg": "fixture-package"},
			DryRun: false, Nonce: "nonce-1", Artifacts: []CommandArtifactV1{},
			IssuedAt:  now.UTC().Format(time.RFC3339Nano),
			ExpiresAt: now.Add(5 * time.Minute).UTC().Format(time.RFC3339Nano),
		}
		env.PayloadHash = sha256Sum(canonicalEnvelopeBytes(env))
		return env
	}())))

	// Heartbeat #1 serves a FORGED command for the taskId (correct structure,
	// garbage signature). Heartbeat #2 serves the GENUINE signed one.
	beat := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		beat++
		var cmd map[string]any
		if beat == 1 {
			cmd = newEnvelope("ed25519:" + base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
		} else {
			cmd = newEnvelope(goodSig)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"commands":       []any{cmd},
			"serverUrls":     []string{},
			"serverPublicKey": base64.RawURLEncoding.EncodeToString(pub),
		})
	}))
	defer srv.Close()

	// `defaultPool` is a PROCESS-GLOBAL that latches the first Config it ever
	// sees - `ensure()` returns early once `init` is set - so a test that does
	// not reset it inherits whichever server URL an EARLIER test happened to
	// latch, and posts to that dead port.
	//
	// This test was silently relying on some other test resetting the pool just
	// before it in file/declaration order, which is not a property anyone can
	// rely on: adding a test file that touches the network moved the order, and
	// this test then failed with "the genuine signed command was dropped as a
	// duplicate" - a message that reads exactly like the security regression it
	// exists to detect, and was in fact a stale global.
	//
	// The reset is the convention the other network tests in this package
	// already follow (failover_test.go, hardening_fixes_test.go,
	// supervisor_fixes_test.go, action_refusal_report_test.go).
	prevPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = prevPool })

	cfg := Config{
		ServerURL: srv.URL, ServerURLs: []string{srv.URL},
		ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
		DataDir:      t.TempDir(),
	}

	// The forged command must NOT be recorded as executed.
	heartbeat(cfg, "device-1")
	if inFlightOrDone(taskID) {
		t.Fatal("a forged, unverified command poisoned the dedup set: markExecuted ran before signature verification")
	}

	// The genuine command on the next beat must still be accepted.
	heartbeat(cfg, "device-1")
	if !inFlightOrDone(taskID) {
		t.Fatal("the genuine signed command was dropped as a duplicate - a forged command had poisoned the dedup set")
	}
}
