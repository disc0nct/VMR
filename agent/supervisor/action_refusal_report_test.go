package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The refusal that reports itself, and the one that must not.
//
// THE DEFECT. The gate that rejects an action outside `commandAllowedActions` lives inside
// `decodeCommandEnvelope`. It returns a fully populated envelope alongside its error, so the
// heartbeat loop COULD have told the difference between "the platform sent me something this
// build will not run" and "someone sent me junk" - but it treated every decode failure the same,
// logged it, and moved on. A task whose action this build refuses therefore sat in `dispatched`
// until the timeout sweeper failed it, re-queued it, and delivered it again, for as many retries
// as the cap allows, consuming a delivery slot each time. On the platform that is
// indistinguishable from a slow host, and nobody is told the agent has a permanent objection to
// the action.
//
// THE TENTATION THIS FILE EXISTS TO REFUSE. Making "action not allowed" imply "fail that task",
// unconditionally. The heartbeat endpoint is unauthenticated on the LAN, so with no second
// condition that is remote denial of remediation: a real taskId plus an action the agent refuses
// is enough to mark a task failed using a command the server never signed.
//
// So the property under test is a CONJUNCTION, and each clause has its own case below:
// reportable <=> (it is the action gate) AND (the signature verifies).
const ungatedAction = "reboot_not_in_the_allow_list"

func TestAnUngatedActionIsIdentifiableAsAReportableRefusalAndOtherRefusalsAreNot(t *testing.T) {
	// signedEnvelopeFixture returns (envelope, publicKey); the key is what the forged case is
	// measured against, so the envelope half is discarded.
	_, pub := signedEnvelopeFixture(t)
	now := time.Now()

	t.Run("the gate refusal is identifiable and carries its own proof of origin", func(t *testing.T) {
		env, err := decodeCommandEnvelope(refusalEnvelopeBytes(t, ungatedAction, true))
		if err == nil {
			t.Fatalf("an envelope naming %q was ACCEPTED; the gate is not being applied at all", ungatedAction)
		}
		if !errors.Is(err, ErrCommandActionNotAllowed) {
			t.Fatalf("the gate refusal is not identifiable with errors.Is, so the caller cannot "+
				"tell it from malformed input and will keep logging instead of reporting: %v", err)
		}
		// The envelope must come back POPULATED - that is what makes reporting possible at all.
		// Checked field by field rather than as "non-empty env", because an envelope carrying
		// everything EXCEPT the signature would pass a loose check and still be unprovable.
		// `signature` in particular is the whole point: it is absent from the signed body by
		// design, so the wire form appends it (see canonicalWireEnvelopeBytes).
		if env.TaskID == "" || env.Action != ungatedAction {
			t.Fatalf("the refused envelope came back without an addressee or an action "+
				"(taskId=%q action=%q); there would be nothing to report against", env.TaskID, env.Action)
		}
		if env.PayloadHash == "" {
			t.Fatal("the refused envelope came back with no payloadHash, so its bytes cannot be shown to be the signed ones")
		}
		if !strings.HasPrefix(env.Signature, "ed25519:") {
			t.Fatalf("the refused envelope came back with no signature (got %q), so a forged "+
				"envelope would be indistinguishable from a genuine one", env.Signature)
		}
	})

	t.Run("a VALID signature makes the refusal reportable", func(t *testing.T) {
		env := mustDecodeRefusal(t, ungatedAction, true)
		_, derr := decodeCommandEnvelope(refusalEnvelopeBytes(t, ungatedAction, true))
		reportable, why := classifyRefusal(env, derr, pub, now)
		if !reportable {
			t.Fatalf("a genuinely server-signed command naming an ungated action was NOT "+
				"reported: %s - the task would stay stranded in `dispatched` exactly as before", why)
		}
		if !strings.Contains(why, ungatedAction) {
			t.Fatalf("the reason should name the action so the log is diagnosable, got %q", why)
		}
	})

	t.Run("a FORGED signature must NOT be reportable", func(t *testing.T) {
		// THE CASE THAT MATTERS. Same action, same shape, same taskId - but signed with a key
		// that is not the pinned server key. If this were reportable, the whole guard would be
		// decorative and the endpoint would be a remote task-failure primitive.
		//
		// Note what makes this a test rather than a tautology: the VALID case above must pass.
		// An earlier version of this file asserted the forged envelope was not reportable while
		// the valid one failed for an unrelated reason - a params int that did not survive a
		// UseNumber decode round-trip - so the forged case was passing because NOTHING was
		// reportable, and it would have kept passing if the guard were removed. The positive
		// control is what makes the negative one mean anything.
		env := mustDecodeRefusal(t, ungatedAction, false)
		_, derr := decodeCommandEnvelope(refusalEnvelopeBytes(t, ungatedAction, false))
		reportable, why := classifyRefusal(env, derr, pub, now)
		if reportable {
			t.Fatalf("A FORGED ENVELOPE WAS REPORTABLE - anything able to reach the heartbeat "+
				"could fail any task on the platform. why=%s", why)
		}
		if !strings.Contains(why, "did not verify") {
			t.Fatalf("the refusal should say the envelope did not verify, got %q", why)
		}
	})

	t.Run("a refusal that is NOT the gate is never reported, even with a valid signature", func(t *testing.T) {
		// An attacker's malformed noise is not the platform's mistake, so it must not become a
		// server-side state change. A perfectly signed envelope refused for some OTHER reason
		// stays a log line.
		env := mustDecodeRefusal(t, ungatedAction, true)
		notTheGate := errors.New("command envelope: missing field \"nonce\"")
		reportable, why := classifyRefusal(env, notTheGate, pub, now)
		if reportable {
			t.Fatalf("a non-gate refusal was reportable: %s", why)
		}
		if !strings.Contains(why, "never reported") {
			t.Fatalf("the reason should say malformed input is never reported, got %q", why)
		}
	})

	// THE REGRESSION THIS FILE EXISTS FOR.
	//
	// The predicate tests above all pass while the heartbeat loop ignores the predicate entirely,
	// and that is not a hypothetical: an earlier version of this file was reverted against and
	// stayed green. It exercised `classifyRefusal` in isolation, so replacing the caller's
	// reporting with `log.Printf` + `continue` - which IS the defect - changed nothing it could
	// see. A test that cannot distinguish fixed from unfixed is worse than no test, because it
	// gets reported as evidence.
	//
	// So this case drives `handleRefusedCommand` itself, with the reporter injected, and asserts
	// the reporting ACTUALLY HAPPENED. Revert the caller's `continue`-on-report and this fails.
	t.Run("a provable refusal is ACTUALLY REPORTED, not merely classified", func(t *testing.T) {
		var reported []CommandEnvelopeV1
		spy := func(_ Config, _ string, env CommandEnvelopeV1) {
			reported = append(reported, env)
		}
		env := mustDecodeRefusal(t, ungatedAction, true)
		_, derr := decodeCommandEnvelope(refusalEnvelopeBytes(t, ungatedAction, true))
		handled := handleRefusedCommand(Config{}, "dev-refusal-1", pub, env, derr, now, spy)

		if !handled {
			t.Fatal("handleRefusedCommand did not take ownership of a provable refusal, so the " +
				"heartbeat logged it and moved on - the task stays stranded in `dispatched`")
		}
		// Exactly one report, and it is about the right envelope. A report count of zero is the
		// unfixed behaviour; a count of two would be a different bug, so the count is checked
		// rather than merely "len > 0".
		if len(reported) != 1 {
			t.Fatalf("expected exactly 1 report for a provable refusal, got %d", len(reported))
		}
		if reported[0].TaskID != "task-refusal-1" || reported[0].Action != ungatedAction {
			t.Fatalf("the report names the wrong task: taskId=%q action=%q",
				reported[0].TaskID, reported[0].Action)
		}
	})

	t.Run("a FORGED refusal is NOT reported even though the handler is the one deciding", func(t *testing.T) {
		// The negative control for the case above, at the same level of the code. Without it,
		// `handled` could be true for a forged envelope and only this file's author would know.
		var reported []CommandEnvelopeV1
		spy := func(_ Config, _ string, env CommandEnvelopeV1) {
			reported = append(reported, env)
		}
		env := mustDecodeRefusal(t, ungatedAction, false)
		_, derr := decodeCommandEnvelope(refusalEnvelopeBytes(t, ungatedAction, false))
		handled := handleRefusedCommand(Config{}, "dev-refusal-1", pub, env, derr, now, spy)

		if handled {
			t.Fatal("handleRefusedCommand claimed ownership of a FORGED refusal")
		}
		if len(reported) != 0 {
			t.Fatalf("a forged envelope produced %d report(s); anything able to reach the "+
				"unauthenticated heartbeat could fail any task on the platform", len(reported))
		}
	})

	// The gate is the SUBJECT here, and it is the one thing in this file that could silently stop
	// existing. Two independent gates refuse an ungated action - one in `decodeCommandEnvelope`,
	// one inside `verifyCommandEnvelopeAt` via `validateCommandEnvelopeShape` - and that
	// redundancy is worth having. It is also exactly why the reporting path cannot be the test of
	// the gate: with two, killing one is invisible from the reporting side. So the gate is pinned
	// where it lives, by calling it directly.
	//
	// A NOTE ON HOW THIS WAS MEASURED, because the first two attempts were both wrong instruments
	// rather than wrong expectations. Dead-gate attempt one appended `&& env.TaskID !=
	// "never-matches"`; on the subtest that calls the gate with a zero TaskID that comparison is
	// TRUE ("" != "never-matches"), so the gate still fired and the suite passed - the "revert"
	// had not removed anything. Attempt two repeated it. The third used `if false &&`, which
	// genuinely disables both gates, and the suite went red on the first case. A revert that
	// leaves the code working has not tested anything, and the way to tell is to read the line
	// back after writing it rather than trusting that a string replace did what it looked like.
	t.Run("the action gate itself refuses an ungated action, by name", func(t *testing.T) {
		// Direct call: no decode, no heartbeat, no second gate to hide behind.
		err := validateCommandEnvelopeAction(CommandEnvelopeV1{Action: ungatedAction})
		if err == nil {
			t.Fatalf("validateCommandEnvelopeAction ACCEPTED %q. The action gate is the only thing "+
				"that makes an ungated action a REFUSAL rather than an ordinary command, and the "+
				"reporting path above depends on it", ungatedAction)
		}
		if !errors.Is(err, ErrCommandActionNotAllowed) {
			t.Fatalf("the gate's refusal is not identifiable with errors.Is, so a caller cannot "+
				"tell it from malformed input: %v", err)
		}
		// And the positive control, in the same place: a gated action passes. Without this the
		// case above would also pass if the gate refused EVERYTHING, which is a different outage.
		if err := validateCommandEnvelopeAction(CommandEnvelopeV1{Action: "patch_install"}); err != nil {
			t.Fatalf("validateCommandEnvelopeAction refused a gated action, so it is refusing "+
				"everything rather than gating: %v", err)
		}
	})

	t.Run("a gate refusal with no taskId is not reportable", func(t *testing.T) {
		// Nothing to report against, so reporting would be meaningless at best. Reachable only
		// from a hand-built envelope rather than the decode path, which is exactly why it is
		// asserted here rather than left to the compiler.
		env := CommandEnvelopeV1{Action: ungatedAction, TaskID: "", DeviceID: "dev-x", Nonce: "n-x"}
		gateErr := fmt.Errorf("command envelope: action %q: %w", ungatedAction, ErrCommandActionNotAllowed)
		reportable, why := classifyRefusal(env, gateErr, pub, now)
		if reportable {
			t.Fatalf("a taskId-less refusal was reportable: %s", why)
		}
		if !strings.Contains(why, "no taskId") {
			t.Fatalf("the reason should say there is no taskId, got %q", why)
		}
	})
}

// TestAProvableRefusalReachesThePlatformOverARealHeartbeat drives `heartbeat` itself against a
// loopback server, because the previous test file's injected-reporter test was measured and found
// VACUOUS: with the heartbeat's call site reverted to `log.Printf` + `continue` - i.e. the defect
// exactly as it shipped - the whole suite still passed. Injecting a reporter made the DECISION
// observable but not the DECISION BEING TAKEN, and the defect lived in the gap between them.
//
// So the observable is the thing that only a report can cause: the platform receives a command
// result for the task. The loopback server counts result POSTs and records the `errorClass`, and
// the test asserts both the valid-signature case reports and the forged one does not. Revert the
// call site and the first assertion fails with zero reports.
//
// This is the same shape as TestDedupRejectsPoisonedTaskId - a real heartbeat, a real socket, and
// an assertion on what the SERVER saw - because that is the only level at which "the agent told
// the platform" is a fact rather than an intention.
func TestAProvableRefusalReachesThePlatformOverARealHeartbeat(t *testing.T) {
	_, pub := signedEnvelopeFixture(t)

	// `defaultPool` is a PACKAGE-LEVEL global that `tryDoTimeout` consults for the list of
	// server URLs to try, and `heartbeat` MERGES the server's `serverUrls` into it. So a test that
	// drives a real heartbeat against a loopback server leaves that loopback URL in a global that
	// outlives the test.
	//
	// This is not hypothetical and it is not new: with this file added and no isolation, the
	// existing TestForgedEnvelopeCannotPoisonDedupSet - which owns a different httptest server and
	// a different deviceId, and which passes in isolation - failed, because the dedup test's
	// heartbeat was handed this test's now-closed address and could not reach its own server. Four
	// existing tests in this package already isolate the pool exactly this way (failover_test.go,
	// hardening_fixes_test.go, supervisor_fixes_test.go); this one joins them. The failure was
	// measured before it was understood, which is the only reason the ordering is documented here.
	oldPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = oldPool })

	// beatResult records what the platform was told, if anything.
	type result struct {
		taskID     string
		errorClass string
		exitCode   any
	}
	cases := []struct {
		name           string
		validSignature bool
		wantReports    int
	}{
		{"a genuinely signed refusal is reported", true, 1},
		{"a forged refusal is not reported", false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []result
			// The heartbeat ITSELF is a POST (/api/v1/agents/<id>/heartbeat), so keying on the
			// method alone counts the agent's own poll as a report. The result endpoint is the one
			// reportCommandResult posts to, and it is matched on that path rather than on the word
			// "result" appearing anywhere, because a heartbeat body that mentioned "result" would
			// otherwise be counted as evidence of a report.
			isResultPost := func(r *http.Request) bool {
				return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result")
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if isResultPost(r) {
					var body struct {
						TaskID     string `json:"taskId"`
						ErrorClass string `json:"errorClass"`
						ExitCode   any    `json:"exitCode"`
					}
					// A body we cannot read is not evidence of anything, so decode strictly and
					// let a malformed one fail the assertion rather than vanish.
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("the agent POSTed an undecodable result to %s: %v", r.URL.Path, err)
					}
					// The task id is in the PATH, not the body - the body is the attestation
					// payload, which carries no task id because reportCommandResult puts it in the
					// URL. Taking it from the body instead would have measured an empty string and
					// then reported "the agent reported the wrong task", which is a different bug.
					if body.TaskID == "" {
						body.TaskID = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/remediations/"), "/result")
					}
					got = append(got, result{body.TaskID, body.ErrorClass, body.ExitCode})
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true}`))
					return
				}
				// The heartbeat GET: serve exactly one command, an ungated one, and then nothing.
				// The command name the agent will refuse.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"commands":        []any{json.RawMessage(refusalEnvelopeBytes(t, ungatedAction, tc.validSignature))},
					"serverUrls":      []string{},
					"serverPublicKey": base64.RawURLEncoding.EncodeToString(pub),
				})
			}))
			defer srv.Close()

			cfg := Config{
				ServerURL: srv.URL, ServerURLs: []string{srv.URL},
				ServerPubKey: base64.RawURLEncoding.EncodeToString(pub),
				DataDir:      t.TempDir(),
			}
			heartbeat(cfg, "dev-refusal-1")

			if len(got) != tc.wantReports {
				t.Fatalf("the platform received %d command result(s) for this refusal, want %d. "+
					"%s\nreports=%+v", len(got), tc.wantReports, heartbeatRefusalHint(tc.wantReports), got)
			}
			if tc.wantReports == 0 {
				return
			}
			// Not just "something was sent": the report must be about the refused task, must say
			// WHY, and must be a failure - a zero exit code would let the platform mark a task
			// done that never ran, which is the exact confusion a refusal must not create.
			r := got[0]
			if r.taskID != "task-refusal-1" {
				t.Fatalf("the report names task %q, want task-refusal-1", r.taskID)
			}
			if r.errorClass != "action_not_allowed" {
				t.Fatalf("the report errorClass is %q, want action_not_allowed - a report that does "+
					"not name the cause cannot be told apart from a real remediation failure", r.errorClass)
			}
			if code, ok := r.exitCode.(float64); !ok || code == 0 {
				t.Fatalf("the report exitCode is %v, want a non-zero code: a refused command failed to "+
					"remediate and must not read as success", r.exitCode)
			}
		})
	}
}

func heartbeatRefusalHint(want int) string {
	if want > 0 {
		return "The heartbeat logged the refusal and moved on, so the task is stranded in `dispatched` - " +
			"that is the defect this fixes."
	}
	return "A forged envelope reached the platform; the endpoint would be a remote task-failure primitive."
}

// refusalEnvelopeBytes builds the WIRE form of a signed envelope naming `action`.
//
// It uses canonicalWireEnvelopeBytes, NOT canonicalEnvelopeBytes, and the distinction is the
// whole lesson of this file's second half. `canonicalEnvelopeBytes` is the SIGNED BODY and by
// design never includes payloadHash or signature - they are metadata ABOUT the bytes, so
// including them would be self-referential. Feeding it to the decoder therefore produces an
// envelope with two empty proof fields, which reads exactly like a gate that fired before the
// signature was read. An earlier draft of this test did precisely that, concluded the agent
// structurally could not report the refusal, and would have had us delete a working early gate on
// the strength of a probe that omitted the field it was measuring. The wire form appends both.
func refusalEnvelopeBytes(t *testing.T, action string, validSignature bool) []byte {
	t.Helper()
	env := CommandEnvelopeV1{
		Version:   commandEnvelopeVersion,
		TaskID:    "task-refusal-1",
		DeviceID:  "dev-refusal-1",
		Action:    action,
		DryRun:    false,
		IssuedAt:  time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		ExpiresAt: time.Now().Add(10 * time.Minute).UTC().Format("2006-01-02T15:04:05.000Z"),
		Nonce:     "nonce-refusal-1",
	}
	// Params is nil, and that is deliberate rather than lazy. An earlier version of this fixture
	// carried `{"delaySeconds": 60}` with an int, and the envelope then failed to re-render to
	// the same canonical bytes after a decode round-trip - an int does not survive `UseNumber` -
	// so `payloadHash does not match` and the VALID case failed for a reason that had nothing to
	// do with the property under test. A nil params is explicitly allowed ("a Go-constructed
	// envelope with no params canonicalizes to {}") and round-trips exactly.
	env = signCommandEnvelopeForTest(t, env, commandTestKey(t))
	// Signed either way, so the body is identical and the ONLY difference between the two cases
	// is whether the signature proves the command came from the pinned key.
	if !validSignature {
		env.Signature = flipSignatureByte(env.Signature)
	}
	return canonicalWireEnvelopeBytes(env)
}

func mustDecodeRefusal(t *testing.T, action string, validSignature bool) CommandEnvelopeV1 {
	t.Helper()
	env, err := decodeCommandEnvelope(refusalEnvelopeBytes(t, action, validSignature))
	if err == nil {
		t.Fatalf("decode accepted an envelope naming the ungated action %q", action)
	}
	if !errors.Is(err, ErrCommandActionNotAllowed) {
		t.Fatalf("expected the action gate to refuse %q, got %v", action, err)
	}
	return env
}

func flipSignatureByte(sig string) string {
	if sig == "" {
		return "forged"
	}
	b := []byte(sig)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}
