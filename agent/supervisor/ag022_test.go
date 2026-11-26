package main

// AG-022 (AGENT HALF): the DURABLE command-ATTEMPT journal.
//
// WHAT IS ACTUALLY BEING TESTED. The claim is not "a file is written". The
// in-memory dedup map already refuses a duplicate; it dies with the process, so
// the row's complaint is about what this device does to a task it has SEEN
// BEFORE once the process is gone:
//
//  1. an attempt that COMPLETED is still known after the memory that recorded it
//     is gone, and the platform's re-delivery of it does not run it again;
//  2. an attempt that STARTED and never completed is NOT re-run for a
//     non-idempotent action, and the uncertainty is REPORTED with a NAME, so the
//     platform can reconcile it instead of the task going quiet;
//  3. a read-only action IS re-run, because refusing to re-run a scan is a
//     different defect, not a safer version of this one;
//  4. the unresolved set is REPORTED, bounded and counted - a bound that is
//     reached silently is the same defect one level down.
//
// HOW IT IS DRIVEN. Through the REAL `heartbeat` handler, with a GENUINELY SIGNED
// envelope served by a real loopback platform, and the observable is what the
// device POSTS plus what the journal file says. Not a source grep, and not a
// direct call into the journal's API: that would test the predicate and stay
// green with the heartbeat's caller deleted, which is the wave-1 lesson this
// package has already paid for.
//
// EVERY NEGATIVE CLAIM CARRIES A POSITIVE CONTROL IN THE SAME TEST. "The device
// did not re-run it" is also what a device that runs nothing looks like, so
// every such test delivers a second, never-seen task and requires that it DOES
// run.
//
// A NOTE ON THE ACTION CHOSEN PER TEST, because it is a correctness question and
// not a style one. `system_reboot` is used wherever the test needs an attempt
// that must NOT be re-run, and it always runs behind the AG-020 in-`execute`
// test seam, which returns before the host is touched. That is deliberate: a
// revert-proof run of this file must be able to make the device re-run the task
// and observe the regression, and a real reboot of the test machine is not an
// acceptable observation. The seam is therefore not decoration - it is what
// makes the "it must not run twice" assertion able to fail for the right
// reason. `postcheck` is used wherever the test needs a REAL result to be
// reported, because it reads nothing and mutates nothing and therefore reaches
// the real reporting path with nothing standing in front of it.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"

	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const ag022DeviceID = "dev-ag022"

// ---------------------------------------------------------------------------
// The platform (a real loopback HTTP server), and what the device told it
// ---------------------------------------------------------------------------

type ag022Recorder struct {
	mu sync.Mutex

	// queue is what the platform will hand over on the next heartbeat. A test
	// queues envelopes one delivery at a time so "re-delivered on a later beat,
	// after a restart" is literally that, rather than a claim about it.
	queue []CommandEnvelopeV1

	// results is every result POST, keyed by the task id in the path.
	results map[string][]map[string]interface{}

	// heartbeats is every decoded heartbeat body, so `unresolvedAttempts` is
	// read off the wire rather than out of the agent's own log.
	heartbeats []map[string]interface{}

	// executed is every task id that reached its in-`execute` body, observed
	// through the AG-020 seam. It is the positive control for each "did not run
	// a second time" assertion below.
	executed []string

	// inventoryStatus, when non-zero, is the HTTP status the recorder answers
	// for a `run_scan` inventory push. Zero means "answer like a heartbeat",
	// which is what every pre-existing test expects.
	inventoryStatus int
	// inventoryPushes counts inventory POSTs, so a test can prove the payload
	// actually reached the server rather than assuming it did.
	inventoryPushes int

	serverPubKey string
}

func (r *ag022Recorder) enqueue(envs ...CommandEnvelopeV1) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue = append(r.queue, envs...)
}

func (r *ag022Recorder) resultFor(taskID string) []map[string]interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]interface{}(nil), r.results[taskID]...)
}

func (r *ag022Recorder) executionCount(taskID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, id := range r.executed {
		if id == taskID {
			n++
		}
	}
	return n
}

func (r *ag022Recorder) heartbeatCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.heartbeats)
}

func (r *ag022Recorder) lastHeartbeat() map[string]interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.heartbeats) == 0 {
		return nil
	}
	return r.heartbeats[len(r.heartbeats)-1]
}

func (r *ag022Recorder) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	if strings.HasPrefix(req.URL.Path, "/api/v1/agents/") && strings.HasSuffix(req.URL.Path, "/inventory") {
		r.mu.Lock()
		r.inventoryPushes++
		status := r.inventoryStatus
		r.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"injected inventory failure"}`))
			return
		}
		// Default: answer like the heartbeat path below, which is what every
		// pre-existing test in this package expects from a non-result POST.
	}
	if strings.HasPrefix(req.URL.Path, "/api/v1/remediations/") && strings.HasSuffix(req.URL.Path, "/result") {
		var decoded map[string]interface{}
		_ = json.Unmarshal(body, &decoded)
		taskID := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/api/v1/remediations/"), "/result")
		r.mu.Lock()
		r.results[taskID] = append(r.results[taskID], decoded)
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	var hb map[string]interface{}
	_ = json.Unmarshal(body, &hb)

	r.mu.Lock()
	r.heartbeats = append(r.heartbeats, hb)
	batch := make([]json.RawMessage, 0, len(r.queue))
	for _, env := range r.queue {
		raw, err := json.Marshal(env)
		if err != nil {
			continue
		}
		batch = append(batch, raw)
	}
	r.queue = nil
	key := r.serverPubKey
	r.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":              true,
		"commands":        batch,
		"serverUrls":      []string{},
		"serverPublicKey": key,
	})
}

// ---------------------------------------------------------------------------
// The device under test
// ---------------------------------------------------------------------------

var (
	ag022Mu     sync.Mutex
	ag022Server ed25519.PrivateKey
	ag022PubB64 string
	ag022PubFP  string
)

// ag022ServerKey is derived ONCE from a fixed seed, because the heartbeat pins
// the server key by fingerprint and a per-test random key would take the
// historical trust-on-first-use path instead of the pinned one - which is the
// configuration the row is actually about.
func ag022ServerKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	ag022Mu.Lock()
	defer ag022Mu.Unlock()
	if ag022Server == nil {
		seed, err := base64.RawURLEncoding.DecodeString("auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY")
		if err != nil {
			t.Fatal(err)
		}
		ag022Server = ed25519.NewKeyFromSeed(seed)
		pub := ag022Server.Public().(ed25519.PublicKey)
		ag022PubB64 = base64.RawURLEncoding.EncodeToString(pub)
		sum := sha256.Sum256(pub)
		ag022PubFP = hex.EncodeToString(sum[:])
	}
	return ag022Server
}

// ag022TaskID is unique PER CALL, and that is load-bearing rather than hygiene.
// The in-memory dedup set is a process global that is never cleared between
// tests, so a constant id reads as "already executed" on a second delivery and
// the delivery is dropped - the test then fails with "the device did not run
// it", which reads exactly like the regression it exists to catch. The wave's
// ledger records that failure mode happening for real (dedup_poison_test.go
// documents it at `-count=2`).
func ag022TaskID(prefix string) string {
	// The COUNTER is load-bearing, and its absence was measured. Windows'
	// `time.Now()` has a coarse resolution, so 200 rapid calls in a tight loop
	// produce colliding `UnixNano` values; the first version of this helper
	// used the clock alone and the uniqueness self-check below caught it on its
	// first run. A pid alone is not enough either: the whole package runs in
	// one process.
	ag022Seq.Add(1)
	return fmt.Sprintf("cmt_ag022_%s_%d_%d_%d", prefix, time.Now().UnixNano(), os.Getpid(), ag022Seq.Load())
}

var ag022Seq atomic.Int64

type ag022Fixture struct {
	t   *testing.T
	rec *ag022Recorder
	cfg Config
	srv *httptest.Server
}

func newAG022Fixture(t *testing.T) *ag022Fixture {
	t.Helper()
	ag022ServerKey(t)
	rec := &ag022Recorder{results: map[string][]map[string]interface{}{}, serverPubKey: ag022PubB64}
	srv := httptest.NewServer(http.HandlerFunc(rec.serve))
	t.Cleanup(srv.Close)

	// `defaultPool` is a PROCESS GLOBAL that latches the first Config it ever
	// sees, so without this reset whichever network test ran first decides the
	// server URL for every test after it. This package has been bitten by
	// exactly that (dedup_poison_test.go, ag024_test.go).
	prevPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = prevPool })

	// The shutdown guard has its own process-wide flag: a prior test that asked
	// for a stop would make `execute` refuse everything and this file would be
	// measuring the wrong thing.
	inflightCommands.mu.Lock()
	inflightCommands.stopping = false
	inflightCommands.active = map[string]string{}
	inflightCommands.mu.Unlock()

	f := &ag022Fixture{t: t, rec: rec, srv: srv}
	f.cfg = Config{
		ServerURL: srv.URL, ServerURLs: []string{srv.URL},
		ServerPubKey: ag022PubB64, ServerKeyFingerprint: ag022PubFP,
		DataDir: t.TempDir(),
	}
	f.seedResultIdentity(t)
	return f
}

// seedResultIdentity gives the device a RESULT key, so `execute`'s AG-003
// signing gate succeeds. Without it the signing path can rewrite a result into
// something else, and this file would be asserting on the wrong outcome for a
// reason that has nothing to do with the row.
func (f *ag022Fixture) seedResultIdentity(t *testing.T) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range resultIdentityFiles(priv, pub) {
		if err := os.WriteFile(filepath.Join(f.cfg.DataDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *ag022Fixture) signedTask(taskID, action string) CommandEnvelopeV1 {
	f.t.Helper()
	now := time.Now().UTC()
	env := CommandEnvelopeV1{
		Version: 1, TaskID: taskID, DeviceID: ag022DeviceID, TenantID: "tenant-ag022",
		Action: action, DryRun: false, Nonce: "nonce-" + taskID,
		IssuedAt:  now.Add(-time.Minute).Format(time.RFC3339Nano),
		ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339Nano),
		Artifacts: []CommandArtifactV1{}, Params: map[string]interface{}{},
	}
	return signCommandEnvelopeForTest(f.t, env, ag022ServerKey(f.t))
}

// deliver hands `env` to the platform queue and runs ONE heartbeat.
//
// The command is dispatched on its own goroutine, so the beat returns before
// the command finishes. Every caller therefore pairs this with `awaitResults`,
// which waits on the OBSERVABLE (a result POST) rather than on a sleep - a
// fixed sleep here would be a race that reads green on a loaded machine and red
// on a quiet one.
func (f *ag022Fixture) deliver(envs ...CommandEnvelopeV1) {
	f.t.Helper()
	f.rec.enqueue(envs...)
	heartbeat(f.cfg, ag022DeviceID)
}

// awaitResults blocks until at least `n` result POSTs exist for `taskID`, or
// fails the test. `n == 0` waits for a bounded settle instead (used where the
// claim is that NOTHING was reported).
func (f *ag022Fixture) awaitResults(taskID string, n int) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(f.rec.resultFor(taskID)) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n == 0 {
		return
	}
	f.t.Fatalf("task %s reported %d result(s) within 10s, want %d: %v", taskID, len(f.rec.resultFor(taskID)), n, f.rec.resultFor(taskID))
}

// awaitSettle waits out a bounded window so "no result was posted" is a
// measurement rather than an absence of looking. It is a COUNT of polls over a
// window, not a single sleep, and it is only ever used on the negative side.
func (f *ag022Fixture) awaitSettle() {
	f.t.Helper()
	deadline := time.Now().Add(750 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
}

// awaitExecutions blocks until `taskID` has reached its executor `n` times.
func (f *ag022Fixture) awaitExecutions(taskID string, n int) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f.rec.executionCount(taskID) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.t.Fatalf("task %s reached its executor %d time(s) within 10s, want %d", taskID, f.rec.executionCount(taskID), n)
}

// awaitJournalState blocks until the journal on disk says `taskID` is in
// `state`.
//
// It is NOT redundant with `awaitResults`, and reading one where the other is
// meant is a race that reports a regression that is not one. `reportCommandResult`
// POSTS first and completes the attempt durably AFTER, so "the result arrived"
// and "the record reached `completed`" are two different instants, in that
// order. The first version of this file awaited only the POST and then read the
// journal, and failed on the fixed code.
//
// The distinction matters in the other direction too: a test that waited on the
// journal alone would pass on a device that never reported at all, which is why
// both waits exist rather than one.
func (f *ag022Fixture) awaitJournalState(taskID, state string) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var seen string
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(attemptJournalPath(f.cfg))
		if err == nil {
			var recs []attemptRecord
			if json.Unmarshal(raw, &recs) == nil {
				for _, r := range recs {
					if r.TaskID == taskID {
						seen = r.State
					}
				}
				if seen == state {
					return
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.t.Fatalf("the journal says %s is %q after 10s, want %q", taskID, seen, state)
}

// standIn makes `execute` run a recorder body INSTEAD of the real remediation,
// for the whole rest of the test.
//
// It delegates to `installAG020TestBodyForTest`, which binds the removal to
// `t.Cleanup`, and that is not a style choice. The first version of this helper
// used the AG-020 seam's own callback wrapper - install, run fn, then DELETE -
// which looked equivalent and was not. The seam was therefore never live at the
// moment the command actually dispatched, the real `system_reboot` handler ran,
// and `shutdown /r` was issued on the test machine (the run had to be
// interrupted with `shutdown /a`). A stand-in that is not installed for the
// whole test is not a stand-in; the seam's wrapper is now named
// `withAG020TestBodyAroundExecute` so the two lifetimes cannot be confused, and
// `TestAG020TestBodyLifetimes` pins the difference.
//
// The actions that ride this seam are mutating ones, precisely because the
// refusal path is only interesting for a non-idempotent action. The seam sits
// in `execute` AFTER the in-flight registration and AFTER the host lease, so a
// task that shows up in `executed` provably got past every gate the row is
// about, and no host change happened on either side of the assertion.
func (f *ag022Fixture) standIn(taskID string) {
	f.t.Helper()
	record := func() {
		f.rec.mu.Lock()
		f.rec.executed = append(f.rec.executed, taskID)
		f.rec.mu.Unlock()
	}
	installAG020TestBodyForTest(f.t, taskID, record)
}

// ag022Restart simulates the process boundary for everything that lived only in
// memory.
//
// This is the honest simulation, and it is exactly the state a SIGKILL or a
// service restart leaves: the journal is on disk and untouched, and the
// package-level maps are gone. Clearing them BY HAND is the point - if the fix
// depended on them, clearing them breaks it, and the test below exists to
// detect exactly that.
func ag022Restart(t *testing.T) {
	t.Helper()
	seenMu.Lock()
	seenSet = map[string]bool{}
	seenOrder = nil
	seenMu.Unlock()
}

// ag022Journal reads the journal straight off disk, so every claim about
// DURABILITY is checked against the file rather than against the in-memory
// index the production code also consults.
func ag022Journal(t *testing.T, cfg Config) []attemptRecord {
	t.Helper()
	raw, err := os.ReadFile(attemptJournalPath(cfg))
	if err != nil {
		t.Fatalf("no attempt journal on disk after the delivery: %v", err)
	}
	var recs []attemptRecord
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatalf("attempt journal unreadable: %v", err)
	}
	return recs
}

func ag022StateOf(t *testing.T, cfg Config, taskID string) string {
	t.Helper()
	_ = t
	states := map[string][]string{}
	for _, r := range ag022Journal(t, cfg) {
		states[r.TaskID] = append(states[r.TaskID], r.State)
	}
	return strings.Join(states[taskID], ",")
}

// captureLog redirects the agent's log for the duration of `fn` and returns
// what it wrote. Used only where the claim IS that something was reported: an
// eviction count, a corrupt-journal fallback, a reconciliation. The row's
// complaint is a fact that vanished without anyone being told, so "it said so"
// is a first-class observable here.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()
	fn()
	return buf.String()
}

// ---------------------------------------------------------------------------
// 1. A completed attempt is DURABLE, and a re-delivery after a restart does
//    not run it again
// ---------------------------------------------------------------------------

// THE CLAIM. "Idempotency is a bounded in-memory observation rather than a
// durable task attempt" - so a completed attempt must still be known AFTER the
// memory that recorded it is gone, and the platform's re-delivery of it must not
// run it a second time.
//
// THE POSITIVE CONTROL is in the same test: a second, never-seen task is
// delivered after the restart and MUST execute and report. Without it, "the
// device did not re-run the first task" is also exactly what a device that
// executes nothing looks like.
func TestAG022ACompletedAttemptIsDurableAcrossTheProcessAndIsNotReRun(t *testing.T) {
	f := newAG022Fixture(t)
	done := ag022TaskID("done")
	fresh := ag022TaskID("fresh")

	// Beat 1: deliver, and let the REAL postcheck run - it reads nothing,
	// mutates nothing, and therefore reaches the real result-reporting path
	// with no stand-in in front of it.
	f.deliver(f.signedTask(done, "postcheck"))
	f.awaitResults(done, 1)
	// The durable write lands AFTER the POST, so it is awaited separately. See
	// `awaitJournalState` for why conflating the two instants is a race.
	f.awaitJournalState(done, attemptCompleted)

	if r := f.rec.resultFor(done); len(r) != 1 {
		t.Fatalf("POSITIVE CONTROL: the first delivery of %s produced %d result(s), want 1: %v", done, len(r), r)
	}

	// The record is on DISK, in the completed state, with an end stamp and an
	// outcome attached.
	var rec *attemptRecord
	all := ag022Journal(t, f.cfg)
	for i := range all {
		if all[i].TaskID == done {
			rec = &all[i]
		}
	}
	if rec == nil {
		t.Fatalf("no journal record for %s after it ran and reported. The journal is in memory, or it was "+
			"never written - either way it is not a journal.", done)
	}
	if rec.State != attemptCompleted {
		t.Fatalf("the journal says %q is %q after its result was reported. A record that never leaves "+
			"`started` is indistinguishable from a crash, which is the defect itself.", done, rec.State)
	}
	if rec.Ended == "" || rec.Outcome == "" {
		t.Fatalf("the completed record for %s carries no end stamp or no outcome: %+v", done, *rec)
	}

	// The process boundary. Everything above lived in package-level state; this
	// is what a restart does to it.
	ag022Restart(t)

	// Beat 2: the platform re-delivers the COMPLETED task and, alongside it, a
	// task the journal has never seen.
	f.deliver(f.signedTask(done, "postcheck"), f.signedTask(fresh, "postcheck"))
	f.awaitResults(fresh, 1)
	f.awaitSettle()

	if n := len(f.rec.resultFor(done)); n != 1 {
		t.Fatalf("task %s ran and reported %d times. Its first attempt COMPLETED and the platform has that "+
			"result, so the re-delivery is a duplicate - and after a RESTART it is a duplicate this device can "+
			"only know about because the journal survived. Re-running it is the duplicate reboot/uninstall/"+
			"package effect the row names.", done, n)
	}
	if n := f.rec.executionCount(done); n != 0 {
		t.Fatalf("task %s reached its executor %d time(s) after its completion; the completion itself is what "+
			"must suppress the re-delivery, not the absence of an installed stand-in", done, n)
	}
	if n := len(f.rec.resultFor(fresh)); n != 1 {
		t.Fatalf("POSITIVE CONTROL: the never-seen task %s reported %d result(s), want 1 - the heartbeat is "+
			"not dispatching anything, so the assertion above proves nothing", fresh, n)
	}
	f.awaitJournalState(fresh, attemptCompleted)
	if s := ag022StateOf(t, f.cfg, fresh); s != attemptCompleted {
		t.Fatalf("the fresh task %s is %q on disk after reporting; a record that does not complete is "+
			"indistinguishable from a crash", fresh, s)
	}
}

// ---------------------------------------------------------------------------
// 2. An attempt that began and never completed is REPORTED, not re-run
// ---------------------------------------------------------------------------

// THE CLAIM, in the row's own words: "an outcome that is genuinely uncertain is
// indistinguishable from one that never began" must stop being true.
//
// The interruption is produced through the real call path rather than by
// writing the journal by hand: the delivery is verified, deduped, given a
// `started` record, dispatched, and its body RETURNS WITHOUT REPORTING - which
// is byte-for-byte the durable state a SIGKILL between the two writes leaves
// behind. Nothing in this test writes the journal directly.
//
// The action is `system_reboot` and the body is a stand-in, so a REVERT makes
// the device re-run the task and the test fails, rather than rebooting the
// machine the test is running on.
func TestAG022AnUnresolvedAttemptIsReportedWithANameAndNotReRun(t *testing.T) {
	f := newAG022Fixture(t)
	crashed := ag022TaskID("crash")
	ctrl := ag022TaskID("ctrl")

	// The stand-in is installed for the WHOLE test, deliberately. It is what
	// makes "this device re-ran it" an observable event on a revert instead of
	// a live reboot.
	f.standIn(crashed)

	// Beat 1: the attempt begins and never reports.
	f.deliver(f.signedTask(crashed, "system_reboot"))
	f.awaitExecutions(crashed, 1)
	f.awaitSettle()

	if got := f.rec.resultFor(crashed); len(got) != 0 {
		t.Fatalf("the fixture is wrong: %s already has %d result(s), so this is not an interrupted attempt", crashed, len(got))
	}
	if disp, _ := durableAttemptDisposition(f.cfg, crashed); disp != attemptUncertain {
		t.Fatalf("after an attempt that ran and never reported, the journal says %v; it must say UNRESOLVED, "+
			"because that gap is the whole defect", disp)
	}

	// The restart, and then the platform re-delivers (its lease expired) ALONGSIDE
	// a task the journal has never seen. The control is a `postcheck`, so it
	// runs for real, reports for real, and COMPLETES - it is the positive
	// control for "the device is still dispatching" without adding an unresolved
	// record of its own.
	ag022Restart(t)
	f.deliver(f.signedTask(crashed, "system_reboot"), f.signedTask(ctrl, "postcheck"))
	f.awaitResults(ctrl, 1)
	f.awaitSettle()

	// The claim, first half: the interrupted attempt is NOT run a second time.
	if n := f.rec.executionCount(crashed); n != 1 {
		t.Fatalf("the interrupted task %s ran %d times. This device cannot say how its first attempt ended, and "+
			"re-running a possibly half-applied command is the duplicate effect the row names. (the control "+
			"task %s reported %d result(s), so the heartbeat is live.)",
			crashed, n, ctrl, len(f.rec.resultFor(ctrl)))
	}

	// The claim, second half - and it is what makes the first half safe: the
	// uncertainty is REPORTED, WITH A NAME. A silent skip is the strand this
	// row has refused three times over; a NAMED report is the reconciliation.
	results := f.rec.resultFor(crashed)
	if len(results) != 1 {
		t.Fatalf("expected exactly one report for the interrupted %s, got %d: %v", crashed, len(results), results)
	}
	got := results[0]
	if ec, _ := got["errorClass"].(string); ec != "attempt_uncertain" {
		t.Fatalf("the report for %s carries errorClass %q, want \"attempt_uncertain\". A bare exitCode 1 is "+
			"indistinguishable from a command that ran and failed, which is how an unknown outcome gets filed "+
			"as a known one.", crashed, ec)
	}
	if code, _ := got["exitCode"].(float64); int(code) != 1 {
		t.Fatalf("the uncertainty report for %s carries exitCode %v, want 1", crashed, got["exitCode"])
	}
	if msg, _ := got["stdout"].(string); !strings.Contains(msg, "UNKNOWN") {
		t.Fatalf("the report for %s does not say the outcome is UNKNOWN: %q", crashed, msg)
	}
	// The state is still `started`: reporting an unknown outcome must not turn
	// it into a known one, or the next re-delivery would be skipped with "it
	// already ran", which is a different false claim.
	if s := ag022StateOf(t, f.cfg, crashed); s != attemptStarted {
		t.Fatalf("after the uncertainty report the record for %s is %q; it must still be %q, because this "+
			"device has still not learned the outcome", crashed, s, attemptStarted)
	}

	// And the device says so on the WIRE, as a COUNT. "This host went quiet
	// after a reboot" and "this host has a command it cannot account for" are
	// otherwise the same observation from outside, and the platform withholds
	// re-deliveries while an attempt lease is open, so this field is the only
	// thing that distinguishes them.
	//
	// The beat is taken AFTER the refusal, because the heartbeat body is built
	// before the dispatch loop runs - a beat that refused the task would still
	// report the pre-refusal count, which would test the fixture rather than
	// the claim.
	f.deliver()
	f.awaitSettle()
	hb := f.rec.lastHeartbeat()
	if hb == nil {
		t.Fatalf("no heartbeat was recorded: %d beat(s) reached the platform", f.rec.heartbeatCount())
	}
	ua, _ := hb["unresolvedAttempts"].(map[string]interface{})
	if ua == nil {
		t.Fatalf("the heartbeat carries no unresolvedAttempts field while the device holds an unresolved "+
			"attempt. Body: %v", hb)
	}
	if n, _ := ua["count"].(float64); int(n) != 1 {
		t.Fatalf("unresolvedAttempts.count is %v, want 1: %v", ua["count"], ua)
	}
	shown, _ := ua["shown"].([]interface{})
	if len(shown) != 1 {
		t.Fatalf("unresolvedAttempts.shown has %d entr(ies), want 1: %v", len(shown), ua["shown"])
	}
	first, _ := shown[0].(map[string]interface{})
	if id, _ := first["taskId"].(string); id != crashed {
		t.Fatalf("unresolvedAttempts names %q, want %q - the count and the list must be about the same "+
			"attempt or one of them is decoration", id, crashed)
	}
	if act, _ := first["action"].(string); act != "system_reboot" {
		t.Fatalf("unresolvedAttempts names action %q, want system_reboot: %v", act, first)
	}
	// Reported, but still unresolved - and reported is a SEPARATE fact on the
	// wire, because "the platform has been told" and "the outcome is known" are
	// different claims and conflating them is how the count silently zeroes.
	if r, _ := ua["reported"].(float64); int(r) != 1 {
		t.Fatalf("unresolvedAttempts.reported is %v, want 1 (the device reported it on the re-delivery): %v",
			ua["reported"], ua)
	}
}

// A completed device says nothing at all about unresolved attempts. An omitted
// field and an empty one are different facts on a wire, and this is the
// positive control for the field above: without it, "the heartbeat carries no
// unresolvedAttempts" is also what a device with a broken journal looks like.
func TestAG022AQuietDeviceOmitsTheUnresolvedAttemptsFieldEntirely(t *testing.T) {
	f := newAG022Fixture(t)
	a := ag022TaskID("quiet-a")
	b := ag022TaskID("quiet-b")

	f.deliver(f.signedTask(a, "postcheck"), f.signedTask(b, "postcheck"))
	f.awaitResults(a, 1)
	f.awaitResults(b, 1)
	f.awaitJournalState(a, attemptCompleted)
	f.awaitJournalState(b, attemptCompleted)
	f.awaitSettle()

	if s := ag022StateOf(t, f.cfg, a); s != attemptCompleted {
		t.Fatalf("task %s reported a result but is %q on disk; every real execution must complete its attempt, "+
			"or nothing on any host would ever be re-runnable", a, s)
	}
	if s := ag022StateOf(t, f.cfg, b); s != attemptCompleted {
		t.Fatalf("task %s reported a result but is %q on disk", b, s)
	}
	if total, _ := unresolvedAttempts(f.cfg, 8); total != 0 {
		t.Fatalf("two completed attempts and the journal still reports %d unresolved", total)
	}
	hb := f.rec.lastHeartbeat()
	if v, present := hb["unresolvedAttempts"]; present {
		t.Fatalf("a device with no unresolved attempt still sends the field: %v. An always-present field "+
			"cannot be distinguished from one that is present because something happened.", v)
	}
}

// ---------------------------------------------------------------------------
// 3. A READ-ONLY action is re-runnable
// ---------------------------------------------------------------------------

// The other direction of the same claim. Refusing to re-run an interrupted scan
// or precheck is a different defect, not a safer version of this one: the task
// would wait out the platform's entire retry budget for a command that changes
// nothing. The SAME interrupted-attempt fixture is used, and the SAME stand-in,
// so the only difference between this test and the one above is the action.
func TestAG022AnInterruptedReadOnlyActionIsReRunRatherThanStranded(t *testing.T) {
	f := newAG022Fixture(t)
	scan := ag022TaskID("rescan")

	f.standIn(scan)
	f.deliver(f.signedTask(scan, "run_scan"))
	f.awaitExecutions(scan, 1)
	f.awaitSettle()
	if disp, _ := durableAttemptDisposition(f.cfg, scan); disp != attemptUncertain {
		t.Fatalf("the fixture is wrong: %s is %v, so there is no interrupted attempt to re-run", scan, disp)
	}

	ag022Restart(t)
	f.deliver(f.signedTask(scan, "run_scan"))
	f.awaitExecutions(scan, 2)
	f.awaitSettle()

	if n := f.rec.executionCount(scan); n != 2 {
		t.Fatalf("the interrupted %s ran %d time(s), want 2 (the first attempt, then the re-delivery). "+
			"A read-only action re-run produces the same answer and touches nothing; skipping it strands the "+
			"task for the platform's whole retry budget.", scan, n)
	}
	// A SECOND record, not a rewritten one: "this host tried twice and finished
	// once" is readable, and the interrupted attempt's loss of outcome is not
	// papered over by the retry.
	all := ag022Journal(t, f.cfg)
	var states []string
	for _, r := range all {
		if r.TaskID == scan {
			states = append(states, r.State)
		}
	}
	if len(states) != 2 {
		t.Fatalf("expected two records for the two attempts at %s, got %d: %v - a retried attempt must "+
			"RETIRE the interrupted record, not overwrite it", scan, len(states), states)
	}
	if states[0] != attemptCompleted || states[1] != attemptStarted {
		t.Fatalf("the records for %s are %v; the first attempt must be retired (superseded) rather than "+
			"erased, and the second must be the open one", scan, states)
	}
}

// ---------------------------------------------------------------------------
// 4. Boot-time reconciliation
// ---------------------------------------------------------------------------

// A journal nobody opens is not a journal. Without a boot pass, an unresolved
// attempt is a file on disk that no process will ever look at, and the
// re-delivery that would have surfaced it may never come.
//
// `reconcileAttemptJournal` is driven directly rather than through `runAgent`
// (an unbounded loop). The POSITIVE CONTROL is on the same journal and in the
// same test: an attempt that COMPLETED is never reported as uncertain, so
// "it reported the one" is not also what "it reported everything" looks like.
func TestAG022BootReconciliationReportsEachUnresolvedAttemptExactlyOnce(t *testing.T) {
	f := newAG022Fixture(t)
	crashed := ag022TaskID("recon")
	settled := ag022TaskID("settled")

	f.standIn(crashed)
	f.deliver(f.signedTask(crashed, "system_reboot"))
	f.awaitExecutions(crashed, 1)
	f.deliver(f.signedTask(settled, "postcheck"))
	f.awaitResults(settled, 1)
	f.awaitSettle()

	before := len(f.rec.resultFor(crashed))
	if n := reconcileAttemptJournal(f.cfg, ag022DeviceID); n != 1 {
		t.Fatalf("boot reconciliation reported %d attempt(s), want 1 (only %s is unresolved). Results for it: %v",
			n, crashed, f.rec.resultFor(crashed)[before:])
	}
	got := f.rec.resultFor(crashed)[before:]
	if len(got) != 1 {
		t.Fatalf("expected exactly one boot report for %s, got %d", crashed, len(got))
	}
	if ec, _ := got[0]["errorClass"].(string); ec != "attempt_uncertain" {
		t.Fatalf("the boot report for %s carries errorClass %q, want \"attempt_uncertain\"", crashed, ec)
	}
	if n := len(f.rec.resultFor(settled)); n != 1 {
		t.Fatalf("the COMPLETED task %s now has %d result(s). A completed attempt must never be re-reported as "+
			"uncertain, or every finished command on every host would be re-opened on the next boot.", settled, n)
	}

	// A SECOND boot says it again? It must not. The record STAYS unresolved -
	// this device still does not know the outcome - and what moves is the
	// `reported` flag, so the platform is not told the same unknown once per
	// restart forever.
	afterFirst := len(f.rec.resultFor(crashed))
	if n := reconcileAttemptJournal(f.cfg, ag022DeviceID); n != 0 {
		t.Fatalf("a second boot reconciliation reported %d attempt(s); the same uncertainty must not be "+
			"re-posted on every restart", n)
	}
	if n := len(f.rec.resultFor(crashed)); n != afterFirst {
		t.Fatalf("the uncertainty for %s was posted %d times across two boots, want %d", crashed, n, afterFirst)
	}
	if disp, rec := durableAttemptDisposition(f.cfg, crashed); disp != attemptUncertain || !rec.Reported {
		t.Fatalf("after being reported, %s reads as %v (reported=%v); it must still read as UNRESOLVED and "+
			"marked reported - reporting an unknown outcome must not make it a known one", crashed, disp, rec.Reported)
	}
	// And the wire count does not drop to zero once the news is out: the
	// question an operator is asking is "how many commands can this host not
	// account for", and the answer is still one.
	if total, _ := unresolvedAttempts(f.cfg, 8); total != 1 {
		t.Fatalf("the journal now reports %d unresolved attempt(s); a `reported` flag must not shrink the "+
			"count, because the outcome is still unknown", total)
	}
	if total, _ := unreportedAttempts(f.cfg, 8); total != 0 {
		t.Fatalf("%d attempt(s) are still unreported after a reconciliation that reported 1", total)
	}
}

// A journal that cannot be READ is a different fact from a journal with nothing
// in it, and treating the first as the second is how a guard that finds nothing
// ends up permitting the thing it was written to prevent.
//
// The claim here has two halves and both are asserted: the read FAILS (rather
// than collapsing to empty), AND the degradation is REPORTED rather than silent.
// The second half is the one that is easy to ship without.
func TestAG022ACorruptJournalIsReportedAndNeverSilentlyEmptied(t *testing.T) {
	f := newAG022Fixture(t)
	id := ag022TaskID("corrupt")

	if err := os.WriteFile(attemptJournalPath(f.cfg), []byte(`{"taskId":`), 0600); err != nil {
		t.Fatal(err)
	}
	if recs, err := readAttemptJournal(f.cfg); err == nil {
		t.Fatalf("a corrupt journal read as an empty one (got %d records): a journal that cannot be read is "+
			"not the same fact as a journal with nothing in it", len(recs))
	}

	var disp attemptDisposition
	logged := captureLog(t, func() {
		disp, _ = durableAttemptDisposition(f.cfg, id)
	})
	if disp != attemptUnknown {
		t.Fatalf("with an unreadable journal the disposition is %v; the fallback must be the explicit "+
			"\"no durable record\" rather than a fabricated certainty in either direction", disp)
	}
	if !strings.Contains(logged, "AG-022") {
		t.Fatalf("the corrupt journal produced no AG-022 line. The read failed, so this device is running "+
			"without its history and the operator has to be told; captured log: %q", logged)
	}

	// And it RECOVERS. `markAttemptStarted` reads (and fails), then WRITES the
	// new record over the unreadable file, so the next read is clean. A device
	// whose journal was truncated by a full disk or a half-finished write must
	// be able to start recording again, or one bad file silences the protection
	// for the life of the process.
	//
	// Note the read above this line is expected to KEEP failing until a write
	// happens: the file on disk has not changed. What matters is that the write
	// path does not refuse, and that it is reported.
	logged = captureLog(t, func() { markAttemptStarted(f.cfg, id, "postcheck") })
	if !strings.Contains(logged, "AG-022") {
		t.Fatalf("writing over a corrupt journal produced no AG-022 line, so the degradation is silent: %q",
			logged)
	}
	if _, err := readAttemptJournal(f.cfg); err != nil {
		t.Fatalf("the journal is still unreadable after a fresh write: %v", err)
	}
	if disp, _ := durableAttemptDisposition(f.cfg, id); disp != attemptUncertain {
		t.Fatalf("after a fresh write the disposition for %s is %v; the journal must recover, or one corrupt "+
			"file disables the protection permanently", id, disp)
	}
}

// ---------------------------------------------------------------------------
// 5. The bounds are REPORTED, and unresolved records are evicted last
// ---------------------------------------------------------------------------

// A journal that silently drops the oldest record is a journal that quietly
// stops protecting a task, and this row's whole complaint is about a fact that
// vanished without anyone being told. So the bound has to do two things, and
// this test holds it to both: NAME what it dropped, and spend its cap on the
// records worth keeping.
func TestAG022TheJournalBoundEvictsCompletedFirstAndSaysSo(t *testing.T) {
	f := newAG022Fixture(t)

	// Fixture setup, done straight on the file: a journal already over the cap,
	// filled with COMPLETED records (worthless - the platform has their
	// results) plus two unresolved ones (the only records whose loss is a lost
	// fact).
	kept := []string{ag022TaskID("bound-keep-1"), ag022TaskID("bound-keep-2")}
	recs := make([]attemptRecord, 0, maxAttemptRecords*2)
	now := attemptStamp(time.Now())
	for i := 0; i < maxAttemptRecords*2; i++ {
		recs = append(recs, attemptRecord{
			TaskID: fmt.Sprintf("cmt_ag022_filler_%04d", i), Action: "postcheck",
			State: attemptCompleted, Started: now, Ended: now, Outcome: "exit 0",
		})
	}
	for _, id := range kept {
		recs = append(recs, attemptRecord{TaskID: id, Action: "system_reboot", State: attemptStarted, Started: now})
	}
	if err := writeAttemptJournal(f.cfg, recs); err != nil {
		t.Fatal(err)
	}

	var after []attemptRecord
	logged := captureLog(t, func() {
		markAttemptStarted(f.cfg, ag022TaskID("bound-new"), "postcheck")
		after = ag022Journal(t, f.cfg)
	})
	if len(after) > maxAttemptRecords {
		t.Fatalf("the journal holds %d records after the write, over its %d cap", len(after), maxAttemptRecords)
	}
	if !strings.Contains(logged, "AG-022") {
		t.Fatalf("the journal exceeded its %d-record cap and nothing was reported. Captured log: %q",
			maxAttemptRecords, logged)
	}
	if !strings.Contains(logged, "evicted") {
		t.Fatalf("the eviction was reported without saying anything was evicted: %q", logged)
	}
	present := map[string]bool{}
	for _, r := range after {
		present[r.TaskID] = true
	}
	for _, id := range kept {
		if !present[id] {
			t.Fatalf("the unresolved record for %s was evicted to make room for COMPLETED filler. An "+
				"unresolved attempt is the only record whose loss is a lost fact; a completed one is worth "+
				"nothing once the platform has the result.", id)
		}
	}
	// The record written by the call above counts too: it is a third unresolved
	// attempt and the trim must not have spent the cap on completed filler at
	// the expense of any of the three.
	if n, _ := unreportedAttempts(f.cfg, 0); n != 3 {
		t.Fatalf("after the trim the journal holds %d unreported unresolved attempt(s), want 3 (the two this "+
			"test wrote plus the one the production write added) - one of the records has been lost to completed "+
			"filler, and nothing said so", n)
	}

	// The other direction, so "unresolved survives" is not also what "the trim
	// keeps everything" looks like: when the unresolved records alone exceed the
	// cap, their loss is COUNTED and reported rather than absorbed.
	flooded := make([]attemptRecord, 0, maxAttemptRecords*2)
	for i := 0; i < maxAttemptRecords*2; i++ {
		flooded = append(flooded, attemptRecord{
			TaskID: fmt.Sprintf("cmt_ag022_uncertain_%04d", i), Action: "system_reboot",
			State: attemptStarted, Started: now,
		})
	}
	trimmed, dropped, lostUncertain := trimAttemptJournal(flooded)
	if dropped == 0 {
		t.Fatalf("a %d-record journal trimmed to %d with nothing dropped", len(flooded), len(trimmed))
	}
	if lostUncertain == 0 {
		t.Fatalf("a journal of nothing but UNRESOLVED records dropped %d of them and reported no lost "+
			"uncertainty; that is the fact the row is about, disappearing without a word", dropped)
	}
}

// ---------------------------------------------------------------------------
// 6. The re-runnable allow-list
// ---------------------------------------------------------------------------

// The device refuses to re-run an interrupted non-idempotent action, and that
// is only safe if the read-only ones really are read-only.
//
// Every member must be a REAL action the agent's own gate admits: a name the
// allow-list would refuse is a rule guarding a command that can never arrive,
// which is decoration rather than a control. And the actions the row names as
// highest-risk must be absent.
func TestAG022TheReRunnableSetIsRealAndExcludesTheNonIdempotent(t *testing.T) {
	if len(attemptReRunnableActions) == 0 {
		t.Fatal("the re-runnable set is empty; every interrupted command would then be stranded")
	}
	for action := range attemptReRunnableActions {
		if !commandAllowedActions[action] {
			t.Fatalf("attemptReRunnableActions names %q, which the agent's command gate (commandAllowedActions) "+
				"does not contain - the rule guards a command that can never be delivered", action)
		}
		if !allowList[action] {
			t.Fatalf("attemptReRunnableActions names %q, which main.go's allowList does not contain", action)
		}
		if isPackageFamilyAction(action) {
			t.Fatalf("attemptReRunnableActions names %q, which is a package-family action. A package install "+
				"or removal is not re-runnable after an interrupted attempt: the second run is the duplicate "+
				"effect this row exists to prevent", action)
		}
	}
	for _, mustExclude := range []string{
		"system_reboot", "uninstall_agent", "software_remove", "script_run_sandboxed",
		"pkg_update", "patch_install", "wua_update", "offline_pkg_install", "self_update",
		"rollback", "service_disable", "registry_set", "config_hardening", "firewall_rule",
	} {
		if attemptReRunnable(mustExclude) {
			t.Fatalf("%q is treated as safe to re-run after an interrupted attempt. The row names reboot, "+
				"uninstall, script and package actions as non-idempotent, and a second software_remove or "+
				"script_run against a half-applied state is the duplicate effect this row exists to prevent.",
				mustExclude)
		}
	}
	for _, mustInclude := range []string{"precheck", "postcheck", "run_scan", "posture_audit"} {
		if !attemptReRunnable(mustInclude) {
			t.Fatalf("%q is not re-runnable, so an interrupted scan or precheck would wait out the platform's "+
				"whole retry budget. Refusing to re-run a read-only action is a different defect, not a safer "+
				"version of this one", mustInclude)
		}
	}
	if attemptReRunnable("collect_inventory") {
		t.Fatal("collect_inventory is not a signed command action; listing it here would be decoration")
	}
}

// One call site, both sides. `attemptDisposition`'s own rendering is what a
// reader of the agent log and of a failure message sees, and it is the only
// place the three states are named. A disposition that renders as "none" for
// "unresolved" would make every operator-facing message above wrong while every
// behavioural test still passed.
func TestAG022DispositionNamesAreDistinct(t *testing.T) {
	names := map[string]bool{}
	for _, d := range []attemptDisposition{attemptUnknown, attemptDone, attemptUncertain} {
		n := d.String()
		if n == "" {
			t.Fatalf("attemptDisposition %d renders as the empty string", int(d))
		}
		if names[n] {
			t.Fatalf("two dispositions both render as %q; the three states must be tellable apart on the wire "+
				"and in a log line", n)
		}
		names[n] = true
	}
	if !names[attemptUncertain.String()] {
		t.Fatalf("the unresolved disposition renders as %q", attemptUncertain.String())
	}
}

// The task-id shape is UNIQUE PER CALL and the dedup map is process-global; this
// is a self-check that the helper the rest of this file leans on is actually
// unique, because a repeat would silently turn every "did not run it" assertion
// below into a duplicate-skip and report a regression that is not one.
func TestAG022TaskIDsAreUniquePerCall(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id := ag022TaskID("unique")
		if seen[id] {
			t.Fatalf("ag022TaskID repeated %q after %d calls; the process-global dedup set would then skip "+
				"the delivery and every negative assertion in this file would pass for the wrong reason", id, i)
		}
		seen[id] = true
		if strings.Contains(id, strconv.Itoa(os.Getpid())) == false {
			t.Fatalf("ag022TaskID %q does not carry the pid, so two lanes in one process would collide", id)
		}
	}
}
