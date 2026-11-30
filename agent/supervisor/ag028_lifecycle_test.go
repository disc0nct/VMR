package main

// AG-028 (Linux/remaining half): a stop must CANCEL running work, and must
// REPORT whatever it could not finish.
//
// WHAT IS UNDER TEST, AND WHY IT IS NOT THE PREDICATE.
//
//   - Cancellation is a claim about what still EXISTS after a stop, so it is
//     measured the way AG-014 measured it: a grandchild that writes a sentinel
//     file seconds after its parent was killed. The unit is runCmdFullEnv - the
//     real executor - not `stopScope.markStopped`, because a test of the
//     predicate stays green with the select arm deleted from the executor, and
//     the whole point is that the executor has to reach it.
//   - Reporting is a claim about what the PLATFORM received, so it is driven
//     through `runStopProtocol` - the real caller `abandonInFlight` exists for -
//     against a real loopback server, and asserted on the bytes that arrived.
//     A test of `abandonInFlight` alone would be a test of a function whose
//     caller may not call it.
//
// THE SWAPPED GLOBALS ARE A HAZARD, NOT A DETAIL. `hostStopScope` and
// `inflightCommands` are process-wide, and a scope left marked stopped kills
// EVERY later child in the same test binary - which surfaces as an unrelated
// failure in whichever test runs next. So each test installs its own pair and
// restores both through t.Cleanup. Nothing here ever marks the real ones
// stopped. Nothing in this package uses t.Parallel(), which is what makes a
// swap of this shape safe at all.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// reported is what the loopback platform received. The task id is in the PATH
// of a result POST, not in the body - see the test that uses it.
type reported struct {
	taskID     string
	errorClass string
	exitCode   any
	stdout     string
}

// swapStopScope installs a fresh stop scope and returns the restore function.
// See the file header for why the real one must never be marked stopped.
func swapStopScope(t *testing.T) *stopScope {
	t.Helper()
	old := hostStopScope
	fresh := newStopScope()
	hostStopScope = fresh
	t.Cleanup(func() { hostStopScope = old })
	return fresh
}

// swapInflightRegistry installs a fresh registry bound to scope, and returns the
// restore function.
func swapInflightRegistry(t *testing.T, scope *stopScope) *inflightRegistry {
	t.Helper()
	old := inflightCommands
	fresh := newInflightRegistry(scope)
	inflightCommands = fresh
	t.Cleanup(func() { inflightCommands = old })
	return fresh
}

// --- CANCELLATION -------------------------------------------------------------

// A stop must REACH a command that is already running, and reach its whole
// process tree. The pre-fix build set a flag and returned: the command ran to
// completion, or was cut off by os.Exit(0) with its grandchildren still holding
// the package lock.
func TestAG028StopCancelsARunningCommandAndItsProcessTree(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fixture is defined for windows/unix shells, not %s", runtime.GOOS)
	}
	scope := swapStopScope(t)
	reg := swapInflightRegistry(t, scope)
	if err := reg.begin("task-ag028-cancel", "pkg_update"); err != nil {
		t.Fatal(err)
	}

	// The grandchild's delay is long enough that only a genuine orphan reaches
	// it, and short enough to keep the suite quick.
	sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
	const orphanDelay = 6 * time.Second
	argv := writeTreeFixture(t, sentinel, orphanDelay)

	type outcome struct {
		out  string
		code int
	}
	done := make(chan outcome, 1)
	go func() {
		out, code := runCmdFull(10*time.Minute, false, "", argv[0], argv[1:]...)
		done <- outcome{out, code}
	}()

	// THE POSITIVE CONTROL, IN THIS TEST: the executor really did start a
	// child process, and the stop scope really did publish it. Without this,
	// "nothing ran after the stop" is satisfied by a harness that never
	// launched anything - which is the failure mode a negative claim has in
	// this repository.
	deadline := time.Now().Add(20 * time.Second)
	for scope.live() == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if scope.live() == 0 {
		t.Fatalf("the executor never published a child to the stop scope, so the " +
			"cancellation below would be VACUOUS - it would be measuring a harness that " +
			"launched nothing")
	}

	start := time.Now()
	if n := reg.requestStop(); n < 1 {
		t.Fatalf("a stop reached %d process trees while %d were running: the stop "+
			"reached nothing", n, scope.live())
	}

	var got outcome
	select {
	case got = <-done:
	case <-time.After(45 * time.Second):
		t.Fatalf("runCmdFullEnv was still blocked 45s after a stop against a 10-minute " +
			"budget: the stop did not cancel the running command. That is AG-028 exactly - " +
			"a stop that sets a flag cannot terminate a 45-minute wusa pass.")
	}
	elapsed := time.Since(start)

	if got.code != stopAbortedExitCode {
		t.Fatalf("exit code = %d, want %d: a command cancelled by a stop must not read "+
			"as a completed one (output: %s)", got.code, stopAbortedExitCode, got.out)
	}
	if elapsed > orphanDelay {
		t.Fatalf("the cancellation took %v - it did not wake the executor promptly, so "+
			"the stop is still a wait rather than a cancel", elapsed.Round(time.Millisecond))
	}
	// The verdict must SAY which of the two causes applied. An exit code alone
	// cannot distinguish "this command was cancelled by a stop" from "this
	// command hit its time budget", and the operator needs to know which.
	if !strings.Contains(got.out, "AGENT_STOPPED") {
		t.Fatalf("the cancellation evidence carries no AGENT_STOPPED marker, so a reader "+
			"cannot tell it apart from a timeout: %q", got.out)
	}
	if strings.Contains(got.out, "timeout after") {
		t.Fatalf("the cancellation was reported as a TIMEOUT, which is a different cause "+
			"with a different remedy: %q", got.out)
	}

	// And the tree is really gone, not just the direct child.
	orphanDeadline := time.Now().Add(orphanDelay + 8*time.Second)
	for time.Now().Before(orphanDeadline) {
		if _, err := os.Stat(sentinel); err == nil {
			t.Fatalf("an ORPHAN SURVIVED the stop: %s was written %v after the stop "+
				"returned, so a stop still leaves the real worker (dpkg, msiexec, wusa, "+
				"DISM) running with the lock the retry will collide with", sentinel,
				time.Since(start).Round(time.Second))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// The mirror-image control, and it must live in the SAME test: the identical
// fixture, launched directly with nothing killing it, DOES produce the
// sentinel. Without it "the sentinel is absent" above would be satisfied by a
// fixture that never had a grandchild to survive.
func TestAG028TreeFixtureActuallyOutlivesItsParent(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fixture is defined for windows/unix shells, not %s", runtime.GOOS)
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel.txt")
	argv := writeTreeFixture(t, sentinel, 1*time.Second)
	// The production runner puts every child in its OWN process group before
	// Start; a direct exec.Command does NOT. Without the same setup, the deferred
	// terminateProcessTree would signal the test runner's own group on Unix.
	cmd := exec.Command(argv[0], argv[1:]...)
	applyProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("POSITIVE CONTROL FAILED: the fixture would not even start: %v", err)
	}
	defer func() {
		terminateProcessTree(cmd)
		_ = cmd.Wait()
	}()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sentinel); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("POSITIVE CONTROL FAILED: the grandchild never wrote %s with nothing "+
		"killed, so 'the sentinel is absent' in the test above is measuring a broken "+
		"fixture, not a surviving orphan", sentinel)
}

// A command that FINISHES as the stop arrives must report what actually
// happened. Reporting a cancellation there would be a verdict derived from an
// event that did not occur, and it is a real risk: the select picks a ready
// case at random, so both arms become ready at roughly the same moment.
func TestAG028ACompletedCommandIsNotRetroactivelyCancelled(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fixture is defined for windows/unix shells, not %s", runtime.GOOS)
	}
	// Repeats: one pass can pass by luck of scheduling, and the claim is that
	// the re-check makes it structural.
	for i := 0; i < 8; i++ {
		scope := swapStopScope(t)
		_ = swapInflightRegistry(t, scope)

		// A COMPLETED command, on whatever shell this platform has. The control
		// was `cmd /C echo ok` with no OS branch, under a guard that only
		// skipped windows-unix-exotic - so on linux/darwin `cmd` did not
		// resolve, `runCmdFullEnv` returned ("start error: exec: \"cmd\":
		// executable file not found in $PATH", 1), and the failure text read
		// "a command that exited 0 was reported as exit 1 because a stop
		// arrived in the same instant - a cancellation nobody performed": a
		// real AG-028 regression's exact wording, caused by a missing binary.
		// The `agent` CI job is ubuntu-latest (ci.yml:114). The branch shape is
		// this package's own convention - see trivy_scan_test.go:19 and the
		// `sleep 600` control below at :445.
		argv := []string{"sh", "-c", "echo ok"}
		if runtime.GOOS == "windows" {
			argv = []string{"cmd", "/C", "echo ok"}
		}
		done := make(chan int, 1)
		go func() {
			out, code := runCmdFull(30*time.Second, false, "", argv[0], argv[1:]...)
			if !strings.Contains(out, "ok") {
				t.Errorf("the control command produced %q, so this run is not measuring "+
					"a completed command at all", out)
			}
			done <- code
		}()

		// Wait for the child to be live, then stop. The command is `echo`, so
		// it has almost certainly already exited; the point is that the
		// executor reports the truth either way.
		deadline := time.Now().Add(10 * time.Second)
		for scope.live() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		scope.markStopped()
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("run %d: a command that exited 0 was reported as exit %d because a "+
					"stop arrived in the same instant - a cancellation nobody performed", i, code)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("run %d: the executor never returned", i)
		}
		// The next iteration needs its own pair, so undo this one explicitly.
		hostStopScope = newStopScope()
	}
}

// --- REPORTING ---------------------------------------------------------------

// The deliverable the row names: a reporter for the ids drain could not
// finish, mirroring reportShutdownRefusal.
//
// DRIVEN THROUGH runStopProtocol, not through abandonInFlight directly. A test
// of the callee proves the callee works; the defect class here is a caller that
// never calls it, and wave 1 measured a test of `classifyRefusal` staying green
// with the heartbeat's caller reverted to `log.Printf` + `continue`.
func TestAG028AbandonedCommandsAreReportedToThePlatform(t *testing.T) {
	scope := swapStopScope(t)
	reg := swapInflightRegistry(t, scope)

	var mu sync.Mutex
	var got []reported
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The heartbeat is also a POST, so key on the RESULT path rather than
		// the method: a body that mentioned "result" would otherwise be
		// counted as evidence of a report.
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/result") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		var body struct {
			ErrorClass string `json:"errorClass"`
			ExitCode   any    `json:"exitCode"`
			Stdout     string `json:"stdout"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("the agent POSTed an undecodable result to %s: %v", r.URL.Path, err)
		}
		// The task id is in the PATH. The body is the attestation payload and
		// carries no task id, so reading it from the body would have measured
		// an empty string and then reported "the agent reported the wrong
		// task", which is a different bug.
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/remediations/"), "/result")
		mu.Lock()
		got = append(got, reported{id, body.ErrorClass, body.ExitCode, body.Stdout})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// The real caller.
	oldPool := defaultPool
	defaultPool = &serverPool{}
	defer func() { defaultPool = oldPool }()

	cfg := Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: t.TempDir()}

	// THE POSITIVE CONTROL, FIRST: a report this harness can see at all,
	// through the same real POST path the abandonments use. Without it,
	// "the platform was told about the abandoned commands" could be satisfied
	// by a loopback server nothing ever posted to - and it has to come first,
	// because the abandonments are posted during runStopProtocol and would
	// otherwise land ahead of it.
	reportCommandResult(cfg, "task-ag028-control", map[string]interface{}{
		"exitCode": 0, "stdout": "control", "resultKind": executionResultKind,
	})
	waitForReports(t, &mu, &got, 1)
	mu.Lock()
	if got[0].taskID != "task-ag028-control" {
		mu.Unlock()
		t.Fatalf("the control report was not seen by the harness (got %v): the platform "+
			"observation below would be VACUOUS", got)
	}
	mu.Unlock()

	// Two commands that cannot finish: they are in the registry and nothing
	// will end them, which is exactly the state drain times out on.
	const stuckA, stuckB = "task-ag028-stuck-a", "task-ag028-stuck-b"
	if err := reg.begin(stuckA, "wua_update"); err != nil {
		t.Fatal(err)
	}
	if err := reg.begin(stuckB, "pkg_update"); err != nil {
		t.Fatal(err)
	}

	abandoned := runStopProtocol(cfg, "dev-ag028-stop", 150*time.Millisecond)
	if len(abandoned) != 2 {
		t.Fatalf("runStopProtocol reported %v abandoned, want the 2 commands that were "+
			"still in flight - a stop that cannot name its own backlog is the defect", abandoned)
	}

	waitForReports(t, &mu, &got, 3)
	mu.Lock()
	defer mu.Unlock()
	seen := map[string]reported{}
	for _, r := range got {
		seen[r.taskID] = r
	}
	for _, id := range []string{stuckA, stuckB} {
		r, ok := seen[id]
		if !ok {
			t.Fatalf("the platform was NEVER told about abandoned command %s; the only "+
				"evidence it existed would be the server's timeout worker. reports=%v", id, got)
		}
		if r.errorClass != "agent_stopping" {
			t.Fatalf("the report for %s has errorClass %q, want agent_stopping - a report "+
				"that does not name the cause cannot be told apart from a real "+
				"remediation failure", id, r.errorClass)
		}
		if code, ok := r.exitCode.(float64); !ok || code == 0 {
			t.Fatalf("the report for %s has exitCode %v: a command that was abandoned may "+
				"have half-applied, and a zero exit would let the platform mark it done", id, r.exitCode)
		}
		if !strings.Contains(r.stdout, "UNKNOWN") {
			t.Fatalf("the report for %s does not say the outcome is UNKNOWN: %q", id, r.stdout)
		}
	}
}

// The negative claim, and the one worth having: a stop reports EXACTLY the
// commands it could not finish. Two of the three here finish inside the grace
// period, so a reporter that used the whole active set instead of drain's
// unfinished list would name commands that completed - and an `agent_stopping`
// result about a command that actually landed is worse than no report at all,
// because it tells an operator to re-run a fix that is already in place.
func TestAG028OnlyUnfinishedCommandsAreReported(t *testing.T) {
	scope := swapStopScope(t)
	reg := swapInflightRegistry(t, scope)

	var mu sync.Mutex
	var ids []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/remediations/"), "/result")
			mu.Lock()
			ids = append(ids, id)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	oldPool := defaultPool
	defaultPool = &serverPool{}
	defer func() { defaultPool = oldPool }()

	cfg := Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: t.TempDir()}

	const stuck, doneA, doneB = "task-ag028-stuck", "task-ag028-done-a", "task-ag028-done-b"
	for _, id := range []string{stuck, doneA, doneB} {
		if err := reg.begin(id, "pkg_update"); err != nil {
			t.Fatal(err)
		}
	}
	// Two finish while the grace period runs: the grace period is a wait, not a
	// verdict.
	go func() {
		time.Sleep(120 * time.Millisecond)
		reg.end(doneA)
		reg.end(doneB)
	}()

	abandoned := runStopProtocol(cfg, "dev-ag028-partial", 5*time.Second)
	if len(abandoned) != 1 || abandoned[0].TaskID != stuck {
		t.Fatalf("the stop reported %v as unfinished, want exactly [%s] - the two that "+
			"finished inside the grace period are not abandoned", abandoned, stuck)
	}

	// The control read: a drain that drained CLEANLY must not report anything
	// either, and the earlier abandoned-reporting test is the positive
	// control that this harness can see a result at all.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(ids)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Past the abandoned report, a further wait: a reporter that also names the
	// two finished commands would show up here, not in the count above.
	time.Sleep(750 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 1 || ids[0] != stuck {
		t.Fatalf("the platform received %v, want exactly one result naming %s. A report "+
			"about a command that completed is worse than silence: it tells an operator "+
			"to re-run a fix that already landed", ids, stuck)
	}
}

// A stop is IDEMPOTENT, and idempotence is load-bearing in a new way: it is the
// difference between "reached N children" and "reached 0", which is how a
// caller tells a real stop from a repeated delivery. The SCM can deliver Stop
// and then Shutdown, and an operator can stop twice.
func TestAG028RepeatedStopReachesTheWorkOnce(t *testing.T) {
	scope := swapStopScope(t)
	reg := swapInflightRegistry(t, scope)

	// A REAL child driven through the real executor, so "reached 1" means one
	// live process tree and not a bookkeeping entry.
	argv := []string{"cmd", "/C", "ping -n 600 127.0.0.1"}
	if runtime.GOOS != "windows" {
		argv = []string{"sleep", "600"}
	}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		runCmdFull(10*time.Minute, false, "", argv[0], argv[1:]...)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for scope.live() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if scope.live() == 0 {
		t.Fatal("the executor never published a running child, so the stop below is " +
			"reaching a scope with nothing in it")
	}

	if first := reg.requestStop(); first != 1 {
		t.Fatalf("the first stop reached %d process trees, want 1 - the stop "+
			"found nothing to cancel", first)
	}
	select {
	case <-returned:
	case <-time.After(45 * time.Second):
		t.Fatal("the executor never returned after a stop that reached it")
	}
	if second := reg.requestStop(); second != 0 {
		t.Fatalf("a repeated stop reported reaching %d process trees; it must report 0, "+
			"or a caller cannot tell a real stop from a double-delivered one", second)
	}
	if !scope.isStopped() {
		t.Fatal("the scope does not read as stopped after two requestStop calls")
	}
	select {
	case <-scope.stoppedCh():
	default:
		t.Fatal("the stop broadcast channel is not closed after two requestStop calls, " +
			"so an executor blocked in its select would never wake")
	}
	// A start AFTER the stop must be told to kill itself, or a command that
	// races the drain leaks a process tree nobody is watching. This is the
	// window the registration handshake exists to close.
	late := exec.Command("sh", "-c", "echo late")
	if runtime.GOOS == "windows" {
		late = exec.Command("cmd", "/C", "echo late")
	}
	lateID := scope.attach(late)
	if !scope.started(lateID, late) {
		t.Fatal("a child attached after the stop was not told to terminate itself: the " +
			"registration handshake has a window, and that window is a leaked tree")
	}
	terminateProcessTree(late)
}

// The unit file's stop budget is DERIVED from the agent's own grace period. A
// literal would be a second answer to "how long may a stop take", and the
// failure is silent and severe: systemd SIGKILLs the agent mid-drain and the
// abandoned task is never reported - the exact outcome the protocol exists to
// prevent.
//
// CHANGED BY THE WAVE-3 QA LANE, and the change is the point. This used to
// assert `TimeoutStopSec=<svcStopGrace>`, i.e. that the stop budget EQUALS the
// drain budget. That is green for the defect: `drain(grace)` is bounded at
// `grace` and consumes all of it on the timeout path - the only path that
// produces anything to report - and the abandonment reports are posted after.
// So equality expires the budget exactly as the first report begins, and one
// report is budgeted at 120s. The assertion now requires the SUM, from the same
// two constants, and qa_stop_budget_test.go measures that the drain really does
// consume its budget first.
func TestAG028SystemdStopBudgetIsDerivedFromTheDrain(t *testing.T) {
	unit := systemdUnitText("/usr/local/bin/vmr-agent", "/etc/vmr-agent/config.json")
	want := svcStopGrace + svcStopReportBudget
	if !strings.Contains(unit, "TimeoutStopSec="+want.String()) {
		t.Fatalf("the unit's TimeoutStopSec is not the agent's drain budget PLUS its delivery "+
			"budget (%s). systemd SIGKILLs the process when it expires, and the abandonment "+
			"reports are posted after the drain has already consumed its own %s, so a budget of "+
			"the drain alone is what kills the agent mid-report and leaves the abandoned command "+
			"unannounced.\n%s", want, svcStopGrace, unit)
	}
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/vmr-agent -config /etc/vmr-agent/config.json") {
		t.Fatalf("the unit does not ExecStart the binary and config it was given:\n%s", unit)
	}
	// A stop is a SIGTERM on this platform, so the unit must not ask systemd
	// to send the process something else instead.
	if !strings.Contains(unit, "Type=simple") {
		t.Fatalf("the unit is not Type=simple; the agent implements no sd_notify, so any "+
			"notifying type would hang the start instead of the stop:\n%s", unit)
	}
}

func waitForReports(t *testing.T, mu *sync.Mutex, got *[]reported, want int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(*got)
		mu.Unlock()
		if n >= want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	n := len(*got)
	mu.Unlock()
	t.Fatalf("the platform received %d result(s) after 20s, want %d", n, want)
}
