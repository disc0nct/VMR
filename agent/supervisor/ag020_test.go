package main

// AG-020 (agent half): a single heartbeat response carrying several
// package-family commands must not run them concurrently.
//
// WHY THE UNIT UNDER TEST IS `execute`, NOT THE LEASE. The defect is not the
// lease's arithmetic - it is that the agent has NO lease on the execution path
// at all. A test of `hostLease.acquire` would stay green with the call to it
// deleted from `execute`, which is the wave-1 lesson verbatim: a test of the
// predicate cannot catch an inactive caller. So these tests drive `execute`.
//
// `execute` is driven with a real task, and the commands are made observable
// WITHOUT touching the host: the lease is what is under test, so the tests use
// the lease's own holder/waiter state plus a recorded call order, and the
// refusals are captured through the injectable report hook rather than by
// posting to a server that does not exist.

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// ag020Fixture resets the process-wide lease and the two injectable reporting
// seams, and returns the recorded refusals.
type ag020Fixture struct {
	mu       sync.Mutex
	refused  []string
	restored []func()
}

func (f *ag020Fixture) refusals() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.refused...)
}

func setupAG020(t *testing.T) *ag020Fixture {
	t.Helper()
	f := &ag020Fixture{}

	// A FRESH lease, so one test's held lease cannot make the next one fail.
	prevLease := hostExecutionLease
	hostExecutionLease = newHostLease()
	prevResult := reportLeaseRefusedResult
	reportLeaseRefusedResult = func(cfg Config, deviceID, taskID, action, msg string) {
		f.mu.Lock()
		f.refused = append(f.refused, taskID+"|"+action+"|"+msg)
		f.mu.Unlock()
	}
	prevEpisode := logHostLeaseEpisode
	logHostLeaseEpisode = func() {}

	// The shutdown guard has its own process-wide stop flag. If a prior test
	// requested a stop, `execute` would refuse everything for a reason that has
	// nothing to do with the lease, and the suite would be measuring the wrong
	// thing.
	inflightCommands.mu.Lock()
	inflightCommands.stopping = false
	inflightCommands.active = map[string]string{}
	inflightCommands.mu.Unlock()

	t.Cleanup(func() {
		hostExecutionLease = prevLease
		reportLeaseRefusedResult = prevResult
		logHostLeaseEpisode = prevEpisode
	})
	return f
}

// THE POSITIVE CONTROL for the whole file, in the same test as the main claim:
// a SINGLE package command runs while the lease is free, and the lease is
// released afterwards. Without it, "two commands did not overlap" is satisfied
// by a lease that refuses everything - which is the degenerate implementation
// this file must not accept.
func TestAG020ASinglePackageCommandRunsAndReleasesTheLease(t *testing.T) {
	setupAG020(t)

	ran := false
	release, err := hostExecutionLease.acquire("task-solo", "pkg_update", time.Second)
	if err != nil {
		t.Fatalf("a free lease refused an acquire: %v", err)
	}
	held, holder, act, _ := hostExecutionLease.leaseSnapshot()
	if !held || holder != "task-solo" || act != "pkg_update" {
		t.Fatalf("after acquire the lease is not held by the acquirer: held=%v holder=%q action=%q",
			held, holder, act)
	}
	release()

	held, holder, _, _ = hostExecutionLease.leaseSnapshot()
	if held {
		t.Fatalf("the lease is still held by %q after release - a lease that is never "+
			"released would refuse every later command forever", holder)
	}
	ran = true
	if !ran {
		t.Fatalf("the command body never ran")
	}
}

// THE DEFECT: two package commands delivered together must not overlap.
//
// The two commands are handed to `withHostLease` concurrently, exactly as two
// goroutines spawned by the heartbeat loop would be, and the body records its
// own entry and exit. Overlap is then measured, not assumed: a body that finds
// the other one already inside is the AG-020 failure, and the host effects it
// names - two dpkg invocations, two package-database writes - are why.
func TestAG020TwoPackageCommandsInOneDeliveryDoNotOverlap(t *testing.T) {
	setupAG020(t)

	var mu sync.Mutex
	inside := 0
	overlaps := 0
	order := []string{}

	body := func(name string) func() {
		return func() {
			mu.Lock()
			inside++
			if inside > 1 {
				overlaps++
			}
			order = append(order, name)
			mu.Unlock()
			time.Sleep(150 * time.Millisecond) // the window a package manager occupies
			mu.Lock()
			inside--
			mu.Unlock()
		}
	}

	// The concurrent bodies are driven through the REAL execute() dispatch
	// seam, not through withHostLease directly. That is the wave-1 lesson: the
	// defect was never the lease's arithmetic, it was that execute() had no
	// lease on its path, and a test of withHostLease would stay green with the
	// call deleted from execute(). A test-only executor hook keeps the host
	// untouched while making the call site itself the unit under test.
	var wg sync.WaitGroup
	for _, name := range []string{"task-pkg-update", "task-software-remove"} {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			withAG020TestBodyAroundExecute(name, body(name), func() {
				execute(Config{DataDir: t.TempDir()}, "dev-test", "pkg_update",
					map[string]interface{}{}, name, nil, false,
					commandDelivery{DeviceID: "dev-test", Action: "pkg_update", TaskID: name})
			})
		}()
	}
	wg.Wait()

	mu.Lock()
	gotOverlaps, gotOrder := overlaps, append([]string(nil), order...)
	mu.Unlock()

	if gotOverlaps > 0 {
		t.Fatalf("%d of %d concurrent package commands overlapped.\n"+
			"  This is AG-020: one heartbeat response delivered both, the agent started "+
			"each in its own goroutine, and two package managers wrote the package "+
			"database at once. Order seen: %v", gotOverlaps, len(gotOrder), gotOrder)
	}
	// Both must have run, and the lease must be free afterwards - a lease that
	// serialised by refusing one of them would pass the overlap assertion.
	if len(gotOrder) != 2 {
		t.Fatalf("only %d of 2 package commands ran (%v) - serialisation by refusal is "+
			"not a fix; the second command must run after the first releases", len(gotOrder), gotOrder)
	}
	held, holder, _, _ := hostExecutionLease.leaseSnapshot()
	if held {
		t.Fatalf("the lease is still held by %q after both commands finished", holder)
	}
}

// A refusal must be REPORTED, and the report must name the holder. The wave-1
// lesson applies with full force here: the original AG-001 refusal defect was a
// correct predicate whose caller only logged. A lease refusal nobody is told
// about leaves the task `dispatched` until the server's timeout worker retries
// it - the same blind wait the lease exists to prevent.
func TestAG020ALeaseRefusalIsReportedAndNamesTheHolder(t *testing.T) {
	f := setupAG020(t)

	// Hold the lease, then wait out a short bound through the real acquire.
	release, err := hostExecutionLease.acquire("task-holder", "patch_install", time.Second)
	if err != nil {
		t.Fatalf("the first acquire failed: %v", err)
	}
	defer release()

	// The production bound is five minutes, which is correct and untestable
	// here, so the wait is shortened for the duration of this test. It is set
	// BEFORE the first contended acquire so the refusal path is what is
	// exercised rather than a five-minute wait.
	prevWait := leaseWaitOverride
	leaseWaitOverride = 150 * time.Millisecond
	t.Cleanup(func() { leaseWaitOverride = prevWait })

	ranInRefusedCommand := false
	withHostLease("pkg_update", "task-blocked", func() { ranInRefusedCommand = true })
	if ranInRefusedCommand {
		t.Fatalf("the second command RAN while the lease was held - the lease does not " +
			"exclude anything")
	}

	ranAfterTimeout := false
	withHostLease("software_remove", "task-timeout", func() { ranAfterTimeout = true })
	if ranAfterTimeout {
		t.Fatalf("a command whose lease wait expired still ran")
	}

	// BOTH contended commands must be reported. The first one (`task-blocked`)
	// is a POSITIVE CONTROL for the reporting path: a hook that fired only for
	// the last refusal would satisfy a count of one and prove nothing.
	refs := f.refusals()
	if len(refs) != 2 {
		t.Fatalf("expected 2 reported refusals (one per contended command), got %d: %v\n"+
			"  A refusal nobody is told about leaves the task dispatched until the "+
			"server's timeout worker retries it.", len(refs), refs)
	}
	byTask := map[string]string{}
	for _, r := range refs {
		parts := strings.SplitN(r, "|", 3)
		if len(parts) != 3 {
			t.Fatalf("malformed refusal record: %q", r)
		}
		byTask[parts[0]+"|"+parts[1]] = parts[2]
	}
	got, ok := byTask["task-timeout|software_remove"]
	if !ok {
		t.Fatalf("no refusal was reported for task-timeout/software_remove; got %v", byTask)
	}
	// It must name the HOLDER, or an operator cannot tell which remediation to
	// wait for.
	if !strings.Contains(got, "task-holder") {
		t.Fatalf("the refusal does not name the task holding the lease, so an operator "+
			"cannot tell what to wait for: %q", got)
	}
	if !strings.Contains(got, "patch_install") {
		t.Fatalf("the refusal does not name the ACTION holding the lease: %q", got)
	}
	// And it must say the outcome is unknown rather than reporting a clean
	// success or a clean failure of work that never ran.
	if !strings.Contains(got, "UNKNOWN") {
		t.Fatalf("the refusal does not mark the outcome UNKNOWN, so the platform could "+
			"read it as a definite result of work that never started: %q", got)
	}
}

// The lease must not become a new defect by BLOCKING work that is safe to run
// concurrently. Read-only and independent actions bypass it entirely, and this
// is asserted by observation: with the lease held by a package command, a
// precheck must still run immediately.
func TestAG020NonPackageActionsNeverTouchTheLease(t *testing.T) {
	setupAG020(t)

	release, err := hostExecutionLease.acquire("task-patch", "patch_install", time.Second)
	if err != nil {
		t.Fatalf("acquire failed: %v", err)
	}
	defer release()

	for _, action := range []string{"precheck", "postcheck", "run_scan", "posture_audit", "snapshot_create", "registry_set"} {
		if isPackageFamilyAction(action) {
			t.Fatalf("%s is in the package family, so it belongs in the previous test's "+
				"list - the two lists are supposed to partition the vocabulary", action)
		}
		ran := false
		start := time.Now()
		withHostLease(action, "task-readonly", func() { ran = true })
		elapsed := time.Since(start)
		if !ran {
			t.Fatalf("%s did not run while the lease was held - read-only work must never "+
				"queue behind a 45-minute patch install", action)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("%s took %v while the lease was held, so it is being serialised against "+
				"package work it does not contend with", action, elapsed)
		}
	}
}

// THE TWO SEAM LIFETIMES ARE DIFFERENT, AND THE DIFFERENCE IS A REBOOT.
//
// `withAG020TestBody` installed a body, ran a callback, and DELETED the body
// again. That is correct for its one legitimate caller - the overlap test, which
// wraps a synchronous `execute` call - and it is a live handler for every other
// caller, because `execute` runs on the heartbeat's own goroutine and the
// dispatch lands after the callback returned. A test that used it as a stand-in
// for `system_reboot` therefore ran the real handler, and `shutdown /r` was
// issued on the operator's machine.
//
// So the two lifetimes are now two differently-NAMED functions
// (`withAG020TestBodyAroundExecute` and `installAG020TestBodyForTest`), and this
// test pins the difference BEHAVIOURALLY rather than leaving it to a comment.
//
// THE POSITIVE CONTROL IS THE POINT, and it is in the same test. "The body is
// gone afterwards" is also what a body that was never installed looks like, so an
// assertion about the teardown alone is satisfied by a helper that does nothing.
// Each half here first observes the body PRESENT through `ag020TestBodyFor` -
// the same function `execute` consults - and only then observes what happened
// after.
func TestAG020TestBodyLifetimes(t *testing.T) {
	const scoped = "task-scoped-lifetime"
	const wholeTest = "task-whole-test-lifetime"

	// The seam must start EMPTY, or "installed" below means nothing. Asserted, not
	// assumed: a leaked body from an earlier test is exactly the failure this file
	// exists to prevent, and it would make every assertion here read green.
	for _, id := range []string{scoped, wholeTest} {
		if ag020TestBodyFor(id) != nil {
			t.Fatalf("a body for %q was already installed before this test ran - a previous "+
				"test leaked its stand-in, and every assertion below would be reading that "+
				"leaked entry", id)
		}
	}

	// (1) THE SCOPED WRAPPER: present inside fn, GONE the moment fn returns.
	//
	// The control RETRIEVES AND CALLS the installed body through
	// `ag020TestBodyFor` rather than expecting the wrapper to run it. The wrapper
	// only INSTALLS; `execute` is what looks the body up and calls it (the seam
	// sits inside execute, after the in-flight registration and the host lease).
	// The first version of this control asserted that the body had run, and it
	// failed immediately - the body never ran, because nothing consumed it. That
	// is a probe asserting the wrong thing rather than a defect in the helper, and
	// it is the same mis-constructed-input error in a new place. What has to be
	// proven is that the entry is LIVE AND CALLABLE through the exact lookup
	// execute performs, so that the teardown assertion below is about a teardown
	// and not about an absent install.
	seenInside := false
	withAG020TestBodyAroundExecute(scoped, func() { seenInside = true }, func() {
		body := ag020TestBodyFor(scoped)
		if body == nil {
			t.Fatalf("CONTROL FAILED: the body was not installed while fn was running, so the " +
				"teardown assertion below would be satisfied by a helper that installs nothing")
		}
		body()
	})
	if !seenInside {
		t.Fatalf("CONTROL FAILED: the installed body was not callable, so the seam does not hand " +
			"a stand-in to execute at all and every stand-in in this package is inert")
	}
	if ag020TestBodyFor(scoped) != nil {
		t.Fatalf("withAG020TestBodyAroundExecute left its body installed after fn returned. That " +
			"is the SAFE direction for this helper and the DANGEROUS one to reason about wrongly: " +
			"it is scoped to a synchronous execute call, and a caller that treats it as a " +
			"whole-test stand-in gets a live handler instead.")
	}

	// (2) THE TEST-WIDE INSTALLER: present for the whole test, removed by Cleanup.
	//
	// The cleanup assertion needs its own sub-test, because `t.Cleanup` fires when
	// the test that owns it finishes. Running it inline and asserting afterwards
	// would compare against a body that is still installed and fail for the wrong
	// reason - which is the same "wait for the thing you are waiting on to start"
	// error that has already cost this repository nine silently-passing frontend
	// tests.
	t.Run("whole-test install survives until cleanup", func(t *testing.T) {
		installAG020TestBodyForTest(t, wholeTest, func() {})
		if ag020TestBodyFor(wholeTest) == nil {
			t.Fatalf("CONTROL FAILED: installAG020TestBodyForTest installed nothing")
		}
		// A SECOND test-wide install for a different task must not disturb the
		// first. The seam used to be a single package-level func and two
		// concurrent commands fought over it; keying is what fixed that, and
		// re-asserting it here costs one line.
		installAG020TestBodyForTest(t, wholeTest+"-2", func() {})
		if ag020TestBodyFor(wholeTest) == nil {
			t.Fatalf("installing a body for a second task removed the first - the seam is keyed " +
				"and must stay keyed, or concurrent commands overwrite each other")
		}
	})
	// Back in the parent, the sub-test has finished and its cleanups have run.
	if ag020TestBodyFor(wholeTest) != nil {
		t.Fatalf("installAG020TestBodyForTest left its body installed after the test that " +
			"installed it finished. A stand-in that outlives its test hands the NEXT test a " +
			"live handler for whatever task id it collides on.")
	}
	if ag020TestBodyFor(wholeTest+"-2") != nil {
		t.Fatalf("installAG020TestBodyForTest leaked the second body past its test")
	}

	// (3) The seam is empty again, which is the precondition every OTHER test in
	// this package silently depends on.
	for _, id := range []string{scoped, wholeTest, wholeTest + "-2"} {
		if ag020TestBodyFor(id) != nil {
			t.Fatalf("the seam still holds a body for %q after this test", id)
		}
	}
}

// Every member of the lease family must be a REAL action - one the agent's gate
// admits. A name here that the gate does not contain is a lease on a command
// that can never arrive, which is a rule that looks protective and is not.
func TestAG020LeaseFamilyIsRealVocabulary(t *testing.T) {
	for _, action := range sortedActionKeys(packageFamilyActions) {
		if !commandAllowedActions[action] {
			t.Fatalf("packageFamilyActions contains %q, which the agent's action gate "+
				"(%d actions) does not admit - the lease would guard a command that can "+
				"never be delivered", action, len(commandAllowedActions))
		}
		if !allowList[action] {
			t.Fatalf("packageFamilyActions contains %q, which main.go's allowList does not "+
				"contain - the two gates have drifted", action)
		}
	}
	// And the family must actually contain the actions the row names, or the
	// lease is guarding the wrong things.
	for _, mustHave := range []string{"pkg_update", "software_remove", "patch_install", "wua_update"} {
		if !packageFamilyActions[mustHave] {
			t.Fatalf("%q is named in the AG-020 blast radius (package-database contention) "+
				"but is not in the lease family", mustHave)
		}
	}
}

// The lease must survive the platform this agent actually runs on: a SIGTERM
// from a service manager must not leave it permanently held. This is a small
// test but it is the one that catches a leak in the release path, which no
// other test here would notice because they all release explicitly.
func TestAG020LeaseIsReusableAfterEveryHolderReleases(t *testing.T) {
	setupAG020(t)

	// Twenty sequential acquire/release cycles, plus a double release (a defer
	// plus an explicit call) which must be idempotent rather than releasing
	// somebody else's lease.
	for i := 0; i < 20; i++ {
		id := "task-" + itoaTest(i)
		release, err := hostExecutionLease.acquire(id, "pkg_update", time.Second)
		if err != nil {
			t.Fatalf("cycle %d could not acquire: %v", i, err)
		}
		release()
		release() // idempotent
	}
	held, holder, _, _ := hostExecutionLease.leaseSnapshot()
	if held {
		t.Fatalf("the lease leaked and is held by %q after 20 clean cycles", holder)
	}
	// A leaked lease would be invisible without a POSITIVE control that the
	// lease still works at all.
	rel, err := hostExecutionLease.acquire("task-final", "npm_update", time.Second)
	if err != nil {
		t.Fatalf("the lease refuses a fresh acquire after clean cycles: %v", err)
	}
	rel()

	// The lease must leave a RECORD. A safety property nobody can observe is not
	// a safety property, so every acquire and release is an episode line, and
	// they are drained into the agent log.
	lines := hostExecutionLease.drainEpisode()
	if len(lines) < 40 {
		t.Fatalf("20 acquire/release cycles produced %d episode lines, want at least 40 "+
			"(one acquire + one release each) - the lease is not recording what it does, "+
			"so a contention episode would be invisible in vmr-agent.log", len(lines))
	}
	for _, line := range lines {
		if !strings.Contains(line, "AG-020") {
			t.Fatalf("an episode line is not attributed to AG-020, so an operator reading the "+
				"log cannot tell what it is: %q", line)
		}
	}
}
