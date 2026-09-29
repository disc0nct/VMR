package main

// AG-020 (agent half): mutual exclusion AT THE HOST PROCESS.
//
// The row's server half is a `findFirst` for another live task followed by a
// separate update - not atomic, and overridable by an operator. That half is
// not this file. This file is the half the row says does not exist at all:
//
//   "The agent starts every accepted command in its own goroutine at
//    agent/supervisor/main.go:4660-4688 and has no per-device package mutex.
//    One heartbeat can launch pkg_update, wua_update, and software_remove
//    concurrently."
//
// and it is independently sufficient, because a SINGLE heartbeat response can
// carry several package commands. A server-side check that is correct on its own
// cannot help when one response delivers three mutating commands at once: there
// is no second request to interleave with.
//
// WHAT THIS DOES AND DOES NOT CLAIM.
//
// It serializes the HOST-MUTATING package family - the family that contends for a
// package database lock: apt/dpkg, rpm/dnf/yum, WUSA/TrustedInstaller, and the
// pip/npm installers. Those are the operations where the row's blast radius is
// concrete ("apt/dpkg/WUSA/manager locks, interleaved package database writes").
// It deliberately does NOT serialize read-only or independent work (precheck,
// postcheck, run_scan, posture_audit, snapshot_create, registry_set): making
// those queue behind a 45-minute patch install would be a regression.
//
// IT IS AN EXECUTION LEASE, NOT A LOCK AROUND ONE FUNCTION. The lease is held
// across the whole command INCLUDING its result POST, because the dangerous
// window is not only "two package managers running" - it is "the second package
// manager started before the first one's outcome was recorded", which yields two
// results and two finding states for one operator click.
//
// AND IT REPORTS ITS OWN BOUND. leaseWait is finite, and reaching it produces a
// NAMED, REPORTED refusal. A wait that silently expires looks exactly like a
// wait that never happened, which is this repository's dominant defect class one
// level down.

import (
	"crypto/sha256"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

// packageFamilyActions are the actions that contend for a host package database
// and therefore must not run concurrently with each other.
//
// Every member must be a real member of commandAllowedActions -
// TestAG020LeaseFamilyIsRealVocabulary asserts that - so this cannot name an
// action the agent would refuse anyway, and a new action cannot be added to the
// gate without this being reconsidered.
//
// `rollback` is a member because it runs a package manager (apt-get install
// --allow-downgrades, dnf downgrade, snap revert). That is the row's install-vs-
// uninstall concern from the other side: a rollback racing a forward install
// leaves the package at neither version.
var packageFamilyActions = map[string]bool{
	"patch_install":       true,
	"wua_update":          true,
	"pkg_update":          true,
	"software_remove":     true,
	"offline_pkg_install": true,
	"pip_update":          true,
	"npm_update":          true,
	"rollback":            true,
}

// leaseWait bounds how long a command waits for the host lease before it is
// refused.
//
// It is not the action's own budget: a 45-minute patch install still running
// when a second command arrives produces a refusal, and that is the correct
// outcome - a refusal an operator can see and retry beats a second dpkg racing
// the first.
const leaseWait = 5 * time.Minute

// leaseWaitOverride replaces leaseWait for a test. It is a var rather than a
// parameter because the production call site is `withHostLease(action, taskID,
// fn)` and adding a parameter purely so a test could shorten a five-minute wait
// would put test shape into the production signature.
//
// Honoured ONLY when non-zero, so production behaviour is the constant unless a
// test deliberately lowers it.
var leaseWaitOverride time.Duration

// effectiveLeaseWait is the bound actually applied.
func effectiveLeaseWait() time.Duration {
	if leaseWaitOverride > 0 {
		return leaseWaitOverride
	}
	return leaseWait
}

// hostLease is a single exclusive owner per agent process. One process serves
// one device, so the process IS the host and a process-wide lease is the device
// lease the row asks for.
type hostLease struct {
	mu      sync.Mutex
	cond    *sync.Cond
	held    bool
	holder  string
	action  string
	since   time.Time
	waiters int
	// episode accumulates acquisition, wait and refusal lines. They are drained
	// into the log when the lease is released or a command is refused, so a
	// contention episode is visible in vmr-agent.log rather than being a timing
	// artifact nobody can see.
	episode []string
}

var hostExecutionLease = newHostLease()

// agentLeaseConfig / agentLeaseDeviceID are published by heartbeat(), the only
// place that knows both, so the refusal path can reach them without threading a
// parameter through every command handler for the sake of one error message.
var (
	agentLeaseConfig   Config
	agentLeaseDeviceID string
)

func newHostLease() *hostLease {
	l := &hostLease{}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// isPackageFamilyAction reports whether an action takes the host lease.
func isPackageFamilyAction(action string) bool { return packageFamilyActions[action] }

// ErrHostLeaseTimeout is returned when the wait bound is reached. It is distinct
// from ErrShuttingDown so the two refusals can be reported differently -
// "another remediation holds the host" and "this host is stopping" are different
// operator problems.
var ErrHostLeaseTimeout = fmt.Errorf("timed out waiting for the host execution lease")

// acquire takes the lease for a package-family action, waiting up to wait.
//
// It returns a release function on success, and on failure an error naming the
// current holder - because "busy" with no holder is the version of this message
// that generates a support ticket.
func (l *hostLease) acquire(taskID, action string, wait time.Duration) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.held {
		l.waiters++
		l.episode = append(l.episode, fmt.Sprintf(
			"AG-020: %s (%s) is waiting up to %s for the host execution lease held by %s (%s)",
			taskID, action, wait, l.holder, l.action))
	}
	deadline := time.Now().Add(wait)
	for l.held {
		// sync.Cond has no timed wait, so a timer broadcasts at the deadline.
		// It is created only while actually contending and stopped by the
		// broadcast, so an uncontended acquire never creates one.
		timer := time.AfterFunc(time.Until(deadline), func() {
			l.mu.Lock()
			l.cond.Broadcast()
			l.mu.Unlock()
		})
		l.cond.Wait()
		timer.Stop()
		if l.held && !time.Now().Before(deadline) {
			l.waiters--
			l.episode = append(l.episode, fmt.Sprintf(
				"AG-020: %s (%s) REFUSED after waiting %s - the host execution lease is held "+
					"by %s (%s), running since %s. The lease exists so two mutators do not "+
					"write the package database at once; retry after it finishes.",
				taskID, action, wait, l.holder, l.action, l.since.Format(time.RFC3339)))
			return nil, fmt.Errorf("%w: %s (%s) since %s", ErrHostLeaseTimeout, l.holder, l.action,
				l.since.Format(time.RFC3339))
		}
	}
	if l.waiters > 0 {
		l.waiters--
	}
	l.held = true
	l.holder = taskID
	l.action = action
	l.since = time.Now()
	l.episode = append(l.episode, fmt.Sprintf("AG-020: %s (%s) acquired the host execution lease",
		taskID, action))
	return l.releaseFunc(taskID), nil
}

// releaseFunc builds the idempotent release for a holder. Releasing a lease this
// task does not hold is a bug, and doing it silently would let two commands
// believe they own the host.
func (l *hostLease) releaseFunc(taskID string) func() {
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.held || l.holder != taskID {
			return
		}
		l.episode = append(l.episode, fmt.Sprintf(
			"AG-020: %s (%s) released the host execution lease after %s",
			l.holder, l.action, time.Since(l.since).Round(time.Millisecond)))
		l.held = false
		l.holder = ""
		l.action = ""
		l.since = time.Time{}
		l.cond.Broadcast()
	}
}

// holderInfo reports the current owner, for the refusal message and the tests.
func (l *hostLease) holderInfo() (holder, action string, heldFor time.Duration, held bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.held {
		return "", "", 0, false
	}
	return l.holder, l.action, time.Since(l.since), true
}

// drainEpisode returns and clears the accumulated lines. The caller logs them;
// the lease does not, so a test can assert on them.
func (l *hostLease) drainEpisode() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.episode
	l.episode = nil
	return out
}

// logHostLeaseEpisode writes the contention episode to the agent log. A refusal
// or a wait nobody can observe is not a lease.
var logHostLeaseEpisode = func() {
	for _, line := range hostExecutionLease.drainEpisode() {
		log.Printf("%s", line)
	}
}

// reportHostLeaseRefusal is the observable half of a lease refusal: a log line
// AND a result posted to the platform, because a task left in `dispatched` until
// the server's timeout worker retries it is the same blind wait the refusal
// exists to prevent.
//
// It is a named var so a test can observe whether the refusal was REPORTED and
// not merely computed - the wave-1 lesson that testing the predicate proves
// nothing about an inactive caller.
var reportHostLeaseRefusal = func(action, taskID string, cause error) {
	holder, heldAction, heldFor, held := hostExecutionLease.holderInfo()
	msg := fmt.Sprintf("refused by agent: the host execution lease is held by another package "+
		"command, so %s did not run and its outcome is UNKNOWN. Retry after it finishes.", action)
	if held {
		msg = fmt.Sprintf("refused by agent: the host execution lease is held by %s (%s), running "+
			"for %s, so %s did not run and its outcome is UNKNOWN. Retry after it finishes.",
			holder, heldAction, heldFor.Round(time.Second), action)
	}
	logHostLeaseEpisode()
	log.Printf("AG-020: command %s (%s) refused on the host execution lease: %v", taskID, action, cause)
	reportLeaseRefusedResult(agentLeaseConfig, agentLeaseDeviceID, taskID, action, msg)
}

// reportLeaseRefusedResult posts the refusal payload. Separate from
// reportHostLeaseRefusal so there is one substitution point a test can watch.
var reportLeaseRefusedResult = func(cfg Config, deviceID, taskID, action, msg string) {
	sum := sha256.Sum256([]byte("hostbusy:" + action + taskID))
	payload := map[string]interface{}{
		"exitCode":       1,
		"stdout":         truncate(msg, 4000),
		"preHash":        fmt.Sprintf("sha256:%x", sum)[:24],
		"postHash":       fmt.Sprintf("sha256:%x", sum)[:24],
		"attestationSig": "",
		"resultKind":     executionResultKind,
		"simulated":      false,
		"dryRun":         false,
		"errorClass":     "host_lease_busy",
	}
	// A refused command never had a verified envelope to carry, so the delivery
	// is the EMPTY one. Signing a delivery that was never verified would assert
	// something untrue; the server treats an unsigned failure as a failure,
	// which is what this is.
	mergeSignedResult(cfg, payload, commandDelivery{Action: action, TaskID: taskID},
		executionResultKind, false, false, 1, "host execution lease held by another package command")
	reportCommandResult(cfg, taskID, payload)
}

// withHostLease runs fn under the lease when the action is package-family, and
// directly when it is not.
//
// The non-family path deliberately does NOT acquire-and-release: it must not
// touch the lease at all, so a read-only command can never be blocked by, or
// delay, a mutating one. TestAG020NonPackageActionsNeverTouchTheLease asserts
// that by observation, not by reading the source.
func withHostLease(action, taskID string, fn func()) {
	if !isPackageFamilyAction(action) {
		fn()
		return
	}
	release, err := hostExecutionLease.acquire(taskID, action, effectiveLeaseWait())
	if err != nil {
		reportHostLeaseRefusal(action, taskID, err)
		return
	}
	defer release()
	logHostLeaseEpisode()
	fn()
	logHostLeaseEpisode()
}

// ag020TestBodies is a TEST-ONLY seam, keyed by task id. When a task id has an
// entry, execute() runs that body INSTEAD of the real remediation, but only
// after the host lease has been taken.
//
// It exists because the AG-020 defect is not in the lease - it is that execute()
// did not take one. A test of `withHostLease` or of `acquire` stays green when
// the call is deleted from the execution path, which is the campaign's repeated
// "a test of the predicate cannot catch an inactive caller" lesson. Putting the
// seam HERE means the test drives the real execute() and therefore the real call
// site.
//
// IT IS KEYED, NOT A SINGLE VAR, and that is a bug this file already made once.
// A single package-level func was restored by whichever goroutine finished
// first, so the second concurrent command found it nil, skipped the test body
// and ran the REAL pkg_update path. The overlap test then failed with "only 1 of
// 2 commands ran" against the FIXED code - a false alarm caused by the
// instrument. Empty in production; nothing but a test writes to it.
var ag020TestBodies = struct {
	mu     sync.Mutex
	bodies map[string]func()
}{bodies: map[string]func(){}}

// withAG020TestBodyAroundExecute installs one task's body for the DURATION OF
// THE `execute` CALL INSIDE `fn`, and removes it the instant `fn` returns.
//
// IT IS SCOPED, NOT A STAND-IN, AND THE NAME SAYS SO. The scope is one
// synchronous call, which is exactly what TestAG020TwoPackageCommandsInOneDeliveryDoNotOverlap
// needs and exactly what every other use of this seam must not have. The reason
// the name matters is a reboot this package actually caused.
//
// A test that wanted to stand in for a command handler reached for this
// function, because "install a body for a task" is what it reads as. But
// `execute` runs on the heartbeat's own goroutine, so the dispatch happens AFTER
// `fn` returns; the body was already deleted, `ag020TestBodyFor` returned nil,
// and the REAL handler ran. For `system_reboot` that is `shutdown /r`, issued on
// the test machine. The run had to be interrupted with `shutdown /a`.
//
// So: to stand in for a handler for a whole test, use
// installAG020TestBodyForTest. This function is only for wrapping a
// synchronous `execute` call. Both lifetimes are pinned by
// TestAG020TestBodyLifetimes in ag020_test.go, with a positive control in the
// same test, because "the body is gone afterwards" is also what a body that was
// never installed looks like.
func withAG020TestBodyAroundExecute(taskID string, body func(), fn func()) {
	ag020TestBodies.mu.Lock()
	ag020TestBodies.bodies[taskID] = body
	ag020TestBodies.mu.Unlock()
	defer func() {
		ag020TestBodies.mu.Lock()
		delete(ag020TestBodies.bodies, taskID)
		ag020TestBodies.mu.Unlock()
	}()
	fn()
}

// installAG020TestBodyForTest installs a stand-in for `taskID` for the WHOLE
// lifetime of `t`, and removes it in `t.Cleanup`.
//
// THIS IS THE ONE TO REACH FOR. It takes the `*testing.T` rather than a
// callback precisely so the install cannot end before the work does: a teardown
// bound to a function call is a teardown that a goroutine outlives, and the
// failure mode when that happens is a live handler - see
// withAG020TestBodyAroundExecute for what that cost.
//
// Use it for any action whose real handler would change the host, which is to
// say every mutating one. `TestAG027`-style PATH fixtures do not help here: the
// gap was never a missing binary, it was a missing body.
func installAG020TestBodyForTest(t interface {
	Cleanup(func())
	Helper()
}, taskID string, body func()) {
	t.Helper()
	ag020TestBodies.mu.Lock()
	ag020TestBodies.bodies[taskID] = body
	ag020TestBodies.mu.Unlock()
	t.Cleanup(func() {
		ag020TestBodies.mu.Lock()
		delete(ag020TestBodies.bodies, taskID)
		ag020TestBodies.mu.Unlock()
	})
}

// ag020TestBodyFor returns the installed body for a task, or nil.
func ag020TestBodyFor(taskID string) func() {
	ag020TestBodies.mu.Lock()
	defer ag020TestBodies.mu.Unlock()
	return ag020TestBodies.bodies[taskID]
}

// leaseSnapshot is a stable view of the lease for assertions.
func (l *hostLease) leaseSnapshot() (held bool, holder, action string, waiters int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held, l.holder, l.action, l.waiters
}

// sortedActionKeys is a helper for the vocabulary test.
func sortedActionKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
