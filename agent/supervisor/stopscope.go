package main

// AG-028 (remaining half): a stop must CANCEL running work, and must REPORT
// whatever it could not finish.
//
// WHAT WAS HERE BEFORE, PRECISELY. `inflightRegistry.requestStop` set a flag.
// The Windows SCM path then waited out `svcStopGrace` and called `os.Exit(0)`.
// Nothing anywhere held a handle on the work that was already running, so a
// 30-minute `wusa`/DISM pass was not cancelled - it was ABANDONED: the process
// disappeared with the installer's grandchildren still holding the CBS/package
// lock, and the platform was told NOTHING, leaving the server's timeout worker
// as the only evidence a task ever existed. On Linux it was worse than that:
// `runAgent` had no signal handling at all, so `systemctl stop vmr-agent` sent
// a SIGTERM to a process with no handler and the agent died where it stood -
// the row's "delayed process kill", unchanged, on the platform most hosts
// actually run on.
//
// TWO SEPARATE THINGS, AND THE ROW NEEDS BOTH.
//
//   - CANCELLATION. `stopScope` holds a handle on every child process TREE the
//     agent has running. `requestStop` marks the scope stopped, which closes
//     its channel and terminates those trees, so a command blocked in
//     `runCmdFullEnv`'s select wakes within milliseconds instead of running out
//     a 45-minute budget while the operator waits for a service that is never
//     coming back. The row offers a per-task `context.CancelFunc` OR "a
//     process-tree handle"; this is the handle, deliberately. A per-task
//     `CancelFunc` that no executor selects on would be a cancellation nothing
//     can observe - the absence this row exists to remove, one level down.
//   - ACCOUNTING. A command the cancellation could not reach - because it was
//     not in a child process, or because its tree outlived the grace period -
//     is POSTED to the platform with `errorClass: agent_stopping` and an
//     explicit "its outcome is UNKNOWN". That is the same shape as
//     `reportShutdownRefusal`, which covers the other half of the same problem:
//     a command that arrived AFTER the stop.
//
// NO WINDOW IN THE REGISTRATION HANDSHAKE. The stopped flag and the closed
// channel are ONE fact, set under ONE lock, and a child cannot slip between
// them:
//
//	attach()  -> children[id] = cmd          (before Start; Process is still nil)
//	started() -> running[id] = cmd; return stopped
//	markStopped(): under the lock set stopped + count running; then close(ch)
//
// `started()` returning true means "a stop arrived between your decision to run
// and your run", and the caller terminates the tree itself. Both orders are
// safe and there is no third: if `started()` won the lock the child is in
// `running`; if `markStopped()` won it, `started()` observes `stopped` and
// kills. Both read and write `stopped` under `s.mu`.

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// stopScope holds the cancellation handles for a stop: every child process tree
// the agent currently has running, plus the one fact "a stop has begun".
type stopScope struct {
	mu      sync.Mutex
	stopped bool
	ch      chan struct{}
	next    uint64
	// children holds every RESERVED slot, including one whose Start has not
	// returned yet. markStopped does not act on this map - an unstarted child
	// has no process to kill, and killing the slot would be meaningless. It
	// exists so started() and release() can find the slot again.
	children map[uint64]*exec.Cmd
	// running holds the children whose process is LIVE, which is what a stop
	// reaches and what live() counts. The two maps are separate on purpose: a
	// count that included not-yet-started children would make "the executor is
	// running something" true before anything was running, which is exactly the
	// kind of instrument that reports a green test for a broken fix.
	running map[uint64]*exec.Cmd
}

func newStopScope() *stopScope {
	return &stopScope{
		ch:       make(chan struct{}),
		children: map[uint64]*exec.Cmd{},
		running:  map[uint64]*exec.Cmd{},
	}
}

// hostStopScope is the process-wide scope every executor consults. One agent
// process serves one host, so one scope is the host's scope.
//
// IT IS A VAR SO A TEST CAN REPLACE IT, and that is a hazard worth naming: a
// scope left marked stopped kills EVERY later child in the same test binary,
// which reads as a suite-wide flake in whichever test runs next. A test that
// needs a stop MUST swap in its own scope and restore the real one - see
// `swapStopScope` in ag028_lifecycle_test.go. No test ever marks this one
// stopped.
var hostStopScope = newStopScope()

// stoppedCh is closed exactly once, when the stop begins. Every executor
// selects on it, which is what makes a stop a broadcast rather than a flag.
func (s *stopScope) stoppedCh() <-chan struct{} { return s.ch }

func (s *stopScope) isStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// attach reserves a slot for a child that is ABOUT to start. It is called
// before cmd.Start() so the slot exists before the process does.
func (s *stopScope) attach(cmd *exec.Cmd) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	id := s.next
	s.children[id] = cmd
	return id
}

// started publishes the now-live process and reports whether a stop is already
// in progress, in which case the caller must terminate the tree itself.
func (s *stopScope) started(id uint64, cmd *exec.Cmd) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.children[id] = cmd
	s.running[id] = cmd
	return s.stopped
}

func (s *stopScope) release(id uint64) {
	s.mu.Lock()
	delete(s.children, id)
	delete(s.running, id)
	s.mu.Unlock()
}

// live is the number of child process trees currently RUNNING. It is the
// positive control for "a stop cancelled something": a stop that reports
// terminating 0 trees while live() was 1 a moment ago cancelled nothing, and a
// test that waits on live() before stopping is waiting for a real process.
func (s *stopScope) live() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.running)
}

// markStopped begins the stop: it flips the one fact, closes the broadcast
// channel, and reports how many RUNNING children the stop REACHED. A slot that
// was reserved but whose Start has not returned is deliberately not counted -
// there is no process to reach - and started() covers that window instead by
// telling such a caller to terminate its own tree.
//
// IT DELIBERATELY DOES NOT KILL ANYTHING ITSELF, and that is the single
// subtlest decision in this file. An earlier version snapshotted the running
// trees and terminated them here, which reads as the more thorough design and
// is wrong: the executor then cannot tell "the stop killed this child" from
// "this child had already finished", because the process dies and Wait returns
// either way. Both cases were MEASURED - a cancelled command reported as exit 1
// with no marker, and a completed `echo` reported as cancelled - and they are
// the same bug in opposite directions: a verdict derived from an event that did
// not happen. One owner per outcome removes the ambiguity: the executor is the
// only thing that kills its child, so it is also the only thing that can say
// what the exit status means.
//
// It is IDEMPOTENT - the SCM can deliver Stop and then Shutdown, and an operator
// can stop twice - and returns 0 on a repeat, which is how a caller tells "this
// stop reached N children" from "was already stopping".
func (s *stopScope) markStopped() int {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return 0
	}
	s.stopped = true
	reached := len(s.running)
	s.mu.Unlock()
	close(s.ch)
	return reached
}

// stopAbortedExitCode is the exit code a cancelled command reports.
//
// 124 is reused DELIBERATELY and it is worth saying why: 124 already means "this
// command did not complete; the evidence below is partial" to every caller and
// to the server's timeout classification. Inventing a code nothing else knows
// would make this verdict STRICTLY LESS legible than the one it replaces. What
// distinguishes a cancellation from a timeout is not the number - it is the
// `AGENT_STOPPED` marker and the first line of the evidence, both of which say
// which of the two happened and why.
const stopAbortedExitCode = 124

// stopEvidence renders the bounded, redacted partial output of a command a
// stop cancelled. The marker follows the TOOL_MISSING convention already used in
// runCmdFullEnv: a human line, then a machine-readable one.
func stopEvidence(captured string, redact bool) string {
	const marker = "AGENT_STOPPED: the agent is stopping for maintenance and cancelled this command; its outcome is UNKNOWN - re-check the host before retrying"
	if strings.TrimSpace(captured) == "" {
		return marker
	}
	return marker + " (partial output follows)\n" + evidenceText(captured, redact)
}

// runStopProtocol is the ONE stop implementation. The Windows SCM path and the
// POSIX signal path both call it, so `sc stop` and `systemctl stop` cannot drift
// into different behaviour on the same agent.
//
// It returns the commands it abandoned, so a caller that wants to log them does
// not have to re-derive the list - and a test can assert on it without a second
// source of truth.
func runStopProtocol(cfg Config, deviceID string, grace time.Duration) []abandonedCommand {
	log.Printf("AG-028: stop requested - no new commands accepted, in-flight work cancelled")
	if n := inflightCommands.requestStop(); n > 0 {
		log.Printf("AG-028: stop reached %d running process tree(s); each executor terminates its own child", n)
	}
	drained, unfinished := inflightCommands.drain(grace)
	if drained {
		log.Printf("AG-028: stop drained cleanly - every in-flight command finished within %s", grace)
		return nil
	}
	// An abandoned command is named loudly, in the log AND on the platform.
	// A log line alone leaves the task `dispatched` until the server's timeout
	// worker retries it, which is the same blind wait this protocol exists to
	// remove.
	for _, e := range unfinished {
		log.Printf("AG-028: ABANDONED in-flight command %s - it may have changed the host without reporting a result", e)
	}
	abandonInFlight(cfg, deviceID, unfinished)
	return unfinished
}

// abandonInFlight posts ONE result per command the drain could not finish, so
// the platform learns the task's outcome is UNKNOWN now rather than after a
// timeout budget and a retry.
//
// It mirrors reportShutdownRefusal - which covers a command that arrived AFTER
// the stop - and reportsHostLeaseRefusal, which covers a refusal. The three are
// the same shape for the same reason: a command the agent will not finish must
// not simply vanish from the platform's view.
//
// The delivery is the SYNTHESIZED one (action + task id, no nonce), exactly as
// in the lease refusal: a command that was abandoned has no verified envelope
// left to sign against, and signing a delivery that was never verified would
// assert something untrue. A failure the server cannot authenticate is still
// strictly better than a task it believes is still running.
func abandonInFlight(cfg Config, deviceID string, entries []abandonedCommand) {
	started := time.Now()
	for _, e := range entries {
		msg := fmt.Sprintf("stopped by agent: this host is stopping for maintenance and could not finish %s "+
			"(%s), so it was abandoned. Its outcome is UNKNOWN - re-check the host before retrying.",
			e.TaskID, e.Action)
		sum := sha256.Sum256([]byte("stopping:" + e.Action + e.TaskID))
		payload := map[string]interface{}{
			"exitCode":       1,
			"stdout":         truncate(msg, 4000),
			"preHash":        fmt.Sprintf("sha256:%x", sum)[:24],
			"postHash":       fmt.Sprintf("sha256:%x", sum)[:24],
			"attestationSig": "",
			"resultKind":     executionResultKind,
			"simulated":      false,
			"dryRun":         false,
			"errorClass":     "agent_stopping",
		}
		mergeSignedResult(cfg, payload, commandDelivery{DeviceID: deviceID, Action: e.Action, TaskID: e.TaskID},
			executionResultKind, false, false, 1, "abandoned by a host stop; outcome unknown")
		reportCommandResult(cfg, e.TaskID, payload)
	}
	// A delivery budget that is reached SILENTLY is the same defect one level
	// down, and it is the one the service manager would otherwise discover by
	// SIGKILLing this process. So the cost is reported, always - and being over
	// budget is called out as the truncation it is, because past this point the
	// remaining reports are the ones the platform never hears about.
	if took := time.Since(started); len(entries) > 0 {
		if took > svcStopReportBudget {
			log.Printf("AG-028: abandonment reporting EXCEEDED its %s delivery budget, taking %s for "+
				"%d command(s). The service manager's stop budget (%s from here) is what decides "+
				"whether the remaining reports were delivered - a report that is cut off is the "+
				"absence this protocol exists to remove", svcStopReportBudget, took.Round(time.Millisecond),
				len(entries), svcStopGrace)
		} else {
			log.Printf("AG-028: abandonment reporting for %d command(s) took %s of the %s delivery "+
				"budget", len(entries), took.Round(time.Millisecond), svcStopReportBudget)
		}
	}
}

// sortedAbandoned is a stable view for logging and assertions.
func sortedAbandoned(entries []abandonedCommand) []abandonedCommand {
	out := append([]abandonedCommand(nil), entries...)
	sort.Slice(out, func(i, j int) bool { return out[i].TaskID < out[j].TaskID })
	return out
}

// storedDeviceID reads the persisted device id the same way the service and
// console entry points read it, so a stop report names the SAME device the
// heartbeat does. A report carrying a different identity is a report the
// platform cannot correlate with the task, which is the same absence the
// abandonment reporter exists to end.
func storedDeviceID(cfg Config) string {
	b, err := os.ReadFile(filepath.Join(cfg.DataDir, "device_id"))
	if err != nil {
		return ""
	}
	return cleanDeviceID(string(b))
}

// svcStopReportBudget is what a stop needs AFTER the drain to deliver the
// `agent_stopping` results the row exists to deliver.
//
// IT IS NOT A LITERAL ARBITRARYLY LARGER NUMBER. It is derived from the cost of
// the delivery itself: `reportCommandResult` posts through `tryPost`, which
// budgets 120s for the FIRST server URL and a 15s short client for every
// rotated one (failover.go). So one abandonment report can occupy 120s on a
// blackholed first URL before the rotation even starts, and a stop that has to
// deliver N of them needs N of those. 150s covers one report's first attempt
// plus its rotation; exceeding it is REPORTED by abandonInFlight rather than
// left to the service manager to discover by killing the process.
const svcStopReportBudget = 150 * time.Second

// systemdUnitText is the unit a POSIX host installs.
//
// THE NUMBER IN IT IS DERIVED, NOT RESTATED, AND IT IS A SUM. `TimeoutStopSec`
// is what systemd waits after SIGTERM before it SIGKILLs the process, so it is
// the budget for the WHOLE stop - the drain AND the reporting that follows it.
// A literal here would be a second answer to "how long may a stop take", and
// the failure mode is silent and severe: a unit with the default 90s and a
// drain raised past it means systemd kills the agent mid-drain, which is
// precisely the abandoned-task outcome the protocol exists to prevent.
//
// IT WAS `svcStopGrace` ALONE, WHICH SATISFIED "NOT SHORTER" WHILE BEING WORSE
// IN THE ONLY CASE THE PROTOCOL EXISTS FOR. `drain(grace)` is bounded at
// `grace` and, on the timeout path - the only path that produces anything to
// report - it CONSUMES all of it. Only then does `abandonInFlight` post. So a
// budget of exactly `svcStopGrace` expires at the instant the first report
// begins, and that report is budgeted at 120s. The `agent_stopping` result was
// therefore never delivered on a host that actually needed it, and nothing
// observed that it was not. Measured, not asserted:
// TestQATheStopBudgetMustCoverTheDrainAndTheAbandonmentReport drives the real
// `runStopProtocol` against a loopback platform and timestamps the POST.
func systemdUnitText(execPath, configPath string) string {
	return fmt.Sprintf(`[Unit]
Description=VMR Agent (vulnerability management and remediation)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s -config %s
# AG-028: the stop budget. The agent cancels in-flight work, waits out its own
# %s drain grace period, and posts an agent_stopping result for anything it
# could not finish - and the reporting happens AFTER the drain, so the budget
# is the sum of the two. %s alone expires exactly as the first report begins.
TimeoutStopSec=%s
Restart=always
RestartSec=10
KillMode=mixed

[Install]
WantedBy=multi-user.target
`, execPath, configPath, svcStopGrace, svcStopGrace, svcStopGrace+svcStopReportBudget)
}
