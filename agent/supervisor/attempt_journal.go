package main

// AG-022 (AGENT HALF): the DURABLE command-ATTEMPT journal.
//
// WHAT THE MEMORY MAP WAS, AND WHY IT IS NOT A JOURNAL. `seenSet`/`seenOrder`
// (main.go) are a process-local FIFO pair: 4096 entries, no persistence, no
// attempt id, no timestamps. A restart, an eviction or a reboot loses them, and
// after that the platform cannot tell "this host has never run this" from "this
// host ran it and lost the answer". A map that dies with the process is an
// OBSERVATION, not a record, and the row's blast radius -- duplicate
// reboot/service/script/package/uninstall effects, and loss of the first result
// -- is exactly what an observation cannot prevent.
//
// THE SERVER ALONE IS NOT ENOUGH, AND THIS IS THE PART THE ROWS KEPT MISSING.
// The server now claims a durable attempt per delivery and withholds the
// re-delivery ITSELF while that attempt is open
// (`backend/src/modules/agent/attempt-lease.ts`), and its sweeper refuses to
// open a concurrent attempt while a prior one is unresolved. But that lease is
// BOUNDED BY `expiresAt`. When it lapses, the platform re-delivers -- and with
// no completion record on the DEVICE, that retry is indistinguishable from a
// first attempt. The journal is what makes the window mean something: it is the
// only place that can say "this host began attempt N at T and never recorded an
// outcome", which is a fact about the host that no lease expiry can supply.
//
// WHY IT IS SAFE TO ACT ON (three waves refused this file for strand risk).
// The objection was: "a journal that skipped a redelivered task while the
// server still considered it live would strand it". The server is now the side
// that decides -- it withholds the re-delivery itself and NAMES every withheld
// row on the wire -- so a re-delivery the agent actually receives is one the
// platform has already decided to issue. The agent therefore does not decide:
// it RECONCILES. An unresolved attempt is reported as a NAMED, recorded outcome
// (`attempt_uncertain`) and the platform's own retry machinery creates a fresh
// task. A refusal that is REPORTED is a reconciliation; a refusal that is silent
// is the strand. That distinction is the whole reason this is safe to land.
//
// THE TWO WRITES, AND WHY THE ORDER IS THE FIX. `started` is durable BEFORE the
// executor may touch the host; `completed` is durable when the attempt reaches a
// terminal outcome whose result was posted or durably queued. A crash between
// them leaves a `started` record with no `completed`, and that gap is precisely
// the defect class: an outcome that is genuinely uncertain must be VISIBLE as
// uncertain rather than inferred from a timer.
//
// ATOMICITY. Every write goes through `writeFileAtomic` (temp file -> fsync ->
// rename -> parent dir fsync), so a record is wholly present or wholly absent.
// A torn prefix would read as "started" for a task that never began, which is
// the one failure mode a journal must not have.
//
// THE BOUNDS ARE REPORTED, NOT ABSORBED. The journal is capped and its FIFO
// eviction is counted and logged, because a bound that is silently reached is
// the same defect one level down. Unresolved records are evicted LAST, and
// losing one is named rather than tolerated.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// attemptStarted / attemptCompleted are the two lifecycle states the DEVICE can
// attest to. There is deliberately no third: "probably finished" is not a fact
// this device can sign, and inventing one is how an uncertain outcome stops
// looking uncertain.
const (
	attemptStarted   = "started"
	attemptCompleted = "completed"
)

const attemptJournalName = "attempt-journal.json"

// maxAttemptRecords bounds the journal on disk.
//
// It is smaller than the in-memory `seenSet` cap on purpose: this file is
// rewritten (whole-file atomic replace) on every command, so its cost is
// O(records) per write and a fleet-wide task id space does not need to be
// mirrored here forever. A completed record older than this window is worth
// nothing -- the platform has long since accepted the result -- while an
// UNRESOLVED one is evicted last and its loss is logged.
const maxAttemptRecords = 256

// maxUncertainReported bounds what one reconciliation pass reports, so a
// pathological journal cannot turn a boot into thousands of result POSTs.
const maxUncertainReported = 16

// attemptRecord is ONE delivery attempt as this device knows it.
//
// `Outcome` records what actually happened, in the device's words, so the
// platform and an operator reading the agent log see the same reason. It is
// free text on purpose: the set of failure reasons is open-ended and a closed
// enum here would become a second vocabulary the platform has to learn.
type attemptRecord struct {
	TaskID   string `json:"taskId"`
	Action   string `json:"action"`
	State    string `json:"state"`
	Started  string `json:"started"`
	Ended    string `json:"ended,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	Reported bool   `json:"reported,omitempty"`
}

// attemptReRunnableActions are the actions this device is willing to run a
// SECOND time after an attempt whose outcome it never learned.
//
// The list is an ALLOW-list, and the default is therefore "do not re-run",
// because the row says to treat reboot/uninstall/script/package actions as
// non-idempotent unless proven otherwise. Every member is read-only or purely
// observational: re-running one produces the same answer and touches nothing.
// `TestAG022ReRunnableSetIsRealAndExcludesTheNonIdempotent` keeps the two
// halves honest, and a name the agent's own action gate would refuse is a rule
// that guards a command which can never arrive.
var attemptReRunnableActions = map[string]bool{
	"precheck":      true, // reads disk/connectivity, changes nothing
	"postcheck":     true, // reads installed versions, changes nothing
	"run_scan":      true, // collects inventory, changes nothing
	"posture_audit": true, // provisions a read-only auditor and reports
}

// attemptReRunnable reports whether an interrupted attempt at `action` may be
// retried by this device.
func attemptReRunnable(action string) bool { return attemptReRunnableActions[action] }

// attemptJournalMu serialises the whole read-modify-write.
//
// It is not enough to lock the append: two `execute` goroutines that each load,
// each append and each save would leave the second save erasing the first
// record, which is precisely "loss of the first result" -- the blast radius
// this file exists to close. One lock around load-mutate-save is the fix.
var attemptJournalMu sync.Mutex

// attemptJournalPath is where the durable record lives: inside the agent's own
// data dir, beside the identity and the offline queue, because it is device
// state and must travel with the device (and must NOT be in `agent/dist`, which
// is a developer-owned tree).
func attemptJournalPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, attemptJournalName)
}

// readAttemptJournal loads the journal.
//
// A MISSING file is an empty journal with no error: a device that has never run
// a command has nothing to record, and that is not a fault.
//
// An UNREADABLE or malformed file is a DIFFERENT thing and is reported as an
// error rather than silently collapsing to "no attempts" -- a journal that
// cannot be read is not the same fact as a journal with nothing in it, and
// treating the first as the second is how a guard that finds nothing ends up
// permitting the thing it was written to prevent.
func readAttemptJournal(cfg Config) ([]attemptRecord, error) {
	b, err := os.ReadFile(attemptJournalPath(cfg))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("attempt journal unreadable: %w", err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	var recs []attemptRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("attempt journal corrupt: %w", err)
	}
	return recs, nil
}

// writeAttemptJournal replaces the journal atomically.
func writeAttemptJournal(cfg Config, recs []attemptRecord) error {
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	return writeFileAtomic(attemptJournalPath(cfg), b, 0600)
}

// trimAttemptJournal applies the cap and REPORTS what it dropped.
//
// Unresolved records are evicted LAST: a `completed` record that falls off the
// end costs nothing (the platform accepted its result long ago), while a
// `started`-without-`completed` record that falls off is a lost uncertainty, and
// that is named here rather than tolerated.
func trimAttemptJournal(recs []attemptRecord) ([]attemptRecord, int, int) {
	if len(recs) <= maxAttemptRecords {
		return recs, 0, 0
	}
	// Newest first by Started, with the task id as the tie-break so the order
	// is total: two attempts started in the same millisecond must still have a
	// defined eviction order, or the journal's contents would depend on map
	// iteration order.
	idx := make([]int, len(recs))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		if recs[idx[a]].Started != recs[idx[b]].Started {
			return recs[idx[a]].Started > recs[idx[b]].Started
		}
		return recs[idx[a]].TaskID > recs[idx[b]].TaskID
	})
	keep := make([]bool, len(recs))
	kept := 0
	// FIRST pass: the UNRESOLVED records, newest first.
	//
	// Unresolved comes first, not second, and that ordering is the whole
	// protection. A completed record is worth nothing once the platform has the
	// result; an unresolved one is the only record whose loss is a LOST FACT -
	// it is what says "this host began a command and cannot say how it ended".
	// Filling the cap with completed records first and letting the unresolved
	// ones fall off the end would satisfy "the cap is honoured" while discarding
	// precisely the records that exist to be preserved, which is the defect one
	// level down rather than a variant of the fix.
	for _, i := range idx {
		if kept >= maxAttemptRecords {
			break
		}
		if recs[i].State != attemptCompleted {
			keep[i] = true
			kept++
		}
	}
	// Second pass: the newest COMPLETED records, until the cap is full.
	for _, i := range idx {
		if kept >= maxAttemptRecords {
			break
		}
		if !keep[i] {
			keep[i] = true
			kept++
		}
	}
	out := make([]attemptRecord, 0, kept)
	lostUncertain := 0
	dropped := 0
	for i, r := range recs {
		if keep[i] {
			out = append(out, r)
			continue
		}
		dropped++
		if r.State != attemptCompleted {
			lostUncertain++
		}
	}
	return out, dropped, lostUncertain
}

func attemptStamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// markAttemptStarted durably records that this device BEGAN an attempt.
//
// It is called at the point the command is accepted for execution -- after the
// envelope's signature has been verified (AG-001: an unverified envelope must
// never reach dedup state, durable or otherwise) and before the executor may
// touch the host. That ordering is the whole point: a record written after the
// work began describes a crash the record cannot distinguish from a crash that
// happened before anything ran.
func markAttemptStarted(cfg Config, taskID, action string) {
	attemptJournalMu.Lock()
	defer attemptJournalMu.Unlock()
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		log.Printf("AG-022: %v - the attempt journal is unavailable on this device, so this attempt is recorded only in memory", err)
	}
	recs = upsertAttempt(recs, attemptRecord{
		TaskID: taskID, Action: action, State: attemptStarted, Started: attemptStamp(time.Now()),
	})
	recs, dropped, lostUncertain := trimAttemptJournal(recs)
	if err := writeAttemptJournal(cfg, recs); err != nil {
		log.Printf("AG-022: cannot persist the attempt record for %s: %v", taskID, err)
	}
	if dropped > 0 {
		// A bound that is silently reached is the same defect one level down.
		log.Printf("AG-022: attempt journal at its %d-record cap - evicted %d record(s), %d of them UNRESOLVED "+
			"(an unresolved attempt lost from the journal can no longer be reconciled against a re-delivery)",
			maxAttemptRecords, dropped, lostUncertain)
	}
}

// markAttemptCompleted durably records that an attempt reached a terminal
// outcome whose result was posted or durably queued.
//
// It is a no-op for a task with no open record: a refusal reported before the
// attempt started, or a task the journal has never heard of, must not
// manufacture a record that the platform will then read as an attempt.
func markAttemptCompleted(cfg Config, taskID, outcome string) {
	attemptJournalMu.Lock()
	defer attemptJournalMu.Unlock()
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		log.Printf("AG-022: %v - cannot record the completion of %s durably", err, taskID)
		return
	}
	idx := -1
	for i := range recs {
		if recs[i].TaskID == taskID && recs[i].State == attemptStarted {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	recs[idx].State = attemptCompleted
	recs[idx].Ended = attemptStamp(time.Now())
	recs[idx].Outcome = truncate(outcome, 400)
	if err := writeAttemptJournal(cfg, recs); err != nil {
		log.Printf("AG-022: cannot persist the completion of %s: %v", taskID, err)
	}
}

func upsertAttempt(recs []attemptRecord, rec attemptRecord) []attemptRecord {
	// A re-delivery of the SAME task after an unresolved attempt is a NEW
	// attempt, not a continuation: the record that mattered (the one with no
	// outcome) is retired rather than overwritten, so "this host tried three
	// times and never finished" stays readable.
	for i := range recs {
		if recs[i].TaskID == rec.TaskID && recs[i].State == attemptStarted {
			recs[i].State = attemptCompleted
			recs[i].Ended = attemptStamp(time.Now())
			recs[i].Outcome = "superseded by a later attempt"
		}
	}
	return append(recs, rec)
}

// attemptDisposition is what the DURABLE record says about a task id, as
// opposed to what this process happens to remember.
type attemptDisposition int

const (
	attemptUnknown   attemptDisposition = iota // no durable record: a first attempt
	attemptDone                                // a durable completion exists
	attemptUncertain                           // started, never completed, not yet reconciled
)

func (d attemptDisposition) String() string {
	switch d {
	case attemptDone:
		return "completed"
	case attemptUncertain:
		return "unresolved"
	default:
		return "none"
	}
}

// durableAttemptDisposition reads the journal for one task id.
//
// Unlike `inFlightOrDone` this survives the process, which is the entire
// difference the row is about.
func durableAttemptDisposition(cfg Config, taskID string) (attemptDisposition, attemptRecord) {
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		// Report and fall back to "unknown". Failing toward "unresolved" here
		// would freeze every remediation on the host over one corrupt file,
		// which is a far worse failure than re-running one command; failing
		// silently is not an option, so it is logged above in readAttemptJournal's
		// caller chain. The line below is the second, decision-adjacent report.
		log.Printf("AG-022: %v - falling back to the in-memory dedup set for %s", err, taskID)
		return attemptUnknown, attemptRecord{}
	}
	// Uncertain wins over done: a task with BOTH an unresolved record and a
	// later completion still has an attempt whose outcome this device never
	// learned, and collapsing that to "done" is the whole defect.
	for _, r := range recs {
		if r.TaskID == taskID && r.State == attemptStarted {
			return attemptUncertain, r
		}
	}
	for _, r := range recs {
		if r.TaskID == taskID && r.State == attemptCompleted {
			return attemptDone, r
		}
	}
	return attemptUnknown, attemptRecord{}
}

// unresolvedAttempts returns EVERY attempt this device began and never
// completed, oldest first, bounded for display.
//
// It counts the REPORTED ones too, and that is deliberate rather than an
// oversight. `Reported` records that the platform was already told; it does not
// make the outcome known, and this device still cannot say how the command
// ended. A wire field that shrank to zero the moment the news was sent would
// answer "how many commands is this host unable to account for?" with zero on
// the first beat after the report - which is the question an operator is asking
// and the one the row's "a silent refusal is a strand" is about.
func unresolvedAttempts(cfg Config, limit int) (total int, shown []attemptRecord) {
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		return 0, nil
	}
	sortAttemptRecordsByStart(recs)
	for _, r := range recs {
		if r.State != attemptStarted {
			continue
		}
		total++
		if limit > 0 && len(shown) < limit {
			shown = append(shown, r)
		}
	}
	return total, shown
}

// unreportedAttempts is the subset reconcileAttemptJournal has not told the
// platform about yet.
func unreportedAttempts(cfg Config, limit int) (total int, pending []attemptRecord) {
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		return 0, nil
	}
	sortAttemptRecordsByStart(recs)
	for _, r := range recs {
		if r.State != attemptStarted || r.Reported {
			continue
		}
		total++
		if limit > 0 && len(pending) < limit {
			pending = append(pending, r)
		}
	}
	return total, pending
}

// sortAttemptRecordsByStart puts the records in one defined order: oldest
// attempt first, with the task id as the tie-break so two attempts started in
// the same nanosecond still have a defined order. Without the tie-break the
// contents of a report would depend on the order the file happened to be read
// in, and "the oldest first" would be a claim rather than a property.
func sortAttemptRecordsByStart(recs []attemptRecord) {
	sort.SliceStable(recs, func(a, b int) bool {
		if recs[a].Started != recs[b].Started {
			return recs[a].Started < recs[b].Started
		}
		return recs[a].TaskID < recs[b].TaskID
	})
}

// reconcileAttemptJournal is the boot-time pass: every attempt that STARTED and
// never COMPLETED is reported, once, with the reason this device can actually
// attest to.
//
// It returns how many it reported. The count is what makes the pass observable
// from outside: a boot that reconciled nothing and a boot that reconciled four
// are different answers, and before this existed they were the same one -- an
// absence of log output, which is indistinguishable from an agent that never
// ran anything.
func reconcileAttemptJournal(cfg Config, deviceID string) int {
	total, pending := unreportedAttempts(cfg, maxUncertainReported)
	if total == 0 {
		return 0
	}
	// The count is logged even when the list is truncated, because a bound that
	// is silently reached is the same defect one level down.
	if total > len(pending) {
		log.Printf("AG-022: %d unresolved attempt(s) in the journal; reporting the oldest %d (the cap is %d)",
			total, len(pending), maxUncertainReported)
	}
	reported := 0
	for _, r := range pending {
		log.Printf("AG-022: task %s (%s) started at %s and never recorded an outcome - this host cannot say "+
			"whether it ran; the platform must reconcile it", r.TaskID, r.Action, r.Started)
		reportUncertainAttempt(cfg, deviceID, r)
		if err := markAttemptReported(cfg, r.TaskID); err != nil {
			log.Printf("AG-022: cannot mark task %s reconciled in the journal: %v", r.TaskID, err)
		}
		reported++
	}
	return reported
}

// markAttemptReported records that an unresolved attempt has been told to the
// platform, so the next boot does not report the same uncertainty forever.
//
// The record keeps its `started` state on purpose: the outcome is still unknown,
// and turning it into `completed` here would assert an outcome this device does
// not have. Only the REPORTED flag moves.
func markAttemptReported(cfg Config, taskID string) error {
	attemptJournalMu.Lock()
	defer attemptJournalMu.Unlock()
	recs, err := readAttemptJournal(cfg)
	if err != nil {
		return err
	}
	for i := range recs {
		if recs[i].TaskID == taskID && recs[i].State == attemptStarted {
			recs[i].Reported = true
		}
	}
	return writeAttemptJournal(cfg, recs)
}

// reportUncertainAttempt tells the platform that this device began a command
// and cannot say how it ended.
//
// It is a FAILURE result with a NAMED class, and the name is the whole point:
// `exitCode: 1` alone is indistinguishable from a command that ran and failed,
// which is how an unknown outcome gets filed as a known one. The stdout says
// what is known and what is not, in the same words the agent log used, so an
// operator reading either surface sees one account.
//
// The delivery is the EMPTY one. This is not a claim about a verified envelope
// -- the attempt that is unresolved may have been delivered under any nonce --
// and signing a delivery this device cannot name would assert something untrue.
// The server treats an unsigned failure as a failure, which is exactly what
// this is.
func reportUncertainAttempt(cfg Config, deviceID string, rec attemptRecord) {
	msg := fmt.Sprintf("outcome UNKNOWN on this device: an attempt at %s began at %s and this host recorded no "+
		"result for it (restart, crash or power loss between the two). This host will NOT run it again on its own - "+
		"check the host before retrying.", rec.Action, rec.Started)
	payload := map[string]interface{}{
		"exitCode":       1,
		"stdout":         truncate(msg, 4000),
		"preHash":        attemptOutcomeHash("uncertain", rec),
		"postHash":       attemptOutcomeHash("uncertain", rec),
		"attestationSig": "",
		"resultKind":     executionResultKind,
		"simulated":      false,
		"dryRun":         false,
		"errorClass":     "attempt_uncertain",
	}
	mergeSignedResult(cfg, payload, commandDelivery{Action: rec.Action, TaskID: rec.TaskID},
		executionResultKind, false, false, 1, "attempt outcome unknown; not re-run by the device")
	// `postResult`, NOT `reportCommandResult`: this report does not complete the
	// attempt. The record stays `started` with no outcome, because that is what
	// this device can attest to, and `Reported` is what stops the next boot
	// saying the same thing again.
	postResult(cfg, rec.TaskID, payload)
}

// attemptOutcomeHash renders the SAME pre/post pair the other refusal paths use
// (`sha256:<24 hex>` over a derived string). The two hashes are equal on
// purpose: nothing was touched between the "before" and the "after", because
// nothing was touched at all, and a reader can tell this report apart from a
// command that ran and failed by the hashes being identical AND by the named
// error class.
func attemptOutcomeHash(kind string, rec attemptRecord) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(kind+"|"+rec.TaskID+"|"+rec.Action+"|"+rec.Started)))[:24]
}
