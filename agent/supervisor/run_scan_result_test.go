// A `run_scan` task must REPORT its outcome.
//
// THE DEFECT, AS MEASURED. The `run_scan` branch of `execute` returned early on
// BOTH the success path and the push-failure path, so `reportCommandResult` was
// never reached. The task stayed `dispatched` forever: every heartbeat re-issued
// the lease (108 `attempt_lease_held` rows on one click in the live campaign)
// and the 15-minute sweeper eventually failed it - while the scan itself had
// worked. A duplicate scan per click was the visible cost on the host.
//
// WHAT IS ASSERTED. The full command path is driven for real: a signed envelope
// is delivered through `heartbeat`, `execute` runs the handler, and the RESULT
// POST is read off the wire. The result must exist and carry the handler's
// verdict - exit 0 with the "pushed" wording on success, exit 1 with the
// "queued for replay" wording when the push fails.
//
// THE POSITIVE CONTROL is the inventory POST count: the payload must actually
// reach the server in both cases, so "a result was reported" cannot be satisfied
// by a handler that skipped the scan.
//
// `scanInventory` is stubbed to a fixed payload on purpose. This test is about
// what happens AFTER the scan; letting the host's real collectors decide the
// input would make it a measurement of the machine, and the defect under test
// would still be untested.
package main

import (
	"strings"
	"testing"
)

func stubScanInventory(t *testing.T) {
	t.Helper()
	prev := scanInventory
	scanInventory = func(Config) map[string]interface{} {
		return map[string]interface{}{
			"os": "linux", "osVersion": "22.04", "osBuild": "", "arch": "x64",
			"hostname": "runscan-fixture", "ipAddress": "127.0.0.1",
			"collectors": map[string]interface{}{"software": []interface{}{}},
		}
	}
	t.Cleanup(func() { scanInventory = prev })
}

func TestRunScanReportsASuccessfulPush(t *testing.T) {
	f := newAG022Fixture(t)
	stubScanInventory(t)
	taskID := ag022TaskID("runscanok")

	f.deliver(f.signedTask(taskID, "run_scan"))
	f.awaitResults(taskID, 1)

	got := f.rec.resultFor(taskID)[0]
	if code, _ := got["exitCode"].(float64); int(code) != 0 {
		t.Fatalf("the successful run_scan reported exitCode %v, want 0: %v", got["exitCode"], got)
	}
	if msg, _ := got["stdout"].(string); !strings.Contains(msg, "inventory pushed") {
		t.Fatalf("the result does not describe a successful push: %q", msg)
	}
	// POSITIVE CONTROL: the scan payload genuinely reached the server.
	f.rec.mu.Lock()
	pushes := f.rec.inventoryPushes
	f.rec.mu.Unlock()
	if pushes < 1 {
		t.Fatalf("no inventory POST reached the server, so the reported success describes nothing")
	}
}

func TestRunScanReportsAFailedPushInsteadOfGoingSilent(t *testing.T) {
	f := newAG022Fixture(t)
	stubScanInventory(t)
	f.rec.mu.Lock()
	f.rec.inventoryStatus = 500
	f.rec.mu.Unlock()
	taskID := ag022TaskID("runscanfail")

	f.deliver(f.signedTask(taskID, "run_scan"))
	f.awaitResults(taskID, 1)

	got := f.rec.resultFor(taskID)[0]
	if code, _ := got["exitCode"].(float64); int(code) != 1 {
		t.Fatalf("the failed-push run_scan reported exitCode %v, want 1: %v", got["exitCode"], got)
	}
	if msg, _ := got["stdout"].(string); !strings.Contains(msg, "queued for replay") {
		t.Fatalf("the result does not say the payload was queued for replay: %q", msg)
	}
	// POSITIVE CONTROL: the handler really attempted the push and failed.
	f.rec.mu.Lock()
	pushes := f.rec.inventoryPushes
	f.rec.mu.Unlock()
	if pushes < 1 {
		t.Fatalf("no inventory POST was attempted, so the failure verdict is fabricated")
	}
}
