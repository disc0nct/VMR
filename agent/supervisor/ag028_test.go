package main

// AG-028 — a service stop is an application lifecycle protocol, not a delayed
// process kill.
//
// The SCM stop path slept three seconds and called os.Exit(0), so a command
// that had already changed the host but had not yet posted its result was cut
// off with no record, and the server was left to time it out and re-dispatch
// it. The defect class here is an ABSENCE - work that vanished - so what is
// under test is that a stop is OBSERVABLE: it refuses new work, it waits, and
// it names whatever it could not finish.
//
// SCOPE, stated plainly: `vmrService.Execute` is windows-only, and this
// repository's `go test` job runs on ubuntu, so the SCM wiring itself is
// compiled and vetted on every platform but executed only on a Windows host.
// These tests therefore drive the real registry the wiring calls, and they say
// nothing about the SCM handshake itself.

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestInflightRegistryRefusesWorkAfterAStop(t *testing.T) {
	r := &inflightRegistry{active: map[string]string{}}

	// POSITIVE CONTROL: before a stop, work is accepted and drains. Without
	// this, "begin always refuses" would satisfy the assertions below.
	if err := r.begin("task-1", "pkg_update"); err != nil {
		t.Fatalf("a command was refused before any stop was requested: %v", err)
	}
	if !r.isStopping() == false {
		t.Fatal("isStopping must be false before requestStop")
	}
	r.end("task-1")
	if drained, pending := r.drain(time.Second); !drained || len(pending) != 0 {
		t.Fatalf("an idle registry must drain clean, got drained=%v pending=%v", drained, pending)
	}

	// THE CLAIM: after a stop, new work is refused - and refused with an error
	// a caller can branch on, not a silent no-op.
	if err := r.begin("task-2", "patch_install"); err != nil {
		t.Fatalf("a command was refused before the stop: %v", err)
	}
	r.requestStop()
	err := r.begin("task-3", "pkg_update")
	if !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("a command arriving during a stop was accepted; a stop that still takes new work is not a stop (err=%v)", err)
	}
	if len(r.active) != 1 {
		t.Fatalf("a refused command was registered anyway: %v", r.active)
	}
}

// A drain that cannot finish must REPORT what it abandoned, with the action -
// the operator has to know what may have been half-applied. A drain that
// returns a bare false leaves the server's timeout as the only record, which
// is the defect.
func TestDrainNamesWhatItCouldNotFinish(t *testing.T) {
	r := &inflightRegistry{active: map[string]string{}}
	if err := r.begin("task-patch", "patch_install"); err != nil {
		t.Fatal(err)
	}
	if err := r.begin("task-pkg", "software_remove"); err != nil {
		t.Fatal(err)
	}

	drained, pending := r.drain(150 * time.Millisecond)
	if drained {
		t.Fatal("a drain reported success while two commands were still running")
	}
	if len(pending) != 2 {
		t.Fatalf("the drain must name every abandoned command, got %v", pending)
	}
	joined := pending[0].String() + " " + pending[1].String()
	for _, want := range []string{"task-patch", "patch_install", "task-pkg", "software_remove"} {
		if !contains(joined, want) {
			t.Fatalf("the abandonment report is missing %q: %v", want, pending)
		}
	}

	// A command that finishes DURING the grace period is not reported as
	// abandoned: the grace period is a wait, not a verdict.
	go func() {
		time.Sleep(60 * time.Millisecond)
		r.end("task-patch")
		r.end("task-pkg")
	}()
	if drained, pending := r.drain(3 * time.Second); !drained || len(pending) != 0 {
		t.Fatalf("a drain that waited out two finishing commands reported drained=%v pending=%v", drained, pending)
	}
}

// A stop is idempotent. The SCM can deliver Stop and then Shutdown, and an
// operator can stop the service twice; each delivery used to start its own
// exit timer.
func TestStopIsIdempotent(t *testing.T) {
	r := &inflightRegistry{active: map[string]string{}}
	for i := 0; i < 3; i++ {
		r.requestStop()
	}
	if !r.isStopping() {
		t.Fatal("isStopping is false after three requestStop calls")
	}
	if err := r.begin("task", "pkg_update"); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("work was accepted after repeated stops: %v", err)
	}
	if drained, _ := r.drain(100 * time.Millisecond); !drained {
		t.Fatal("an idle registry must still drain clean after repeated stops")
	}
}

// The registry is shared across the heartbeat goroutines that start commands
// concurrently, so concurrent begin/end/requestStop must not lose a command or
// race on the map. Run with -race this is the real assertion; without it, the
// completion check below still proves nothing was dropped.
func TestInflightRegistryIsConcurrencySafe(t *testing.T) {
	r := &inflightRegistry{active: map[string]string{}}
	var wg sync.WaitGroup
	const workers = 24
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := "task-" + itoa(n)
			if err := r.begin(id, "pkg_update"); err != nil {
				t.Errorf("begin: %v", err)
				return
			}
			r.end(id)
		}(i)
	}
	wg.Wait()
	if drained, pending := r.drain(2 * time.Second); !drained || len(pending) != 0 {
		t.Fatalf("concurrent workers leaked: drained=%v pending=%v", drained, pending)
	}
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
