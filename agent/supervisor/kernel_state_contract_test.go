package main

// AG-030 - fail closed on an UNKNOWN running-kernel state.
//
// Removing a version-named kernel family is the one software_remove that can
// take a host down: purge the image/initramfs/modules the kernel is running
// from and the box does not come back. The running-kernel state is therefore a
// SECURITY input, not a convenience, and it has exactly three values:
//
//	running     - the running release is CONFIRMED by two independent probes
//	not-running - the target family is proven to be a different, superseded one
//	unknown     - nothing was proven (probe failure, timeout, empty output,
//	              disagreement, unparsable output, or no probe at all)
//
// The pre-AG-030 code collapsed every unresolvable case into "not running"
// (a single `uname -r` failure, a short/container release, or an unparsable
// package name all read as "not the running kernel"), and the purge then ran.
// Every test below exists to keep that collapse from coming back.
//
// The seam under test:
//
//	type KernelProbe func() (release string, err error)
//	type KernelState struct { State, Release, Source, ErrorClass string }
//	func kernelStateFromProbes(unameProbe, bootProbe KernelProbe) KernelState
//	func purgeKernelWithState(state KernelState, packageName string, remove func(string) error) error

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// The closed vocabulary. Nothing outside these sets may ever be produced or
// reported: a free-form state string would let a future caller invent a value
// the server and the seam disagree about.
var allowedKernelStates = map[string]bool{kernelRunning: true, kernelNotRunning: true, kernelUnknown: true}
var allowedKernelSources = map[string]bool{kernelSourceUname: true, kernelSourceBoot: true, kernelSourceBoth: true}
var allowedKernelErrorClasses = map[string]bool{
	kernelErrNone:        true,
	kernelErrProbeFailed: true,
	kernelErrTimeout:     true,
	kernelErrEmpty:       true,
	kernelErrDisagree:    true,
	kernelErrUnparsable:  true,
	kernelErrUnsupported: true,
}

func assertBoundedKernelState(t *testing.T, state KernelState) {
	t.Helper()
	if !allowedKernelStates[state.State] {
		t.Fatalf("kernel state %q is outside the closed vocabulary", state.State)
	}
	if !allowedKernelSources[state.Source] {
		t.Fatalf("kernel state source %q is outside the bounded set", state.Source)
	}
	if !allowedKernelErrorClasses[state.ErrorClass] {
		t.Fatalf("kernel state error class %q is outside the bounded set", state.ErrorClass)
	}
	if len(state.Release) > 128 {
		t.Fatalf("kernel release is not bounded: %d chars", len(state.Release))
	}
	if strings.ContainsAny(state.Source+state.ErrorClass+state.State, " \t\r\n") {
		t.Fatalf("kernel state carries whitespace in an enum field: %+v", state)
	}
}

// --- the brief's RED contract, verbatim -------------------------------------

func TestKernelPurgeRefusesUnknownRunningState(t *testing.T) {
	cases := []struct {
		name     string
		unameErr error
		bootErr  error
		release  string
	}{
		{"failure", errors.New("denied"), nil, ""},
		{"empty", nil, nil, ""},
		{"timeout", context.DeadlineExceeded, nil, ""},
		{"disagreement", nil, nil, "6.2.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := kernelStateFromProbes(
				func() (string, error) { return tc.release, tc.unameErr },
				func() (string, error) { return "5.15.0-139-generic", tc.bootErr },
			)
			if state.State != kernelUnknown {
				t.Fatalf("state=%+v", state)
			}
			removed := 0
			err := purgeKernelWithState(state, "linux-image-test", func(string) error { removed++; return nil })
			if err == nil || removed != 0 {
				t.Fatalf("unknown state reached purge: err=%v removed=%d", err, removed)
			}
		})
	}
}

func TestKernelPurgeRefusesRunningAndAllowsSuperseded(t *testing.T) {
	running := purgeKernelWithState(KernelState{State: kernelRunning, Release: "6.2.0-1-generic"}, "linux-image-6.2.0-1-generic", func(string) error { return nil })
	if running == nil {
		t.Fatal("running kernel was purgeable")
	}
	removed := 0
	if err := purgeKernelWithState(KernelState{State: kernelNotRunning, Release: "6.8.0-1-generic"}, "linux-image-6.2.0-1-generic", func(string) error { removed++; return nil }); err != nil || removed != 1 {
		t.Fatalf("superseded kernel err=%v removed=%d", err, removed)
	}
}

// --- the probes themselves -------------------------------------------------

func TestKernelStateFromProbesNamesEveryUnresolvableCase(t *testing.T) {
	cases := []struct {
		name       string
		uname      KernelProbe
		boot       KernelProbe
		wantSource string
		wantClass  string
	}{
		{
			name:       "uname-probe-error",
			uname:      func() (string, error) { return "", errors.New("permission denied") },
			boot:       func() (string, error) { return "6.8.0-45-generic", nil },
			wantSource: kernelSourceUname,
			wantClass:  kernelErrProbeFailed,
		},
		{
			name:       "boot-probe-error",
			uname:      func() (string, error) { return "6.8.0-45-generic", nil },
			boot:       func() (string, error) { return "", errors.New("/proc/version unreadable") },
			wantSource: kernelSourceBoot,
			wantClass:  kernelErrProbeFailed,
		},
		{
			name:       "uname-empty",
			uname:      func() (string, error) { return "   \n\t", nil },
			boot:       func() (string, error) { return "6.8.0-45-generic", nil },
			wantSource: kernelSourceUname,
			wantClass:  kernelErrEmpty,
		},
		{
			name:       "boot-empty",
			uname:      func() (string, error) { return "6.8.0-45-generic", nil },
			boot:       func() (string, error) { return "", nil },
			wantSource: kernelSourceBoot,
			wantClass:  kernelErrEmpty,
		},
		{
			name:       "timeout",
			uname:      func() (string, error) { return "", context.DeadlineExceeded },
			boot:       func() (string, error) { return "", context.DeadlineExceeded },
			wantSource: kernelSourceUname,
			wantClass:  kernelErrTimeout,
		},
		{
			name:       "disagreement",
			uname:      func() (string, error) { return "6.8.0-45-generic", nil },
			boot:       func() (string, error) { return "5.15.0-139-generic", nil },
			wantSource: kernelSourceBoth,
			wantClass:  kernelErrDisagree,
		},
		{
			name:       "uname-garbage",
			uname:      func() (string, error) { return "not-a-kernel", nil },
			boot:       func() (string, error) { return "6.8.0-45-generic", nil },
			wantSource: kernelSourceUname,
			wantClass:  kernelErrUnparsable,
		},
		{
			name:       "boot-garbage",
			uname:      func() (string, error) { return "6.8.0-45-generic", nil },
			boot:       func() (string, error) { return "/bin/sh: uname: not found", nil },
			wantSource: kernelSourceBoot,
			wantClass:  kernelErrUnparsable,
		},
		{
			name:       "no-probes-at-all",
			uname:      nil,
			boot:       nil,
			wantSource: kernelSourceUname,
			wantClass:  kernelErrProbeFailed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := kernelStateFromProbes(tc.uname, tc.boot)
			if state.State != kernelUnknown {
				t.Fatalf("%s must be unknown, got %+v", tc.name, state)
			}
			if state.Release != "" {
				t.Fatalf("an unproven state must carry no release: %+v", state)
			}
			assertBoundedKernelState(t, state)
			if state.Source != tc.wantSource || state.ErrorClass != tc.wantClass {
				t.Fatalf("state=%+v want source=%q class=%q", state, tc.wantSource, tc.wantClass)
			}
			// The refusal must be actionable: it names the source and class.
			removed := 0
			err := purgeKernelWithState(state, "linux-image-6.2.0-1-generic", func(string) error { removed++; return nil })
			if err == nil || removed != 0 {
				t.Fatalf("unknown state reached the mutator: err=%v removed=%d", err, removed)
			}
			if !strings.Contains(err.Error(), tc.wantSource) || !strings.Contains(err.Error(), tc.wantClass) {
				t.Fatalf("refusal does not carry the bounded source/class: %v", err)
			}
		})
	}
}

func TestKernelStateFromProbesNeedsTwoAgreeingSignals(t *testing.T) {
	agree := func() (string, error) { return "6.8.0-45-generic", nil }
	state := kernelStateFromProbes(agree, agree)
	if state.State != kernelRunning {
		t.Fatalf("two agreeing probes must confirm the running kernel, got %+v", state)
	}
	if state.Release != "6.8.0-45-generic" {
		t.Fatalf("release=%q", state.Release)
	}
	if state.Source != kernelSourceBoth || state.ErrorClass != kernelErrNone {
		t.Fatalf("an agreed state must name both sources and no error: %+v", state)
	}
	assertBoundedKernelState(t, state)

	// One signal alone is never enough: this is the whole AG-030 requirement.
	if one := kernelStateFromProbes(agree, nil); one.State != kernelUnknown {
		t.Fatalf("a single probe must not confirm the running kernel: %+v", one)
	}
}

func TestKernelStateFromProbesNormalizesBeforeComparing(t *testing.T) {
	// A probe that answers with padded, multi-line output names the same
	// release as one that answers cleanly: normalization is what makes the
	// two signals comparable at all.
	noisy := kernelStateFromProbes(
		func() (string, error) { return "6.8.0-45-generic\r\n", nil },
		func() (string, error) { return "  6.8.0-45-generic  \n(uname: extra prose)\n", nil },
	)
	if noisy.State != kernelRunning || noisy.Release != "6.8.0-45-generic" {
		t.Fatalf("normalized agreement was not recognized: %+v", noisy)
	}
	// Trailing prose is never mistaken for a second release.
	prose := kernelStateFromProbes(
		func() (string, error) { return "6.8.0-45-generic", nil },
		func() (string, error) { return "6.8.0-45-generic and then some noise", nil },
	)
	if prose.State != kernelRunning {
		t.Fatalf("first-token normalization regressed: %+v", prose)
	}
}

// --- the purge decision ----------------------------------------------------

func TestPurgeKernelWithStateNeverMutatesWithoutAProvenSupersededFamily(t *testing.T) {
	cases := []struct {
		name    string
		state   KernelState
		pkg     string
		mutator func(string) error
	}{
		{"unknown", KernelState{State: kernelUnknown, Source: kernelSourceBoot, ErrorClass: kernelErrEmpty}, "linux-image-6.2.0-1-generic", nil},
		{"unknown-with-a-release", KernelState{State: kernelUnknown, Release: "6.2.0-1-generic", Source: kernelSourceUname, ErrorClass: kernelErrDisagree}, "linux-image-6.2.0-1-generic", nil},
		{"unrecognized-state", KernelState{State: "probably-fine", Release: "6.8.0-45-generic"}, "linux-image-6.2.0-1-generic", nil},
		{"running-family", KernelState{State: kernelRunning, Release: "6.2.0-1-generic", Source: kernelSourceBoth}, "linux-image-6.2.0-1-generic", nil},
		{"running-headers-family", KernelState{State: kernelRunning, Release: "6.2.0-1-generic", Source: kernelSourceBoth}, "linux-headers-6.2.0-1-generic", nil},
		{"hwe-split-running-family", KernelState{State: kernelRunning, Release: "5.15.0-46-generic", Source: kernelSourceBoth}, "linux-hwe-5.15-headers-5.15.0-46", nil},
		{"release-with-no-family", KernelState{State: kernelRunning, Release: "6.8.0", Source: kernelSourceBoth}, "linux-image-6.8.0-45-generic", nil},
		{"empty-release", KernelState{State: kernelNotRunning, Source: kernelSourceBoth}, "linux-image-6.2.0-1-generic", nil},
		{"unparsable-package-family", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "linux-image-6broken", nil},
		{"not-a-kernel-family", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "openssl", nil},
		{"kernel-meta-package", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "linux-headers-generic", nil},
		{"nil-mutator", KernelState{State: kernelNotRunning, Release: "6.8.0-45-generic"}, "linux-image-6.2.0-1-generic", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			removed := 0
			remove := tc.mutator
			if remove == nil && tc.name != "nil-mutator" {
				remove = func(string) error { removed++; return nil }
			}
			err := purgeKernelWithState(tc.state, tc.pkg, remove)
			if err == nil {
				t.Fatalf("%s was authorized for purge", tc.name)
			}
			if removed != 0 {
				t.Fatalf("%s reached the mutator %d time(s)", tc.name, removed)
			}
		})
	}
}

func TestPurgeKernelWithStateAllowsOnlyAProvenSupersededFamily(t *testing.T) {
	allowed := []struct {
		name  string
		state KernelState
		pkg   string
	}{
		{"confirmed-superseded", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "linux-image-6.2.0-1-generic"},
		{"stated-not-running", KernelState{State: kernelNotRunning, Release: "6.8.0-45-generic"}, "linux-image-6.2.0-1-generic"},
		{"different-flavor-same-abi", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "linux-image-6.8.0-45-lowlatency"},
		{"modules-without-a-flavor", KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}, "linux-modules-6.2.0-1"},
		{"hwe-split-superseded", KernelState{State: kernelRunning, Release: "5.15.0-46-generic", Source: kernelSourceBoth}, "linux-hwe-5.15-headers-5.15.0-13"},
	}
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			removed := 0
			err := purgeKernelWithState(tc.state, tc.pkg, func(name string) error {
				removed++
				if name != tc.pkg {
					t.Fatalf("mutator received %q, want %q", name, tc.pkg)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%s must be allowed: %v", tc.name, err)
			}
			if removed != 1 {
				t.Fatalf("mutator called %d time(s), want 1", removed)
			}
		})
	}
}

func TestPurgeKernelWithStateSurfacesTheMutatorError(t *testing.T) {
	boom := errors.New("apt-get purge exited 100")
	removed := 0
	err := purgeKernelWithState(
		KernelState{State: kernelNotRunning, Release: "6.8.0-45-generic"},
		"linux-image-6.2.0-1-generic",
		func(string) error { removed++; return boom },
	)
	if !errors.Is(err, boom) {
		t.Fatalf("mutator error must reach the caller verbatim: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed=%d", removed)
	}
}

// --- the signed claim ------------------------------------------------------

func TestKernelClaimForPurgeIsBounded(t *testing.T) {
	confirmed := KernelState{State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth}
	unknown := KernelState{State: kernelUnknown, Source: kernelSourceBoth, ErrorClass: kernelErrDisagree}
	if got := kernelClaimForPurge(confirmed, "openssl"); got != "" {
		t.Fatalf("a non-kernel removal claims nothing about the kernel, got %q", got)
	}
	if got := kernelClaimForPurge(unknown, "linux-image-6.2.0-1-generic"); got != KernelStateUnknown {
		t.Fatalf("an unproven purge must be reported as unknown, got %q", got)
	}
	if got := kernelClaimForPurge(confirmed, "linux-image-6.8.0-45-generic"); got != KernelStateRefused {
		t.Fatalf("the running family must be reported as refused, got %q", got)
	}
	if got := kernelClaimForPurge(confirmed, "linux-image-6.2.0-1-generic"); got != KernelStateNotRunning {
		t.Fatalf("a proven superseded family must be reported as not-running, got %q", got)
	}
	// The claim is derived from the SAME decision the mutator is gated on, so
	// they can never disagree.
	for _, pkg := range []string{"linux-image-6.2.0-1-generic", "linux-modules-6.2.0-1", "linux-headers-6.2.0-1-generic"} {
		if claim, err := kernelClaimForPurge(confirmed, pkg), purgeKernelWithState(confirmed, pkg, func(string) error { return nil }); (err == nil) != (claim == KernelStateNotRunning) {
			t.Fatalf("claim %q and gate error %v disagree for %s", claim, err, pkg)
		}
	}
}

// --- the independent boot signal -------------------------------------------

func TestKernelReleaseFromProcVersion(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"debian", "Linux version 6.1.0-13-amd64 (debian-kernel@lists.debian.org) (gcc-12) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1\n", "6.1.0-13-amd64"},
		{"ubuntu", "Linux version 5.15.0-139-generic (buildd@lcy02) (gcc-11) #139-Ubuntu SMP Thu Jan 1 00:00:00 UTC 2026\n", "5.15.0-139-generic"},
		{"truncated", "Linux version", ""},
		{"empty", "", ""},
		{"not-a-version", "Linux version something-else (x)\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kernelReleaseFromProcVersion(func(string) ([]byte, error) { return []byte(tc.body), nil })
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	if _, err := kernelReleaseFromProcVersion(func(string) ([]byte, error) { return nil, errors.New("no /proc") }); err == nil {
		t.Fatal("an unreadable /proc/version must be an error, not a release")
	}
}

func TestBootKernelReleaseRequiresBootArtifacts(t *testing.T) {
	const rel = "6.8.0-45-generic"
	paths := linuxBootArtifactPaths(rel)
	if len(paths) < 2 {
		t.Fatalf("a boot signal needs at least a modules dir and a boot artifact, got %v", paths)
	}
	present := map[string]bool{paths[0]: true}
	exists := func(path string) bool { return present[path] }
	read := func(string) ([]byte, error) { return []byte("Linux version " + rel + " (gcc) #1 SMP\n"), nil }

	if got, err := bootKernelRelease(read, exists); err != nil || got != rel {
		t.Fatalf("a corroborated release must be returned: %q err=%v", got, err)
	}
	// A boot artifact alone is enough - the modules directory is not the only
	// thing that proves this release is a real, bootable kernel here.
	present = map[string]bool{paths[1]: true}
	if got, err := bootKernelRelease(read, exists); err != nil || got != rel {
		t.Fatalf("a boot artifact is a boot signal: %q err=%v", got, err)
	}
	// A release with no boot artifact anywhere is NOT corroborated: that is the
	// "unknown" case the old single-uname code read as "not running".
	present = map[string]bool{}
	if got, err := bootKernelRelease(read, exists); err == nil || got != "" {
		t.Fatalf("an uncorroborated release must fail closed: %q err=%v", got, err)
	}
	present = map[string]bool{paths[0]: true}
	if got, err := bootKernelRelease(func(string) ([]byte, error) { return []byte("uname: not found"), nil }, exists); err == nil || got != "" {
		t.Fatalf("unreadable boot metadata must fail closed: %q err=%v", got, err)
	}
	if got, err := bootKernelRelease(func(string) ([]byte, error) { return nil, errors.New("no /proc on this host") }, exists); err == nil || got != "" {
		t.Fatalf("an unreadable /proc/version must fail closed: %q err=%v", got, err)
	}
}

func TestDetectRunningKernelRefusesOnNonLinuxHosts(t *testing.T) {
	// detectRunningKernel must not shell out or read the boot chain on a host
	// with no Linux running kernel; the resolver stays a pure Linux decision.
	if runtime.GOOS != "linux" {
		state := detectRunningKernel()
		if state.State != kernelUnknown {
			t.Fatalf("a non-Linux host must report unknown, got %+v", state)
		}
		if state.ErrorClass != kernelErrUnsupported {
			t.Fatalf("error class=%q", state.ErrorClass)
		}
	}
}

// --- the executable path ---------------------------------------------------

func TestExecLinuxRefusesKernelPurgeBeforeAnyMutator(t *testing.T) {
	restoreState := overrideKernelStateForTest(KernelState{
		State: kernelUnknown, Source: kernelSourceUname, ErrorClass: kernelErrProbeFailed,
	})
	defer restoreState()
	mutations := 0
	restoreMutator := overrideKernelPurgeMutator(func(string, ...string) (string, int) {
		mutations++
		return "MUTATOR_RAN", 0
	})
	defer restoreMutator()

	out, code := execLinux(Config{DataDir: t.TempDir()}, "software_remove", "", "linux-image-6.2.0-1-generic", "", "", "", map[string]interface{}{"purge": true})
	if code == 0 {
		t.Fatalf("an unknown kernel state authorized the purge: %q", out)
	}
	if !strings.Contains(strings.ToLower(out), "unknown") {
		t.Fatalf("refusal does not name the unknown state: %q", out)
	}
	if mutations != 0 {
		t.Fatalf("the mutator ran %d time(s) with an unknown state: %q", mutations, out)
	}
}

func TestExecLinuxLetsAProvenSupersededFamilyPastTheKernelGate(t *testing.T) {
	restoreState := overrideKernelStateForTest(KernelState{
		State: kernelRunning, Release: "6.8.0-45-generic", Source: kernelSourceBoth,
	})
	defer restoreState()
	const marker = "FAKE_KERNEL_PURGE_RAN"
	mutations := 0
	restoreMutator := overrideKernelPurgeMutator(func(_ string, args ...string) (string, int) {
		mutations++
		// The mutator is the only place a purge executes, and the argv must be
		// the manager's own purge command for the target package.
		if len(args) == 0 || args[len(args)-1] != "linux-image-6.2.0-1-generic" {
			t.Errorf("mutator argv %v does not name the target package", args)
		}
		return marker, 0
	})
	defer restoreMutator()

	out, code := execLinux(Config{DataDir: t.TempDir()}, "software_remove", "", "linux-image-6.2.0-1-generic", "", "", "", map[string]interface{}{"purge": true})
	if strings.Contains(strings.ToLower(out), "refusing to purge") || strings.Contains(strings.ToLower(out), "running kernel") {
		t.Fatalf("a proven superseded family was refused by the kernel gate: %q", out)
	}
	if mutations > 0 {
		// A host with a package manager: the FAKE mutator ran, so the gate let
		// the removal through and nothing on this host was touched.
		if mutations != 1 || code != 0 || !strings.Contains(out, marker) {
			t.Fatalf("mutations=%d code=%d out=%q", mutations, code, out)
		}
		return
	}
	// No package manager on this host: the honest answer is TOOL_MISSING, and
	// the kernel gate is still not what refused.
	if !strings.Contains(out, "TOOL_MISSING") {
		t.Fatalf("expected the fake mutator or an honest TOOL_MISSING, got %q", out)
	}
}

func TestExecWindowsRefusesAKernelFamilyRemoval(t *testing.T) {
	// No Windows host has a Linux running kernel, so the state is unknown and a
	// kernel-family removal must stop before choco/winget/msiexec is reached.
	// The managers are not stubbed: a refusal that ran one would show up as a
	// different (manager) message or a real removal attempt.
	restoreState := overrideKernelStateForTest(KernelState{
		State: kernelUnknown, Source: kernelSourceUname, ErrorClass: kernelErrUnsupported,
	})
	defer restoreState()
	out, code := execWindows(t.TempDir(), "software_remove", "", "", "linux-image-6.2.0-1-generic", "", "", "", "", "", "", "", "", map[string]interface{}{"purge": true}, nil)
	if code == 0 {
		t.Fatalf("a kernel-family removal was authorized on windows: %q", out)
	}
	if !strings.Contains(strings.ToLower(out), "kernel") {
		t.Fatalf("refusal does not name the kernel rule: %q", out)
	}
	// No removal chain may have started: the manager-missing, the
	// manager-attempted, and the MSI-fallback answers are all proof that one ran.
	for _, marker := range []string{"TOOL_MISSING", "no installer found", "manager missed it", "uninstall"} {
		if strings.Contains(out, marker) {
			t.Fatalf("a Windows removal path ran for a kernel-family package (%q): %q", marker, out)
		}
	}
}

func TestKernelStateForRemovalReportsTheSignedClaimFromTheSeam(t *testing.T) {
	restoreState := overrideKernelStateForTest(KernelState{
		State: kernelUnknown, Source: kernelSourceBoth, ErrorClass: kernelErrDisagree,
	})
	defer restoreState()
	params := map[string]interface{}{"name": "linux-image-6.2.0-1-generic", "purge": true}
	if got := kernelStateForRemoval("software_remove", params); got != KernelStateUnknown {
		t.Fatalf("an unresolvable state must be reported as unknown, got %q", got)
	}
	if got := kernelStateForRemoval("pkg_update", params); got != "" {
		t.Fatalf("only a software_remove carries a kernel claim, got %q", got)
	}
	if got := kernelStateForRemoval("software_remove", map[string]interface{}{"name": "openssl"}); got != "" {
		t.Fatalf("a non-kernel removal claims nothing, got %q", got)
	}
	// The claim falls back to params.pkg, which is how the server states it.
	pkgParams := map[string]interface{}{"pkg": "linux-image-6.2.0-1-generic", "purge": true}
	if got := kernelStateForRemoval("software_remove", pkgParams); got != KernelStateUnknown {
		t.Fatalf("params.pkg purge must report the same claim, got %q", got)
	}
}
