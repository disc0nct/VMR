package main

import "testing"

// Round-6 kernel-pinned purge flow: superseded linux-headers/image/modules
// packages are REMOVED (apt cannot upgrade a version-named package), but the
// running kernel's own family must never be touched.

func TestIsKernelPinnedPkg(t *testing.T) {
	pinned := []string{
		"linux-headers-5.15.0-46-generic",
		"linux-image-6.2.0-39-generic",
		"linux-modules-5.15.0-46-generic",
		"linux-modules-extra-5.15.0-46-generic",
		"linux-hwe-5.15-headers-5.15.0-46",          // QA F7.2 split-name shape
		"linux-headers-5.15.0-46-generic-hwe-20.04", // suffix shape (already worked)
	}
	notPinned := []string{
		"linux-headers-generic",      // meta
		"linux-image-generic",        // meta
		"openssl", "nginx", "python3-urllib3",
		"linux-lts-xenial-headers",   // not version-prefixed family shape
		"linux-hwe-tools-5.15",       // flavor tooling, not a kernel build
	}
	for _, s := range pinned {
		if !isKernelPinnedPkg(s) {
			t.Fatalf("expected pinned: %s", s)
		}
	}
	for _, s := range notPinned {
		if isKernelPinnedPkg(s) {
			t.Fatalf("expected NOT pinned: %s", s)
		}
	}
}

func TestDetectedRunningKernelShape(t *testing.T) {
	// The REAL resolver, on whatever host this is. A Linux box answers from two
	// agreeing signals; a Windows box (no Linux running kernel) is unknown and
	// says why.
	state := currentKernelState()
	if state.State == kernelUnknown {
		t.Skipf("running-kernel state unresolvable on this platform (source=%s class=%s)", state.Source, state.ErrorClass)
	}
	if state.Source != kernelSourceBoth {
		t.Fatalf("a confirmed state must name both probes as its source: %+v", state)
	}
	rel := state.Release
	// must look like a version string
	bad := false
	for _, c := range rel {
		if !(c >= '0' && c <= '9') && c != '.' && c != '-' {
			bad = true
		}
	}
	if bad || len(rel) < 5 {
		t.Fatalf("unexpected running release value: %q", rel)
	}
}

// --- AG-030: the pre-seam collapse, pinned shut ---------------------------
//
// kernelPkgIsRunning is a pure token comparator and stays one (the family
// matching above depends on it). Its pre-AG-030 caller read "no match" as
// permission to purge, so an UNDETECTABLE running release - `uname` failed,
// timed out, or returned a bare "6.8.0" with no flavor - silently meant "not
// running". The refusal now lives in the purgeKernelWithState seam, and this is
// the regression lock: an unresolvable release never reaches a mutator, however
// the comparator answers.

func TestKernelPurgeRefusesWhenTheRunningReleaseIsUndetectable(t *testing.T) {
	removed := 0
	remove := func(string) error { removed++; return nil }
	cases := []struct {
		name  string
		state KernelState
		pkg   string
	}{
		{"empty-release", KernelState{State: kernelRunning, Release: ""}, "linux-image-6.2.0-1-generic"},
		{"blank-release", KernelState{State: kernelRunning, Release: "   "}, "linux-headers-6.2.0-1-generic"},
		{"flavorless-release", KernelState{State: kernelRunning, Release: "6.8.0"}, "linux-image-6.8.0-45-generic"},
		{"not-running-without-a-release", KernelState{State: kernelNotRunning}, "linux-modules-6.2.0-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := purgeKernelWithState(tc.state, tc.pkg, remove); err == nil {
				t.Fatalf("%s authorized a purge", tc.name)
			}
			if removed != 0 {
				t.Fatalf("%s reached the mutator %d time(s)", tc.name, removed)
			}
		})
	}
}
