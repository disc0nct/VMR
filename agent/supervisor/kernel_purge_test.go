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

func TestKernelRunningReleaseShape(t *testing.T) {
	rel := kernelRunningRelease() // Linux dev box returns real uname; windows/darwin "" or value
	if rel == "" {
		t.Skip("uname -r unavailable on this platform")
	}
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
