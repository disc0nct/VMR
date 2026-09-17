//go:build windows

package main

// Windows-only runtime guard for the LazyProc kernel32 surface (Fix 4):
// the legacy Win7 toolchain (x/sys v0.17.0) has no MultiByteToWideChar /
// UTF16ToString wrappers, so every kernel32 entrypoint used here must
// resolve via LazyProc. Cross-platform compile safety is covered by
// TestLegacySyscallAllowlist; this file proves the path works at runtime.

import "testing"

func TestDecodeWindowsLazyProcRuntime(t *testing.T) {
	if err := procGetConsoleOutputCP.Find(); err != nil {
		t.Fatalf("GetConsoleOutputCP LazyProc must resolve: %v", err)
	}
	if err := procMultiByteToWideChar.Find(); err != nil {
		t.Fatalf("MultiByteToWideChar LazyProc must resolve: %v", err)
	}
	if s, ok := decodeOSConsoleBytes(nil); !ok || s != "" {
		t.Fatalf("empty must decode clean, got %q %v", s, ok)
	}
	// ASCII round-trips through the code-page path or the sanitizer; either
	// way the result must be exact.
	if got := decodeConsoleOutput([]byte("vmr-ok 123")); got != "vmr-ok 123" {
		t.Fatalf("ascii must round-trip, got %q", got)
	}
	// Manual UTF-16 decode: NUL termination + surrogate handling.
	if got := utf16ToString([]uint16{'h', 'i', 0, 'x'}); got != "hi" {
		t.Fatalf("NUL must terminate, got %q", got)
	}
	if got := utf16ToString([]uint16{0xD83D, 0xDE00}); got != "😀" {
		t.Fatalf("surrogate pair must decode, got %q", got)
	}
}
