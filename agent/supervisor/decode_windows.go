//go:build windows
// +build windows

package main

import (
	"errors"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// kernel32 entrypoints are resolved via LazyProc — NEVER the x/sys wrappers:
// the Win7-pinned x/sys (v0.17.0) predates GetConsoleOutputCP and lacks the
// MultiByteToWideChar/UTF16ToString wrappers entirely, so direct calls fail
// the legacy build (the Win7 build caught this — fail the build, not the
// fleet). LazyProc resolution works on every x/sys version. See
// LEGACY-BUILD.md allowlist.
var (
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleOutputCP  = modKernel32.NewProc("GetConsoleOutputCP")
	procMultiByteToWideChar = modKernel32.NewProc("MultiByteToWideChar")
)

// consoleOutputCP queries the console output code page at runtime via
// kernel32 directly instead of the x/sys wrapper (see above).
func consoleOutputCP() (uint32, error) {
	r1, _, e1 := procGetConsoleOutputCP.Call()
	if r1 == 0 {
		if e1 != nil {
			return 0, e1
		}
		return 0, errors.New("GetConsoleOutputCP failed")
	}
	return uint32(r1), nil
}

// multiByteToWideChar wraps kernel32.MultiByteToWideChar via LazyProc: the
// first call sizes the UTF-16 buffer, the second fills it.
func multiByteToWideChar(cp, flags uint32, mb []byte) ([]uint16, error) {
	if len(mb) == 0 {
		return nil, nil
	}
	n, _, e1 := procMultiByteToWideChar.Call(
		uintptr(cp), uintptr(flags),
		uintptr(unsafe.Pointer(&mb[0])), uintptr(len(mb)),
		0, 0)
	if n == 0 {
		if e1 != nil {
			return nil, e1
		}
		return nil, errors.New("MultiByteToWideChar sizing failed")
	}
	w := make([]uint16, n)
	n2, _, e2 := procMultiByteToWideChar.Call(
		uintptr(cp), uintptr(flags),
		uintptr(unsafe.Pointer(&mb[0])), uintptr(len(mb)),
		uintptr(unsafe.Pointer(&w[0])), uintptr(n))
	if n2 == 0 {
		if e2 != nil {
			return nil, e2
		}
		return nil, errors.New("MultiByteToWideChar conversion failed")
	}
	return w[:n2], nil
}

// utf16ToString decodes NUL-terminated UTF-16 with stdlib only (so the
// legacy toolchain builds it): invalid surrogates become U+FFFD via
// utf16.Decode, matching the old x/sys UTF16ToString behavior.
func utf16ToString(w []uint16) string {
	n := len(w)
	for i, v := range w {
		if v == 0 {
			n = i
			break
		}
	}
	return string(utf16.Decode(w[:n]))
}

// decodeOSConsoleBytes decodes child-process output captured from the Windows
// console using the console output code page (usually 437/850/1252 unless
// the host forced UTF-8). Windows CLI tools (cmd.exe, PowerShell, wusa,
// DISM, Get-HotFix) emit legacy-encoded bytes; treating them as UTF-8 is
// the platform's mojibake vector. MultiByteToWideChar with
// MB_ERR_INVALID_CHARS keeps the conversion strict: anything dubious falls
// back to sanitization in decodeConsoleOutput.
func decodeOSConsoleBytes(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", true
	}
	cp, err := consoleOutputCP()
	if err != nil || cp == 0 || cp == 65001 {
		return "", false
	}
	const mbErrInvalidChars = 0x00000008
	w, err := multiByteToWideChar(cp, mbErrInvalidChars, b)
	if err != nil || len(w) == 0 {
		return "", false
	}
	return utf16ToString(w), true
}
