//go:build windows
// +build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// consoleOutputCP queries the console output code page at runtime via
// kernel32 directly instead of the x/sys wrapper: the Win7-pinned x/sys
// (v0.17.0) predates GetConsoleOutputCP, and LazyProc resolution works on
// every x/sys version (the Win7 build caught this — fail the build, not
// the fleet).
func consoleOutputCP() (uint32, error) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleOutputCP")
	r1, _, e1 := proc.Call()
	if r1 == 0 {
		if e1 != nil {
			return 0, e1
		}
		return 0, errors.New("GetConsoleOutputCP failed")
	}
	return uint32(r1), nil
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
	n, _ := windows.MultiByteToWideChar(cp, mbErrInvalidChars, &b[0], int32(len(b)), nil, 0)
	if n <= 0 {
		return "", false
	}
	w := make([]uint16, n)
	n2, _ := windows.MultiByteToWideChar(cp, mbErrInvalidChars, &b[0], int32(len(b)), &w[0], n)
	if n2 <= 0 {
		return "", false
	}
	return windows.UTF16ToString(w), true
}
