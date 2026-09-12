//go:build windows
// +build windows

package main

import (
	"golang.org/x/sys/windows"
)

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
	cp, err := windows.GetConsoleOutputCP()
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
