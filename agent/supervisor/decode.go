package main

import (
	"strings"
	"unicode/utf8"
)

// decodeConsoleOutput converts raw child-process output bytes to a Go string
// that is safe for JSON/DB/UI: valid UTF-8 passes through byte-identical
// (fast path covering Linux and UTF-8-mode tools); otherwise the OS console
// code page decodes it (Windows); unconvertible bytes become U+FFFD rather
// than mojibake. Single choke point for exec output (see runCmdFull).
func decodeConsoleOutput(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	if s, ok := decodeOSConsoleBytes(b); ok {
		return s
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}
