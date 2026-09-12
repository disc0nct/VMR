//go:build !windows

package main

// decodeOSConsoleBytes on non-Windows: consoles are UTF-8, so anything that
// failed validation has no page to decode with — decline and let the caller
// sanitize. Keeps the package compiling without kernel32 on every GOOS.
func decodeOSConsoleBytes(b []byte) (string, bool) {
	return "", false
}
