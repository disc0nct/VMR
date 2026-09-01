//go:build !windows
// +build !windows

package main

import "fmt"

// Non-Windows: systemd unit handles service lifecycle (see install.sh); no SCM needed.

func isWindowsService() bool { return false }
func flagConsoleRequested() bool { return false }
func runAsWindowsService(cfgPath string) { /* unreachable on linux */ }
func svcControl(cmd, cfgPath string) int {
	fmt.Println("-svc only applies on windows")
	return 1
}
