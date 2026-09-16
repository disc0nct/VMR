//go:build windows

package main

import "golang.org/x/sys/windows"

// freeMBSystem reports free MB on the system volume (typically C:), where
// wusa/choco/MSI staging needs space. This is what the server-side schedule
// precheck gates on (field-test round 3: the precheck could previously only
// see request-injected numbers, never the host's actual disk).
func freeMBSystem() (float64, bool) {
	var freeAvail, total, totalFree uint64
	path, err := windows.UTF16PtrFromString(`C:\`)
	if err != nil {
		return 0, false
	}
	if err := windows.GetDiskFreeSpaceEx(path, &freeAvail, &total, &totalFree); err != nil {
		return 0, false
	}
	return float64(freeAvail) / (1024 * 1024), true
}
