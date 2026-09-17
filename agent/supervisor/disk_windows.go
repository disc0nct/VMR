//go:build windows

package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// freeMBSystemForDir reports free MB on the volume hosting dir (where the
// agent data dir lives and wusa/choco/MSI staging needs space) — the volume
// the server-side schedule precheck actually gates on. Empty dir falls back
// to the system volume (C:\). Replaces the old hardcoded-C:\ probe, which
// lied on hosts with the data dir on D:\ or a mount point.
func freeMBSystemForDir(dir string) (float64, bool) {
	vol := filepath.VolumeName(filepath.Clean(dir))
	if vol == "" {
		vol = `C:`
	}
	path, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return 0, false
	}
	var freeAvail, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(path, &freeAvail, &total, &totalFree); err != nil {
		return 0, false
	}
	return float64(freeAvail) / (1024 * 1024), true
}
