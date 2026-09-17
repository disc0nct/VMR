//go:build linux || darwin

package main

import "syscall"

// freeMBSystemForDir reports free MB on the volume hosting dir (the agent
// data dir by default — the volume apt/dnf patching and staging need space
// on, and what the precheck gates). Empty dir falls back to "/".
func freeMBSystemForDir(dir string) (float64, bool) {
	if dir == "" {
		dir = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	free := st.Bavail * uint64(st.Bsize)
	return float64(free) / (1024 * 1024), true
}
