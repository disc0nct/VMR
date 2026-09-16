//go:build linux || darwin

package main

import "syscall"

// freeMBSystem reports free MB on the volume hosting the agent's data dir
// root ("/" for reporting simplicity - the system volume is what apt/dnf
// patching needs space on, and that is what the precheck gates).
func freeMBSystem() (float64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return 0, false
	}
	free := st.Bavail * uint64(st.Bsize)
	return float64(free) / (1024 * 1024), true
}
