//go:build !windows
// +build !windows

package main

// AG-028 (Linux half): the non-Windows service lifecycle.
//
// This file used to be four lines and a claim: "systemd unit handles service
// lifecycle (see install.sh); no SCM needed." There is no install.sh in this
// repository, `runAgent` armed no signal handler, and `systemctl stop
// vmr-agent` therefore sent a SIGTERM to a process that did not observe
// signals at all. The agent died exactly where it stood - the row's "delayed
// process kill" - on the platform most hosts actually run on, and the Windows
// SCM protocol this repository had already built did not apply here at all.
//
// WHAT IS HERE NOW.
//
//   - armStopSignals: SIGTERM/SIGINT run the IDENTICAL protocol the Windows SCM
//     path runs. Both go through runStopProtocol in stopscope.go, so `sc stop`
//     and `systemctl stop` cannot drift into two different behaviours.
//   - svcControl: `-svc` is a real lifecycle command here too. It installs,
//     removes and prints the unit, so the stop the protocol implements is a
//     stop an operator can actually issue.

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
)

// systemdUnitPath is where the unit is installed, and the path the uninstall
// script (main.go buildUninstallScript) already removes - a second answer to
// that path would leave the unit behind after an uninstall.
const systemdUnitPath = "/etc/systemd/system/vmr-agent.service"

// armStopSignals is the POSIX stop arm.
//
// IT EXITS THE PROCESS, and deliberately so. systemd's contract is that the
// process is gone when the stop returns, and `Restart=always` brings it back
// with the new binary after a self_update swap. Returning instead would leave a
// half-stopped agent heartbeating - refusing commands, having posted its
// abandonments - which is the same "two truths at once" the stop exists to end.
func armStopSignals(cfg Config, deviceID string) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigs
		log.Printf("AG-028: received %s", sig)
		abandoned := runStopProtocol(cfg, deviceID, svcStopGrace)
		for _, t := range abandoned {
			log.Printf("AG-028: stop abandoned %s - outcome UNKNOWN", t)
		}
		os.Exit(0)
	}()
}

func isWindowsService() bool             { return false }
func flagConsoleRequested() bool         { return false }
func runAsWindowsService(cfgPath string) { /* unreachable on linux */ }

func svcControl(cmd, cfgPath string) int {
	switch cmd {
	case "install", "remove", "status":
	default:
		fmt.Println("-svc on this platform takes: install | remove | status")
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Println("cannot resolve our own path:", err)
		return 1
	}
	unit := systemdUnitText(exe, cfgPath)
	switch cmd {
	case "status":
		b, rerr := os.ReadFile(systemdUnitPath)
		if rerr != nil {
			fmt.Println("not installed:", rerr)
			return 1
		}
		fmt.Print(string(b))
		return 0
	case "install":
		if err := os.MkdirAll(filepath.Dir(systemdUnitPath), 0755); err != nil {
			fmt.Println("install failed:", err)
			return 1
		}
		if err := os.WriteFile(systemdUnitPath, []byte(unit), 0644); err != nil {
			fmt.Println("install failed (run as root):", err)
			return 1
		}
	case "remove":
		if err := os.Remove(systemdUnitPath); err != nil && !os.IsNotExist(err) {
			fmt.Println("remove failed (run as root):", err)
			return 1
		}
	}
	// systemctl is best-effort: the unit file is the artifact, and a host
	// without systemd can still read it. Saying so is better than failing the
	// install over a daemon-reload that could not run.
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", "vmr-agent.service"},
		{"restart", "vmr-agent.service"},
	} {
		if args[0] == "enable" || args[0] == "restart" {
			if cmd != "install" {
				continue
			}
		} else if cmd != "install" && cmd != "remove" {
			continue
		}
		if _, lookErr := exec.LookPath("systemctl"); lookErr != nil {
			fmt.Println("systemctl not on PATH - the unit was written but not activated")
			return 0
		}
		c := exec.Command("systemctl", args...)
		if out, rerr := c.CombinedOutput(); rerr != nil {
			fmt.Printf("systemctl %v: %v: %s\n", args, rerr, string(out))
			return 1
		}
	}
	fmt.Printf("vmr-agent.service %s (%s)\n", cmd, systemdUnitPath)
	return 0
}
