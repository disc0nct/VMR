//go:build windows
// +build windows

package main

// Windows SCM service integration (golang.org/x/sys/windows/svc).
// Install: vmr-agent.exe -svc install  → creates "VMR Agent" service (auto-start)
// Remove:  vmr-agent.exe -svc remove
// Start/Stop: vmr-agent.exe -svc start|stop
// The SCM runs "vmr-agent.exe -svc run" which delegates to runAgent.

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const svcName = "VMR Agent"

func isWindowsService() bool {
	inService, err := svc.IsWindowsService()
	if err != nil {
		return false
	}
	return inService
}

// When launched by SCM, there's no -console flag — treat as service unless user ran it manually.
// We approximate: if parent is services.exe, run as service. Simplified: -console flag forces console.
func flagConsoleRequested() bool {
	for _, a := range os.Args {
		if a == "-console" || a == "--console" {
			return true
		}
	}
	return false
}

func runAsWindowsService(cfgPath string) {
	_ = eventlog.InstallAsEventCreate(svcName, eventlog.Error|eventlog.Warning|eventlog.Info)
	elog, err := eventlog.Open(svcName)
	if err != nil {
		log.Printf("eventlog open: %v (falling back to stdout)", err)
	}
	run := func() {
		cfg := loadConfig(cfgPath)
		deviceID := ""
		if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "device_id")); err == nil {
			deviceID = cleanDeviceID(string(b))
		} else {
			var enrollErr error
			deviceID, _, _, enrollErr = enroll(cfg)
			deviceID = cleanDeviceID(deviceID)
			if enrollErr != nil {
				log.Printf("ERROR: enroll persist failures: %v", enrollErr)
			}
			if isStubIdentity(deviceID) {
				// Mirror the console guard: never persist a stub identity and
				// never run deaf (a stub cannot verify commands). Exit so the
				// SCM restart policy retries enrollment with backoff.
				log.Printf("ERROR: enrollment failed (server unreachable or token expired?) — exiting to retry; reinstall with a fresh token if this persists")
				os.Exit(1)
			}
			if err := os.WriteFile(filepath.Join(cfg.DataDir, "device_id"), []byte(deviceID), 0600); err != nil {
				log.Printf("ERROR: cannot persist device_id: %v", err)
			}
		}
		runAgent(cfg, deviceID)
	}
	if err := svc.Run(svcName, &vmrService{run: run, elog: elog}); err != nil {
		log.Printf("svc.Run: %v", err)
		if elog != nil {
			elog.Error(1, "svc.Run failed: "+err.Error())
		}
		os.Exit(1)
	}
}

type vmrService struct {
	run  func()
	elog *eventlog.Log
	// stopOnce makes a service stop IDEMPOTENT. The SCM can deliver Stop and
	// then Shutdown, and an operator can stop the service twice; before this
	// each delivery started its own exit timer.
	stopOnce sync.Once
}

func (s *vmrService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending, WaitHint: 15000}
	if s.elog != nil {
		s.elog.Info(1, "VMR Agent service starting")
	}
	done := make(chan struct{})
	go func() {
		s.run()
		close(done)
	}()
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				// AG-028: a lifecycle protocol, not a delayed kill. Stop
				// accepting commands, let the ones already running finish
				// inside a bounded grace period, and NAME anything that could
				// not finish - because an abandoned task with no record is the
				// whole defect. The old build slept three seconds and called
				// os.Exit(0), which cut off a command that had already changed
				// the host but had not yet posted its result.
				s.stopOnce.Do(func() {
					inflightCommands.requestStop()
					if s.elog != nil {
						s.elog.Info(1, "VMR Agent service stopping: no new commands accepted, draining in-flight work")
					}
					status <- svc.Status{State: svc.StopPending, WaitHint: uint32(svcStopGrace.Milliseconds())}
					drained, unfinished := inflightCommands.drain(svcStopGrace)
					if drained {
						if s.elog != nil {
							s.elog.Info(1, "VMR Agent service stopped cleanly: all in-flight commands finished")
						}
						log.Printf("service stopping: drained cleanly")
						return
					}
					for _, t := range unfinished {
						// Loudly, and with the action, because the operator has
						// to know what may have been half-applied.
						log.Printf("service stopping: ABANDONED in-flight command %s - it may have changed the host without reporting a result", t)
						if s.elog != nil {
							s.elog.Error(1, "VMR Agent service stop abandoned an in-flight command whose outcome is UNKNOWN: "+t)
						}
					}
					os.Exit(0)
				})
			default:
			}
		case <-done:
			return false, 0
		}
	}
}

func svcControl(cmd, cfgPath string) int {
	m, err := mgr.Connect()
	if err != nil {
		fmt.Println("SCM connect failed (run as Administrator):", err)
		return 1
	}
	defer m.Disconnect()
	switch cmd {
	case "install":
		exe, _ := os.Executable()
		s, err := m.OpenService(svcName)
		if err == nil {
			s.Close()
			fmt.Println("service already installed — removing first")
			svcControl("remove", cfgPath)
		}
		s, err = m.CreateService(svcName, exe, mgr.Config{DisplayName: "VMR Agent", StartType: mgr.StartAutomatic, Description: "VMR Vulnerability Management & Remediation agent"}, "-svc", "run", "-config", cfgPath)
		if err != nil {
			fmt.Println("create failed:", err)
			return 1
		}
		defer s.Close()
		_ = eventlog.InstallAsEventCreate(svcName, eventlog.Error|eventlog.Warning|eventlog.Info)
		if err := s.Start(); err != nil {
			fmt.Println("started with warning:", err)
		}
		fmt.Println("VMR Agent service installed and started")
		return 0
	case "remove":
		s, err := m.OpenService(svcName)
		if err != nil {
			fmt.Println("service not installed")
			return 1
		}
		_, _ = s.Control(svc.Stop)
		_ = s.Delete()
		s.Close()
		_ = eventlog.Remove(svcName)
		fmt.Println("VMR Agent service removed")
		return 0
	case "start":
		s, err := m.OpenService(svcName)
		if err != nil {
			fmt.Println("service not installed")
			return 1
		}
		defer s.Close()
		if err := s.Start(); err != nil {
			fmt.Println("start failed:", err)
			return 1
		}
		fmt.Println("VMR Agent started")
		return 0
	case "stop":
		s, err := m.OpenService(svcName)
		if err != nil {
			fmt.Println("service not installed")
			return 1
		}
		defer s.Close()
		status, err := s.Control(svc.Stop)
		if err != nil {
			fmt.Println("stop failed:", err)
			return 1
		}
		_ = status
		fmt.Println("VMR Agent stopped")
		return 0
	case "run":
		// invoked by SCM
		runAsWindowsService(cfgPath)
		return 0
	default:
		fmt.Println("unknown -svc command:", cmd)
		return 1
	}
}

var _ = signal.Ignore // keep signal import for parity
