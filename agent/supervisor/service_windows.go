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
	"time"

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
				if s.elog != nil {
					s.elog.Info(1, "VMR Agent service stopping")
				}
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				// agent loop is network-bound; give it a moment then exit
				go func() {
					time.Sleep(3 * time.Second)
					os.Exit(0)
				}()
				return false, 0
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
