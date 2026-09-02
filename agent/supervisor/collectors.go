package main

// Native Go collectors — the agent is a SINGLE BINARY with zero external dependencies.
// No Python needed. Collects: OS, packages, ports, services, network.
// Works on Linux (dpkg/rpm/procfs) and Windows (registry/netstat/WMI via exec).

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// collectInventoryNative returns inventory JSON using pure Go + system tools.
// Zero external dependencies — no Python needed.
func collectInventoryNative() map[string]interface{} {
	result := map[string]interface{}{
		"os":         runtime.GOOS,
		"osVersion":  "",
		"arch":       runtime.GOARCH,
		"hostname":   shortHostname(),
		"collectors": map[string]interface{}{},
	}
	collectors := map[string]interface{}{}
	host, _ := os.Hostname()
	result["hostname"] = host
	result["arch"] = mapArch(runtime.GOARCH)

	switch runtime.GOOS {
	case "linux":
		result["os"] = "Linux"
		result["osVersion"] = linuxOSVersion()
		collectors["os"] = map[string]string{"os": "Linux", "version": linuxOSVersion()}
		collectors["software"] = linuxPackages()
		collectors["ports"] = linuxPorts()
		collectors["services"] = linuxServices()
	case "windows":
		result["os"] = "Windows"
		result["osVersion"] = winOSVersion()
		collectors["os"] = map[string]string{"os": "Windows", "version": winOSVersion()}
		collectors["software"] = winPackages()
		collectors["ports"] = winPorts()
		collectors["services"] = winServices()
	}
	result["collectors"] = collectors
	return result
}

func shortHostname() string {
	h, _ := os.Hostname()
	if idx := strings.Index(h, "."); idx > 0 {
		return h[:idx]
	}
	return h
}

func mapArch(a string) string {
	switch a {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return a
	}
}

// --- Linux ---

func linuxOSVersion() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Unknown Linux"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return "Linux"
}

func linuxPackages() []map[string]string {
	var pkgs []map[string]string
	// Debian/Ubuntu: parse /var/lib/dpkg/status (fast, no subprocess)
	if data, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
		var name, version string
		flush := func() {
			if name != "" && version != "" {
				pkgs = append(pkgs, map[string]string{"name": name, "version": version, "vendor": "debian"})
			}
			name, version = "", ""
		}
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "Package: ") {
				flush()
				name = strings.TrimPrefix(line, "Package: ")
			} else if strings.HasPrefix(line, "Version: ") {
				version = strings.TrimPrefix(line, "Version: ")
			} else if line == "" {
				flush()
			}
		}
		flush()
		return pkgs
	}
	// RHEL/CentOS: rpm -qa
	out, err := exec.Command("rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}\n").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, "\t", 2)
			if len(parts) == 2 {
				pkgs = append(pkgs, map[string]string{"name": parts[0], "version": parts[1], "vendor": "rpm"})
			}
		}
	}
	return pkgs
}

func linuxPorts() []map[string]string {
	var ports []map[string]string
	// ss -tulpn (most informative)
	out, err := exec.Command("ss", "-tulpn").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n")[1:] {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			ports = append(ports, map[string]string{"raw": line})
		}
	}
	if len(ports) > 0 {
		return ports
	}
	// netstat fallback
	out, err = exec.Command("netstat", "-tulpn").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Active") {
				continue
			}
			ports = append(ports, map[string]string{"raw": line})
		}
	}
	return ports
}

func linuxServices() []map[string]string {
	var svcs []map[string]string
	out, err := exec.Command("systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				svcs = append(svcs, map[string]string{"name": fields[0], "status": "running"})
			}
		}
	}
	return svcs
}

// --- Windows ---

func winOSVersion() string {
	out, err := exec.Command("cmd", "/c", "ver").Output()
	if err == nil {
		return strings.TrimSpace(string(out))
	}
	return "Windows"
}

func winPackages() []map[string]string {
	var pkgs []map[string]string
	// Registry Uninstall keys via reg query (fast, always available)
	roots := []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	seen := make(map[string]bool)
	for _, root := range roots {
		out, err := exec.Command("reg", "query", root, "/s", "/v", "DisplayName").Output()
		if err != nil {
			continue
		}
		var name, version string
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "DisplayName") && strings.Contains(line, "REG_SZ") {
				parts := strings.SplitN(line, "REG_SZ", 2)
				if len(parts) == 2 {
					name = strings.TrimSpace(parts[1])
				}
			} else if strings.Contains(line, "DisplayVersion") && strings.Contains(line, "REG_SZ") {
				parts := strings.SplitN(line, "REG_SZ", 2)
				if len(parts) == 2 {
					version = strings.TrimSpace(parts[1])
				}
			} else if line == "" && name != "" {
				if !seen[name] {
					seen[name] = true
					pkgs = append(pkgs, map[string]string{"name": name, "version": version, "vendor": "windows"})
				}
				name, version = "", ""
			}
		}
	}
	return pkgs
}

func winPorts() []map[string]string {
	var ports []map[string]string
	out, err := exec.Command("netstat", "-ano").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Active") || strings.HasPrefix(line, "Proto") {
				continue
			}
			ports = append(ports, map[string]string{"raw": line})
		}
	}
	return ports
}

func winServices() []map[string]string {
	var svcs []map[string]string
	out, err := exec.Command("sc", "query", "state=", "all").Output()
	if err == nil {
		var name, state string
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "SERVICE_NAME: ") {
				name = strings.TrimPrefix(line, "SERVICE_NAME: ")
			} else if strings.Contains(line, "STATE") {
				if strings.Contains(line, "RUNNING") {
					state = "running"
				} else {
					state = "stopped"
				}
			} else if line == "" && name != "" {
				svcs = append(svcs, map[string]string{"name": name, "status": state})
				name, state = "", ""
			}
		}
	}
	return svcs
}
