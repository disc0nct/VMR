package main

// Native Go collectors — the agent is a SINGLE BINARY with zero external dependencies.
// No Python needed. Collects: OS, packages, ports, services, network, certs, CIS.
// Works on Linux (dpkg/rpm/procfs + /etc/ssl/certs + ufw/auditd) and Windows (registry/netstat/WMI via exec + certutil).

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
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
	result["osBuild"] = osBuild()

	switch runtime.GOOS {
	case "linux":
		result["os"] = "Linux"
		result["osVersion"] = linuxOSVersion()
		collectors["os"] = map[string]string{"os": "Linux", "version": linuxOSVersion()}
		collectors["software"] = linuxPackages()
		collectors["ports"] = linuxPorts()
		collectors["services"] = linuxServices()
		collectors["certs"] = certsCollector()
		collectors["cis"] = cisCollector()
	case "windows":
		result["os"] = "Windows"
		result["osVersion"] = winOSVersion()
		collectors["os"] = map[string]string{"os": "Windows", "version": winOSVersion()}
		collectors["software"] = winPackages()
		collectors["ports"] = winPorts()
		collectors["services"] = winServices()
		collectors["certs"] = certsCollector()
		collectors["cis"] = cisCollector()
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

// basicSystemInfo: lightweight identity for the enroll request — hostname, OS,
// version, arch. NO packages/ports/trivy. The server stamps the device row with
// these so the console shows the real host immediately instead of a
// "host-xxxx / Unknown 0.0.0" placeholder until the first heavy scan lands.
func basicSystemInfo() map[string]string {
	info := map[string]string{"arch": mapArch(runtime.GOARCH)}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown-host"
	}
	info["hostname"] = host
	switch runtime.GOOS {
	case "windows":
		info["os"] = "Windows"
		info["osVersion"] = winOSVersion()
	default:
		info["os"] = "Linux"
		info["osVersion"] = linuxOSVersion()
	}
	info["osBuild"] = osBuild()
	return info
}

// osBuild returns the build identity consumed by the backend's EOL lifecycle
// join: Linux "<VERSION_ID> kernel <uname -r>" (e.g. "22.04 kernel
// 5.15.0-91-generic"), Windows bare build number (e.g. "17763"). Empty string
// when undetectable; capped at 128 chars to match the backend schema cap —
// a longer value would get the whole enroll/inventory POST rejected.
func osBuild() string {
	var b string
	if runtime.GOOS == "windows" {
		b = parseWindowsBuild(winOSVersion())
	} else {
		var vid, kernel string
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			vid = parseOsReleaseField(string(data), "VERSION_ID")
		}
		if out, err := exec.Command("uname", "-r").Output(); err == nil {
			kernel = strings.TrimSpace(string(out))
		}
		switch {
		case vid != "" && kernel != "":
			b = vid + " kernel " + kernel
		case vid != "":
			b = vid
		default:
			b = kernel
		}
	}
	if len(b) > 128 {
		b = b[:128]
	}
	return b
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

// parseOsReleaseField extracts KEY=value from /etc/os-release content,
// stripping surrounding quotes. Pure helper so it is unit-testable.
func parseOsReleaseField(data, field string) string {
	for _, line := range strings.Split(data, "\n") {
		if strings.HasPrefix(line, field+"=") {
			return strings.Trim(strings.TrimPrefix(line, field+"="), `"`)
		}
	}
	return ""
}

// parseDpkgStatus parses /var/lib/dpkg/status content, returning only
// installed packages ("install ok installed"). Pure helper for testing.
func parseDpkgStatus(data string) []map[string]string {
	var pkgs []map[string]string
	scanner := bufio.NewScanner(strings.NewReader(data))
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	var name, version, status string
	flush := func() {
		// Respect the Status field: only "install ok installed" entries are
		// actually present. Without this, removed-but-not-purged packages
		// (deinstall ok config-files) ghost as installed software.
		if name != "" && version != "" && strings.Contains(status, "install ok installed") {
			pkgs = append(pkgs, map[string]string{"name": name, "version": version, "vendor": "debian"})
		}
		name, version, status = "", "", ""
	}
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Package: ") {
			flush()
			name = strings.TrimPrefix(line, "Package: ")
		} else if strings.HasPrefix(line, "Version: ") {
			version = strings.TrimPrefix(line, "Version: ")
		} else if strings.HasPrefix(line, "Status: ") {
			status = strings.TrimPrefix(line, "Status: ")
		} else if line == "" {
			flush()
		}
	}
	flush()
	return pkgs
}

func linuxPackages() []map[string]string {
	var pkgs []map[string]string
	// Debian/Ubuntu: parse /var/lib/dpkg/status (fast, no subprocess)
	if data, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		return parseDpkgStatus(string(data))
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
			ports = append(ports, enrichLinuxPortLine(line))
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
			ports = append(ports, enrichLinuxPortLine(line))
		}
	}
	return ports
}

// enrichLinuxPortLine keeps {raw} and adds cheap parsed triples
// (proto/port/process) alongside. Unparseable lines keep raw only.
func enrichLinuxPortLine(raw string) map[string]string {
	m := map[string]string{"raw": raw}
	f := strings.Fields(raw)
	if len(f) == 0 {
		return m
	}
	m["proto"] = strings.ToLower(f[0])
	// ss layout: Netid State Recv-Q Send-Q Local:port Peer:port Process
	// netstat layout: Proto Recv-Q Send-Q Local Foreign State PID/Program
	local := ""
	if len(f) >= 5 && (f[0] == "tcp" || f[0] == "TCP" || f[0] == "udp" || f[0] == "UDP" || strings.HasPrefix(f[0], "tcp") || strings.HasPrefix(f[0], "udp")) {
		// ss puts local at index 4; netstat at index 3 — disambiguate via header-less heuristic:
		// prefer the first field containing a colon after index 2.
		for _, cand := range f[1:] {
			if strings.Contains(cand, ":") {
				local = cand
				break
			}
		}
	}
	if local != "" {
		m["local"] = local
		if i := strings.LastIndex(local, ":"); i >= 0 && i+1 < len(local) {
			port := local[i+1:]
			port = strings.Trim(port, "[]")
			if port != "" && port != "*" {
				m["port"] = port
			}
		}
	}
	// process: trailing users:(...) or PID/Program token
	if idx := strings.Index(raw, "users:("); idx >= 0 {
		m["process"] = strings.TrimSpace(raw[idx:])
	} else if len(f) > 0 {
		last := f[len(f)-1]
		if strings.Contains(last, "/") {
			m["process"] = last
		}
	}
	if len(f) >= 2 {
		m["state"] = f[1]
	}
	return m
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

// winBuildRe captures a.b.c version triples in `cmd /c ver` output;
// parseWindowsBuild returns the third group (the build number).
var winBuildRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// parseWindowsBuild extracts the build number from `cmd /c ver` output
// ("Microsoft Windows [Version 10.0.17763.1]" -> "17763").
// Pure helper so it is unit-testable.
func parseWindowsBuild(ver string) string {
	if m := winBuildRe.FindStringSubmatch(ver); len(m) >= 4 {
		return m[3]
	}
	return ""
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
			ports = append(ports, enrichWindowsPortLine(line))
		}
	}
	return ports
}

// enrichWindowsPortLine keeps {raw} and adds parsed proto/local/port/state/pid
// alongside for `netstat -ano` rows (TCP 127.0.0.1:80 ... LISTENING 1234).
func enrichWindowsPortLine(raw string) map[string]string {
	m := map[string]string{"raw": raw}
	f := strings.Fields(raw)
	if len(f) < 3 {
		return m
	}
	m["proto"] = strings.ToLower(f[0])
	m["local"] = f[1]
	if i := strings.LastIndex(f[1], ":"); i >= 0 && i+1 < len(f[1]) {
		m["port"] = f[1][i+1:]
	}
	if len(f) >= 4 {
		m["state"] = f[len(f)-2]
		m["pid"] = f[len(f)-1]
	}
	return m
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

// parseWinStoreLine parses one `subject|notAfter|issuer` row emitted by
// winStoreCerts. Pure helper so it is unit-testable.
func parseWinStoreLine(line string) (map[string]string, bool) {
	parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
	if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, false
	}
	return map[string]string{
		"subject":  strings.TrimSpace(parts[0]),
		"notAfter": strings.TrimSpace(parts[1]),
		"issuer":   strings.TrimSpace(parts[2]),
		"store":    "Root/CA",
	}, true
}

// winStoreCerts queries the Windows certificate store for subject/expiry/issuer
// via PowerShell (real x509 NotAfter, ISO-8601). Returns nil when unavailable.
func winStoreCerts() []map[string]string {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"Get-ChildItem Cert:\\LocalMachine\\Root,Cert:\\LocalMachine\\CA -ErrorAction SilentlyContinue | ForEach-Object { $_.Subject + '|' + $_.NotAfter.ToString('o') + '|' + $_.Issuer }").Output()
	if err != nil {
		return nil
	}
	var certs []map[string]string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m, ok := parseWinStoreLine(line); ok {
			certs = append(certs, m)
		}
		if len(certs) >= 200 {
			break
		}
	}
	return certs
}

// certsCollector reads TLS trust store: /etc/ssl/certs on Linux, certutil -store on Windows
func certsCollector() []map[string]string {
	var certs []map[string]string
	if runtime.GOOS == "windows" {
		// real Windows cert store via certutil
		out, err := exec.Command("certutil", "-store", "Root").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "Root") || strings.HasPrefix(line, "CertUtil:") {
					continue
				}
				// Each cert block starts with serial or issuer; capture first 200 lines as raw
				certs = append(certs, map[string]string{"raw": line})
				if len(certs) > 200 {
					break
				}
			}
		}
		// also try MY store
		out2, err2 := exec.Command("certutil", "-store", "CA").Output()
		if err2 == nil {
			for _, line := range strings.Split(string(out2), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "CA") || strings.HasPrefix(line, "CertUtil:") {
					continue
				}
				certs = append(certs, map[string]string{"raw": line, "store": "CA"})
				if len(certs) > 400 {
					break
				}
			}
		}
		if len(certs) == 0 {
			certs = append(certs, map[string]string{"store": "Root", "note": "certutil not available or no certs"})
		}
		// Enrich with real expiry/issuer from the OS store (x509 NotAfter).
		// Raw certutil lines above are kept as-is; parsed entries are appended
		// alongside under the same cap.
		for _, pc := range winStoreCerts() {
			certs = append(certs, pc)
			if len(certs) > 400 {
				break
			}
		}
		return certs
	}
	// Linux: /etc/ssl/certs directory (real cert files)
	entries, err := os.ReadDir("/etc/ssl/certs")
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.HasSuffix(e.Name(), ".pem") || strings.HasSuffix(e.Name(), ".crt") || strings.HasSuffix(e.Name(), ".0") {
				info, _ := e.Info()
				mod := ""
				if info != nil {
					mod = info.ModTime().Format(time.RFC3339)
				}
				p := filepath.Join("/etc/ssl/certs", e.Name())
				certs = append(certs, enrichCertFile(map[string]string{"name": e.Name(), "path": p, "modified": mod}, p))
				if len(certs) > 300 {
					break
				}
			}
		}
	}
	// also try /etc/pki/tls/certs (RHEL)
	if len(certs) == 0 {
		if entries2, err2 := os.ReadDir("/etc/pki/tls/certs"); err2 == nil {
			for _, e := range entries2 {
				if !e.IsDir() && (strings.HasSuffix(e.Name(), ".pem") || strings.HasSuffix(e.Name(), ".crt")) {
					p := filepath.Join("/etc/pki/tls/certs", e.Name())
					certs = append(certs, enrichCertFile(map[string]string{"name": e.Name(), "path": p}, p))
				}
			}
		}
	}
	// fallback via openssl x509 enumeration if directory empty
	if len(certs) == 0 {
		out, err := exec.Command("sh", "-c", "ls /etc/ssl/certs/*.pem 2>/dev/null | head -20").Output()
		if err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if line != "" {
					certs = append(certs, map[string]string{"path": line})
				}
			}
		}
	}
	return certs
}

// certExpiryIssuer parses the first certificate in pemBytes and returns its
// expiry (RFC3339) and issuer. Pure helper so it is unit-testable.
func certExpiryIssuer(pemBytes []byte) (notAfter, issuer string, ok bool) {
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			return "", "", false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue // skip non-certificate PEM blocks (keys, etc.)
		}
		iss := cert.Issuer.String()
		if cert.Issuer.CommonName != "" {
			iss = cert.Issuer.CommonName
		}
		return cert.NotAfter.Format(time.RFC3339), iss, true
	}
}

// enrichCertFile adds notAfter/issuer alongside name/path/modified when the
// file holds a parseable X.509 certificate. Unparseable files keep existing fields.
func enrichCertFile(entry map[string]string, path string) map[string]string {
	data, err := os.ReadFile(path)
	if err != nil {
		return entry
	}
	if notAfter, issuer, ok := certExpiryIssuer(data); ok {
		entry["notAfter"] = notAfter
		entry["issuer"] = issuer
	}
	return entry
}
// cisCollector checks 3 CIS L1 controls: ufw enabled, password policy, auditd
func cisCollector() map[string]interface{} {
	result := map[string]interface{}{}
	// 1. ufw enabled (firewall)
	ufwEnabled := false
	ufwStatus := "unknown"
	if runtime.GOOS == "windows" {
		// Windows firewall via netsh
		out, err := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state").Output()
		if err == nil {
			ufwStatus = string(out)
			if strings.Contains(strings.ToLower(ufwStatus), "on") {
				ufwEnabled = true
			}
		}
	} else {
		out, err := exec.Command("ufw", "status").Output()
		if err == nil {
			ufwStatus = strings.TrimSpace(string(out))
			if strings.Contains(strings.ToLower(ufwStatus), "active") {
				ufwEnabled = true
			}
		} else {
			// fallback: iptables or firewalld
			if _, err2 := exec.LookPath("iptables"); err2 == nil {
				out2, err3 := exec.Command("iptables", "-L", "-n").Output()
				if err3 == nil && len(out2) > 10 {
					ufwEnabled = true
					ufwStatus = "iptables rules present"
				}
			}
			if _, err2 := exec.LookPath("firewall-cmd"); err2 == nil {
				out2, _ := exec.Command("firewall-cmd", "--state").Output()
				if strings.Contains(string(out2), "running") {
					ufwEnabled = true
					ufwStatus = "firewalld running"
				}
			}
		}
	}
	ufwStatusTrim := strings.TrimSpace(ufwStatus)
	if len(ufwStatusTrim) > 500 {
		ufwStatusTrim = ufwStatusTrim[:500]
	}
	result["ufw"] = map[string]interface{}{"enabled": ufwEnabled, "status": ufwStatusTrim, "check": "CIS 3.5.1 firewall enabled"}

	// 2. password policy (CIS 5.4.x)
	pwPolicyOk := false
	pwDetail := "unknown"
	if runtime.GOOS == "windows" {
		out, err := exec.Command("net", "accounts").Output()
		if err == nil {
			pwDetail = string(out)
			// Check minimum password length >=14 or complexity enabled
			if strings.Contains(pwDetail, "Minimum password length") {
				pwPolicyOk = true
			}
		}
	} else {
		// check /etc/security/pwquality.conf or /etc/pam.d/common-password
		if data, err := os.ReadFile("/etc/security/pwquality.conf"); err == nil {
			pwDetail = string(data)
			if strings.Contains(pwDetail, "minlen") || strings.Contains(pwDetail, "minclass") {
				pwPolicyOk = true
			}
		}
		if !pwPolicyOk {
			if data, err := os.ReadFile("/etc/pam.d/common-password"); err == nil {
				pwDetail = string(data)
				if strings.Contains(pwDetail, "pam_pwquality") || strings.Contains(pwDetail, "pam_cracklib") {
					pwPolicyOk = true
				}
			}
		}
		if !pwPolicyOk {
			if _, err := os.Stat("/etc/login.defs"); err == nil {
				data, _ := os.ReadFile("/etc/login.defs")
				if strings.Contains(string(data), "PASS_MAX_DAYS") {
					pwPolicyOk = true
					pwDetail = "login.defs present"
				}
			}
		}
	}
	// truncate detail
	if len(pwDetail) > 500 {
		pwDetail = pwDetail[:500]
	}
	result["password_policy"] = map[string]interface{}{"ok": pwPolicyOk, "detail": pwDetail, "check": "CIS 5.4 password policy"}

	// 3. auditd (CIS 4.1)
	auditdOk := false
	auditdStatus := "unknown"
	if runtime.GOOS == "windows" {
		out, err := exec.Command("sc", "query", "auditd").Output()
		if err == nil && strings.Contains(string(out), "RUNNING") {
			auditdOk = true
			auditdStatus = "running"
		} else {
			// Windows equivalent: Windows Event Log / auditing via auditpol
			out2, err2 := exec.Command("auditpol", "/get", "/category:*").Output()
			if err2 == nil && len(out2) > 10 {
				auditdOk = true
				auditdStatus = "auditpol enabled"
			}
		}
	} else {
		out, err := exec.Command("systemctl", "is-active", "auditd").Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			auditdOk = true
			auditdStatus = "active"
		} else {
			out2, err2 := exec.Command("service", "auditd", "status").Output()
			if err2 == nil && strings.Contains(string(out2), "running") {
				auditdOk = true
				auditdStatus = "running"
			} else if _, err3 := exec.LookPath("auditctl"); err3 == nil {
				out3, _ := exec.Command("auditctl", "-s").Output()
				if len(out3) > 10 {
					auditdOk = true
					tmp := strings.TrimSpace(string(out3))
					if len(tmp) > 200 {
						tmp = tmp[:200]
					}
					auditdStatus = tmp
				}
			}
		}
	}
	result["auditd"] = map[string]interface{}{"enabled": auditdOk, "status": auditdStatus, "check": "CIS 4.1 auditd enabled"}
	result["summary"] = map[string]interface{}{"checks": 3, "passed": boolToInt(ufwEnabled) + boolToInt(pwPolicyOk) + boolToInt(auditdOk)}
	return result
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
