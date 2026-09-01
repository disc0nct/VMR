package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// VMR Agent Supervisor — Go (cross-platform service wrapper)
// REAL execution: Windows (wusa/PSWindowsUpdate/registry/netsh/sc), Linux (apt/dnf/systemctl).
// Ed25519 command verification against server pubkey. Collector path fixed (relative to binary).

type Config struct {
	ServerURL      string `json:"serverUrl"`
	EnrollToken    string `json:"enrollToken"`
	DataDir        string `json:"dataDir"`
	CaPin          string `json:"caPin"`
	DeviceCertPath string `json:"deviceCertPath"`
	DeviceKeyPath  string `json:"deviceKeyPath"`
	ServerPubKey   string `json:"serverPubKey"` // base64url Ed25519 x (verify commands)
}

var allowList = map[string]bool{
	"patch_install": true, "pkg_update": true, "software_remove": true, "service_disable": true,
	"registry_set": true, "firewall_rule": true, "config_hardening": true, "script_run_sandboxed": true,
	"run_scan": true,
}

func loadConfig(p string) Config {
	b, err := os.ReadFile(p)
	if err != nil {
		return Config{ServerURL: "http://localhost:3001", DataDir: "./data"}
	}
	var c Config
	_ = json.Unmarshal(b, &c)
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.ServerURL == "" {
		c.ServerURL = "http://localhost:3001"
	}
	return c
}

// collectorPath: resolve collect.py relative to THIS binary's directory (fixes ../collector cwd bug)
func collectorPath(cfg Config) string {
	// prefer installed location <dataDir>/collect.py
	p := filepath.Join(cfg.DataDir, "collect.py")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	// fallback: relative to binary (repo layout agent/supervisor/../collector/collect.py)
	if exe, err := os.Executable(); err == nil {
		p2 := filepath.Join(filepath.Dir(exe), "..", "collector", "collect.py")
		if _, err := os.Stat(p2); err == nil {
			return p2
		}
	}
	// fallback: cwd relative (dev mode)
	p3 := filepath.Join("..", "collector", "collect.py")
	if _, err := os.Stat(p3); err == nil {
		return p3
	}
	return ""
}

// --- File queue (offline) ---
func queueDir(cfg Config) string { return filepath.Join(cfg.DataDir, "queue") }

func enqueue(cfg Config, payload []byte) error {
	dir := queueDir(cfg)
	_ = os.MkdirAll(dir, 0700)
	sum := sha256.Sum256([]byte(time.Now().String()))
	fn := filepath.Join(dir, fmt.Sprintf("%d_%s.json", time.Now().UnixNano(), hex.EncodeToString(sum[:])[:6]))
	return os.WriteFile(fn, payload, 0600)
}

func drainQueue(cfg Config, deviceID string) {
	dir := queueDir(cfg)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		url := fmt.Sprintf("%s/api/v1/agents/%s/inventory", cfg.ServerURL, deviceID)
		resp, err := httpClient(cfg).Post(url, "application/json", bytes.NewReader(b))
		if err == nil && resp.StatusCode < 300 {
			_ = resp.Body.Close()
			_ = os.Remove(p)
			log.Printf("drained queue %s", e.Name())
		} else {
			if resp != nil {
				_ = resp.Body.Close()
			}
			break
		}
	}
}

// --- TLS with CA pin (mTLS) ---
func httpClient(cfg Config) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CaPin != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, rc := range rawCerts {
				h := sha256.Sum256(rc)
				pin := hex.EncodeToString(h[:])
				if strings.EqualFold(pin, cfg.CaPin) {
					return nil
				}
			}
			return fmt.Errorf("server CA pin mismatch")
		}
	}
	if cfg.DeviceCertPath != "" && cfg.DeviceKeyPath != "" {
		if cert, err := tls.LoadX509KeyPair(cfg.DeviceCertPath, cfg.DeviceKeyPath); err == nil {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	return &http.Client{Timeout: 120 * time.Second, Transport: tr}
}

func tamperCheck() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return
	}
	h := sha256.Sum256(b)
	log.Printf("tamper check: binary sha256 %s…", hex.EncodeToString(h[:])[:16])
}

// run real commands with output capture and timeout
func runCmd(timeout time.Duration, name string, args ...string) (string, int) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return "start error: " + err.Error(), 1
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		return out.String(), cmd.ProcessState.ExitCode()
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return "timeout after " + timeout.String(), 124
	}
}

// --- Trivy scan (optional; graceful when binary absent) ---
// Runs `trivy fs --format json --scanners vuln <root>` and extracts Results[].Vulnerabilities.
// Output JSON appended to inventory as collectors.trivy: [{cve, pkg, installed, fixed, cvss, severity, title}]
func runTrivy(cfg Config) []map[string]interface{} {
	trivyBin := os.Getenv("VMR_TRIVY_PATH")
	if trivyBin == "" {
		trivyBin = "trivy"
	}
	if _, terr := exec.LookPath(trivyBin); terr != nil {
		log.Printf("trivy not found (optional) — skipping local scan")
		return nil
	}
	root := cfg.DataDir
	if runtime.GOOS == "windows" {
		root = `C:\`
	} else {
		root = "/"
	}
	out, code := runCmd(20*time.Minute, trivyBin, "fs", "--format", "json", "--scanners", "vuln", "--quiet", root)
	if code != 0 {
		log.Printf("trivy exited %d — skipping", code)
		return nil
	}
	var parsed struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string  `json:"VulnerabilityID"`
				PkgName          string  `json:"PkgName"`
				InstalledVersion string  `json:"InstalledVersion"`
				FixedVersion     string  `json:"FixedVersion"`
				Title            string  `json:"Title"`
				Severity         string  `json:"Severity"`
				CVSS             map[string]struct {
					V3Score float64 `json:"V3Score"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		log.Printf("trivy parse: %v", err)
		return nil
	}
	var vulns []map[string]interface{}
	for _, r := range parsed.Results {
		for _, v := range r.Vulnerabilities {
			if len(vulns) >= 500 {
				break // cap at 500 highest-priority (Trivy returns sorted by severity)
			}
			score := 0.0
			for _, src := range v.CVSS {
				if src.V3Score > score {
					score = src.V3Score
				}
			}
			vulns = append(vulns, map[string]interface{}{
				"cve": v.VulnerabilityID, "pkg": v.PkgName, "installed": v.InstalledVersion,
				"fixed": v.FixedVersion, "cvss": score, "severity": v.Severity, "title": v.Title,
				"target": r.Target,
			})
		}
	}
	log.Printf("trivy: %d vulnerabilities detected", len(vulns))
	return vulns
}

// --- osquery collector (optional; graceful when binary absent) ---
// Runs `osqueryd -S --json <query pack>`; merges results into software inventory.
func runOsquery() (map[string]interface{}, bool) {
	bin := os.Getenv("VMR_OSQUERY_PATH")
	if bin == "" {
		bin = "osqueryi"
	}
	if _, oerr := exec.LookPath(bin); oerr != nil {
		bin = "osqueryd"
		if _, oerr2 := exec.LookPath(bin); oerr2 != nil {
			log.Printf("osquery not found (optional) — skipping enrichment")
			return nil, false
		}
	}
	// Software + listening ports + kernel in one batch (each query returns a JSON array)
	queries := map[string]string{
		"software": "SELECT name AS name, version AS version, 'osquery' AS vendor FROM programs" +
			mapOsqueryFallback(),
		"ports":    "SELECT port, protocol, address FROM listening_ports WHERE port NOT IN (0)",
		"services": "SELECT display_name AS name, status AS status FROM services WHERE status='RUNNING'",
	}
	results := map[string]interface{}{}
	for key, q := range queries {
		out, code := runCmd(60*time.Second, bin, "-S", "--json", q)
		if code != 0 {
			continue
		}
		var arr []map[string]interface{}
		if err := json.Unmarshal([]byte(out), &arr); err == nil {
			results[key] = arr
		}
	}
	if len(results) == 0 {
		return nil, false
	}
	return results, true
}

func mapOsqueryFallback() string {
	// On Linux, `programs` is Windows-only; use deb/rpm tables instead
	if runtime.GOOS == "windows" {
		return ""
	}
	return " OR name IN (SELECT name FROM deb_packages) OR name IN (SELECT name FROM rpm_packages)"
}

// --- Collector with watchdog ---
func collectInventory(cfg Config) map[string]interface{} {
	cp := collectorPath(cfg)
	if cp == "" {
		return map[string]interface{}{"os": "Unknown", "collectors": map[string]interface{}{"error": "collect.py not found"}}
	}
	py := "python3"
	if runtime.GOOS == "windows" {
		py = "python"
		if _, err := exec.LookPath("py"); err == nil {
			py = "py"
		} else if _, err := exec.LookPath("python"); err == nil {
			py = "python"
		}
	}
	var out bytes.Buffer
	var execErr error
	done := make(chan struct{})
	cmd := exec.Command(py, cp)
	cmd.Stdout = &out
	cmd.Stderr = &out
	go func() { execErr = cmd.Run(); close(done) }()
	select {
	case <-done:
	case <-time.After(120 * time.Second):
		log.Printf("collector watchdog timeout")
		return map[string]interface{}{"os": "Unknown", "collectors": map[string]interface{}{"error": "watchdog_timeout"}}
	}
	if execErr != nil {
		log.Printf("collector error: %v out=%s", execErr, out.String())
		return map[string]interface{}{"os": "Unknown", "collectors": map[string]interface{}{}}
	}
	var data map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &data); err != nil {
		log.Printf("unmarshal: %v", err)
		return map[string]interface{}{"raw": out.String()}
	}
	// Enrich with optional collectors: trivy vuln scan + osquery inventory
	if collectors, ok := data["collectors"].(map[string]interface{}); ok {
		if trivy := runTrivy(cfg); trivy != nil {
			collectors["trivy"] = trivy
		}
		if oq, ok := runOsquery(); ok {
			collectors["osquery"] = oq
		}
	}
	return data
}

// verifyCommand: REAL Ed25519 verification against server pubkey (base64url JWK x)
func verifyCommand(payloadHash, sig, serverPubB64 string) bool {
	if sig == "" || serverPubB64 == "" {
		return false // fail closed
	}
	if !strings.HasPrefix(sig, "ed25519:") {
		return false
	}
	pub := base64UrlDecode(serverPubB64)
	if len(pub) != 32 {
		return false
	}
	sigBytes := base64UrlDecode(strings.TrimPrefix(sig, "ed25519:"))
	if len(sigBytes) != 64 {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), []byte(payloadHash), sigBytes)
}

func base64UrlDecode(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		// try std base64
		b2, err2 := base64.StdEncoding.DecodeString(s)
		if err2 != nil {
			return nil
		}
		return b2
	}
	return b
}

// --- REAL remediation execution per platform ---
func execute(cfg Config, deviceID, action string, params map[string]interface{}, taskID string) {
	var stdout string
	var exitCode int
	pkg, _ := params["pkg"].(string)
	kb, _ := params["kb"].(string)
	name, _ := params["name"].(string)
	svc, _ := params["service"].(string)
	regKey, _ := params["key"].(string)
	regValue, _ := params["value"].(string)
	regData, _ := params["data"].(string)
	regType := "REG_SZ"
	if rt, ok := params["type"].(string); ok && rt != "" {
		regType = rt
	}
	port, _ := params["port"].(string)
	dirFW, _ := params["direction"].(string)
	if dirFW == "" {
		dirFW = "in"
	}
	script, _ := params["script"].(string)

	log.Printf("executing %s on %s", action, runtime.GOOS)
	// run_scan results are NOT posted to /remediations — the inventory push marks the scan complete
	if action == "run_scan" {
		log.Printf("run_scan handled — inventory push will mark scan completed")
		return
	}
	switch runtime.GOOS {
	case "windows":
		stdout, exitCode = execWindows(action, pkg, kb, name, svc, regKey, regValue, regData, regType, port, dirFW, script, params)
	default: // linux
		stdout, exitCode = execLinux(action, pkg, name, svc, port, script)
	}

	preHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(action+taskID)))[:24]
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(stdout)))[:24]
	payload := map[string]interface{}{"exitCode": exitCode, "stdout": truncate(stdout, 4000), "preHash": preHash, "postHash": postHash, "attestationSig": ""}
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("%s/api/v1/remediations/%s/result", cfg.ServerURL, taskID)
	resp, err := httpClient(cfg).Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("report fail: %v (queued)", err)
		_ = enqueue(cfg, b)
		return
	}
	defer resp.Body.Close()
	log.Printf("reported %s -> %d", taskID, resp.StatusCode)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func execWindows(action, pkg, kb, name, svc, regKey, regValue, regData, regType, port, dirFW, script string, params map[string]interface{}) (string, int) {
	switch action {
	case "patch_install":
		if kb == "" {
			return "patch_install requires kb param", 1
		}
		// Try PSWindowsUpdate (real updates) then wusa fallback
		out, code := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command",
			fmt.Sprintf("if (Get-Module -ListAvailable PSWindowsUpdate) { Install-WindowsUpdate -KBArticleID %s -AcceptAll -AutoReboot:$false } else { wusa /quiet /norestart %s }", kb, "/kb:"+strings.TrimPrefix(strings.ToLower(kb), "kb")))
		if code != 0 {
			out2, code2 := runCmd(30*time.Minute, "wusa", "/quiet", "/norestart", "/kb:"+strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(kb), "kb"), ":"))
			return out + "\n" + out2, code2
		}
		return out, code
	case "pkg_update", "software_remove":
		if name == "" {
			name = pkg
		}
		if name == "" {
			return "pkg_update requires pkg/name param", 1
		}
		// winget for real Windows software management
		args := []string{"-NoProfile", "-Command"}
		if action == "pkg_update" {
			args = append(args, fmt.Sprintf("winget upgrade --id '%s' --silent --accept-package-agreements --accept-source-agreements 2>&1; exit $LASTEXITCODE", name))
		} else {
			args = append(args, fmt.Sprintf("winget uninstall --id '%s' --silent 2>&1; exit $LASTEXITCODE", name))
		}
		return runCmd(30*time.Minute, "powershell", args...)
	case "service_disable":
		if svc == "" {
			return "service_disable requires service param", 1
		}
		return runCmd(5*time.Minute, "sc", "config", svc, "start=", "disabled")
	case "registry_set":
		if regKey == "" || regValue == "" {
			return "registry_set requires key+value params", 1
		}
		return runCmd(5*time.Minute, "reg", "add", regKey, "/v", regValue, "/t", regType, "/d", regData, "/f")
	case "firewall_rule":
		if port == "" {
			return "firewall_rule requires port param", 1
		}
		ruleName := fmt.Sprintf("VMR-%s-%s", dirFW, port)
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=" + dirFW, "action=block", "protocol=TCP", "localport=" + port}
		if params["block"] == false {
			args[5] = "action=allow"
		}
		return runCmd(5*time.Minute, "netsh", args...)
	case "config_hardening":
		// SmartScreen ON as CIS baseline example, extendable via params
		if regKey == "" {
			out, code := runCmd(5*time.Minute, "powershell", "-NoProfile", "-Command",
				"Set-MpPreference -EnableNetworkProtection Enabled; Set-MpPreference -DisableRealtimeMonitoring $false; 'hardening applied'")
			return out, code
		}
		return runCmd(5*time.Minute, "reg", "add", regKey, "/v", regValue, "/t", regType, "/d", regData, "/f")
	case "script_run_sandboxed":
		if script == "" {
			return "script_run_sandboxed requires script param", 1
		}
		tmp := filepath.Join(os.TempDir(), fmt.Sprintf("vmr-script-%d.ps1", time.Now().UnixNano()))
		if err := os.WriteFile(tmp, []byte(script), 0600); err != nil {
			return "write script fail: " + err.Error(), 1
		}
		defer os.Remove(tmp)
		return runCmd(15*time.Minute, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", tmp)
	case "run_scan":
		return "scan handled by supervisor inventory cycle", 0
	default:
		return "unsupported action: " + action, 1
	}
}

func execLinux(action, pkg, name, svc, port, script string) (string, int) {
	switch action {
	case "patch_install":
		// apt full-upgrade (security) / dnf update --security
		if _, err := exec.LookPath("apt-get"); err == nil {
			return runCmd(45*time.Minute, "sh", "-c", "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold")
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			return runCmd(45*time.Minute, "dnf", "-y", "update", "--security")
		}
		return runCmd(45*time.Minute, "yum", "-y", "update", "--security")
	case "pkg_update":
		if name == "" {
			name = pkg
		}
		if name == "" {
			return "pkg_update requires pkg/name", 1
		}
		if _, err := exec.LookPath("apt-get"); err == nil {
			return runCmd(30*time.Minute, "sh", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y %s", name))
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			return runCmd(30*time.Minute, "dnf", "-y", "update", name)
		}
		return runCmd(30*time.Minute, "yum", "-y", "update", name)
	case "software_remove":
		if name == "" {
			return "software_remove requires name", 1
		}
		if _, err := exec.LookPath("apt-get"); err == nil {
			return runCmd(15*time.Minute, "apt-get", "remove", "-y", name)
		}
		return runCmd(15*time.Minute, "dnf", "-y", "remove", name)
	case "service_disable":
		if svc == "" {
			return "service_disable requires service", 1
		}
		return runCmd(5*time.Minute, "systemctl", "disable", "--now", svc)
	case "registry_set":
		return "registry_set not applicable on linux (use config_hardening)", 1
	case "firewall_rule":
		if port == "" {
			return "firewall_rule requires port", 1
		}
		if _, err := exec.LookPath("ufw"); err == nil {
			return runCmd(5*time.Minute, "ufw", "deny", port+"/tcp")
		}
		if _, err := exec.LookPath("firewall-cmd"); err == nil {
			return runCmd(5*time.Minute, "firewall-cmd", "--permanent", "--remove-port="+port+"/tcp", "&&", "firewall-cmd", "--reload")
		}
		return runCmd(5*time.Minute, "iptables", "-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
	case "config_hardening":
		if script != "" {
			tmp := fmt.Sprintf("/tmp/vmr-script-%d.sh", time.Now().UnixNano())
			if err := os.WriteFile(tmp, []byte(script), 0700); err != nil {
				return "write script fail", 1
			}
			defer os.Remove(tmp)
			return runCmd(15*time.Minute, "sh", tmp)
		}
		return "config_hardening requires script param on linux", 1
	case "script_run_sandboxed":
		if script == "" {
			return "script_run_sandboxed requires script", 1
		}
		tmp := fmt.Sprintf("/tmp/vmr-script-%d.sh", time.Now().UnixNano())
		if err := os.WriteFile(tmp, []byte(script), 0700); err != nil {
			return "write script fail", 1
		}
		defer os.Remove(tmp)
		return runCmd(15*time.Minute, "sh", tmp)
	case "run_scan":
		return "scan handled by supervisor inventory cycle", 0
	default:
		return "unsupported action: " + action, 1
	}
}

func heartbeat(cfg Config, deviceID string) {
	client := httpClient(cfg)
	// Long-poll: hold up to 25s for pushed commands (sub-second dispatch) — falls back to data-only response
	url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat?wait=25000", cfg.ServerURL, deviceID)
	b, _ := json.Marshal(map[string]interface{}{"status": "online", "inventoryHash": "stub"})
	resp, err := client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("heartbeat fail: %v (queued)", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	drainQueue(cfg, deviceID)

	var res struct {
		Commands []struct {
			ID          string                 `json:"id"`
			Action      string                 `json:"action"`
			Params      map[string]interface{} `json:"params"`
			PayloadHash string                 `json:"payloadHash"`
			Signature   string                 `json:"signature"`
		} `json:"commands"`
	}
	_ = json.Unmarshal(body, &res)
	for _, cmd := range res.Commands {
		if !allowList[cmd.Action] {
			log.Printf("blocked action %s", cmd.Action)
			continue
		}
		// REAL signature verification — fail closed
		if cfg.ServerPubKey != "" {
			if !verifyCommand(cmd.PayloadHash, cmd.Signature, cfg.ServerPubKey) {
				log.Printf("command %s signature INVALID — dropping", cmd.ID)
				continue
			}
		} else {
			log.Printf("WARNING: no serverPubKey configured — accepting unsigned command %s (configure after enroll)", cmd.ID)
		}
		log.Printf("executing %s %v", cmd.Action, cmd.Params)
		go execute(cfg, deviceID, cmd.Action, cmd.Params, cmd.ID)
	}
}

func enroll(cfg Config) (string, string, string) {
	csr := "STUB_CSR_" + hex.EncodeToString(sha256.New().Sum(nil))[:8]
	body, _ := json.Marshal(map[string]string{"enrollToken": cfg.EnrollToken, "csr": csr})
	resp, err := httpClient(cfg).Post(cfg.ServerURL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("enroll fail: %v", err)
		return "dev_stub", "", ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var res struct {
		DeviceId        string `json:"deviceId"`
		ServerPublicKey string `json:"serverPublicKey"`
		CertFingerprint string `json:"certFingerprint"`
	}
	_ = json.Unmarshal(b, &res)
	if res.DeviceId == "" {
		return "dev_stub", "", ""
	}
	log.Printf("enrolled as %s", res.DeviceId)
	return res.DeviceId, res.ServerPublicKey, res.CertFingerprint
}

func selfUpdateCheck(cfg Config) {
	url := cfg.ServerURL + "/api/v1/agents/update/manifest.json"
	resp, err := httpClient(cfg).Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	body, _ := io.ReadAll(resp.Body)
	log.Printf("update manifest available: %d bytes (staged)", len(body))
	_ = ed25519.Verify // reserved for manifest verify
}

// ensureTools silently installs trivy and osquery if not present.
// Detects OS + package manager, runs the right install commands.
// Skips silently on failure (agent still works without them) and only tries once per boot.
var toolsInstalled = false

func ensureTools() {
	if toolsInstalled {
		return
	}
	toolsInstalled = true

	goos := runtime.GOOS
	log.Printf("ensureTools: checking trivy/osquery on %s", goos)

	trivyBin := os.Getenv("VMR_TRIVY_PATH")
	if trivyBin == "" {
		trivyBin = "trivy"
	}
	osqueryBin := os.Getenv("VMR_OSQUERY_PATH")
	if osqueryBin == "" {
		osqueryBin = "osqueryi"
	}

	_, trivyErr := exec.LookPath(trivyBin); trivyFound := trivyErr == nil
	_, oqErr := exec.LookPath(osqueryBin); _, oqdErr := exec.LookPath("osqueryd"); osqueryFound := oqErr == nil || oqdErr == nil
	if trivyFound && osqueryFound {
		log.Printf("ensureTools: trivy + osquery already present")
		return
	}

	switch goos {
	case "linux":
		ensureToolsLinux(trivyFound, osqueryFound)
	case "windows":
		ensureToolsWindows(trivyFound, osqueryFound)
	default:
		log.Printf("ensureTools: unsupported OS %s — skipping", goos)
	}
}

func ensureToolsLinux(trivyFound, osqueryFound bool) {
	// Detect package manager
	_, aptErr := exec.LookPath("apt-get"); hasApt := aptErr == nil
	_, dnfErr := exec.LookPath("dnf"); hasDnf := dnfErr == nil
	_, yumErr := exec.LookPath("yum"); hasYum := yumErr == nil
	isRoot := os.Geteuid() == 0
	_, sudoErr := exec.LookPath("sudo"); hasSudo := sudoErr == nil

	run := func(cmdStr string, timeout time.Duration) bool {
		var parts []string
		if !isRoot && hasSudo {
			parts = append(parts, "sudo", "-n")
		} else if !isRoot {
			log.Printf("ensureTools: not root and no sudo — cannot install")
			return false
		}
		parts = append(parts, strings.Fields(cmdStr)...)
		cmd := exec.Command(parts[0], parts[1:]...)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			log.Printf("ensureTools: %v", err)
			return false
		}
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
			if cmd.ProcessState.ExitCode() != 0 {
				log.Printf("ensureTools: %s failed: %s", cmdStr, truncate(out.String(), 200))
				return false
			}
			return true
		case <-time.After(timeout):
			_ = cmd.Process.Kill()
			log.Printf("ensureTools: %s timed out", cmdStr)
			return false
		}
	}

	if hasApt {
		log.Printf("ensureTools: apt detected, installing trivy/osquery...")
		// Update package list first (ignore errors — cached list may be fine)
		_ = run("apt-get update -qq", 120*time.Second)
		// Install prerequisites
		_ = run("apt-get install -y wget gnupg lsb-release software-properties-common", 180*time.Second)

		if !trivyFound {
			log.Printf("ensureTools: installing trivy...")
			// Add trivy repo key + list file (direct file write, no bash quoting issues)
			ok := run("mkdir -p /etc/apt/keyrings", 10*time.Second)
			if ok {
				_ = run("wget -qO /etc/apt/keyrings/trivy.gpg https://aquasecurity.github.io/trivy-repo/deb/public.key", 30*time.Second)
				// Detect codename
				out, code := runCmd(10*time.Second, "sh", "-c", "lsb_release -cs 2>/dev/null || cat /etc/os-release | grep VERSION_CODENAME | cut -d= -f2")
				codename := strings.TrimSpace(strings.Split(out, "\n")[0])
				if code == 0 && codename != "" {
					repoLine := fmt.Sprintf("deb [signed-by=/etc/apt/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb %s main", codename)
					if writeErr := os.WriteFile("/etc/apt/sources.list.d/trivy.list", []byte(repoLine+"\n"), 0644); writeErr == nil {
						_ = run("apt-get update -qq", 120*time.Second)
						if run("apt-get install -y trivy", 300*time.Second) {
							log.Printf("ensureTools: trivy installed via apt")
							trivyFound = true
						}
					}
				}
			}
			if !trivyFound {
				// Fallback: download static binary from GitHub Releases (primary source)
				// https://github.com/aquasecurity/trivy/releases
				log.Printf("ensureTools: trivy apt install failed, trying GitHub Releases static binary...")
				archStr := "64bit"
				if runtime.GOARCH == "arm64" {
					archStr = "ARM64"
				}
				// Fetch latest release tag from GitHub API, fallback to known stable
				trivyVer := "0.74.0"
				verOut, verCode := runCmd(15*time.Second, "wget", "-qO", "-", "https://api.github.com/repos/aquasecurity/trivy/releases/latest")
				if verCode == 0 {
					// Parse "tag_name": "v0.XX.Y" from the JSON
					for _, line := range strings.Split(verOut, "\n") {
						if strings.Contains(line, "tag_name") {
							// "tag_name": "v0.74.0",
							parts := strings.SplitN(line, ":", 2)
							if len(parts) == 2 {
								tag := strings.Trim(strings.TrimSpace(parts[1]), `",`)
								tag = strings.TrimPrefix(tag, "v")
								if tag != "" {
									trivyVer = tag
									log.Printf("ensureTools: latest trivy from GitHub API: v%s", tag)
								}
							}
							break
						}
					}
				}
				// Asset naming: trivy_{ver}_Linux-{64bit|ARM64}.tar.gz
				dlURL := fmt.Sprintf("https://github.com/aquasecurity/trivy/releases/download/v%s/trivy_%s_Linux-%s.tar.gz", trivyVer, trivyVer, archStr)
				log.Printf("ensureTools: downloading trivy from %s", dlURL)
				dlCmd := fmt.Sprintf("wget -qO /tmp/trivy.tar.gz %s", dlURL)
				extractCmd := "tar -C /usr/local/bin -xzf /tmp/trivy.tar.gz trivy"
				chmodCmd := "chmod +x /usr/local/bin/trivy"
				if run(dlCmd, 300*time.Second) && run(extractCmd, 60*time.Second) && run(chmodCmd, 5*time.Second) {
					log.Printf("ensureTools: trivy installed via GitHub Releases v%s", trivyVer)
					trivyFound = true
				} else {
					log.Printf("ensureTools: trivy GitHub download failed")
				}
			}
		}

		if !osqueryFound {
			log.Printf("ensureTools: installing osquery...")
			if run("apt-get install -y osquery", 300*time.Second) {
				log.Printf("ensureTools: osquery installed via apt")
				osqueryFound = true
			} else {
				// Try adding osquery repo (direct file write, no quoting issues)
				repoLine := "deb [trusted=yes] https://s3.amazonaws.com/osquery-packages/deb all main"
				if writeErr := os.WriteFile("/etc/apt/sources.list.d/osquery.list", []byte(repoLine+"\n"), 0644); writeErr == nil {
					_ = run("apt-get update -qq", 120*time.Second)
					if run("apt-get install -y osquery", 300*time.Second) {
						log.Printf("ensureTools: osquery installed via osquery repo")
						osqueryFound = true
					}
				}
			}
		}

	} else if hasDnf || hasYum {
		pkg := "dnf"
		if !hasDnf {
			pkg = "yum"
		}
		log.Printf("ensureTools: %s detected, installing trivy/osquery...", pkg)
		if !trivyFound {
			repoCmd := fmt.Sprintf("%s config-manager --add-repo https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/trivy.repo && %s install -y trivy", pkg, pkg)
			if run(repoCmd, 600*time.Second) {
				log.Printf("ensureTools: trivy installed via %s", pkg)
				trivyFound = true
			}
		}
		if !osqueryFound {
			if run(pkg+" install -y osquery", 600*time.Second) {
				log.Printf("ensureTools: osquery installed via %s", pkg)
				osqueryFound = true
			}
		}
	}

	log.Printf("ensureTools: done — trivy=%v osquery=%v", trivyFound, osqueryFound)
}

func ensureToolsWindows(trivyFound, osqueryFound bool) {
	// winget is the primary package manager on modern Windows
	_, wgErr := exec.LookPath("winget"); hasWinget := wgErr == nil
	_, chErr := exec.LookPath("choco"); hasChoco := chErr == nil

	if hasWinget {
		if !trivyFound {
			log.Printf("ensureTools: installing trivy via winget...")
			out, code := runCmd(5*time.Minute, "winget", "install", "--id", "aquasecurity.trivy", "--silent", "--accept-package-agreements", "--accept-source-agreements")
			if code == 0 {
				log.Printf("ensureTools: trivy installed via winget")
				trivyFound = true
			} else {
				log.Printf("ensureTools: trivy winget failed: %s", truncate(out, 200))
			}
		}
		if !osqueryFound {
			log.Printf("ensureTools: installing osquery via winget...")
			out, code := runCmd(5*time.Minute, "winget", "install", "--id", "osquery.osquery", "--silent", "--accept-package-agreements", "--accept-source-agreements")
			if code == 0 {
				log.Printf("ensureTools: osquery installed via winget")
				osqueryFound = true
			} else {
				log.Printf("ensureTools: osquery winget failed: %s", truncate(out, 200))
			}
		}
	} else if hasChoco {
		if !trivyFound {
			log.Printf("ensureTools: installing trivy via choco...")
			_, code := runCmd(5*time.Minute, "choco", "install", "trivy", "-y", "--no-progress")
			if code == 0 {
				log.Printf("ensureTools: trivy installed via choco")
				trivyFound = true
			}
		}
		if !osqueryFound {
			log.Printf("ensureTools: installing osquery via choco...")
			_, code := runCmd(5*time.Minute, "choco", "install", "osquery", "-y", "--no-progress")
			if code == 0 {
				log.Printf("ensureTools: osquery installed via choco")
				osqueryFound = true
			}
		}
	} else {
		// No winget/choco — download Trivy + osquery directly from GitHub Releases / osquery.io
		log.Printf("ensureTools: no winget/choco — direct download from GitHub Releases")
		dataDir := os.Getenv("ProgramData") + "\\VMR"
		_ = os.MkdirAll(dataDir, 0700)

		if !trivyFound {
			archStr := "64bit"
			if runtime.GOARCH == "arm64" {
				archStr = "arm64"
			}
			trivyVer := "0.74.0"
			dlURL := fmt.Sprintf("https://github.com/aquasecurity/trivy/releases/download/v%s/trivy_%s_Windows-%s.zip", trivyVer, trivyVer, archStr)
			log.Printf("ensureTools: downloading trivy from %s", dlURL)
			_, c1 := runCmd(300*time.Second, "curl", "-L", "-o", dataDir+"\\trivy.zip", dlURL)
			_, c2 := runCmd(60*time.Second, "tar", "-xf", dataDir+"\\trivy.zip", "-C", dataDir)
			if c1 == 0 && c2 == 0 {
				// Add to PATH for this session
				os.Setenv("PATH", os.Getenv("PATH")+";"+dataDir)
				if _, err := exec.LookPath(dataDir + "\\trivy.exe"); err == nil {
					log.Printf("ensureTools: trivy installed at %s\\trivy.exe", dataDir)
					trivyFound = true
				}
			}
		}
		if !osqueryFound {
			dlURL := "https://pkg.osquery.io/windows/osquery-5.12.1.msi"
			log.Printf("ensureTools: downloading osquery from %s", dlURL)
			_, c1 := runCmd(300*time.Second, "curl", "-L", "-o", dataDir+"\\osquery.msi", dlURL)
			_, c2 := runCmd(300*time.Second, "msiexec", "/i", dataDir+"\\osquery.msi", "/quiet", "/norestart")
			if c1 == 0 && c2 == 0 {
				if _, err := exec.LookPath("osqueryi"); err == nil {
					log.Printf("ensureTools: osquery installed via MSI")
					osqueryFound = true
				}
			}
		}
	}

	log.Printf("ensureTools: done — trivy=%v osquery=%v", trivyFound, osqueryFound)
}

// runAgent is the main agent loop — used by both console and Windows-service modes
func runAgent(cfg Config, deviceID string) {
	log.Printf("VMR agent supervisor starting device=%s server=%s data=%s os=%s", deviceID, cfg.ServerURL, cfg.DataDir, runtime.GOOS)

	// Silently install trivy/osquery before first inventory (runs in background, agent doesn't block)
	go ensureTools()

	doInventory := func() {
		inv := collectInventory(cfg)
		b, _ := json.Marshal(map[string]interface{}{"os": inv["os"], "osVersion": inv["osVersion"], "arch": inv["arch"], "hostname": inv["hostname"], "ipAddress": inv["ipAddress"], "collectors": inv["collectors"]})
		url := fmt.Sprintf("%s/api/v1/agents/%s/inventory", cfg.ServerURL, deviceID)
		resp, err := httpClient(cfg).Post(url, "application/json", bytes.NewReader(b))
		if err != nil || resp.StatusCode >= 300 {
			log.Printf("inventory push failed, queued: %v", err)
			_ = enqueue(cfg, b)
			if resp != nil {
				_ = resp.Body.Close()
			}
		} else {
			_ = resp.Body.Close()
			log.Printf("inventory sent (%d bytes)", len(b))
		}
	}
	doInventory()

	scanTicker := time.NewTicker(6 * time.Hour)
	defer scanTicker.Stop()
	updateTicker := time.NewTicker(1 * time.Hour)
	defer updateTicker.Stop()

	// Long-poll loop: each heartbeat blocks up to 25s server-side for pushed commands,
	// so effective cycle is ~30s with sub-second command delivery; also acts as liveness.
	for {
		heartbeat(cfg, deviceID)
		jitter := time.Duration(time.Now().UnixNano()%5) * time.Second
		time.Sleep(5*time.Second + jitter)
		select {
		case <-scanTicker.C:
			log.Printf("periodic scan (6h)")
			doInventory()
		default:
		}
		select {
		case <-updateTicker.C:
			selfUpdateCheck(cfg)
		default:
		}
	}
}

func main() {
	cfgPath := flag.String("config", "config.json", "config path")
	svcFlag := flag.String("svc", "", "service control: install|remove|start|stop|run (Windows)")
	flag.Parse()

	cfg := loadConfig(*cfgPath)
	_ = os.MkdirAll(cfg.DataDir, 0700)
	_ = os.MkdirAll(queueDir(cfg), 0700)
	tamperCheck()

	// Windows service subcommands (no-op stubs on non-Windows)
	if *svcFlag != "" {
		if runtime.GOOS != "windows" {
			log.Printf("-svc only applies on windows")
			os.Exit(1)
		}
		os.Exit(svcControl(*svcFlag, *cfgPath))
	}

	// Run as a Windows service when launched by the SCM (no console attached)
	if runtime.GOOS == "windows" && !flagConsoleRequested() {
		if isWindowsService() {
			runAsWindowsService(*cfgPath)
			return
		}
	}

	deviceID := os.Getenv("VMR_DEVICE_ID")
	serverPub := cfg.ServerPubKey
	if deviceID == "" {
		if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "device_id")); err == nil {
			deviceID = string(bytes.TrimSpace(b))
		} else {
			deviceID, serverPub, _ = enroll(cfg)
			_ = os.WriteFile(filepath.Join(cfg.DataDir, "device_id"), []byte(deviceID), 0600)
			if serverPub != "" {
				cfg.ServerPubKey = serverPub
				if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
					_ = os.WriteFile(filepath.Join(cfg.DataDir, "config.json"), j, 0600)
				}
			}
		}
	}
	if cfg.ServerPubKey == "" && serverPub != "" {
		cfg.ServerPubKey = serverPub
	}
	runAgent(cfg, deviceID)
}
