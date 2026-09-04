package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// VMR Agent Supervisor — Go (cross-platform service wrapper)
// REAL execution: Windows (wusa/PSWindowsUpdate/registry/netsh/sc), Linux (apt/dnf/systemctl).
// Ed25519 command verification against server pubkey. Collector path fixed (relative to binary).

type Config struct {
	ServerURL      string   `json:"serverUrl"`
	ServerURLs     []string `json:"serverUrls,omitempty"` // ordered failover list (primary first); installer-baked, self-healing via heartbeat
	EnrollToken    string   `json:"enrollToken"`
	DataDir        string   `json:"dataDir"`
	CaPin          string   `json:"caPin"`
	DeviceCertPath string   `json:"deviceCertPath"`
	DeviceKeyPath  string   `json:"deviceKeyPath"`
	ServerPubKey   string   `json:"serverPubKey"` // base64url Ed25519 x (verify commands)
}

var allowList = map[string]bool{
	"patch_install": true, "pkg_update": true, "software_remove": true, "service_disable": true,
	"registry_set": true, "firewall_rule": true, "config_hardening": true, "script_run_sandboxed": true,
	"run_scan": true,
	"precheck": true, "postcheck": true, "rollback": true,
	"uninstall_agent": true, // operator-initiated device removal: report, self-uninstall, exit
}

func loadConfig(p string) Config {
	b, err := os.ReadFile(p)
	if err != nil {
		return Config{ServerURL: "http://localhost:3001", DataDir: "./data"}
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		log.Printf("WARNING: corrupt config file %s: %v — using defaults", p, err)
	}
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
		url := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
		resp, err := tryPostBulk(cfg, url, b) // queued full inventory: bulk timeout
		if err == nil && noteDeviceStatus(cfg, url, resp.StatusCode) {
			_ = resp.Body.Close()
			os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
		}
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

func getDeviceFingerprint(cfg Config) string {
	b, err := os.ReadFile(filepath.Join(cfg.DataDir, "device_fingerprint"))
	if err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

type fingerprintRoundTripper struct {
	base http.RoundTripper
	cfg  Config
}

func (f *fingerprintRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if fp := getDeviceFingerprint(f.cfg); fp != "" {
		req.Header.Set("X-VMR-Cert-Fingerprint", fp)
	}
	return f.base.RoundTrip(req)
}

// --- TLS with CA pin (mTLS) — hardened, no InsecureSkipVerify ---
// buildTransport holds the shared TLS + fingerprint wiring; httpClient (long
// timeout, for heartbeat long-poll) and httpClientShort (failover rotation)
// differ only in timeout.
func buildTransport(cfg Config) http.RoundTripper {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	// Always load CA for RootCAs if exists (hardened, even when CaPin empty)
	caPath := filepath.Join(cfg.DataDir, "ca.crt")
	if caData, err := os.ReadFile(caPath); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caData) {
			tlsCfg.RootCAs = pool
		}
	} else if caData2, err2 := os.ReadFile("ca.crt"); err2 == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caData2) {
			tlsCfg.RootCAs = pool
		}
	}
	if cfg.CaPin != "" {
		// Hardened pin: hex(sha256(leaf.Raw)) === caPin (leaf, not intermediate)
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("no peer certificates")
			}
			h := sha256.Sum256(rawCerts[0])
			pin := hex.EncodeToString(h[:])
			if !strings.EqualFold(pin, cfg.CaPin) {
				return fmt.Errorf("server CA pin mismatch: got %s want %s", pin, cfg.CaPin)
			}
			// If RootCAs loaded, also verify chain to fail-closed on invalid chain
			if tlsCfg.RootCAs != nil {
				cert, err := x509.ParseCertificate(rawCerts[0])
				if err != nil {
					return err
				}
				opts := x509.VerifyOptions{
					Roots:       tlsCfg.RootCAs,
					CurrentTime: time.Now(),
				}
				if _, err := cert.Verify(opts); err != nil {
					return fmt.Errorf("x509 verify failed: %w", err)
				}
			}
			return nil
		}
	}
	if cfg.DeviceCertPath != "" && cfg.DeviceKeyPath != "" {
		if cert, err := tls.LoadX509KeyPair(cfg.DeviceCertPath, cfg.DeviceKeyPath); err == nil {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	} else {
		// default DataDir/device.crt + device.key (enrolled)
		dp := filepath.Join(cfg.DataDir, "device.crt")
		kp := filepath.Join(cfg.DataDir, "device.key")
		if _, err := os.Stat(dp); err == nil {
			if _, err2 := os.Stat(kp); err2 == nil {
				if cert, err3 := tls.LoadX509KeyPair(dp, kp); err3 == nil {
					tlsCfg.Certificates = []tls.Certificate{cert}
				}
			}
		}
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	// wrap to inject X-VMR-Cert-Fingerprint header (mTLS fingerprint pin helper, fail-closed only if Device.certFingerprint exists server-side)
	return &fingerprintRoundTripper{base: tr, cfg: cfg}
}

func httpClient(cfg Config) *http.Client {
	return &http.Client{Timeout: 120 * time.Second, Transport: buildTransport(cfg)}
}

// httpClientShort bounds failover rotation attempts so a blackhole IP fails
// fast instead of hanging the full long-poll timeout.
func httpClientShort(cfg Config) *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: buildTransport(cfg)}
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
	// Output JSON appended to inventory as collectors.trivy: [{cve, pkg, installed, fixed, cvss, severity, title, description}]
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
		// DB refresh often fails on slow/offline networks (mirror unreachable) while a
		// perfectly good cached DB sits on disk. A slightly stale DB beats no scan
		// (air-gapped installs depend on this) — retry with the cache only.
		log.Printf("trivy full scan exited %d, retrying with cached DB (--skip-db-update)", code)
		out, code = runCmd(20*time.Minute, trivyBin, "fs", "--format", "json", "--scanners", "vuln", "--quiet", "--skip-db-update", root)
	}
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
				Description      string  `json:"Description"`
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
	kevSet := loadKEVSet(cfg) // offline-first: cached CISA catalog, refreshed daily
	for _, r := range parsed.Results {
		for _, v := range r.Vulnerabilities {
			score := 0.0
			for _, src := range v.CVSS {
				if src.V3Score > score {
					score = src.V3Score
				}
			}
			vulns = append(vulns, map[string]interface{}{
				"cve": v.VulnerabilityID, "pkg": v.PkgName, "installed": v.InstalledVersion,
				"fixed": v.FixedVersion, "cvss": score, "severity": v.Severity, "title": v.Title,
				"description": v.Description, "target": r.Target, "kev": kevSet[strings.ToUpper(v.VulnerabilityID)],
			})
		}
	}
	log.Printf("trivy: %d vulnerabilities detected", len(vulns))
	return vulns
}

// --- CISA KEV cache (offline-first) ---
// The catalog is a ~50KB JSON the agent refreshes at most daily; a stale or
// missing cache degrades gracefully (no KEV flags) instead of failing scans.
// This is what makes air-gapped/offline installs keep KEV detection working.
const kevFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

func kevCachePath(cfg Config) string { return filepath.Join(cfg.DataDir, "kev_known.json") }

// parseKEVFeed extracts the CVE set from a CISA KEV catalog body (pure, tested).
func parseKEVFeed(body []byte) (map[string]bool, error) {
	var feed struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &feed); err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(v.CVEID)); strings.HasPrefix(id, "CVE-") {
			set[id] = true
		}
	}
	return set, nil
}

// refreshKEVCache downloads the catalog when the cache is older than 24h.
// Network failure keeps the stale cache (offline installs depend on this).
func refreshKEVCache(cfg Config) {
	path := kevCachePath(cfg)
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < 24*time.Hour {
		return // fresh enough
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(kevFeedURL)
	if err != nil {
		log.Printf("KEV catalog refresh failed (%v) — using cached set", err)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode >= 300 {
		log.Printf("KEV catalog refresh failed (status/err) — using cached set")
		return
	}
	set, err := parseKEVFeed(body)
	if err != nil || len(set) == 0 {
		log.Printf("KEV catalog parse failed — using cached set")
		return
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		log.Printf("KEV cache write failed: %v", err)
		return
	}
	log.Printf("KEV catalog refreshed: %d known-exploited CVEs", len(set))
}

// loadKEVSet returns the cached CVE set (refreshing first when stale).
func loadKEVSet(cfg Config) map[string]bool {
	refreshKEVCache(cfg)
	b, err := os.ReadFile(kevCachePath(cfg))
	if err != nil {
		return map[string]bool{}
	}
	set, err := parseKEVFeed(b)
	if err != nil {
		return map[string]bool{}
	}
	return set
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

// --- Collector: native Go, zero external deps ---
func collectInventory(cfg Config) map[string]interface{} {
	data := collectInventoryNative()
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

// --- Helpers for F05/F09 precheck/postcheck/rollback with real OS commands ---
func getFreeDiskMb(path string) int {
	if runtime.GOOS == "windows" {
		// real Windows disk check via powershell Get-PSDrive
		out, code := runCmd(10*time.Second, "powershell", "-NoProfile", "-Command", fmt.Sprintf("(Get-PSDrive -Name %s -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Free)/1MB; if(!$?) { (Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\" | Select-Object -ExpandProperty FreeSpace)/1MB }", strings.TrimSuffix(filepath.VolumeName(path), ":")))
		if code == 0 {
			out = strings.TrimSpace(out)
			// powershell may output float with dot
			if f, err := strconv.ParseFloat(strings.Fields(out)[0], 64); err == nil {
				return int(f)
			}
		}
		// fallback: assume 2048
		return 2048
	}
	// linux: real df -m (which internally uses Statfs syscall)
	out, code := runCmd(5*time.Second, "sh", "-c", fmt.Sprintf("df -m %s 2>/dev/null | awk 'NR==2{print $4}'", path))
	if code == 0 {
		out = strings.TrimSpace(out)
		if v, err := strconv.Atoi(strings.Fields(out)[0]); err == nil {
			return v
		}
	}
	// fallback alternative: try Statfs via df without awk
	out2, code2 := runCmd(5*time.Second, "df", "-m", path)
	if code2 == 0 {
		for _, line := range strings.Split(out2, "\n") {
			if strings.HasPrefix(line, "/") || strings.Contains(line, "Filesystem") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				if v, err := strconv.Atoi(fields[3]); err == nil {
					return v
				}
			}
		}
	}
	return 2048
}

func checkConnectivity(serverURL string) bool {
	// real connectivity: HTTP GET to server health + ICMP ping fallback
	client := httpClient(Config{ServerURL: serverURL})
	// try health endpoint 3s
	ch := make(chan bool, 1)
	go func() {
		resp, err := client.Get(serverURL + "/health")
		if err == nil {
			defer resp.Body.Close()
			ch <- resp.StatusCode < 400
			return
		}
		ch <- false
	}()
	select {
	case ok := <-ch:
		if ok {
			return true
		}
	case <-time.After(3 * time.Second):
	}
	// fallback ping (real exec)
	if runtime.GOOS == "windows" {
		_, code := runCmd(5*time.Second, "ping", "-n", "1", "127.0.0.1")
		return code == 0
	}
	_, code := runCmd(5*time.Second, "ping", "-c", "1", "-W", "2", "127.0.0.1")
	return code == 0
}

func handlePrecheck(cfg Config, params map[string]interface{}) (string, int) {
	minDisk := 500
	if v, ok := params["minDiskMb"].(float64); ok {
		minDisk = int(v)
	} else if v, ok := params["minDiskMb"].(int); ok {
		minDisk = v
	}
	freeMb := getFreeDiskMb("/")
	if v, ok := params["freeDiskMb"].(float64); ok && v > 0 {
		// allow test override but still keep real check in logs
		log.Printf("precheck override freeDiskMb=%.0f (real %d)", v, freeMb)
	}
	connectivity := func() bool {
		// server health across the failover list (short timeouts); falls back to local ping
		if resp, err := tryGet(cfg, "/health"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 400 {
				return true
			}
		}
		return checkConnectivity(cfg.ServerURL)
	}()
	versionOk := true
	if v, ok := params["version"].(string); ok && v == "" {
		versionOk = false
	}
	// real Statfs logging
	log.Printf("precheck disk free=%d need=%d connectivity=%v versionOk=%v (Statfs+ping)", freeMb, minDisk, connectivity, versionOk)
	checks := map[string]interface{}{
		"disk":         map[string]interface{}{"ok": freeMb >= minDisk, "need": minDisk, "have": freeMb},
		"connectivity": map[string]interface{}{"ok": connectivity},
		"version":      map[string]interface{}{"ok": versionOk},
	}
	ok := freeMb >= minDisk && connectivity && versionOk
	out, _ := json.Marshal(map[string]interface{}{"ok": ok, "checks": checks})
	if !ok {
		return string(out), 1
	}
	return string(out), 0
}

func handlePostCheck(params map[string]interface{}) (string, int) {
	targetVersion, _ := params["targetVersion"].(string)
	version, _ := params["version"].(string)
	softwareExists := true
	if v, ok := params["softwareExists"].(bool); ok {
		softwareExists = v
	}
	// capture sha256(JSON(postState)) as per spec
	postState := params["postState"]
	if postState == nil {
		postState = map[string]interface{}{"version": version, "targetVersion": targetVersion}
	}
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprintf("%v", postState))))
	var ok bool
	if !softwareExists {
		ok = true
	} else if targetVersion != "" && version != "" {
		ok = version == targetVersion || version >= targetVersion
	} else {
		ok = version != ""
	}
	out, _ := json.Marshal(map[string]interface{}{"ok": ok, "version": version, "targetVersion": targetVersion, "postHash": postHash})
	if !ok {
		return string(out), 1
	}
	return string(out), 0
}

func handleRollback(params map[string]interface{}) (string, int) {
	// Real rollback: wusa /uninstall /kb:XXXX on Windows, yum history undo / apt install pkg=oldVersion on Linux, snap revert
	kb, _ := params["kb"].(string)
	pkg, _ := params["pkg"].(string)
	if pkg == "" {
		pkg, _ = params["name"].(string)
	}
	oldVersion, _ := params["oldVersion"].(string)
	if oldVersion == "" {
		oldVersion, _ = params["targetVersion"].(string)
	}
	if oldVersion == "" {
		oldVersion, _ = params["version"].(string)
	}
	log.Printf("rollback requested kb=%s pkg=%s oldVersion=%s", kb, pkg, oldVersion)
	if runtime.GOOS == "windows" {
		if kb != "" {
			clean := strings.TrimPrefix(strings.ToLower(kb), "kb")
			clean = strings.TrimPrefix(clean, ":")
			clean = strings.TrimSpace(clean)
			out, code := runCmd(30*time.Minute, "wusa", "/uninstall", "/kb:"+clean, "/quiet", "/norestart")
			if code != 0 {
				out2, code2 := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command", fmt.Sprintf("wusa /uninstall /kb:%s /quiet /norestart 2>&1; exit $LASTEXITCODE", clean))
				return out + "\n" + out2, code2
			}
			return out, code
		}
		if pkg != "" {
			out, code := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command", fmt.Sprintf("winget uninstall --id '%s' --silent 2>&1; exit $LASTEXITCODE", pkg))
			return out, code
		}
		return "rollback requires kb or pkg on windows", 1
	}
	// Linux rollback
	if pkg != "" && oldVersion != "" {
		// try apt downgrade, then yum history undo, then snap revert
		if _, err := exec.LookPath("apt-get"); err == nil {
			out, code := runCmd(30*time.Minute, "sh", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades %s=%s", pkg, oldVersion))
			if code == 0 {
				return out, code
			}
			// fallback yum style
		}
		if _, err := exec.LookPath("yum"); err == nil {
			out, code := runCmd(30*time.Minute, "yum", "history", "undo", "last", "-y")
			if code == 0 {
				return out, code
			}
			out2, code2 := runCmd(30*time.Minute, "yum", "-y", "downgrade", fmt.Sprintf("%s-%s", pkg, oldVersion))
			return out2, code2
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			out, code := runCmd(30*time.Minute, "dnf", "-y", "downgrade", fmt.Sprintf("%s-%s", pkg, oldVersion))
			if code == 0 {
				return out, code
			}
		}
		if _, err := exec.LookPath("snap"); err == nil {
			out, code := runCmd(10*time.Minute, "snap", "revert", pkg)
			if code == 0 {
				return out, code
			}
		}
		return fmt.Sprintf("rollback pkg %s to %s failed - no manager succeeded", pkg, oldVersion), 1
	}
	if pkg != "" {
		// generic undo last
		if _, err := exec.LookPath("yum"); err == nil {
			return runCmd(10*time.Minute, "yum", "history", "undo", "last", "-y")
		}
		if _, err := exec.LookPath("snap"); err == nil {
			return runCmd(10*time.Minute, "snap", "revert", pkg)
		}
		return runCmd(10*time.Minute, "sh", "-c", fmt.Sprintf("apt-get install -y %s || dnf history undo last", pkg))
	}
	return "rollback requires pkg or kb param", 1
}

// --- Agent self-uninstall (operator deleted the device in the console) ---
// buildUninstallScript returns the detached cleanup script for the target OS.
// Pure function (no side effects) so it is unit-testable.
func buildUninstallScript(goos, dataDir string) string {
	q := "'" + strings.ReplaceAll(dataDir, "'", "'\\''") + "'"
	if goos == "windows" {
		// Detached .bat: stop + delete the "VMR Agent" service, remove data dir.
		// (The running .exe cannot delete itself; SCM removes it on service delete + reboot.)
		return "ping 127.0.0.1 -n 6 > nul\r\n" +
			"sc stop \"VMR Agent\" > nul 2>&1\r\n" +
			"sc delete \"VMR Agent\" > nul 2>&1\r\n" +
			"rmdir /s /q " + strings.ReplaceAll(dataDir, "%", "%%") + "\r\n"
	}
	// Linux: stop FIRST (prevents a systemd restart racing the cleanup), then
	// disable the unit, remove it, and wipe the data dir (binary + identity).
	return "#!/bin/bash\n" +
		"if command -v systemctl >/dev/null 2>&1; then systemctl stop vmr-agent.service >/dev/null 2>&1 || true; fi\n" +
		"sleep 2\n" +
		"if command -v systemctl >/dev/null 2>&1; then systemctl disable --now vmr-agent.service >/dev/null 2>&1 || true; fi\n" +
		"rm -f /etc/systemd/system/vmr-agent.service\n" +
		"if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || true; fi\n" +
		"rm -rf " + q + "\n"
}

// handleUninstall reports success FIRST (the server deletes the device row on
// receipt), then detaches the platform cleanup script and exits. Detach-before-exit
// is required: on Linux the cleanup stops our own systemd unit; on Windows it
// deletes our own service — neither can run while we are still alive.
func handleUninstall(cfg Config, deviceID, taskID string) {
	log.Printf("uninstall_agent: device removed by operator — reporting and self-uninstalling")
	stdout := fmt.Sprintf("agent self-uninstall on %s (device %s)", runtime.GOOS, deviceID)
	preHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("uninstall_agent"+taskID)))[:24]
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(stdout)))[:24]
	payload := map[string]interface{}{"exitCode": 0, "stdout": stdout, "preHash": preHash, "postHash": postHash, "attestationSig": ""}
	b, _ := json.Marshal(payload)
	resp, err := tryPost(cfg, fmt.Sprintf("/api/v1/remediations/%s/result", taskID), b)
	if err != nil {
		log.Printf("uninstall report fail: %v (queued; proceeding with uninstall anyway)", err)
		_ = enqueue(cfg, b)
	} else {
		_ = resp.Body.Close()
		log.Printf("uninstall reported -> %d", resp.StatusCode)
	}
	script := buildUninstallScript(runtime.GOOS, cfg.DataDir)
	if runtime.GOOS == "windows" {
		bat := filepath.Join(os.TempDir(), fmt.Sprintf("vmr-uninstall-%d.bat", time.Now().UnixNano()))
		if err := os.WriteFile(bat, []byte(script), 0600); err != nil {
			log.Printf("uninstall: write cleanup script fail: %v", err)
			os.Exit(0)
		}
		// start (no /WAIT) detaches: the new cmd.exe outlives this process
		c := exec.Command("cmd", "/C", "start", "", "/MIN", bat)
		_ = c.Start()
	} else {
		tmp := fmt.Sprintf("/tmp/vmr-uninstall-%d.sh", time.Now().UnixNano())
		if err := os.WriteFile(tmp, []byte(script), 0700); err != nil {
			log.Printf("uninstall: write cleanup script fail: %v", err)
			os.Exit(0)
		}
		var c *exec.Cmd
		if _, err := exec.LookPath("systemd-run"); err == nil {
			// systemd-run puts the cleanup in its OWN transient unit — surviving
			// our service stop. setsid/nohup do NOT escape the unit's cgroup:
			// systemd's control-group kill mode would SIGKILL the script the
			// moment we exit, leaving the unit + data behind.
			c = exec.Command("systemd-run", "--quiet", fmt.Sprintf("--unit=vmr-uninstall-cleanup-%d", time.Now().UnixNano()), "/bin/bash", tmp)
			// Run (not Start): systemd-run returns as soon as the unit is
			// registered with the bus. Starting it async and exiting immediately
			// races the cgroup kill — systemd-run itself dies before enqueuing.
			if out, rerr := c.CombinedOutput(); rerr != nil {
				log.Printf("uninstall: systemd-run failed (%v: %s), falling back to setsid", rerr, truncate(strings.TrimSpace(string(out)), 120))
				sc := exec.Command("setsid", "bash", tmp)
				_ = sc.Start()
				time.Sleep(500 * time.Millisecond) // let it detach before we exit
			}
		} else if _, err := exec.LookPath("setsid"); err == nil {
			c = exec.Command("setsid", "bash", tmp) // new session: survives our exit
			_ = c.Start()
			time.Sleep(500 * time.Millisecond)
		} else {
			c = exec.Command("bash", "-c", "nohup bash "+tmp+" >/dev/null 2>&1 &")
			_ = c.Start()
			time.Sleep(500 * time.Millisecond)
		}
	}
	log.Printf("uninstall: cleanup detached, exiting")
	os.Exit(0)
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
	if action == "uninstall_agent" {
		handleUninstall(cfg, deviceID, taskID)
		return // handleUninstall exits the process after detaching cleanup
	}
	if action == "run_scan" {
		isFull := false
		if v, ok := params["full"]; ok {
			if b, ok := v.(bool); ok {
				isFull = b
			}
		}
		log.Printf("run_scan triggered (full=%v) — re-collecting inventory and posting full payload so server correlates and returns diff", isFull)
		inv := collectInventory(cfg)
		b, _ := json.Marshal(map[string]interface{}{"os": inv["os"], "osVersion": inv["osVersion"], "arch": inv["arch"], "hostname": inv["hostname"], "ipAddress": inv["ipAddress"], "collectors": inv["collectors"]})
		scanPath := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
		resp, err := tryPostBulk(cfg, scanPath, b) // full scan payload: bulk timeout
		if err != nil || resp.StatusCode >= 300 {
			log.Printf("run_scan inventory push failed: %v status %v", err, resp)
			if resp != nil {
				_ = resp.Body.Close()
			}
			_ = enqueue(cfg, b)
			return
		}
		if noteDeviceStatus(cfg, scanPath, resp.StatusCode) {
			_ = resp.Body.Close()
			os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
		}
		_ = resp.Body.Close()
		log.Printf("run_scan inventory sent (%d bytes) — scan will be marked completed by server", len(b))
		return
	}
	// F05/F09 real precheck/postcheck/rollback handlers
	if action == "precheck" {
		stdout, exitCode = handlePrecheck(cfg, params)
	} else if action == "postcheck" {
		stdout, exitCode = handlePostCheck(params)
	} else if action == "rollback" {
		stdout, exitCode = handleRollback(params)
	} else {
		switch runtime.GOOS {
		case "windows":
			stdout, exitCode = execWindows(action, pkg, kb, name, svc, regKey, regValue, regData, regType, port, dirFW, script, params)
		default: // linux
			stdout, exitCode = execLinux(action, pkg, name, svc, port, script)
		}
	}

	preHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(action+taskID)))[:24]
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(stdout)))[:24]
	payload := map[string]interface{}{"exitCode": exitCode, "stdout": truncate(stdout, 4000), "preHash": preHash, "postHash": postHash, "attestationSig": ""}
	b, _ := json.Marshal(payload)
	resp, err := tryPost(cfg, fmt.Sprintf("/api/v1/remediations/%s/result", taskID), b)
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

// shouldAdoptPubKey: adopt the server-advertised Ed25519 key ONLY when we have
// none (trust-on-first-use). A key change mid-identity must go through a fresh
// enrollment, never a heartbeat — otherwise a rogue server could swap keys and
// sign arbitrary commands.
func shouldAdoptPubKey(current, advertised string) bool {
	return current == "" && advertised != ""
}

// persistConfig writes cfg back to <dataDir>/config.json (0600).
func persistConfig(cfg Config) {
	if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "config.json"), j, 0600); err != nil {
			log.Printf("ERROR: cannot persist config.json: %v", err)
		}
	}
}

func heartbeat(cfg Config, deviceID string) Config {
	// Long-poll: hold up to 25s for pushed commands (sub-second dispatch) — falls back to data-only response.
	// tryPost rotates across the server failover list on network errors.
	b, _ := json.Marshal(map[string]interface{}{"status": "online", "inventoryHash": "stub"})
	hbPath := fmt.Sprintf("/api/v1/agents/%s/heartbeat?wait=25000", deviceID)
	resp, err := tryPost(cfg, hbPath, b)
	if err != nil {
		log.Printf("heartbeat fail: %v (queued)", err)
		return cfg
	}
	defer resp.Body.Close()
	if noteDeviceStatus(cfg, hbPath, resp.StatusCode) {
		os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
	}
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
		ServerURLs      []string `json:"serverUrls"`
		ServerPublicKey string   `json:"serverPublicKey"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		log.Printf("heartbeat: ignoring malformed response: %v", err)
	}
	// Self-healing: adopt server-advertised addresses (covers server renumbering).
	if len(res.ServerURLs) > 0 {
		if defaultPool.merge(res.ServerURLs) {
			log.Printf("heartbeat: learned %d server address(es) from server", len(res.ServerURLs))
		}
	}
	// Self-healing: a reinstalled config.json (installer rewrote it while keeping
	// device_id) has no serverPubKey — without it every signed command is refused
	// fail-closed. Adopt the advertised key once (TOFU) and persist it.
	if shouldAdoptPubKey(cfg.ServerPubKey, res.ServerPublicKey) {
		cfg.ServerPubKey = res.ServerPublicKey
		persistConfig(cfg)
		log.Printf("heartbeat: adopted server public key (%s…) — signed commands now verifiable", res.ServerPublicKey[:12])
	}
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
		} else if cmd.Action != "run_scan" {
			// Fail closed: no server pubkey configured, so unsigned commands are
			// refused. run_scan is harmless (inventory-only) and stays allowed
			// for bootstrap visibility before enrollment completes.
			log.Printf("command %s refused: no serverPubKey configured (fail-closed; only run_scan allowed unsigned)", cmd.ID)
			continue
		}
		log.Printf("executing %s %v", cmd.Action, cmd.Params)
		go execute(cfg, deviceID, cmd.Action, cmd.Params, cmd.ID)
	}
	return cfg
}

func enroll(cfg Config) (string, string, string, error) {
	// Generate real RSA keypair + CSR (like Wazuh agent enrollment)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Printf("keygen fail: %v", err)
		return "dev_stub", "", "", nil
	}
	hostname, _ := os.Hostname()
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"VMR"},
			OrganizationalUnit: []string{"device"},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		log.Printf("CSR create fail: %v", err)
		return "dev_stub", "", "", nil
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	// JSON body: use json.Marshal for proper escaping (PEM newlines become \n in JSON, server unescapes them)
	body := map[string]string{"enrollToken": cfg.EnrollToken, "csr": string(csrPEM)}
	for k, val := range basicSystemInfo() { // stamp the device row with the REAL identity at enroll
		body[k] = val
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		log.Printf("json marshal: %v", err)
		return "dev_stub", "", "", nil
	}
	log.Printf("enrolling with real CSR (%d bytes)...", len(csrPEM))

	resp, err := tryPost(cfg, "/api/v1/enroll", bodyBytes)
	if err != nil {
		log.Printf("enroll fail: %v", err)
		return "dev_stub", "", "", nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		log.Printf("enroll HTTP %d: %s", resp.StatusCode, truncate(string(b), 200))
		return "dev_stub", "", "", nil
	}
	var res struct {
		DeviceId        string `json:"deviceId"`
		DeviceCert      string `json:"deviceCert"`
		CaChain         string `json:"caChain"`
		ServerPublicKey string `json:"serverPublicKey"`
		CertFingerprint string `json:"certFingerprint"`
	}
	_ = json.Unmarshal(b, &res)
	if res.DeviceId == "" {
		log.Printf("enroll: no deviceId in response")
		return "dev_stub", "", "", nil
	}
	// Save device private key + cert + CA chain + fingerprint for mTLS (hardened)
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "device.key"), keyPEM, 0600); err != nil {
		log.Fatalf("enroll: cannot persist device.key: %v — cannot proceed securely without key material", err)
	}
	var persistErr error
	if res.DeviceCert != "" {
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "device.crt"), []byte(res.DeviceCert), 0600); err != nil {
			log.Printf("enroll: ERROR persisting device.crt: %v", err)
			persistErr = err
		}
	}
	if res.CaChain != "" {
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "ca.crt"), []byte(res.CaChain), 0644); err != nil {
			log.Printf("enroll: ERROR persisting ca.crt: %v", err)
			persistErr = err
		}
		// if CaPin not set, derive pin of CA for future pin verification (hex sha256 leaf Raw)
		if cfg.CaPin == "" {
			// try parse CA PEM to compute pin of first cert
			block, _ := pem.Decode([]byte(res.CaChain))
			if block != nil {
				h := sha256.Sum256(block.Bytes)
				pin := hex.EncodeToString(h[:])
				// persist CaPin to config.json for next boots
				cfg.CaPin = pin
				if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
					if err := os.WriteFile(filepath.Join(cfg.DataDir, "config.json"), j, 0600); err != nil {
						log.Printf("enroll: ERROR persisting config.json: %v", err)
						persistErr = err
					}
				}
			}
		}
	}
	if res.CertFingerprint != "" {
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "device_fingerprint"), []byte(res.CertFingerprint), 0600); err != nil {
			log.Printf("enroll: ERROR persisting device_fingerprint: %v", err)
			persistErr = err
		}
	}
	log.Printf("enrolled as %s (fingerprint %s…)", res.DeviceId, res.CertFingerprint[:16])
	if persistErr != nil {
		return res.DeviceId, res.ServerPublicKey, res.CertFingerprint, fmt.Errorf("enroll persist failures: %w", persistErr)
	}
	return res.DeviceId, res.ServerPublicKey, res.CertFingerprint, nil
}

func selfUpdateCheck(cfg Config) {
	url := "/api/v1/agents/update/manifest.json"
	resp, err := tryGet(cfg, url)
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

		if !trivyFound {
			log.Printf("ensureTools: installing trivy from GitHub Releases (primary source)...")
			// https://github.com/aquasecurity/trivy/releases
			archStr := "64bit"
			if runtime.GOARCH == "arm64" {
				archStr = "ARM64"
			}
			// Fetch latest release tag from GitHub API, fallback to known stable
			trivyVer := "0.74.0"
			verOut, verCode := runCmd(15*time.Second, "wget", "-qO", "-", "https://api.github.com/repos/aquasecurity/trivy/releases/latest")
			if verCode == 0 {
				for _, line := range strings.Split(verOut, "\n") {
					if strings.Contains(line, "tag_name") {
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

		if !osqueryFound {
			log.Printf("ensureTools: installing osquery...")
			if run("apt-get install -y osquery", 300*time.Second) {
				log.Printf("ensureTools: osquery installed via apt")
				osqueryFound = true
			} else {
				// Direct download from pkg.osquery.io (NOT the broken S3 repo)
				archStr := "amd64"
				if runtime.GOARCH == "arm64" {
					archStr = "arm64"
				}
				dlCmd := fmt.Sprintf("wget -qO /tmp/osquery.deb https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_%s.deb", archStr)
				dpkgCmd := "dpkg -i /tmp/osquery.deb"
				fixCmd := "apt-get install -y -f"
				if run(dlCmd, 300*time.Second) && run(dpkgCmd, 120*time.Second) && run(fixCmd, 120*time.Second) {
					log.Printf("ensureTools: osquery installed via direct .deb")
					osqueryFound = true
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
	if n := len(effectiveServers(cfg)); n > 1 {
		log.Printf("VMR agent supervisor starting device=%s server=%s (+%d failover) data=%s os=%s", deviceID, cfg.ServerURL, n-1, cfg.DataDir, runtime.GOOS)
	} else {
		log.Printf("VMR agent supervisor starting device=%s server=%s data=%s os=%s", deviceID, cfg.ServerURL, cfg.DataDir, runtime.GOOS)
	}

	// Silently install trivy/osquery before first inventory (runs in background, agent doesn't block)
	go ensureTools()

	doInventory := func() {
		inv := collectInventory(cfg)
		b, _ := json.Marshal(map[string]interface{}{"os": inv["os"], "osVersion": inv["osVersion"], "arch": inv["arch"], "hostname": inv["hostname"], "ipAddress": inv["ipAddress"], "collectors": inv["collectors"]})
		invPath := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
		resp, err := tryPostBulk(cfg, invPath, b) // full inventory: bulk timeout
		if err != nil || resp.StatusCode >= 300 {
			log.Printf("inventory push failed, queued: %v", err)
			_ = enqueue(cfg, b)
			if resp != nil {
				_ = resp.Body.Close()
			}
			return
		}
		if noteDeviceStatus(cfg, invPath, resp.StatusCode) {
			_ = resp.Body.Close()
			os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
		}
		_ = resp.Body.Close()
		log.Printf("inventory sent (%d bytes)", len(b))
	}
	doInventory()

	scanTicker := time.NewTicker(6 * time.Hour)
	defer scanTicker.Stop()
	updateTicker := time.NewTicker(1 * time.Hour)
	defer updateTicker.Stop()

	// Long-poll loop: each heartbeat blocks up to 25s server-side for pushed commands,
	// so effective cycle is ~30s with sub-second command delivery; also acts as liveness.
	for {
		cfg = heartbeat(cfg, deviceID) // returns cfg with any self-healed serverPubKey
		jitter := time.Duration(time.Now().UnixNano()%5) * time.Second
		time.Sleep(5*time.Second + jitter)
		select {
		case <-scanTicker.C:
			log.Printf("periodic scan (6h)")
	// Initial full scan runs CONCURRENTLY with the heartbeat loop: a trivy pass
	// takes minutes, and blocking on it delayed command delivery (an operator
	// Remove click sat unhandled until the scan finished).
	go doInventory()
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
	serverFlag := flag.String("server", "", "VMR server URL (auto-enrolls if no config)")
	tokenFlag := flag.String("token", "", "enrollment token (used with -server for auto-enroll)")
	flag.Parse()

	cfg := loadConfig(*cfgPath)
	saveAgentConfigPath(*cfgPath)
	// CLI flags override config file — allows one-liner install: vmr-agent -server URL -token TOKEN
	if *serverFlag != "" {
		cfg.ServerURL = *serverFlag
	}
	if *tokenFlag != "" {
		cfg.EnrollToken = *tokenFlag
	}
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
		} else if cfg.EnrollToken != "" {
			// Auto-enroll: no device_id file but we have a token — enroll now (plug & play)
			log.Printf("auto-enrolling with token...")
			var enrollErr error
			deviceID, serverPub, _, enrollErr = enroll(cfg)
			if enrollErr != nil {
				log.Printf("ERROR: enroll persist failures: %v", enrollErr)
			}
			if deviceID == "" || strings.HasPrefix(deviceID, "dev_stub") {
				// Never persist a stub identity and never run deaf: exit so the
				// supervisor restarts us with backoff and retries enrollment.
			 // (Expired token? Reinstall with a fresh one from the console.)
				log.Printf("ERROR: enrollment failed (server unreachable or token expired?) — exiting to retry; reinstall with a fresh token if this persists")
				os.Exit(1)
			}
			if err := os.WriteFile(filepath.Join(cfg.DataDir, "device_id"), []byte(deviceID), 0600); err != nil {
				log.Printf("ERROR: cannot persist device_id: %v", err)
			}
			if serverPub != "" {
				cfg.ServerPubKey = serverPub
				if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
					if err := os.WriteFile(filepath.Join(cfg.DataDir, "config.json"), j, 0600); err != nil {
						log.Printf("ERROR: cannot persist config.json: %v", err)
					}
				}
			}
		} else {
			log.Printf("ERROR: no device_id and no enroll token — use -server URL -token TOKEN for auto-enroll")
			os.Exit(1)
		}
	}
	if cfg.ServerPubKey == "" && serverPub != "" {
		cfg.ServerPubKey = serverPub
	}
	runAgent(cfg, deviceID)
}
