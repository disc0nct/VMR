package main

// --- Built-in package managers (winget + Chocolatey, v2) ---
// Silent auto-provisioning from the server mirror (the trivy/posture
// distribution model: manifest -> sha-pinned download), so pkg_update never
// blocks on MANAGER_MISSING when the host simply lacks a manager.
// Adaptive per Windows build: winget needs 21H2+ (build 19044) to install
// and run reliably (Store/MSIX stack); older builds (Win7, Win10 1507..2009,
// Server 2019) get Chocolatey, which runs everywhere the agent runs.
// Linux is untouched (apt/dnf are OS-native).
//
// Provisioning state lives in DataDir/managers/provisioned.json (mirror sha
// per manager); a mirror version bump re-provisions. All network failures
// fail soft with a log line — the remediation gate keeps its original
// MANAGER_MISSING refusal as the fallback.

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// wingetFloorBuild is the minimum Windows build for winget: 21H2 (19044).
// Below that the Store/MSIX stack is unreliable or absent (Win10 1507 has no
// App Installer at all) — those hosts get Chocolatey instead. Conservative
// on purpose: choco works on every build the agent supports, and a silent
// provision must never strand a host with a half-registered manager.
const wingetFloorBuild = 19044

// selectManagerForBuild picks the manager to provision/use for a Windows
// build number: below the winget floor only choco is viable (winget can
// never run there, even if a binary exists); at/above the floor winget is
// preferred with choco fallback. build <= 0 (unknown) behaves like modern.
// Pure helper so it is unit-testable.
func selectManagerForBuild(build int, hasWinget, hasChoco bool) string {
	if build > 0 && build < wingetFloorBuild {
		if hasChoco {
			return "choco"
		}
		return ""
	}
	if hasWinget {
		return "winget"
	}
	if hasChoco {
		return "choco"
	}
	return ""
}

// resultManagerFacts builds the fresh manager-facts map attached to manager-
// gated task results (R1 feedback loop). It starts from the same PATH probes
// as inventory collection, then overrides winget/choco with the well-known-
// location fallbacks: a manager the agent just mirror-provisioned is
// installed on disk but invisible to the running process's stale PATH (live
// E2E: choco provisioned mid-task, PATH refreshed only on service restart).
// Reporting disk truth lets the server reconcile Agent.managersJson without
// an agent restart.
// isChocoKind reports whether a provision kind resolves to the Chocolatey
// binary identity — both "choco" (2.x) and "choco-legacy" (1.x) install and
// verify through choco.exe.
func isChocoKind(kindName string) bool {
	return kindName == "choco" || kindName == "choco-legacy"
}

func resultManagerFacts() map[string]bool {
	caps := managerCapabilities()
	if runtime.GOOS == "windows" {
		caps["winget"] = findWingetBin() != ""
		caps["choco"] = findChocoBin() != ""
	}
	return caps
}

// managersProvisionedPath tracks which mirrored manager shas were last
// provisioned so a version bump on the server mirror re-provisions
// (trivy-db-meta / posture provisioned.json pattern).
func managersProvisionedPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "managers", "provisioned.json")
}

type managerManifestEntry struct {
	File      string `json:"file"`
	SizeBytes int64  `json:"sizeBytes"`
	Sha256    string `json:"sha256"`
	Version   string `json:"version"`
}

type managersManifest struct {
	Available   bool                  `json:"available"`
	Winget      *managerManifestEntry `json:"winget"`
	Choco       *managerManifestEntry `json:"choco"`
	ChocoLegacy *managerManifestEntry `json:"chocoLegacy,omitempty"`
	// Linux osquery .debs, one per arch. Windows agents ignore this block;
	// Linux agents use it INSTEAD of the (correctly refused) public .deb,
	// because Debian/Ubuntu main carry no osquery package.
	Osquery osqueryManifest `json:"osquery"`
}

type osqueryManifest struct {
	Amd64 *managerManifestEntry `json:"amd64"`
	Arm64 *managerManifestEntry `json:"arm64"`
}

// dotnet48MinRelease is the NDP\v4\Full Release DWORD for .NET 4.8 (528040).
// Choco 2.x requires it; legacy 1.x runs on .NET 4.x.
const dotnet48MinRelease = 528040

// parseDotnetRelease extracts the Release DWORD from `reg query ... /v
// Release` output (hex 0x... or decimal). Returns 0 when absent or
// unparseable. Pure, tested.
func parseDotnetRelease(out string) int {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if !strings.EqualFold(f, "Release") || i+2 >= len(fields) {
				continue
			}
			if !strings.EqualFold(fields[i+1], "REG_DWORD") {
				continue
			}
			raw := strings.TrimSpace(fields[i+2])
			if strings.HasPrefix(strings.ToLower(raw), "0x") {
				if v, err := strconv.ParseInt(raw[2:], 16, 64); err == nil && v > 0 {
					return int(v)
				}
				continue
			}
			if v, err := strconv.Atoi(raw); err == nil && v > 0 {
				return v
			}
		}
	}
	return 0
}

// dotnet48Present reports whether .NET Framework 4.8+ is installed (Release
// DWORD >= 528040). Non-Windows returns true (not applicable, never consulted
// there — ensureManagersFromServer is windows-only).
func dotnet48Present() bool {
	if runtime.GOOS != "windows" {
		return true
	}
	out, err := runQuery("reg", "query", `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, "/v", "Release")
	if err != nil {
		return false
	}
	return parseDotnetRelease(string(out)) >= dotnet48MinRelease
}

// chocoKindForHost picks which mirrored Chocolatey to provision: "choco"
// (2.x) when .NET 4.8 is present, "choco-legacy" (1.x, runs on .NET 4.x)
// when it isn't and the mirror carries it, "" to skip a doomed provision
// otherwise. Pure, tested.
func chocoKindForHost(mirrorHasLegacy, dotnet48 bool) string {
	if !dotnet48 {
		if mirrorHasLegacy {
			return "choco-legacy"
		}
		return ""
	}
	return "choco"
}

// fetchManagersManifest reads the server's manager manifest (winget/choco plus
// the Linux osquery .debs). A missing manifest is a log line, never a fatal.
func fetchManagersManifest(cfg Config) *managersManifest {
	mfURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/managers/manifest"
	client := pinnedMirrorClient(cfg, 20*time.Second)
	resp, err := client.Get(mfURL)
	if err != nil {
		log.Printf("Managers: could not reach the VMR server mirror (%v).", err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("Managers: server mirror has no manifest (HTTP %d).", resp.StatusCode)
		return nil
	}
	var mf managersManifest
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		log.Printf("Managers: manifest unreadable (%v).", err)
		return nil
	}
	return &mf
}

// osqueryEntryForArch picks the mirrored osquery entry for a GOARCH. Pure so
// the arch routing is testable without a server or a Debian host.
func osqueryEntryForArch(mf *managersManifest, arch string) (*managerManifestEntry, string) {
	if mf == nil {
		return nil, ""
	}
	switch arch {
	case "amd64":
		return mf.Osquery.Amd64, "osquery-amd64"
	case "arm64":
		return mf.Osquery.Arm64, "osquery-arm64"
	}
	return nil, ""
}

// fetchOsqueryDebFromServer stages the mirrored Linux osquery .deb into the
// agent's private managers directory and verifies the sha256 the server's
// manifest advertises. It is the air-gapped replacement for the public .deb
// that AG-009 correctly refuses without an operator signing key.
//
// Returns ("", false) when the mirror carries no entry for this arch; the
// caller then keeps its apt/public-fallback behaviour. A download that fails
// its integrity check is deleted rather than installed.
func fetchOsqueryDebFromServer(cfg Config) (string, bool) {
	mf := fetchManagersManifest(cfg)
	entry, kind := osqueryEntryForArch(mf, runtime.GOARCH)
	if entry == nil || strings.TrimSpace(entry.File) == "" || strings.TrimSpace(entry.Sha256) == "" {
		return "", false
	}
	dir := filepath.Join(cfg.DataDir, "managers")
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("osquery mirror: cannot create staging dir: %v", err)
		return "", false
	}
	dst := filepath.Join(dir, filepath.Base(entry.File))
	url := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/managers/" + kind
	got, err := downloadFileHashedPinned(cfg, dst, url, 256*1024*1024)
	if err != nil {
		_ = os.Remove(dst)
		log.Printf("osquery mirror: %s download failed (%v).", kind, err)
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(entry.Sha256)) {
		_ = os.Remove(dst)
		log.Printf("osquery mirror: %s download failed its integrity check - deleted.", kind)
		return "", false
	}
	return dst, true
}

func readManagersProvisioned(cfg Config) map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(managersProvisionedPath(cfg)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func writeManagersProvisioned(cfg Config, key, sha string) {
	m := readManagersProvisioned(cfg)
	m[key] = sha
	saveManagersProvisioned(cfg, m)
}

func saveManagersProvisioned(cfg Config, m map[string]string) {
	if b, err := json.Marshal(m); err == nil {
		_ = writeFileAtomic(managersProvisionedPath(cfg), b, 0600)
	}
}

// Provision-outcome streaks for heartbeat alerting (v1): every provision
// attempt records its outcome; the heartbeat carries the streak so the
// server can fire manager.provision_failed after N consecutive failures.
// Stored inside provisioned.json as a JSON string value (same file, no new
// state files, forward/backward compatible with older agents).
type provisionStreak struct {
	Kind                string `json:"kind"`
	ConsecutiveFailures int    `json:"consecutiveFailures"`
	LastError           string `json:"lastError"`
	LastAt              int64  `json:"lastAt"`
}

func readProvisionStreak(cfg Config) provisionStreak {
	var st provisionStreak
	raw := readManagersProvisioned(cfg)["provisionStreak"]
	if raw == "" {
		return st
	}
	_ = json.Unmarshal([]byte(raw), &st)
	if st.ConsecutiveFailures < 0 {
		st.ConsecutiveFailures = 0
	}
	return st
}

func recordProvisionOutcome(cfg Config, kind string, ok bool, errMsg string) {
	if kind == "" {
		return
	}
	st := readProvisionStreak(cfg)
	if ok {
		if st.ConsecutiveFailures == 0 {
			return // already clean — no disk churn per heartbeat
		}
		m := readManagersProvisioned(cfg)
		delete(m, "provisionStreak")
		saveManagersProvisioned(cfg, m)
		return
	}
	if st.Kind != "" && st.Kind != kind {
		st = provisionStreak{}
	}
	st.Kind = kind
	st.ConsecutiveFailures++
	if len(errMsg) > 300 {
		errMsg = errMsg[:300]
	}
	st.LastError = errMsg
	st.LastAt = time.Now().Unix()
	m := readManagersProvisioned(cfg)
	if b, err := json.Marshal(st); err == nil {
		m["provisionStreak"] = string(b)
		saveManagersProvisioned(cfg, m)
	}
}

func provisionKindBinaryPresent(kind string) bool {
	if kind == "winget" {
		return findWingetBin() != ""
	}
	if isChocoKind(kind) {
		return findChocoBin() != ""
	}
	return false
}

// streakHeartbeatBlock is pure (unit-tested): nil when nothing to report,
// success when ground truth shows the binary present even if the recorded
// state is stale (e.g. the operator installed manually while the hourly
// ensure never ran), failure shape otherwise.
func streakHeartbeatBlock(st provisionStreak, binaryPresent bool) map[string]interface{} {
	if st.ConsecutiveFailures <= 0 || st.Kind == "" {
		return nil
	}
	if binaryPresent {
		return map[string]interface{}{"kind": st.Kind, "ok": true}
	}
	return map[string]interface{}{"kind": st.Kind, "ok": false, "error": st.LastError}
}

// provisionHeartbeatBlock is the IO wrapper for the heartbeat sender.
func provisionHeartbeatBlock(cfg Config) map[string]interface{} {
	st := readProvisionStreak(cfg)
	if st.ConsecutiveFailures <= 0 || st.Kind == "" {
		return nil
	}
	if provisionKindBinaryPresent(st.Kind) {
		recordProvisionOutcome(cfg, st.Kind, true, "")
		return map[string]interface{}{"kind": st.Kind, "ok": true}
	}
	return streakHeartbeatBlock(st, false)
}

// managersRetryInterval caps silent provision attempts: a host with no
// usable manager retries at most hourly (each attempt is a manifest GET +
// possible multi-MB download — never per-heartbeat).
const managersRetryInterval = time.Hour

// managersRetryDue reports whether a provision attempt is due: never
// attempted, or the last attempt is older than the retry interval. Pure
// against the provisioned.json state file, unit-tested.
func managersRetryDue(cfg Config) bool {
	m := readManagersProvisioned(cfg)
	last := m["lastAttemptUnix"]
	if last == "" {
		return true
	}
	var ts int64
	_, _ = fmt.Sscanf(last, "%d", &ts)
	if ts <= 0 {
		return true
	}
	return time.Since(time.Unix(ts, 0)) >= managersRetryInterval
}

func recordManagersAttempt(cfg Config) {
	m := readManagersProvisioned(cfg)
	m["lastAttemptUnix"] = fmt.Sprintf("%d", time.Now().Unix())
	if b, err := json.Marshal(m); err == nil {
		_ = writeFileAtomic(managersProvisionedPath(cfg), b, 0600)
	}
}

func findWingetBin() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	if p, err := exec.LookPath("winget"); err == nil {
		return p
	}
	return ""
}

func findChocoBin() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	if p, err := exec.LookPath("choco"); err == nil {
		return p
	}
	// Default install location (PATH not yet refreshed after a fresh install).
	for _, c := range []string{
		os.Getenv("ProgramData") + `\chocolatey\bin\choco.exe`,
		`C:\ProgramData\chocolatey\bin\choco.exe`,
	} {
		if c == "" || strings.HasPrefix(c, `\`) {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// installWingetFromServer registers the mirrored MSIXbundle (silent, no
// Store). Returns nil on success.
func installWingetFromServer(bundlePath string) error {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Add-AppxPackage -Path '"+strings.ReplaceAll(bundlePath, "'", "''")+"'").CombinedOutput()
	if err != nil {
		return fmt.Errorf("Add-AppxPackage failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installChocoFromServer bootstraps Chocolatey from the mirrored nupkg
// (offline equivalent of the official install.ps1): extract the nupkg (a
// zip) and run its bundled tools/chocolateyInstall.ps1, which performs the
// ProgramData layout, PATH and shim setup.
//
// R4 bootstrap hardening (live E2E: the NDP48 extractor inside the choco
// bootstrap dumped ~11GB of hex dirs into C:\ because the Services-session
// TEMP resolved there, then looped): the installer subprocess gets TMP/TEMP
// pinned to an agent-owned tmp dir under DataDir, plus a hard timeout so a
// hung NDP run dies instead of churning disk forever.
func installerTmpDir(dataDir string) (string, error) {
	tmp := filepath.Join(dataDir, "tmp")
	if err := os.MkdirAll(tmp, 0700); err != nil {
		return "", err
	}
	return tmp, nil
}

// installerEnv returns the process environment with TMP/TEMP pinned to the
// agent tmp dir (replacing any inherited values exactly once).
func installerEnv(tmpDir string) []string {
	out := make([]string, 0, len(os.Environ())+2)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "TMP=") || strings.HasPrefix(e, "TEMP=") {
			continue
		}
		out = append(out, e)
	}
	return append(out, "TMP="+tmpDir, "TEMP="+tmpDir)
}

// chocoInstallTimeout bounds one chocolateyInstall.ps1 run: a legitimate
// install (incl. NDP48 on old builds) finishes well inside it; a hung retry
// loop gets killed instead of filling the boot disk.
const chocoInstallTimeout = 45 * time.Minute

func installChocoFromServer(dataDir, nupkgPath string) error {
	chocoDir := os.Getenv("ProgramData") + `\chocolatey`
	if os.Getenv("ProgramData") == "" {
		chocoDir = `C:\ProgramData\chocolatey`
	}
	// The bundled tools/chocolateyInstall.ps1 starts by DELETING
	// $chocolateyPath\{tools,helpers,redirects,chocolateyInstall} and then
	// repopulates them from its own $thisScriptFolder (tools\chocolateyInstall).
	// Running it from inside the live ProgramData tree therefore makes it
	// delete its own source: it exits 0 having installed nothing ("installed
	// but not found afterwards" on Win7 + Win10 1507, live). Extract to a
	// staging dir under the agent-owned tmp and run it from there instead.
	tmpDir, err := installerTmpDir(dataDir)
	if err != nil {
		return fmt.Errorf("cannot create installer tmp dir: %v", err)
	}
	// Unique per call: the sync pkg_update path and the background hourly
	// retry can overlap, and a fixed shared name would let one run delete
	// the other's tree mid-install.
	stageDir, err := os.MkdirTemp(tmpDir, "choco-stage-*")
	if err != nil {
		return fmt.Errorf("cannot create staging dir: %v", err)
	}
	defer os.RemoveAll(stageDir)
	if err := os.MkdirAll(chocoDir, 0755); err != nil {
		return fmt.Errorf("cannot create %s: %v", chocoDir, err)
	}
	zr, err := zip.OpenReader(nupkgPath)
	if err != nil {
		return fmt.Errorf("choco nupkg unreadable: %v", err)
	}
	defer zr.Close()
	// AG-012: the same bounded accounting the tar and public-zip paths use.
	// This loop used to swallow every error AND copy without a limit, so a
	// validly hashed nupkg could fill the boot volume on a Win7 host and the
	// only symptom would be a chocolatey install that failed for no stated
	// reason.
	expansion := &archiveExpansion{budget: defaultArchiveBudget}
	for _, f := range zr.File {
		// Zip-slip guard: every entry must stay inside the staging dir.
		dest := filepath.Join(stageDir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(filepath.Clean(dest), filepath.Clean(stageDir)+string(os.PathSeparator)) && filepath.Clean(dest) != filepath.Clean(stageDir) {
			continue
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(dest, 0755)
			continue
		}
		if f.UncompressedSize64 > uint64(defaultArchiveBudget.MaxFileBytes) {
			return refuse("one nupkg entry", int64(f.UncompressedSize64), defaultArchiveBudget.MaxFileBytes)
		}
		_ = os.MkdirAll(filepath.Dir(dest), 0755)
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("nupkg entry %s unreadable: %v", f.Name, err)
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
		if err != nil {
			rc.Close()
			return fmt.Errorf("nupkg entry %s unwritable: %v", f.Name, err)
		}
		_, copyErr := expansion.copyEntry(out, rc)
		out.Close()
		rc.Close()
		if copyErr != nil {
			os.Remove(dest)
			return fmt.Errorf("nupkg %s not expanded: %w", filepath.Base(nupkgPath), copyErr)
		}
	}
	installScript := filepath.Join(stageDir, "tools", "chocolateyInstall.ps1")
	if _, err := os.Stat(installScript); err != nil {
		return fmt.Errorf("chocolateyInstall.ps1 missing after nupkg extract")
	}
	ctx, cancel := context.WithTimeout(context.Background(), chocoInstallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", installScript)
	cmd.Env = installerEnv(tmpDir)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("chocolateyInstall.ps1 timed out after %v (runaway installer killed)", chocoInstallTimeout)
	}
	if err != nil {
		return fmt.Errorf("chocolateyInstall.ps1 failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ensureManagersFromServer provisions the build-appropriate manager from
// the server mirror when the host has none. Returns the manager now usable
// ("winget"/"choco") or "" when nothing could be provisioned. Silent and
// fail-soft: every failure is a log line, never an error return — callers
// keep their original gate refusal as the fallback.
func ensureManagersFromServer(cfg Config) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	build := windowsBuildNumber()
	hasWinget := findWingetBin() != ""
	hasChoco := findChocoBin() != ""
	if got := selectManagerForBuild(build, hasWinget, hasChoco); got != "" {
		return got
	}
	mf := fetchManagersManifest(cfg)
	if mf == nil || !mf.Available {
		log.Printf("Managers: no manager on host and none mirrored on server.")
		return ""
	}
	// Provision in adaptive order: winget first on modern builds, choco
	// otherwise (and as fallback). Skip kinds with no mirror entry.
	type kind struct {
		name  string
		entry *managerManifestEntry
	}
	var order []kind
	if build <= 0 || build >= wingetFloorBuild {
		order = []kind{{"winget", mf.Winget}, {"choco", mf.Choco}}
	} else {
		order = []kind{{"choco", mf.Choco}}
	}
	provisioned := readManagersProvisioned(cfg)
	dir := filepath.Join(cfg.DataDir, "managers")
	_ = os.MkdirAll(dir, 0700)
	for _, k := range order {
		kindName, entry := k.name, k.entry
		if k.name == "choco" {
			// R2: never provision choco 2.x onto a .NET-floor host — the 2.x
			// installer chains into a failing NDP48 retry loop (live E2E on
			// Win10 1507: ~11GB of C:\ hex-dir churn). Prefer the mirrored
			// legacy 1.x build there; skip entirely when it isn't mirrored.
			kindName = chocoKindForHost(mf.ChocoLegacy != nil && mf.ChocoLegacy.Sha256 != "", dotnet48Present())
			if kindName == "" {
				log.Printf("Managers: host lacks .NET 4.8 and no choco-legacy is mirrored — skipping choco provision (stage one with sync-managers.ps1 -ChocoLegacyVersion).")
				continue
			}
			if kindName == "choco-legacy" {
				entry = mf.ChocoLegacy
			}
		}
		if entry == nil || entry.Sha256 == "" {
			continue
		}
		want := strings.ToLower(entry.Sha256)
		if provisioned[kindName+"Sha256"] == want {
			// Mirror sha already provisioned: re-check the binary (a user
			// may have uninstalled the manager since). Legacy shares the
			// choco binary identity.
			if (kindName == "winget" && findWingetBin() != "") || (isChocoKind(kindName) && findChocoBin() != "") {
				return kindName
			}
		}
		binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/managers/" + kindName
		staged := filepath.Join(dir, filepath.Base(entry.File))
		got, err := downloadFileHashedPinned(cfg, staged, binURL, 64*1024*1024)
		if err != nil {
			os.Remove(staged)
			log.Printf("Managers: %s download failed (%v).", kindName, err)
			recordProvisionOutcome(cfg, kindName, false, fmt.Sprintf("download failed: %v", err))
			continue
		}
		if got != want {
			os.Remove(staged)
			log.Printf("Managers: %s download failed its integrity check - deleted.", kindName)
			recordProvisionOutcome(cfg, kindName, false, "download failed its integrity check")
			continue
		}
		var installErr error
		if kindName == "winget" {
			installErr = installWingetFromServer(staged)
		} else {
			installErr = installChocoFromServer(cfg.DataDir, staged)
		}
		os.Remove(staged)
		if installErr != nil {
			log.Printf("Managers: %s install failed (%v).", kindName, installErr)
			recordProvisionOutcome(cfg, kindName, false, fmt.Sprintf("install failed: %v", installErr))
			continue
		}
		writeManagersProvisioned(cfg, kindName+"Sha256", want)
		// Verify the manager is actually usable before claiming success.
		if (kindName == "winget" && findWingetBin() != "") || (isChocoKind(kindName) && findChocoBin() != "") {
			log.Printf("Managers: %s provisioned from the VMR server - pkg_update unblocked.", kindName)
			recordProvisionOutcome(cfg, kindName, true, "")
			return kindName
		}
		log.Printf("Managers: %s installed but not found afterwards.", kindName)
		recordProvisionOutcome(cfg, kindName, false, "installed but not found afterwards")
	}
	return ""
}
