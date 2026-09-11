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
	"encoding/json"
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
	Available bool                  `json:"available"`
	Winget    *managerManifestEntry `json:"winget"`
	Choco     *managerManifestEntry `json:"choco"`
}

func fetchManagersManifest(cfg Config) *managersManifest {
	mfURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/managers/manifest"
	client := &http.Client{Timeout: 20 * time.Second}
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
	if b, err := json.Marshal(m); err == nil {
		_ = os.MkdirAll(filepath.Join(cfg.DataDir, "managers"), 0700)
		_ = os.WriteFile(managersProvisionedPath(cfg), b, 0600)
	}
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
		_ = os.MkdirAll(filepath.Join(cfg.DataDir, "managers"), 0700)
		_ = os.WriteFile(managersProvisionedPath(cfg), b, 0600)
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
func installChocoFromServer(nupkgPath string) error {
	chocoDir := os.Getenv("ProgramData") + `\chocolatey`
	if os.Getenv("ProgramData") == "" {
		chocoDir = `C:\ProgramData\chocolatey`
	}
	zr, err := zip.OpenReader(nupkgPath)
	if err != nil {
		return fmt.Errorf("choco nupkg unreadable: %v", err)
	}
	defer zr.Close()
	if err := os.MkdirAll(chocoDir, 0755); err != nil {
		return fmt.Errorf("cannot create %s: %v", chocoDir, err)
	}
	for _, f := range zr.File {
		// Zip-slip guard: every entry must stay inside chocoDir.
		dest := filepath.Join(chocoDir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(filepath.Clean(dest), filepath.Clean(chocoDir)+string(os.PathSeparator)) && filepath.Clean(dest) != filepath.Clean(chocoDir) {
			continue
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(dest, 0755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dest), 0755)
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(out, rc)
		out.Close()
		rc.Close()
	}
	installScript := filepath.Join(chocoDir, "tools", "chocolateyInstall.ps1")
	if _, err := os.Stat(installScript); err != nil {
		return fmt.Errorf("chocolateyInstall.ps1 missing after nupkg extract")
	}
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", installScript).CombinedOutput()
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
		if k.entry == nil || k.entry.Sha256 == "" {
			continue
		}
		want := strings.ToLower(k.entry.Sha256)
		if provisioned[k.name+"Sha256"] == want {
			// Mirror sha already provisioned: re-check the binary (a user
			// may have uninstalled the manager since).
			if (k.name == "winget" && findWingetBin() != "") || (k.name == "choco" && findChocoBin() != "") {
				return k.name
			}
		}
		binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/managers/" + k.name
		staged := filepath.Join(dir, filepath.Base(k.entry.File))
		got, err := downloadFileHashed(staged, binURL, 64*1024*1024)
		if err != nil {
			os.Remove(staged)
			log.Printf("Managers: %s download failed (%v).", k.name, err)
			continue
		}
		if got != want {
			os.Remove(staged)
			log.Printf("Managers: %s download failed its integrity check - deleted.", k.name)
			continue
		}
		var installErr error
		if k.name == "winget" {
			installErr = installWingetFromServer(staged)
		} else {
			installErr = installChocoFromServer(staged)
		}
		os.Remove(staged)
		if installErr != nil {
			log.Printf("Managers: %s install failed (%v).", k.name, installErr)
			continue
		}
		writeManagersProvisioned(cfg, k.name+"Sha256", want)
		// Verify the manager is actually usable before claiming success.
		if (k.name == "winget" && findWingetBin() != "") || (k.name == "choco" && findChocoBin() != "") {
			log.Printf("Managers: %s provisioned from the VMR server - pkg_update unblocked.", k.name)
			return k.name
		}
		log.Printf("Managers: %s installed but not found afterwards.", k.name)
	}
	return ""
}

