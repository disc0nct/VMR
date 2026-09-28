package main

// --- On-demand per-app package staging (v2) ---
// Agent side of the server package mirror: fetch a staged installer by app
// id (sha-pinned, 100 MB cap), use it for the remediation, then delete the
// transient copy on verified success (the server keeps its staged copy iff
// the package_mirror_retain_server toggle is ON). Pure helpers are
// unit-testable; network/install paths fail soft like the manager flow.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// stageAppIDRe is the app-id vocabulary shared with the server
// (backend APP_ID_RE + stage endpoint): lowercase, max 64 chars.
var stageAppIDRe = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// validateStageAppID rejects anything that is not a safe mirror key.
func validateStageAppID(app string) error {
	if !stageAppIDRe.MatchString(app) {
		return fmt.Errorf("invalid app id %q (use [a-z0-9._-], max 64 chars)", app)
	}
	return nil
}

// stageFileName joins the staged filename the server uses:
// <app>-<version><ext> (e.g. 7zip-22.01.msi). Pure helper, unit-tested.
func stageFileName(app, version, ext string) string {
	return app + "-" + version + ext
}

type packageManifestEntry struct {
	File      string `json:"file"`
	SizeBytes int64  `json:"sizeBytes"`
	Sha256    string `json:"sha256"`
	Version   string `json:"version"`
}

// packageStagedPath is the transient on-host copy (deleted after a verified
// install; the server copy is the durable one).
func packageStagedPath(cfg Config, file string) string {
	return filepath.Join(cfg.DataDir, "packages", filepath.Base(file))
}

// ensurePackageFromServer fetches a staged installer for (app, version) from
// the server mirror, verifying its sha256. Returns the local staged path or
// an error (caller keeps its original NOT_MIRRORED refusal on error).
func ensurePackageFromServer(cfg Config, app, version string) (string, error) {
	if err := validateStageAppID(app); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("per-app package mirror is windows-only")
	}
	mfURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/packages/manifest"
	client := pinnedMirrorClient(cfg, 20*time.Second)
	resp, err := client.Get(mfURL)
	if err != nil {
		return "", fmt.Errorf("package mirror unreachable: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("package mirror manifest HTTP %d", resp.StatusCode)
	}
	var mf struct {
		Apps map[string]packageManifestEntry `json:"apps"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		return "", fmt.Errorf("package manifest unreadable: %v", err)
	}
	entry, ok := mf.Apps[app]
	if !ok || entry.Sha256 == "" {
		return "", fmt.Errorf("package not mirrored: %s (stage it: sync-packages.ps1 -App %s -Version <ver>)", app, app)
	}
	if version != "" && entry.Version != "" && entry.Version != version {
		return "", fmt.Errorf("mirrored %s is version %s, need %s", app, entry.Version, version)
	}
	want := strings.ToLower(entry.Sha256)
	dir := filepath.Join(cfg.DataDir, "packages")
	_ = os.MkdirAll(dir, 0700)
	staged := packageStagedPath(cfg, entry.File)
	binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/packages/" + app
	got, err := downloadFileHashedPinned(cfg, staged, binURL, 100*1024*1024)
	if err != nil {
		os.Remove(staged)
		return "", fmt.Errorf("package download failed: %v", err)
	}
	if got != want {
		os.Remove(staged)
		return "", fmt.Errorf("package download failed its integrity check - deleted")
	}
	return staged, nil
}

// deleteStagedPackage removes the transient on-host copy after a verified
// install (server retention is governed by the toggle, not the host).
func deleteStagedPackage(stagedPath string) {
	if stagedPath == "" {
		return
	}
	_ = os.Remove(stagedPath)
}

// --- AG-001: signed artifact binding ---------------------------------------
//
// A package/MSI/MSU/agent-binary download is the one agent input that turns a
// signed command into executed third-party bytes. Before a socket is opened the
// URL must match a record in the SIGNED artifact array, and the digest, the
// size, and the signing key id must all agree. An unsigned URL is refused
// outright: a params-only download path is exactly what this closes.

// signedArtifactForURL returns the signed artifact record for rawURL, or an
// error. Matching is exact on the URL - no prefix, no normalization, no
// traversal - so a signed path cannot be widened into a neighbouring one.
func signedArtifactForURL(artifacts []CommandArtifactV1, rawURL string) (CommandArtifactV1, error) {
	url := strings.TrimSpace(rawURL)
	if url == "" {
		return CommandArtifactV1{}, fmt.Errorf("artifact url is required")
	}
	if len(artifacts) == 0 {
		return CommandArtifactV1{}, fmt.Errorf("command carries no signed artifacts; refusing to download %q", url)
	}
	for _, artifact := range artifacts {
		if artifact.URL != url {
			continue
		}
		if !sha256HexRe.MatchString(artifact.SHA256) {
			return CommandArtifactV1{}, fmt.Errorf("signed artifact for %q has a malformed digest", url)
		}
		if !keyIDRe.MatchString(artifact.KeyID) {
			return CommandArtifactV1{}, fmt.Errorf("signed artifact for %q is not attributable to a key", url)
		}
		if artifact.SizeBytes < 0 {
			return CommandArtifactV1{}, fmt.Errorf("signed artifact for %q has a negative size", url)
		}
		return artifact, nil
	}
	return CommandArtifactV1{}, fmt.Errorf("url %q is not present in the signed artifact list", url)
}

// verifySignedArtifact binds a params-carried digest and size to the signed
// record. The digest is mandatory: the whole point is that the bytes the agent
// verifies are the bytes the server signed for THAT url. A size of 0 means the
// producer pinned no length, so only the digest is compared.
func verifySignedArtifact(artifacts []CommandArtifactV1, rawURL, wantSHA256 string, wantSize int64) error {
	artifact, err := signedArtifactForURL(artifacts, rawURL)
	if err != nil {
		return err
	}
	if want := strings.ToLower(strings.TrimSpace(wantSHA256)); want != "" && want != artifact.SHA256 {
		return fmt.Errorf("digest for %q does not match the signed artifact", rawURL)
	}
	if wantSize > 0 && artifact.SizeBytes > 0 && wantSize != artifact.SizeBytes {
		return fmt.Errorf("size for %q does not match the signed artifact", rawURL)
	}
	return nil
}

// --- AG-002: the dry-run download gate -------------------------------------
//
// A signed dry run must not open a socket, and it must not be decided by
// anything other than the envelope's OUTER signed field. verifySignedArtifact
// is the AG-001 binding (the URL/digest/size/keyId must match a signed record);
// this wrapper is the AG-002 pre-gate in front of it: a dry run is refused
// BEFORE the artifact lookup, so a simulation can never be one refactor away
// from downloading and running third-party bytes.
//
// `dryRun` is passed in from the verified envelope by `execute`, which receives
// it from executeSignedEnvelope. A params key named "dryRun" never reaches here.
func refuseArtifactDownloadWhenDryRun(dryRun bool, rawURL string) error {
	if dryRun {
		return fmt.Errorf("signed dry run: refusing to download %q", rawURL)
	}
	return nil
}

// verifySignedArtifactForCommand is the gate every command-driven artifact
// download goes through: dry-run refusal first, then the AG-001 binding.
func verifySignedArtifactForCommand(dryRun bool, artifacts []CommandArtifactV1, rawURL, wantSHA256 string, wantSize int64) error {
	if err := refuseArtifactDownloadWhenDryRun(dryRun, rawURL); err != nil {
		return err
	}
	return verifySignedArtifact(artifacts, rawURL, wantSHA256, wantSize)
}

var msiShaRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// msiStageEnv is the seam for the MSI staging path, so the claim worth
// proving - that the file msiexec installs is inside an unpredictable 0700
// directory - is observable on a host that has no installer and no way to run
// one. The zero value is the production path: os.TempDir() as the parent, the
// real public-fallback download, real msiexec.
type msiStageEnv struct {
	// TempBase is the parent of the private staging directory; os.TempDir()
	// when empty. Only the parent is shared.
	TempBase string
	// Download fetches url to dst and returns the sha256 of the bytes written.
	Download func(dst, url string) (string, error)
	// Install runs the installer against a staged file.
	Install func(staged string) (string, int)
}

// installMsiFromURL installs a server-mirrored app installer with msiexec
// (the pkg_update equivalent of the wusa download path). The SHA-256 from the
// signed task params is MANDATORY (fail closed — never download and execute
// installer bytes without an integrity check) and only http(s) URLs are
// fetched. AG-001 adds the stronger requirement: the URL must match a record in
// the SIGNED artifact array, so a signed command cannot be turned into "fetch
// whatever this param points at". On success the transient copy is deleted with
// its staging directory (the server copy is durable iff the retention toggle is
// ON). Validation failures return before any download or exec, so they are
// unit-testable offline.
//
// This is the production entry point and the zero-value env; the staging seam
// lives in installMsiFromURLWithEnv.
func installMsiFromURL(msiURL string, params map[string]interface{}, artifacts ...[]CommandArtifactV1) (string, int) {
	return installMsiFromURLWithEnv(msiURL, params, msiStageEnv{}, artifacts...)
}

// installMsiFromURLWithEnv is installMsiFromURL with the downloader and the
// installer injected, so the staging contract is observable on a host that has
// no MSI to install.
func installMsiFromURLWithEnv(msiURL string, params map[string]interface{}, env msiStageEnv, artifacts ...[]CommandArtifactV1) (string, int) {
	sha, _ := params["msiSha256"].(string)
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !msiShaRe.MatchString(sha) {
		return "msi install refused: msiSha256 missing or malformed (signed task params required)", 1
	}
	if !strings.HasPrefix(msiURL, "http://") && !strings.HasPrefix(msiURL, "https://") {
		return "msi install refused: msiUrl must be http(s)", 1
	}
	var signed []CommandArtifactV1
	if len(artifacts) > 0 {
		signed = artifacts[0]
	}
	if err := verifySignedArtifact(signed, msiURL, sha, 0); err != nil {
		return "msi install refused: " + err.Error(), 1
	}
	// PRIVATE staging. The old path was
	// os.TempDir()/vmr-pkg-<sha[:16]>.msi - a PURE FUNCTION of a server-supplied
	// digest, in a shared directory, and the agent runs as SYSTEM here. That is
	// the strongest shape of the AG-011 defect among the four privileged
	// staging sites: no race to win, because the name is knowable the moment the
	// digest is. Whether that is exploitable on Windows depends on symlink/
	// junction semantics for the write and on the attacker being able to learn
	// the digest, neither of which is established; the code-design defect is
	// the certain part and this is its fix.
	//
	// Nothing depended on the old determinism: no manifest, cache key or
	// signed name anywhere in the repo references this file, and the digest
	// stays in the FILE name inside the private directory, so the staging path
	// in a log still identifies its artifact.
	dir, derr := privateStagingDir(env.TempBase)
	if derr != nil {
		return "msi install refused: " + derr.Error(), 1
	}
	// The whole directory goes on every exit path, including the download and
	// digest failures below. The server copy is durable iff the retention
	// toggle is ON, so nothing is lost by not keeping the transient copy.
	defer os.RemoveAll(dir)
	staged, perr := privateStagedPath(dir, "vmr-pkg-"+sha[:16]+".msi")
	if perr != nil {
		return "msi install refused: " + perr.Error(), 1
	}
	// Plain transport (public-fallback client): msiUrl is task-carried and may
	// be an external vendor host where the VMR pin fails closed — integrity
	// comes from the mandatory sha256 above, not the TLS pin.
	download := env.Download
	if download == nil {
		download = func(dst, url string) (string, error) {
			return downloadFileHashed(dst, url, 150*1024*1024)
		}
	}
	install := env.Install
	if install == nil {
		install = func(staged string) (string, int) {
			return runCmd(30*time.Minute, "msiexec", "/i", staged, "/quiet", "/norestart")
		}
	}
	got, err := download(staged, msiURL)
	if err != nil {
		os.Remove(staged)
		return fmt.Sprintf("msi download failed: %v", err), 1
	}
	if got != sha {
		os.Remove(staged)
		return fmt.Sprintf("msi sha256 mismatch: want %s got %s", sha, got), 1
	}
	out, code := install(staged)
	// 3010 = installed + reboot required (still a success — rebooting fleet
	// hosts is the operator's call; the pending-reboot collector surfaces it).
	//
	// AG-016: the code is PRESERVED rather than collapsed to 0 with the prose
	// appended. execute() derives the SIGNED rebootRequired field from the exit
	// code, and the server derives its own from `exitCode === 3010`, so
	// returning 0 here made the pending reboot invisible to every structured
	// consumer while the stdout note told the operator the opposite of what the
	// device page said.
	if isRebootSuccess(code) {
		os.Remove(staged)
		if norm, note := wusaExitCode(code); note != "" {
			return out + "\n" + note, norm
		}
		return out, code
	}
	return out, code
}

// --- software_remove: MSI registry fallback (mirror-staged apps) ---
//
// choco/winget only manage what they installed; an app placed by the
// mirrored-package path (or any MSI) is invisible to them but fully
// described by the Add/Remove Programs registry. normalizeAppName +
// pickMsiUninstallTarget are pure (unit-tested); msiUninstallByDisplayName
// wires them to real processes.

func normalizeAppName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// appNameMatch: boundary-safe bidirectional prefix matching on normalized
// app names. displayStartsWithName uses TOKEN boundaries (each consumed
// token of the display name must be fully covered), so name 'sudo' never
// matches display 'Sudoku 1.0' (token 'Sudoku' overshoots), while '7zip'
// matches '7-Zip 22.01 (x64)' (tokens 7+Zip). The reverse direction (the
// normalized display name is a full prefix of the requested name, e.g.
// 'Notepad++' for 'notepadplusplus') needs no boundary: the display is
// already complete.
func appNameMatch(display, norm string) bool {
	dn := normalizeAppName(display)
	if dn == "" || norm == "" {
		return false
	}
	if dn == norm {
		return true
	}
	if strings.HasPrefix(norm, dn) {
		return true
	}
	toks := regexp.MustCompile(`[^A-Za-z0-9]+`).Split(display, -1)
	acc := ""
	for _, tk := range toks {
		acc += normalizeAppName(tk)
		if acc == norm {
			return true
		}
		if len(acc) > len(norm) {
			return false
		}
	}
	return false
}

// pickMsiUninstallTarget selects the best entry ("id\tdisplayName" lines from
// the Uninstall registry) for a requested app name. Only WinInstaller GUID
// keys qualify (they are safe argv for msiexec /x). Matching is boundary-safe
// (see appNameMatch) with a >=4 normalized-char floor, so '7zip' hits
// '7-Zip 22.01 (x64)' and 'notepadplusplus' hits 'Notepad++' while 'sudo'
// never hits 'sudoku' and 'vlc' hits nothing. Shortest display wins.
func pickMsiUninstallTarget(name string, lines []string) (string, bool) {
	norm := normalizeAppName(name)
	if len(norm) < 4 {
		return "", false
	}
	guidRe := regexp.MustCompile(`^\{[0-9A-Fa-f][0-9A-Fa-f-]{4,}\}$`)
	best, bestId := "", ""
	for _, ln := range lines {
		parts := strings.SplitN(strings.TrimSpace(ln), "\t", 2)
		if len(parts) != 2 {
			continue
		}
		id, display := parts[0], parts[1]
		if !guidRe.MatchString(id) {
			continue
		}
		dn := normalizeAppName(display)
		if len(dn) >= 4 && appNameMatch(display, norm) {
			if best == "" || len(dn) < len(best) {
				best, bestId = dn, id
			}
		}
	}
	return bestId, bestId != ""
}

func msiUninstallByDisplayName(name string) (string, int) {
	ps := "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'," +
		"'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | " +
		"ForEach-Object { if ($_.PSChildName -and $_.DisplayName) { Write-Output ($_.PSChildName + [char]9 + $_.DisplayName) } }"
	out, code := runCmd(5*time.Minute, "powershell", "-NoProfile", "-Command", ps)
	if code != 0 {
		return "msi registry enumeration failed: " + out, 1
	}
	id, ok := pickMsiUninstallTarget(name, strings.Split(out, "\n"))
	if !ok {
		return "no MSI-tracked install found for " + name + " (managers and registry both missed)", 1
	}
	uout, ucode := runCmd(30*time.Minute, "msiexec", "/x", id, "/quiet", "/norestart")
	// AG-016: 3010 survives as 3010 - a successful uninstall that still owes a
	// reboot is not the same claim as a completed one.
	if isRebootSuccess(ucode) {
		if norm, note := wusaExitCode(ucode); note != "" {
			return uout + "\nmsiexec /x " + id + " uninstall ok\n" + note, norm
		}
		return uout + "\nmsiexec /x " + id + " uninstall ok", ucode
	}
	return uout + "\nmsiexec /x " + id + " failed", ucode
}
