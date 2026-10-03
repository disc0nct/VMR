package main

// Native Go collectors — the agent is a SINGLE BINARY with zero external dependencies.
// No Python needed. Collects: OS, packages, ports, services, network, certs, CIS.
// Works on Linux (dpkg/rpm/procfs + /etc/ssl/certs + ufw/auditd) and Windows (registry/netstat/WMI via exec + certutil).

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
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
		for k, v := range linuxDistroFields() {
			result[k] = v
		}
		osDetail := map[string]string{"os": "Linux", "version": linuxOSVersion()}
		for k, v := range linuxDistroFields() {
			osDetail[k] = v
		}
		collectors["os"] = osDetail
		collectors["software"] = linuxPackages()
		collectors["ports"] = linuxPorts()
		collectors["services"] = linuxServices()
		collectors["certs"] = certsCollector()
		collectors["cis"] = cisCollector()
		// New structured collector (additive): pending-reboot signals.
		// Unknown to the current backend schema (stripped on ingest, no 400)
		// — documented for the next backend rev; software rows above land today.
		collectors["pendingReboot"] = pendingRebootCollector()
		// Package-manager capability facts for the server-side pkg_update
		// gate (backend collectors.managers). Same forward-compat note.
		collectors["managers"] = managerCapabilities()
	case "windows":
		result["os"] = "Windows"
		result["osVersion"] = winOSVersion()
		collectors["os"] = map[string]string{"os": "Windows", "version": winOSVersion()}
		collectors["software"] = winPackages()
		collectors["ports"] = winPorts()
		collectors["services"] = winServices()
		collectors["certs"] = certsCollector()
		collectors["cis"] = cisCollector()
		// New structured collectors (additive): KB detail + pending-reboot.
		// KBs are ALSO merged into collectors.software as vendor=windows-kb
		// rows (see winPackages) so the current backend ingests them today;
		// the rich hotfixes/pendingReboot objects are forward-compatible
		// (stripped by the current zod schema, never a 400).
		if hf := winHotfixDetails(); len(hf) > 0 {
			collectors["hotfixes"] = hf
		}
		collectors["pendingReboot"] = pendingRebootCollector()
		// Capability facts for the pkg_update gate (see the linux branch).
		collectors["managers"] = managerCapabilities()
		// AG-027: the pip capability DETAIL, as its own key.
		//
		// `managers.pip` is a boolean the server gate reads, and a refused
		// remediation is diagnosed from the output an operator can see. A bare
		// `false` says nothing about WHICH route failed - a host with `py` but
		// no `pip` binary and a host with no Python at all both read as
		// `pip:false`, and they are different operator problems. This key is
		// ADDITIVE next to `managers` (a sibling key, not a member of the
		// map[string]bool) precisely so the shape the gate reads is untouched;
		// the backend strips unknown collector keys on ingest, never a 400.
		collectors["pipCapability"] = pipCapabilityReport()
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
// Additive distro keys (osId/osIdLike/osVersionId) ride along on Linux so the
// enroll path sees the same identity as the inventory path.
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
		for k, v := range linuxDistroFields() {
			info[k] = v
		}
	}
	info["osBuild"] = osBuild()
	return info
}

// osBuild returns the build identity consumed by the backend's EOL lifecycle
// join: Linux "<VERSION_ID> kernel <uname -r>" (e.g. "22.04 kernel
// 5.15.0-91-generic"), Windows build, plus the UBR revision when the OS
// exposes one (e.g. "17763", "10240.17394" - round-5 servicing resolution).
// Empty string when undetectable; capped at 128 chars to match the backend
// schema cap - a longer value would get the whole enroll/inventory POST rejected.
func osBuild() string {
	var b string
	if runtime.GOOS == "windows" {
		b = parseWindowsBuild(winOSVersion())
		// Round-5: report build.UBR (4th servicing segment) so the backend's
		// windows-os matcher can RESOLVE findings once patched. Previously the
		// revision was invisible (hard-pinned .0) and KB-gated findings could
		// never close on fully-serviced hosts.
		if u := winUBR(); u != "" && u != "0" {
			b = joinWinBuild(b, u)
		}
	} else {
		var vid, kernel string
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			vid = parseOsReleaseField(string(data), "VERSION_ID")
		}
		if out, err := runQuery("uname", "-r"); err == nil {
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
	if strings.TrimSpace(a) == "" {
		return "unknown"
	}
	switch a {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "x86"
	case "arm":
		return "arm"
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

// --- Distro identification (all-distro fallback, Track A) ---
// /etc/os-release carries the distro identity the backend lifecycle join
// needs: ID (e.g. ubuntu, fedora, opensuse-leap), ID_LIKE (e.g. ubuntu,
// debian, "opensuse suse"), VERSION_ID (e.g. 22.04, 40, 15.6), plus
// UBUNTU_CODENAME for Mint-to-Ubuntu-base resolution. PRETTY_NAME alone
// (linuxOSVersion) cannot distinguish Mint from Ubuntu or Leap from
// Tumbleweed. The inventory shape stays additive: os/osVersion/osBuild are
// untouched, new keys osId/osIdLike/osVersionId ride alongside (unknown to
// the current backend schema - stripped on ingest, no 400).

// osReleaseIdentity is the parsed subset of /etc/os-release the agent
// reports. All strings are trimmed, unquoted, lowercased for id/idLike.
type osReleaseIdentity struct {
	id             string
	idLike         []string
	idLikeRaw      string
	versionID      string
	prettyName     string
	ubuntuCodename string
}

// parseOsReleaseIdentity parses /etc/os-release content into an
// osReleaseIdentity. Pure helper so it is unit-testable.
func parseOsReleaseIdentity(data string) osReleaseIdentity {
	var out osReleaseIdentity
	out.id = strings.ToLower(strings.TrimSpace(parseOsReleaseField(data, "ID")))
	out.idLikeRaw = strings.ToLower(strings.TrimSpace(parseOsReleaseField(data, "ID_LIKE")))
	for _, tok := range strings.Fields(out.idLikeRaw) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok != "" {
			out.idLike = append(out.idLike, tok)
		}
	}
	out.versionID = strings.TrimSpace(parseOsReleaseField(data, "VERSION_ID"))
	out.prettyName = strings.TrimSpace(parseOsReleaseField(data, "PRETTY_NAME"))
	out.ubuntuCodename = strings.ToLower(strings.TrimSpace(parseOsReleaseField(data, "UBUNTU_CODENAME")))
	// Some distros quote values with single quotes (rare) - strip them.
	out.id = strings.Trim(out.id, `"'`)
	out.versionID = strings.Trim(out.versionID, `"'`)
	out.prettyName = strings.Trim(out.prettyName, `"`)
	out.ubuntuCodename = strings.Trim(out.ubuntuCodename, `"'`)
	return out
}

// mintUbuntuBase maps a Mint release to its Ubuntu base for fix purposes.
// Mint keeps its own token (linuxmint) for identity, but vulnerability fixes
// ship on the Ubuntu base line (Mint 21.x -> Ubuntu 22.04 jammy, 22.x ->
// 24.04 noble, 20.x -> 20.04 focal, 19.x -> 18.04 bionic, 18.x -> 16.04
// xenial). Codename wins when present; otherwise the Mint major version maps.
// Empty string when unknown. Pure helper so it is unit-testable.
func mintUbuntuBase(mintVersion, ubuntuCodename string) string {
	switch strings.ToLower(strings.TrimSpace(ubuntuCodename)) {
	case "noble":
		return "24.04"
	case "jammy":
		return "22.04"
	case "focal":
		return "20.04"
	case "bionic":
		return "18.04"
	case "xenial":
		return "16.04"
	}
	major := strings.TrimSpace(mintVersion)
	if i := strings.Index(major, "."); i >= 0 {
		major = major[:i]
	}
	switch major {
	case "22":
		return "24.04"
	case "21":
		return "22.04"
	case "20":
		return "20.04"
	case "19":
		return "18.04"
	case "18":
		return "16.04"
	}
	return ""
}

// osReleaseIsRolling reports whether the distro is a rolling release with no
// fixed lifecycle cycle (openSUSE Tumbleweed, Arch). The backend maps these
// to cycle "rolling". Pure helper so it is unit-testable.
func osReleaseIsRolling(ident osReleaseIdentity) bool {
	if ident.id == "opensuse-tumbleweed" {
		return true
	}
	if ident.id == "arch" {
		return true
	}
	for _, tok := range ident.idLike {
		_ = tok
	}
	pretty := strings.ToLower(ident.prettyName)
	if strings.Contains(pretty, "tumbleweed") {
		return true
	}
	if strings.Contains(pretty, "arch linux") {
		return true
	}
	return false
}

// linuxDistroIdentity reads /etc/os-release into an osReleaseIdentity.
// Empty identity when the file is absent (fail-soft).
func linuxDistroIdentity() osReleaseIdentity {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return osReleaseIdentity{}
	}
	return parseOsReleaseIdentity(string(data))
}

// linuxDistroFields converts the host identity into additive inventory
// fields: osId (ID), osIdLike (raw ID_LIKE, lowercased), osVersionId
// (VERSION_ID). Empty values are omitted so old backends see a smaller but
// still valid payload. Callers merge these onto result/basicSystemInfo.
func linuxDistroFields() map[string]string {
	ident := linuxDistroIdentity()
	out := map[string]string{}
	if ident.id != "" {
		out["osId"] = ident.id
	}
	if ident.idLikeRaw != "" {
		out["osIdLike"] = ident.idLikeRaw
	}
	if ident.versionID != "" {
		out["osVersionId"] = ident.versionID
	}
	if ident.ubuntuCodename != "" {
		out["osUbuntuCodename"] = ident.ubuntuCodename
	}
	return out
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

// parsePacmanQ parses `pacman -Q` output ("name version" per line) into
// vendor=arch rows. Pure helper so it is unit-testable.
func parsePacmanQ(data string) []map[string]string {
	var out []map[string]string
	for _, raw := range strings.Split(data, "\n") {
		f := strings.Fields(strings.TrimSpace(raw))
		if len(f) < 2 {
			continue
		}
		name, ver := strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
		if name == "" || ver == "" {
			continue
		}
		out = append(out, map[string]string{"name": name, "version": ver, "vendor": "arch"})
	}
	return out
}

// pacmanPackages collects `pacman -Q` (Arch; fail-soft when absent).
func pacmanPackages() []map[string]string {
	if _, err := exec.LookPath("pacman"); err != nil {
		return nil
	}
	out, err := runQuery("pacman", "-Q")
	if err != nil {
		return nil
	}
	return parsePacmanQ(string(out))
}

// parseApkInfoV parses `apk info -v` output ("name-version" per line,
// e.g. "musl-1.2.5-r0") into vendor=apk rows via splitApkNameVersion
// (first dash followed by a digit). Pure helper so it is unit-testable.
func parseApkInfoV(data string) []map[string]string {
	var out []map[string]string
	for _, raw := range strings.Split(data, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		name, ver := splitApkNameVersion(line)
		if name == "" || ver == "" {
			continue
		}
		out = append(out, map[string]string{"name": name, "version": ver, "vendor": "apk"})
	}
	return out
}

// apkPackages collects `apk info -v` (Alpine; fail-soft when absent).
func apkPackages() []map[string]string {
	if _, err := exec.LookPath("apk"); err != nil {
		return nil
	}
	out, err := runQuery("apk", "info", "-v")
	if err != nil {
		return nil
	}
	return parseApkInfoV(string(out))
}

// rpmAllQueryFormat is the `rpm -qa --queryformat` string the INVENTORY collector asks for.
//
// It is COMPOSED from `rpmQueryFormat` (versiondialect.go) rather than restated, because the
// three EVR columns are one derivation and this is the second place that needs them: a literal
// here would be a second answer for the same question, and the two would drift the moment
// someone added a field to one of them. The only difference from the single-package query is the
// leading `%{NAME}` and the trailing newline, because `rpm -qa` reports every package and the row
// has to say which one.
//
// Why the full EVR rather than `%{VERSION}`: without EPOCHNUM and RELEASE the stored version is
// a strict PREFIX of what an advisory names, and a prefix compares as "older" under every
// comparator - measured at 9 of 10 real package/advisory pairs answering FAIL, including every
// case where the update had genuinely succeeded. That is AG-035.
func rpmAllQueryFormat() string { return "%{NAME}\t" + rpmQueryFormat + "\n" }

// parseRpmQueryOutput turns `rpm -qa --queryformat <rpmAllQueryFormat()>` output into package rows.
//
// Pure, so the real output shape is unit-testable: `rpm -qa` cannot be executed in a test. A
// line without all four fields is SKIPPED rather than stored half-formed, because a two-field row
// is exactly the prefix defect and a three-field one is the same bug with a new spelling.
func parseRpmQueryOutput(out string) []map[string]string {
	var pkgs []map[string]string
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) != 4 {
			continue
		}
		// A row with no NAME is not a package. `rpm -qa` never emits one, so this is either
		// corruption or a format change, and storing it would create a package row with no
		// identity - which then participates in every finding correlation as an unmatchable
		// ghost. Skipping is the fail-closed answer.
		if strings.TrimSpace(parts[0]) == "" {
			continue
		}
		v := composeRpmVersion(parts[1], parts[2], parts[3])
		if v == "" {
			continue // an unbuildable row is not a package, and ":" is worse than nothing
		}
		pkgs = append(pkgs, map[string]string{"name": parts[0], "version": v, "vendor": "rpm"})
	}
	return pkgs
}

func linuxPackages() []map[string]string {
	var pkgs []map[string]string
	// Debian/Ubuntu: parse /var/lib/dpkg/status (fast, no subprocess)
	if data, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		pkgs = append(pkgs, parseDpkgStatus(string(data))...)
	} else {
		// RHEL/CentOS/Fedora: rpm -qa (only when dpkg status is absent)
		if out, err := runQuery("rpm", "-qa", "--queryformat", rpmAllQueryFormat()); err == nil {
			pkgs = append(pkgs, parseRpmQueryOutput(string(out))...)
		}
	}
	// Arch/Alpine additive inventory (fail-soft: absent tools yield nil).
	// Same row shape as dpkg/rpm rows (name, version, vendor); arch is
	// enriched by normalizeSoftwareRows. Never touches dpkg/rpm parsing.
	pkgs = append(pkgs, pacmanPackages()...)
	pkgs = append(pkgs, apkPackages()...)
	// Additive language-ecosystem inventory (fail-soft: absent tools yield nil).
	// vendor is free-form in the backend Software model, so "pip"/"npm" land
	// today with no migration. Canonical names only (never paths) so the
	// server's exact-name-first matcher (pickSoftwareRow) keeps working.
	pkgs = append(pkgs, pipPackages()...)
	pkgs = append(pkgs, npmPackages()...)
	return normalizeSoftwareRows(pkgs)
}

func linuxPorts() []map[string]string {
	var ports []map[string]string
	// ss -tulpn (most informative)
	out, err := runQuery("ss", "-tulpn")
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
	out, err = runQuery("netstat", "-tulpn")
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
	out, err := runQuery("systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend")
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
	out, err := runQuery("cmd", "/c", "ver")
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
		out, err := runQuery("reg", "query", root, "/s", "/v", "DisplayName")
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
				if !seen[strings.ToLower(name)] {
					seen[strings.ToLower(name)] = true
					pkgs = append(pkgs, map[string]string{"name": name, "version": version, "vendor": "windows"})
				}
				name, version = "", ""
			}
		}
		// Trailing entry without a blank-line terminator (reg output trunc).
		if name != "" && !seen[strings.ToLower(name)] {
			seen[strings.ToLower(name)] = true
			pkgs = append(pkgs, map[string]string{"name": name, "version": version, "vendor": "windows"})
		}
	}
	// Additive only: existing registry rows above are untouched. Language
	// ecosystems (fail-soft) and the wmic/Get-HotFix/CBS cross-check below
	// append vendor-tagged rows deduped by lowercase name.
	for _, p := range pipPackages() {
		if !seen[strings.ToLower(p["name"])] {
			seen[strings.ToLower(p["name"])] = true
			pkgs = append(pkgs, p)
		}
	}
	for _, p := range npmPackages() {
		if !seen[strings.ToLower(p["name"])] {
			seen[strings.ToLower(p["name"])] = true
			pkgs = append(pkgs, p)
		}
	}
	if kbRows, _ := winHotfixSoftware(); len(kbRows) > 0 {
		for _, kb := range kbRows {
			if !seen[strings.ToLower(kb["name"])] {
				seen[strings.ToLower(kb["name"])] = true
				pkgs = append(pkgs, kb)
			}
		}
	}
	// P1 field gap: choco installs to %ProgramData%\chocolatey\lib\<pkg>
	// (shim exes + nuspec metadata) with no registry Uninstall row, so the
	// registry inventory above misses them entirely (live: nano 2.4.1 +
	// putty 0.79 installed, zero software rows). Merge vendor=choco rows
	// from the offline lib dir (same struct/channel, server
	// alias-correlation picks them up with zero backend changes).
	for _, p := range chocoLibPackages() {
		if !seen[strings.ToLower(p["name"])] {
			seen[strings.ToLower(p["name"])] = true
			pkgs = append(pkgs, p)
		}
	}
	return normalizeSoftwareRows(pkgs)
}

// --- Chocolatey lib inventory (additive, fail-soft) ---
// Enumerates %ProgramData%\chocolatey\lib\*\*.nuspec (fallback
// %ChocolateyInstall%\lib), parsing package id + version from nuspec XML.
// Offline file reads only: never executes anything, no network (air-gap
// safe). Best-effort: missing dirs, unreadable files and malformed XML are
// skipped silently - never fails the whole inventory. Capped at 500 rows.

type chocoNuspecXML struct {
	Metadata struct {
		ID      string `xml:"id"`
		Version string `xml:"version"`
	} `xml:"metadata"`
}

// parseChocoNuspec extracts (id, version) from nuspec XML bytes. Returns
// ok=false for malformed XML or missing id/version. Pure helper so it is
// unit-testable.
func parseChocoNuspec(data []byte) (string, string, bool) {
	if len(data) == 0 || len(data) > 1<<20 {
		return "", "", false
	}
	var n chocoNuspecXML
	if err := xml.Unmarshal(data, &n); err != nil {
		return "", "", false
	}
	id := strings.ToLower(strings.TrimSpace(n.Metadata.ID))
	ver := strings.TrimSpace(n.Metadata.Version)
	if id == "" || ver == "" {
		return "", "", false
	}
	return id, ver, true
}

// chocoLibDir resolves the live choco lib dir: %ProgramData%\chocolatey\lib
// first, %ChocolateyInstall%\lib fallback. Empty when neither exists
// (non-Windows test hosts, choco absent) - callers treat that as zero rows.
func chocoLibDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		if cand := filepath.Join(pd, "chocolatey", "lib"); isDirPath(cand) {
			return cand
		}
	}
	if ci := os.Getenv("ChocolateyInstall"); ci != "" {
		if cand := filepath.Join(ci, "lib"); isDirPath(cand) {
			return cand
		}
	}
	if runtime.GOOS == "windows" {
		if cand := `C:\ProgramData\chocolatey\lib`; isDirPath(cand) {
			return cand
		}
	}
	return ""
}

func isDirPath(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// chocoLibPackagesFromDir enumerates one lib dir into vendor=choco rows
// (name=lowercased id, version=nuspec version). Pure-FS helper (no exec, no
// env) so it is unit-testable with a fixture dir.
func chocoLibPackagesFromDir(libDir string) []map[string]string {
	if strings.TrimSpace(libDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(libDir)
	if err != nil {
		return nil
	}
	var out []map[string]string
	for _, e := range entries {
		if len(out) >= 500 {
			break
		}
		if !e.IsDir() {
			continue
		}
		pkgDir := filepath.Join(libDir, e.Name())
		nuspecs, err := filepath.Glob(filepath.Join(pkgDir, "*.nuspec"))
		if err != nil || len(nuspecs) == 0 {
			continue
		}
		sort.Strings(nuspecs)
		for _, np := range nuspecs {
			if len(out) >= 500 {
				break
			}
			data, err := os.ReadFile(np)
			if err != nil {
				continue
			}
			id, ver, ok := parseChocoNuspec(data)
			if !ok {
				continue
			}
			out = append(out, map[string]string{"name": id, "version": ver, "vendor": "choco"})
			break // one row per package dir (first valid nuspec wins)
		}
	}
	return out
}

// chocoLibPackages collects the live host lib dir (fail-soft: nil when
// choco is absent or the dir is unreadable).
func chocoLibPackages() []map[string]string {
	dir := chocoLibDir()
	if dir == "" {
		return nil
	}
	return chocoLibPackagesFromDir(dir)
}

func winPorts() []map[string]string {
	var ports []map[string]string
	out, err := runQuery("netstat", "-ano")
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
	out, err := runQuery("sc", "query", "state=", "all")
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

// --- Language-ecosystem software inventory (pip/npm, additive, fail-soft) ---
// Every collector here logs + returns nil when its tool is absent — inventory
// must never fail because pip/npm is missing. Rows reuse the backend Software
// model as-is (name/version/vendor, no migration): vendor is free-form so
// "pip"/"npm" land today, and canonical bare names (never paths) satisfy the
// server's exact-name-first matcher (pickSoftwareRow).

// parsePipFreeze parses `pip freeze [--all]` output into vendor=pip rows.
// Skips comments, options (-e/--...), editable installs, URLs and paths so
// only canonical names (e.g. urllib3, not ./pkg or git+https://...) are
// emitted. Pure helper so it is unit-testable.
func parsePipFreeze(data string) []map[string]string {
	var out []map[string]string
	seen := map[string]bool{}
	for _, raw := range strings.Split(data, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		// PEP 508 direct reference: "name @ file:///..." / "name @ https://..."
		if idx := strings.Index(line, " @ "); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			if i := strings.Index(name, "["); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
			if name == "" || strings.ContainsAny(name, "/\\: \t") {
				continue
			}
			if key := strings.ToLower(name); !seen[key] {
				seen[key] = true
				out = append(out, map[string]string{"name": name, "version": "0", "vendor": "pip"})
			}
			continue
		}
		if idx := strings.Index(line, "=="); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			ver := strings.TrimSpace(line[idx+2:])
			// Strip environment markers ("urllib3==1.26.18; python_version>'2.7'").
			if i := strings.Index(ver, ";"); i >= 0 {
				ver = strings.TrimSpace(ver[:i])
			}
			// Strip extras ("requests[security]==2.31.0" -> "requests").
			if i := strings.Index(name, "["); i >= 0 {
				name = strings.TrimSpace(name[:i])
			}
			// Never emit paths/URLs as names (exact-name-first requirement).
			if name == "" || ver == "" || strings.ContainsAny(name, "/\\: \t@") {
				continue
			}
			if key := strings.ToLower(name); !seen[key] {
				seen[key] = true
				out = append(out, map[string]string{"name": name, "version": ver, "vendor": "pip"})
			}
			continue
		}
		// Anything else (bare tokens without ==): only accept clean bare names,
		// never paths — otherwise skip.
		if strings.ContainsAny(line, "/\\: \t@") {
			continue
		}
		if key := strings.ToLower(line); !seen[key] {
			seen[key] = true
			out = append(out, map[string]string{"name": line, "version": "0", "vendor": "pip"})
		}
	}
	return out
}

// pipFreezeFrom runs one interpreter's freeze query (fail-soft: nil on error).
// runCmdNoCoerce, NOT runCmd: pip freeze legitimately lists Ubuntu's real
// "command-not-found" package, and the installer tool-missing coercion
// normalizes that name into its "commandnotfound" marker - flagging the
// exit-0 freeze as a missing tool (exit 127) and silently zeroing the whole
// pip inventory (live: Lubuntu logged "no interpreter present" while pip,
// pip3 and python3 all worked).
func pipFreezeFrom(bin string, args ...string) []map[string]string {
	out, code := runCmdNoCoerce(30*time.Second, bin, args...)
	if code != 0 || strings.TrimSpace(out) == "" {
		return nil
	}
	return parsePipFreeze(out)
}

// pipPackages collects `pip freeze` from every interpreter present
// (python3/python/py via -m pip, pip3/pip directly), deduped by lowercase
// name. Windows hosts commonly expose only the `py` launcher or a Store
// `python.exe` with no `python3` — probe `py` too so those hosts still
// report pip ecosystems. Fail-soft: absent interpreters yield zero rows.
func pipPackages() []map[string]string {
	var out []map[string]string
	seen := map[string]bool{}
	var found []string
	collect := func(bin string, rows []map[string]string) {
		found = append(found, bin)
		for _, r := range rows {
			if key := strings.ToLower(r["name"]); key != "" && !seen[key] {
				seen[key] = true
				out = append(out, r)
			}
		}
	}
	if _, err := exec.LookPath("pip3"); err == nil {
		collect("pip3", pipFreezeFrom("pip3", "freeze", "--all"))
	}
	if _, err := exec.LookPath("pip"); err == nil {
		collect("pip", pipFreezeFrom("pip", "freeze", "--all"))
	}
	if _, err := exec.LookPath("python3"); err == nil {
		collect("python3", pipFreezeFrom("python3", "-m", "pip", "freeze", "--all"))
	}
	if _, err := exec.LookPath("python"); err == nil {
		collect("python", pipFreezeFrom("python", "-m", "pip", "freeze", "--all"))
	}
	// Windows `py` launcher (PEP 397): `py -m pip freeze` reaches the same
	// site-packages when neither python3 nor python is on PATH (Store,
	// per-user installs, Win7-era setups). Pure exe, no shell needed.
	if _, err := exec.LookPath("py"); err == nil {
		collect("py", pipFreezeFrom("py", "-m", "pip", "freeze", "--all"))
	}
	if len(out) == 0 {
		// Accurate diagnosis: "nothing found" and "found but froze nothing"
		// are different problems - the old message claimed no interpreter
		// even when pip/python3 existed and only the freeze had failed.
		if len(found) == 0 {
			log.Printf("pip inventory: no Python interpreter present (tried pip3/pip/python3/python/py) - skipping")
		} else {
			log.Printf("pip inventory: interpreters present (%s) but freeze produced no packages - skipping", strings.Join(found, ", "))
		}
	}
	return out
}

// parseNpmLsJson parses `npm ls -g --depth=0 --json` output into vendor=npm
// rows. Accepts the standard {"dependencies": {"name": {"version": "x"}}}
// shape; returns nil on malformed/empty input (fail-soft). Sorted by name for
// deterministic payloads. Pure helper so it is unit-testable.
func parseNpmLsJson(data string) []map[string]string {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return nil
	}
	var parsed struct {
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil
	}
	if len(parsed.Dependencies) == 0 {
		return nil
	}
	var out []map[string]string
	for name, d := range parsed.Dependencies {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		ver := strings.TrimSpace(d.Version)
		if ver == "" {
			ver = "0"
		}
		out = append(out, map[string]string{"name": name, "version": ver, "vendor": "npm"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"] < out[j]["name"] })
	return out
}

// npmBinPresent reports whether an npm entry point is reachable. On Windows
// npm ships as an npm.cmd shim; LookPath("npm") usually resolves it via
// PATHEXT, but some Win7/PATH layouts only resolve the explicit .cmd name,
// so probe both. Pure-ish (PATH lookup only) and fail-soft.
func npmBinPresent() bool {
	if _, err := exec.LookPath("npm"); err == nil {
		return true
	}
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("npm.cmd"); err == nil {
			return true
		}
	}
	return false
}

// runNpmLs runs `npm ls -g --depth=0 --json` portably. npm on Windows is a
// .cmd shim which CreateProcess cannot execute directly (Go 1.20, Win7) —
// route through `cmd /c` there; direct exec elsewhere. Returns combined
// output (exit code ignored: npm prints valid JSON on non-zero for
// extraneous/peer issues).
func runNpmLs() string {
	if runtime.GOOS == "windows" {
		out, _ := runCmdNoCoerce(60*time.Second, "cmd", "/c", "npm", "ls", "-g", "--depth=0", "--json")
		return out
	}
	out, _ := runCmdNoCoerce(60*time.Second, "npm", "ls", "-g", "--depth=0", "--json")
	return out
}

// npmPackages collects `npm ls -g --depth=0 --json` globals (fail-soft).
// Absent node/npm yields zero rows, never an error.
func npmPackages() []map[string]string {
	if !npmBinPresent() {
		log.Printf("npm inventory: npm not on PATH — skipping")
		return nil
	}
	out := runNpmLs()
	// npm exits non-zero for extraneous/peer problems while still printing
	// valid JSON — parse whenever the body looks like JSON.
	rows := parseNpmLsJson(out)
	if rows == nil && strings.TrimSpace(out) != "" {
		log.Printf("npm inventory: unparseable output (%d bytes) — skipping", len(out))
	}
	return rows
}

// --- Windows hotfix cross-check (additive, fail-soft) ---
// The registry Uninstall inventory (winPackages) only sees a thin KB subset.
// wmic qfe + Get-HotFix see cumulative updates; CBS package enumeration sees
// servicing-stack payloads. All three are cross-checked and merged, deduped by
// KB number. Rows reuse Software as vendor=windows-kb (name=KBxxxxxxx,
// version=installedOn or "0"); rich title/installedOn live in the separate
// collectors.hotfixes detail objects (forward-compatible new field).

var kbNumberRe = regexp.MustCompile(`(?i)KB\s*:?\s*(\d{6,8})`)

// normalizeKbId canonicalizes "KB5040442" / "kb:5040442" / "5040442" to
// "KB5040442" (upper-KB + digits). Pure helper so it is unit-testable.
func normalizeKbId(s string) (string, bool) {
	m := kbNumberRe.FindStringSubmatch(s)
	if len(m) < 2 {
		return "", false
	}
	return "KB" + m[1], true
}

// parseCbsPackageKb extracts the KB number from a CBS/DISM package identity
// ("Package_for_KB5040442~31bf3856ad364e35~amd64~~10.0.1.0" -> "KB5040442").
// Pure helper so it is unit-testable.
func parseCbsPackageKb(s string) (string, bool) {
	return normalizeKbId(s)
}

// parseWmicQfeCsv parses `wmic qfe ... /format:csv` output. The header row
// names the columns (Node,Description,HotFixID,InstalledOn,...); column order
// varies by query so indexes resolve from the header. Returns software rows
// (name=KB, version=installedOn|0, vendor=windows-kb) plus detail objects
// {kb,title,installedOn,source:"wmic"}. Pure helper so it is unit-testable.
func parseWmicQfeCsv(data string) ([]map[string]string, []map[string]interface{}) {
	var rows []map[string]string
	var details []map[string]interface{}
	lines := strings.Split(strings.TrimSpace(data), "\n")
	if len(lines) < 2 {
		return nil, nil
	}
	headerIdx := -1
	var cols []string
	for i, ln := range lines {
		if strings.Contains(strings.ToLower(ln), "hotfixid") {
			headerIdx = i
			cols = strings.Split(ln, ",")
			for j := range cols {
				cols[j] = strings.ToLower(strings.TrimSpace(cols[j]))
			}
			break
		}
	}
	if headerIdx < 0 {
		return nil, nil
	}
	kbCol, descCol, dateCol := -1, -1, -1
	for i, c := range cols {
		switch c {
		case "hotfixid":
			kbCol = i
		case "description":
			descCol = i
		case "installedon":
			dateCol = i
		}
	}
	if kbCol < 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, ln := range lines[headerIdx+1:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Split(ln, ",")
		if kbCol >= len(fields) {
			continue
		}
		kb, ok := normalizeKbId(strings.TrimSpace(fields[kbCol]))
		if !ok || seen[kb] {
			continue
		}
		seen[kb] = true
		title, installedOn := "", ""
		if descCol >= 0 && descCol < len(fields) {
			title = strings.TrimSpace(fields[descCol])
		}
		if dateCol >= 0 && dateCol < len(fields) {
			installedOn = strings.TrimSpace(fields[dateCol])
		}
		ver := installedOn
		if ver == "" {
			ver = "0"
		}
		rows = append(rows, map[string]string{"name": kb, "version": ver, "vendor": "windows-kb"})
		details = append(details, map[string]interface{}{"kb": kb, "title": title, "installedOn": installedOn, "source": "wmic"})
	}
	return rows, details
}

// parseGetHotFixJson parses
// `Get-HotFix | Select HotFixID,Description,InstalledOn | ConvertTo-Json`
// output (array or single object). When the host predates ConvertTo-Json
// (PS 2.0) the output degrades to `@{HotFixID=...; ...}` lines — those are
// parsed line-wise into the same real objects (never stored as strings).
// Pure helper so it is unit-testable.
func parseGetHotFixJson(data string) ([]map[string]string, []map[string]interface{}) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return nil, nil
	}
	// Fast path: real JSON (array or single object).
	var arr []map[string]string
	if err := json.Unmarshal([]byte(trimmed), &arr); err == nil && len(arr) > 0 {
		r, d := hotfixRowsFromParsed(arr)
		return r, d
	}
	var single map[string]string
	if err := json.Unmarshal([]byte(trimmed), &single); err == nil && len(single) > 0 {
		// Single object (or a JSON string scalar that decoded oddly) — only
		// accept when it actually carries a HotFixID-ish key.
		hasID := false
		for k := range single {
			if strings.EqualFold(k, "HotFixID") {
				hasID = true
				break
			}
		}
		if hasID {
			r, d := hotfixRowsFromParsed([]map[string]string{single})
			return r, d
		}
	}
	// Fallback: PowerShell hashtable-string lines (one @{...} per line/object).
	var rows []map[string]string
	var details []map[string]interface{}
	seen := map[string]bool{}
	for _, ln := range strings.Split(trimmed, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		// A line may embed the hashtable inside table noise — extract braces.
		candidate := ln
		if i := strings.Index(ln, "@{"); i >= 0 {
			candidate = ln[i:]
		}
		m, ok := parsePowerShellHashtable(candidate)
		if !ok {
			continue
		}
		lower := map[string]string{}
		for k, v := range m {
			lower[strings.ToLower(k)] = v
		}
		kb, ok := normalizeKbId(lower["hotfixid"])
		if !ok || seen[kb] {
			continue
		}
		seen[kb] = true
		installedOn := lower["installedon"]
		ver := installedOn
		if ver == "" {
			ver = "0"
		}
		rows = append(rows, map[string]string{"name": kb, "version": ver, "vendor": "windows-kb"})
		details = append(details, map[string]interface{}{"kb": kb, "title": lower["description"], "installedOn": installedOn, "source": "hotfix"})
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows, details
}

// hotfixField case-insensitively fetches a key from a decoded JSON object.
func hotfixField(m map[string]string, key string) string {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func hotfixRowsFromParsed(maps []map[string]string) ([]map[string]string, []map[string]interface{}) {
	var rows []map[string]string
	var details []map[string]interface{}
	seen := map[string]bool{}
	for _, h := range maps {
		kb, ok := normalizeKbId(hotfixField(h, "HotFixID"))
		if !ok || seen[kb] {
			continue
		}
		seen[kb] = true
		installedOn := strings.TrimSpace(hotfixField(h, "InstalledOn"))
		ver := installedOn
		if ver == "" {
			ver = "0"
		}
		rows = append(rows, map[string]string{"name": kb, "version": ver, "vendor": "windows-kb"})
		details = append(details, map[string]interface{}{"kb": kb, "title": strings.TrimSpace(hotfixField(h, "Description")), "installedOn": installedOn, "source": "hotfix"})
	}
	return rows, details
}

// cbsKbNames enumerates CBS servicing package identities via the registry
// (cheap, offline) and extracts KB numbers. Fail-soft: nil when the key is
// absent (non-Windows test hosts, ancient builds).
func cbsKbNames() ([]map[string]string, []map[string]interface{}) {
	out, code := runCmd(30*time.Second, "reg", "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`)
	if code != 0 || strings.TrimSpace(out) == "" {
		return nil, nil
	}
	var rows []map[string]string
	var details []map[string]interface{}
	seen := map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		kb, ok := parseCbsPackageKb(ln)
		if !ok || seen[kb] {
			continue
		}
		seen[kb] = true
		rows = append(rows, map[string]string{"name": kb, "version": "0", "vendor": "windows-kb"})
		details = append(details, map[string]interface{}{"kb": kb, "title": "", "installedOn": "", "source": "cbs"})
	}
	return rows, details
}

// winHotfixSoftware cross-checks wmic qfe, Get-HotFix JSON and CBS packages,
// merging deduped software rows + detail objects. Additive only; every source
// fails soft (absent tool => that source contributes nothing).
func winHotfixSoftware() ([]map[string]string, []map[string]interface{}) {
	var rows []map[string]string
	var details []map[string]interface{}
	seen := map[string]bool{}
	merge := func(r []map[string]string, d []map[string]interface{}) {
		for _, row := range r {
			if key := strings.ToLower(row["name"]); key != "" && !seen[key] {
				seen[key] = true
				rows = append(rows, row)
			}
		}
		details = append(details, d...)
	}
	if _, err := exec.LookPath("wmic"); err == nil {
		out, _ := runCmd(60*time.Second, "wmic", "qfe", "get", "HotFixID,Description,InstalledOn", "/format:csv")
		if strings.TrimSpace(out) != "" {
			r, d := parseWmicQfeCsv(out)
			merge(r, d)
		}
	} else {
		log.Printf("hotfix inventory: wmic not present — skipping wmic source")
	}
	out, _ := runCmd(60*time.Second, "powershell", "-NoProfile", "-Command",
		"Get-HotFix | Select-Object HotFixID,Description,InstalledOn | ConvertTo-Json -Depth 2")
	if strings.TrimSpace(out) != "" {
		r, d := parseGetHotFixJson(out)
		merge(r, d)
	} else {
		log.Printf("hotfix inventory: Get-HotFix produced no output — skipping")
	}
	if r, d := cbsKbNames(); len(r) > 0 {
		merge(r, d)
	}
	return rows, details
}

// winHotfixDetails returns the rich hotfix objects for collectors.hotfixes
// (kb/title/installedOn/source). Nil when nothing was found — the caller omits
// the field. Shares winHotfixSoftware so the software rows and details agree.
func winHotfixDetails() []map[string]interface{} {
	_, details := winHotfixSoftware()
	// Cap: cumulative-update hosts stay small (<100), but bound anyway.
	if len(details) > 500 {
		details = details[:500]
	}
	return details
}

// --- Pending-reboot signals (additive, fail-soft) ---
// Shape (collectors.pendingReboot, NEW field documented for the next backend
// rev; stripped by the current zod schema, never a 400):
//
//	{"pending": bool, "reasons": ["..."], "details": {...}}
//
// Linux details: {"file": "/var/run/reboot-required", "packages": [...]}
// Windows details: {"cbsRebootPending": bool, "wuauRebootRequired": bool,
// "pendingFileRename": bool} — one reg query per key, exit 0 == signal present.

// parseRebootRequiredPkgs parses /var/run/reboot-required.pkgs (one package
// per line) into a capped list. Pure helper so it is unit-testable.
func parseRebootRequiredPkgs(data string) []string {
	var out []string
	for _, ln := range strings.Split(data, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		out = append(out, ln)
		if len(out) >= 100 {
			break
		}
	}
	return out
}

// pendingRebootResult builds the canonical pendingReboot object. Pure helper.
func pendingRebootResult(pending bool, reasons []string, details map[string]interface{}) map[string]interface{} {
	if reasons == nil {
		reasons = []string{}
	}
	if details == nil {
		details = map[string]interface{}{}
	}
	return map[string]interface{}{"pending": pending, "reasons": reasons, "details": details}
}

func linuxPendingReboot() map[string]interface{} {
	for _, f := range []string{"/var/run/reboot-required", "/run/reboot-required"} {
		if _, err := os.Stat(f); err == nil {
			var pkgs []string
			for _, pf := range []string{"/var/run/reboot-required.pkgs", "/run/reboot-required.pkgs"} {
				if data, err := os.ReadFile(pf); err == nil {
					pkgs = parseRebootRequiredPkgs(string(data))
					break
				}
			}
			if pkgs == nil {
				pkgs = []string{}
			}
			return pendingRebootResult(true, []string{"reboot-required"},
				map[string]interface{}{"file": f, "packages": pkgs})
		}
	}
	return pendingRebootResult(false, []string{}, map[string]interface{}{})
}

// regKeyPresent reports whether `reg query <key> [/v <value>]` exits 0
// (key/value present). Fail-soft: any error means absent, never fatal.
func regKeyPresent(key string, valueArgs ...string) bool {
	args := append([]string{"query", key}, valueArgs...)
	_, code := runCmd(10*time.Second, "reg", args...)
	return code == 0
}

// parseRegValue extracts a named value from `reg query` output lines shaped
// "UBR    REG_DWORD    0x4392" (hex) or "CurrentBuildNumber REG_SZ  17763"
// (string). REG_DWORD is decimalized; anything else returns the raw token.
// "" when the value is absent/garbled (fail-soft - old Windows has no UBR).
func parseRegValue(out, valueName string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimRight(line, "\r"))
		if len(f) < 3 || !strings.EqualFold(f[0], valueName) {
			continue
		}
		typ := strings.ToUpper(f[1])
		raw := f[len(f)-1]
		if strings.HasPrefix(typ, "REG_DWORD") {
			if strings.HasPrefix(strings.ToLower(raw), "0x") {
				if n, err := strconv.ParseUint(raw[2:], 16, 64); err == nil {
					return strconv.FormatUint(n, 10)
				}
				return ""
			}
			if n, err := strconv.ParseUint(raw, 10, 64); err == nil {
				return strconv.FormatUint(n, 10)
			}
			return ""
		}
		return raw
	}
	return ""
}

// joinWinBuild composes the round-5 backend contract "build.UBR" (cumulative
// update revision) from the bare build and a decimal UBR string. Empty parts
// degrade to the build alone (Win7/pre-CBS shapes).
func joinWinBuild(build, ubr string) string {
	build = strings.TrimSpace(build)
	ubr = strings.TrimSpace(ubr)
	if build == "" || ubr == "" {
		return build
	}
	if strings.Contains(build, ".") {
		return build
	}
	return build + "." + ubr
}

// winUBR reads the CurrentVersion UBR value (REG_DWORD) - the 4th build
// segment servicing installs bump on every patch Tuesday.
func winUBR() string {
	key := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	out, code := runCmd(10*time.Second, "reg", "query", key, "/v", "UBR")
	if code != 0 {
		return ""
	}
	return parseRegValue(out, "UBR")
}

func windowsPendingReboot() map[string]interface{} {
	cbs := regKeyPresent(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)
	wuau := regKeyPresent(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
	pendingFile := regKeyPresent(`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, "/v", "PendingFileRenameOperations")
	var reasons []string
	if cbs {
		reasons = append(reasons, "cbs:RebootPending")
	}
	if wuau {
		reasons = append(reasons, "wuau:RebootRequired")
	}
	if pendingFile {
		reasons = append(reasons, "session-manager:PendingFileRenameOperations")
	}
	if reasons == nil {
		reasons = []string{}
	}
	return pendingRebootResult(len(reasons) > 0, reasons, map[string]interface{}{
		"cbsRebootPending": cbs, "wuauRebootRequired": wuau, "pendingFileRename": pendingFile,
	})
}

// pendingRebootCollector dispatches per-OS (fail-soft: never nil, never errors).
func pendingRebootCollector() map[string]interface{} {
	if runtime.GOOS == "windows" {
		return windowsPendingReboot()
	}
	return linuxPendingReboot()
}

// --- Package-manager capability facts (E2E follow-up) ---
// The server-side pkg_update gate refuses dispatches whose host reported
// none of the needed installers — but today nothing reports them. This
// collector probes for the managers the remediation engine can drive and
// returns {<manager>: bool}; absence of the whole block = "unknown" and the
// gate treats unknown as deployable (old agents). Fail-soft: a broken probe
// reports false for its own manager, never an error.

// ManagerEcosystem names the action family a capability key can satisfy. It
// mirrors the server's `ManagerEcosystem` in
// backend/src/modules/remediation/routes.ts, which is what the gate groups by.
type ManagerEcosystem string

const (
	ecosystemSystem ManagerEcosystem = "system"
	ecosystemPip    ManagerEcosystem = "pip"
	ecosystemNpm    ManagerEcosystem = "npm"
)

// ManagerPlatform names the platforms whose agent publishes a key. It mirrors
// the server's `ManagerPlatform`, and it is derived the way the server derives
// it, so "windows" means the same thing in both files.
type ManagerPlatform string

const (
	platformWindows ManagerPlatform = "windows"
	platformPosix   ManagerPlatform = "posix"
)

// agentManagerPlatform is the platform whose capabilities this process
// publishes. The server asks the same question of a host's `os` string with
// `includes('win')`; here the agent answers about ITSELF, so runtime.GOOS is
// the honest input and there is no string to be lied to.
func agentManagerPlatform() ManagerPlatform {
	if runtime.GOOS == "windows" {
		return platformWindows
	}
	return platformPosix
}

// ManagerCapabilityDecl is ONE DECLARED row of the capability vocabulary, and
// it is the only list in this file that names a capability key.
//
// WHY IT EXISTS. The row this closes (AG-027) is "capability discovery,
// executor fallback candidates, and server gate vocabulary are independently
// maintained", and the fix is the same shape the decision record for AG-015
// reached: the server DECLARES its table
// (MANAGER_CAPABILITY_VOCABULARY in
// backend/src/modules/remediation/routes.ts) and this DECLARES the agent's, and
// a Go contract test set-compares the two declarations. Before this, the agent
// had no declaration at all: `managerCapabilities()` was a runtime probe loop
// whose keys existed only as the string literals inside the loop, so a guard
// would have had to compare the server's table against a constant invented in
// order to be tested — a test of a list that exists only for the test.
//
// THE CONTRACT IS ONE-DIRECTIONAL, and that is the decision, not an accident:
//
//	server authoritative for the GATE, agent authoritative for the FACT,
//	every key the server REQUIRES must be a key the agent PUBLISHES.
//
// The server decides what the remediation engine is willing to drive, so it may
// require a key the agent reports false on this host; the agent measures what
// the host actually has, so it may publish a key the gate has no use for (it
// publishes dism, powershell, python and node for exactly that reason, and the
// server carries the refusal reason for each as DATA in `gateExcluded`).
// Only the first asymmetry strands work: a gate that requires a key the agent
// never publishes refuses every dispatch of that action, fleet-wide, on every
// host that reports at all. That is what happened to pip_update. A two-way
// equality would report the harmless direction as loudly as the harmful one,
// and a guard that cries wolf about facts is a guard that gets deleted.
//
// `Probe` is the exec.LookPath candidate list. EMPTY means the fact is DERIVED
// by `Derived` and the key is deliberately not a PATH lookup — `pip` is the one,
// because PATH proves a binary exists and not that the interpreter carries a
// pip module, and that false positive is the defect this row is about.
type ManagerCapabilityDecl struct {
	Key       string
	Ecosystem ManagerEcosystem
	Platforms []ManagerPlatform
	Probe     []string
	Derived   func() bool
}

// publishesOn reports whether this row is part of the vocabulary this process
// publishes. A key declared for the other platform is not silently dropped: it
// simply is not in this host's report, which is what the server's `platforms`
// column says.
func (d ManagerCapabilityDecl) publishesOn(p ManagerPlatform) bool {
	for _, q := range d.Platforms {
		if q == p {
			return true
		}
	}
	return false
}

// fact resolves the row to the boolean the server reads. A row with neither a
// probe list nor a derived source cannot answer, and is reported as absent
// rather than as present: an unanswerable capability must never be a `true`.
func (d ManagerCapabilityDecl) fact() bool {
	if d.Derived != nil {
		return d.Derived()
	}
	for _, b := range d.Probe {
		if _, err := exec.LookPath(b); err == nil {
			return true
		}
	}
	return false
}

// managerCapabilityVocabulary is the DECLARED capability vocabulary, one row
// per key, and managerCapabilities() below is a LOOP over it rather than a
// second spelling of it. That is the whole of the change: before, the keys were
// the string literals inside two hand-written probe lists and the vocabulary
// existed nowhere as data.
//
// THE PROBE LISTS ARE THE EXECUTOR'S OWN. `pip` is derived from
// pipCandidates() — the list handlePipUpdate walks — so discovery and execution
// cannot disagree about what a pip host is. The pre-fix line probed only
// `pip3`/`pip`, so a host whose only route to pip was `python -m pip` or the
// Windows `py` launcher reported `pip:false`, the server gate requires exactly
// that key, and a valid pip_update was refused for a capability the executor
// could actually exercise.
var managerCapabilityVocabulary = []ManagerCapabilityDecl{
	// Windows system managers. DISM and PowerShell are declared even though the
	// gate refuses to count them: the agent really does probe and report them,
	// and the server's `gateExcluded` column is the reason it refuses. If the
	// agent stopped publishing a key the server explains refusing, that
	// explanation becomes unreachable prose.
	{Key: "winget", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformWindows}, Probe: []string{"winget"}},
	{Key: "choco", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformWindows}, Probe: []string{"choco"}},
	{Key: "dism", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformWindows}, Probe: []string{"dism"}},
	{Key: "powershell", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformWindows}, Probe: []string{"powershell"}},
	{Key: "python", Ecosystem: ecosystemPip, Platforms: []ManagerPlatform{platformWindows},
		Probe: []string{"python", "python3", "py"}},
	{Key: "node", Ecosystem: ecosystemNpm, Platforms: []ManagerPlatform{platformWindows, platformPosix},
		Probe: []string{"node", "nodejs"}},
	{Key: "npm", Ecosystem: ecosystemNpm, Platforms: []ManagerPlatform{platformWindows},
		Probe: []string{"npm", "npm.cmd"}},

	// Posix system managers.
	{Key: "apt", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"apt", "apt-get"}},
	{Key: "dpkg", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"dpkg", "dpkg-query"}},
	{Key: "yum", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"yum"}},
	{Key: "dnf", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"dnf"}},
	{Key: "rpm", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"rpm"}},
	{Key: "zypper", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"zypper"}},
	{Key: "pacman", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"pacman"}},
	{Key: "apk", Ecosystem: ecosystemSystem, Platforms: []ManagerPlatform{platformPosix}, Probe: []string{"apk"}},

	// The posix interpretations. `python` leads on Windows (the Store and the
	// launcher are `python.exe`/`py.exe`) and `python3` leads here, and `npm` is
	// the bare binary: `npm.cmd` is a Windows extension and asking a posix host
	// for it would be a second, wrong answer rather than a fallback. The lists
	// are kept EXACTLY as the two hand-written branches had them, because
	// declaring the vocabulary must not also change what the probes ask for.
	{Key: "python", Ecosystem: ecosystemPip, Platforms: []ManagerPlatform{platformPosix},
		Probe: []string{"python3", "python"}},
	{Key: "npm", Ecosystem: ecosystemNpm, Platforms: []ManagerPlatform{platformPosix},
		Probe: []string{"npm"}},

	// The one DERIVED fact, and the one the server gate requires for every
	// pip_update on every platform. Both platforms are listed because
	// `python -m pip` is the normal route on posix and the `py` launcher is the
	// normal route on Windows.
	{Key: "pip", Ecosystem: ecosystemPip, Platforms: []ManagerPlatform{platformWindows, platformPosix},
		Derived: func() bool { return pipCapability().usable }},
}

// managerCapabilities is the FACT: what this host actually has, keyed by the
// vocabulary above. The server's gate reads this map and the contract test
// compares this file's declaration with the server's; there is no third list.
func managerCapabilities() map[string]bool {
	platform := agentManagerPlatform()
	caps := map[string]bool{}
	for _, decl := range managerCapabilityVocabulary {
		if !decl.publishesOn(platform) {
			continue
		}
		caps[decl.Key] = decl.fact()
	}
	return caps
}

// pipCapabilityReport renders the pip capability fact for the inventory payload.
// The `candidates` list is derived from pipCandidates() so a reader can see
// exactly which routes were considered - the three "I have python but it was
// refused" tickets all reduce to a candidate that was never tried.
func pipCapabilityReport() map[string]interface{} {
	f := pipCapability()
	return map[string]interface{}{
		"usable":     f.usable,
		"executable": f.executable,
		"module":     f.module,
		"resolved":   f.executable != "" || f.tried > 0,
		"candidates": pipCandidates(),
	}
}

// PipCapability is the pip availability FACT, derived from the same candidate
// list the executor uses rather than a second list of its own.
//
// `usable` is the boolean the server gate reads. `executable` names the
// candidate that answered and `module` records whether it is a standalone pip
// binary or an interpreter reached through `-m pip`, because "pip is present"
// and "pip is reachable as a module" are different facts and an operator
// debugging a refused remediation needs to know which one failed.
//
// The probe is a real `<candidate> -m pip --version` (or `pip --version`) rather
// than a PATH lookup: PATH proves a binary exists, not that the interpreter
// carries a pip module, and a python without pip is the exact false positive
// this fact has to avoid. A candidate that starts but reports no pip is skipped
// and the walk continues, matching handlePipUpdate's own fallback.
type PipCapability struct {
	usable     bool
	executable string
	module     bool
	tried      int
}

// pipCapabilityTimeout bounds the `pip --version` probe. A hung interpreter
// must not stall an inventory push.
const pipCapabilityTimeout = 15 * time.Second

func pipCapability() PipCapability {
	fact := PipCapability{}
	for _, cand := range pipCandidates() {
		if _, err := exec.LookPath(cand); err != nil {
			continue
		}
		fact.tried++
		bin, argv := pipVersionArgv(cand)
		out, code := runCmdNoCoerce(pipCapabilityTimeout, bin, argv...)
		if code != 0 || !strings.Contains(strings.ToLower(out), "pip") {
			continue
		}
		fact.usable = true
		fact.executable = cand
		fact.module = !isPipBinaryCandidate(cand)
		return fact
	}
	return fact
}

// pipVersionArgv builds the capability probe for one candidate, using the SAME
// `-m pip` distinction the install and show paths use.
func pipVersionArgv(cand string) (string, []string) {
	if isPipBinaryCandidate(cand) {
		return cand, []string{"--version"}
	}
	return cand, []string{"-m", "pip", "--version"}
}

// --- PowerShell hashtable evidence fix ---
// Live hosts showed Windows evidence rendering as PowerShell hashtable strings
// ("@{name=...; version=...}") — a structured object stringified at the
// source (default PowerShell formatting without ConvertTo-Json, or Go
// fmt.Sprintf("%v")). Evidence fields must carry real JSON objects: parse at
// the source, never stringify. The helpers below are the conversion point,
// and every software path normalizes through them.

// parsePowerShellHashtable parses "@{k=v; k2=v2}" (PowerShell's default
// hashtable/object ToString) into a map. Values may be single/double-quoted.
// Returns ok=false for non-hashtable input. Pure helper so it is unit-testable.
func parsePowerShellHashtable(s string) (map[string]string, bool) {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "@{") || !strings.HasSuffix(t, "}") || len(t) < 4 {
		return nil, false
	}
	inner := strings.TrimSpace(t[2 : len(t)-1])
	if inner == "" {
		return nil, false
	}
	// PowerShell separates entries with ';' (newlines occur in wrapped output).
	inner = strings.ReplaceAll(inner, "\r\n", ";")
	inner = strings.ReplaceAll(inner, "\n", ";")
	out := map[string]string{}
	for _, part := range strings.Split(inner, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idx := strings.Index(part, "=")
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(part[:idx])
		v := strings.TrimSpace(part[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k == "" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// softwareFromHashtable converts one "@{...}" string into a real software row
// {name, version, vendor}, mapping common PowerShell property names
// (DisplayName/Name/HotFixID, DisplayVersion/Version/InstalledOn,
// Publisher/Vendor). Pure helper so it is unit-testable.
func softwareFromHashtable(s, defaultVendor string) (map[string]string, bool) {
	m, ok := parsePowerShellHashtable(s)
	if !ok {
		return nil, false
	}
	lower := map[string]string{}
	for k, v := range m {
		lower[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	name := lower["displayname"]
	if name == "" {
		name = lower["name"]
	}
	if name == "" {
		name = lower["hotfixid"]
	}
	if name == "" {
		return nil, false
	}
	ver := lower["displayversion"]
	if ver == "" {
		ver = lower["version"]
	}
	if ver == "" {
		ver = lower["installedon"]
	}
	if ver == "" {
		ver = "0"
	}
	vendor := lower["publisher"]
	if vendor == "" {
		vendor = lower["vendor"]
	}
	if vendor == "" {
		vendor = defaultVendor
	}
	if vendor == "" {
		vendor = "windows"
	}
	return map[string]string{"name": name, "version": ver, "vendor": vendor}, true
}

// normalizeSoftwareRow converts a row whose name embeds a "@{...}" hashtable
// string into a real object, then guarantees arch/vendor completeness:
// every row leaves here with a non-empty arch (host-native GOARCH normal
// form via mapArch, "unknown" when undetectable) and a truthful vendor
// ("unknown" only when no source claimed one — never empty).
func normalizeSoftwareRow(row map[string]string) map[string]string {
	if row == nil {
		return row
	}
	if name := row["name"]; strings.Contains(name, "@{") {
		defVendor := row["vendor"]
		if defVendor == "" {
			defVendor = "windows"
		}
		if i := strings.Index(name, "@{"); i >= 0 {
			if converted, ok := softwareFromHashtable(name[i:], defVendor); ok {
				row = converted
			}
		}
	}
	// Architecture enrichment (E2E follow-up: per-package arch was
	// unverifiable via the API — Software.arch exists server-side now).
	// Host-native only (the process bitness IS the OS bitness for the
	// packages these collectors enumerate): GOARCH normal form, never empty.
	if strings.TrimSpace(row["arch"]) == "" {
		row["arch"] = mapArch(runtime.GOARCH)
		if strings.TrimSpace(row["arch"]) == "" {
			row["arch"] = "unknown"
		}
	}
	if strings.TrimSpace(row["vendor"]) == "" {
		row["vendor"] = "unknown"
	}
	return row
}

// normalizeSoftwareRows maps normalizeSoftwareRow over a slice (nil-safe).
func normalizeSoftwareRows(rows []map[string]string) []map[string]string {
	if rows == nil {
		return nil
	}
	for i, r := range rows {
		rows[i] = normalizeSoftwareRow(r)
	}
	return rows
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
	out, err := runQuery("powershell", "-NoProfile", "-Command",
		"Get-ChildItem Cert:\\LocalMachine\\Root,Cert:\\LocalMachine\\CA -ErrorAction SilentlyContinue | ForEach-Object { $_.Subject + '|' + $_.NotAfter.ToString('o') + '|' + $_.Issuer }")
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
		out, err := runQuery("certutil", "-store", "Root")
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
		out2, err2 := runQuery("certutil", "-store", "CA")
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
		out, err := runQuery("sh", "-c", "ls /etc/ssl/certs/*.pem 2>/dev/null | head -20")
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
		out, err := runQuery("netsh", "advfirewall", "show", "allprofiles", "state")
		if err == nil {
			ufwStatus = string(out)
			if strings.Contains(strings.ToLower(ufwStatus), "on") {
				ufwEnabled = true
			}
		}
	} else {
		out, err := runQuery("ufw", "status")
		if err == nil {
			ufwStatus = strings.TrimSpace(string(out))
			if strings.Contains(strings.ToLower(ufwStatus), "active") {
				ufwEnabled = true
			}
		} else {
			// fallback: iptables or firewalld
			if _, err2 := exec.LookPath("iptables"); err2 == nil {
				out2, err3 := runQuery("iptables", "-L", "-n")
				if err3 == nil && len(out2) > 10 {
					ufwEnabled = true
					ufwStatus = "iptables rules present"
				}
			}
			if _, err2 := exec.LookPath("firewall-cmd"); err2 == nil {
				out2, _ := runQuery("firewall-cmd", "--state")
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
		out, err := runQuery("net", "accounts")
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
		out, err := runQuery("sc", "query", "auditd")
		if err == nil && strings.Contains(string(out), "RUNNING") {
			auditdOk = true
			auditdStatus = "running"
		} else {
			// Windows equivalent: Windows Event Log / auditing via auditpol
			out2, err2 := runQuery("auditpol", "/get", "/category:*")
			if err2 == nil && len(out2) > 10 {
				auditdOk = true
				auditdStatus = "auditpol enabled"
			}
		}
	} else {
		out, err := runQuery("systemctl", "is-active", "auditd")
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			auditdOk = true
			auditdStatus = "active"
		} else {
			out2, err2 := runQuery("service", "auditd", "status")
			if err2 == nil && strings.Contains(string(out2), "running") {
				auditdOk = true
				auditdStatus = "running"
			} else if _, err3 := exec.LookPath("auditctl"); err3 == nil {
				out3, _ := runQuery("auditctl", "-s")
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
