package main

// --- Posture auditing (Lynis on Linux/macOS, Apotrope on Windows) ---
// Read-only auditors provisioned from the server mirror (the trivy
// distribution model: manifest -> sha-pinned download), run on a daily
// ticker and on-demand (posture_audit command). ONLY their machine-readable
// reports are ingested - never their remediation commands (Apotrope v0.2.0
// disclosed past destructive bugs in its own copy-paste fixes; Lynis
// suggestions are advice, not actions).

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// postureFinding is one audit result row (aligned with the backend
// PostureFinding schema).
type postureFinding struct {
	CheckID    string `json:"checkId"`
	Title      string `json:"title"`
	Severity   string `json:"severity"` // high | medium | low | info
	Status     string `json:"status"`   // fail | warn
	CISID      string `json:"cisId,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
}

// postureReport is the payload pushed to POST /api/v1/agents/:id/posture.
type postureReport struct {
	Tool        string           `json:"tool"` // lynis | apotrope
	ToolVersion string           `json:"toolVersion"`
	Score       int              `json:"score"` // 0-100, higher = more hardened
	Grade       string           `json:"grade,omitempty"`
	Passed      int              `json:"passed"`
	Failed      int              `json:"failed"`
	Warned      int              `json:"warned"`
	Hostname    string           `json:"hostname,omitempty"`
	OSName      string           `json:"osName,omitempty"`
	AuditedAt   string           `json:"auditedAt,omitempty"`
	DurationSec int              `json:"durationSec,omitempty"`
	Findings    []postureFinding `json:"findings"`
}

// postureFloorBuild is the minimum Windows build for Apotrope: it targets
// Windows 10 21H2+ (build 19044) per its CIS Win10 v4.0.0 baseline. Below
// that (Win7, Win10 1507..2009) the PyInstaller binary cannot run at all -
// the same physics as the modern-Go agent builds on Win7. Server 2019
// (17763, best-effort per upstream) is conservatively skipped too: better
// an honest skip than a silent partial audit.
const apotropeFloorBuild = 19044

func postureGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// validatePostureScore is the SHARED 0-100 guard for every auditor path
// (Lynis hardening_index, Apotrope score): the backend rejects out-of-range
// scores (400/500) and Apotrope's own scale is unverified, so an
// out-of-range score is rejected outright instead of being graded/pushed.
// Callers must invoke it BEFORE grade/push.
func validatePostureScore(tool string, score int) error {
	if score < 0 || score > 100 {
		return fmt.Errorf("%s score %d out of 0-100 range - ungraded, report rejected", tool, score)
	}
	return nil
}

// postureMetaPath tracks which mirrored artifact sha was last provisioned so
// a version bump on the server mirror re-provisions (trivy-db-meta pattern).
func postureProvisionedPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "posture", "provisioned.json")
}

// ensurePostureFromServer provisions the posture tools for this platform
// from the server mirror. Returns the provisioned tool name ("lynis" or
// "apotrope"), re-downloading when the mirror's sha256 changed; "" when the
// mirror has nothing for this platform.
func ensurePostureFromServer(cfg Config) string {
	kind := "lynis"
	if runtime.GOOS == "windows" {
		kind = "apotrope"
	}
	mfURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/posture/manifest"
	client := pinnedMirrorClient(cfg, 20*time.Second)
	resp, err := client.Get(mfURL)
	if err != nil {
		log.Printf("Posture tools: could not reach the VMR server mirror (%v).", err)
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("Posture tools: server mirror has no manifest (HTTP %d).", resp.StatusCode)
		return ""
	}
	var mf struct {
		Lynis    *struct {
			File      string `json:"file"`
			SizeBytes int64  `json:"sizeBytes"`
			Sha256    string `json:"sha256"`
			Version   string `json:"version"`
		} `json:"lynis"`
		Apotrope *struct {
			File      string `json:"file"`
			SizeBytes int64  `json:"sizeBytes"`
			Sha256    string `json:"sha256"`
			Version   string `json:"version"`
		} `json:"apotrope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		log.Printf("Posture tools: manifest unreadable (%v).", err)
		return ""
	}
	dir := filepath.Join(cfg.DataDir, "posture")
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("Posture tools: cannot create %s (%v).", dir, err)
		return ""
	}
	// Skip when the already-provisioned artifact matches the mirror sha.
	var provisioned struct {
		LynisSha    string `json:"lynisSha256"`
		ApotropeSha string `json:"apotropeSha256"`
	}
	if b, err := os.ReadFile(postureProvisionedPath(cfg)); err == nil {
		_ = json.Unmarshal(b, &provisioned)
	}

	if kind == "lynis" {
		if mf.Lynis == nil || mf.Lynis.Sha256 == "" {
			return ""
		}
		if provisioned.LynisSha == strings.ToLower(mf.Lynis.Sha256) {
			if findLynisBin(cfg) != "" {
				return "lynis"
			}
		}
		binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/posture/lynis"
		tmpDir := filepath.Join(dir, ".extract")
		_ = os.RemoveAll(tmpDir)
		_ = os.MkdirAll(tmpDir, 0700)
		tarball := filepath.Join(tmpDir, "lynis.tar.gz")
		got, err := downloadFileHashedPinned(cfg, tarball, binURL, 64*1024*1024)
		if err != nil {
			log.Printf("Posture tools: lynis download failed (%v).", err)
			return ""
		}
		if got != strings.ToLower(mf.Lynis.Sha256) {
			log.Printf("Posture tools: lynis download failed its integrity check (expected %.12s, got %.12s) - deleted.", mf.Lynis.Sha256, got)
			os.RemoveAll(tmpDir)
			return ""
		}
		// Extract (tarball root is lynis-<version>/) and normalize to a
		// version-independent dir name.
		if err := extractTarGz(tarball, tmpDir); err != nil {
			log.Printf("Posture tools: lynis tarball unpack failed (%v).", err)
			os.RemoveAll(tmpDir)
			return ""
		}
		os.RemoveAll(filepath.Join(dir, "lynis"))
		entries, _ := os.ReadDir(tmpDir)
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "lynis") {
				if err := os.Rename(filepath.Join(tmpDir, e.Name()), filepath.Join(dir, "lynis")); err != nil {
					log.Printf("Posture tools: lynis install failed (%v).", err)
					os.RemoveAll(tmpDir)
					return ""
				}
				break
			}
		}
		os.RemoveAll(tmpDir)
		bin := filepath.Join(dir, "lynis", "lynis")
		if _, err := os.Stat(bin); err != nil {
			log.Printf("Posture tools: lynis script missing after extraction (%s).", bin)
			return ""
		}
		_ = os.Chmod(bin, 0755)
		writePostureProvisioned(cfg, "lynisSha256", strings.ToLower(mf.Lynis.Sha256))
		log.Printf("Lynis %s provisioned from the VMR server - posture auditing is ready.", mf.Lynis.Version)
		return "lynis"
	}

	// apotrope (windows)
	if mf.Apotrope == nil || mf.Apotrope.Sha256 == "" {
		return ""
	}
	if provisioned.ApotropeSha == strings.ToLower(mf.Apotrope.Sha256) {
		if findApotropeBin(cfg) != "" {
			return "apotrope"
		}
	}
	binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/posture/apotrope"
	staged := filepath.Join(dir, "apotrope.exe")
	got, err := downloadFileHashedPinned(cfg, staged, binURL, 256*1024*1024)
	if err != nil {
		os.Remove(staged)
		log.Printf("Posture tools: apotrope download failed (%v).", err)
		return ""
	}
	if got != strings.ToLower(mf.Apotrope.Sha256) {
		os.Remove(staged)
		log.Printf("Posture tools: apotrope download failed its integrity check (expected %.12s, got %.12s) - deleted.", mf.Apotrope.Sha256, got)
		return ""
	}
	writePostureProvisioned(cfg, "apotropeSha256", strings.ToLower(mf.Apotrope.Sha256))
	log.Printf("Apotrope %s provisioned from the VMR server - posture auditing is ready.", mf.Apotrope.Version)
	return "apotrope"
}

func writePostureProvisioned(cfg Config, key, sha string) {
	var m map[string]string
	if b, err := os.ReadFile(postureProvisionedPath(cfg)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	if m == nil {
		m = map[string]string{}
	}
	m[key] = sha
	if b, err := json.Marshal(m); err == nil {
		_ = writeFileAtomic(postureProvisionedPath(cfg), b, 0600)
	}
}

func findLynisBin(cfg Config) string {
	if runtime.GOOS == "windows" {
		return "" // lynis is not provisioned on windows
	}
	p := filepath.Join(cfg.DataDir, "posture", "lynis", "lynis")
	if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
		return p
	}
	return ""
}

func findApotropeBin(cfg Config) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	p := filepath.Join(cfg.DataDir, "posture", "apotrope.exe")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// windowsBuildNumber parses the bare numeric build from osBuild() ("17763").
func windowsBuildNumber() int {
	n, _ := strconv.Atoi(strings.TrimSpace(regexp.MustCompile(`\d+`).FindString(osBuild())))
	return n
}

// cleanReportField trims a Lynis pipe field and treats its documented empty
// spellings ("-", "N/A") as absent.
func cleanReportField(value string) string {
	s := strings.TrimSpace(value)
	if s == "-" || strings.EqualFold(s, "n/a") {
		return ""
	}
	return s
}

// appendUniqueText adds a non-empty value once, preserving order. A rerun that
// appends the same dat line must not duplicate the text.
func appendUniqueText(list []string, value string) []string {
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// joinBoundedText joins with "; " and stays under the backend's 2000-char
// column cap, marking the truncation instead of silently cutting mid-word.
func joinBoundedText(values []string) string {
	const limit = 1900
	var b strings.Builder
	for _, value := range values {
		if value == "" {
			continue
		}
		separator := ""
		if b.Len() > 0 {
			separator = "; "
		}
		if b.Len()+len(separator)+len(value) > limit {
			b.WriteString(separator)
			b.WriteString("[truncated]")
			break
		}
		b.WriteString(separator)
		b.WriteString(value)
	}
	return b.String()
}

// capReportText bounds a field the backend validates (title 512).
func capReportText(value string, max int) string {
	if len(value) <= max {
		return value
	}
	const marker = " [truncated]"
	if max <= len(marker) {
		return value[:max]
	}
	return value[:max-len(marker)] + marker
}

// lynisTestGroup accumulates every row that names the same Lynis test id. A
// test can emit one row per option (SSH-7408 does), so the group keeps the
// details instead of dropping every row after the first.
type lynisTestGroup struct {
	finding    postureFinding
	details    []string
	advices    []string
	solutions  []string
	hasWarning bool
}

// parseLynisReport parses a lynis-report.dat (ground-truth format, live
// Lubuntu 3.1.7): key=value header lines plus warning[]=/suggestion[]= pipe
// rows "TESTID|description|details|solution|".
//
// One finding per test ID. Rows sharing an ID are MERGED (a warning wins over a
// suggestion; every distinct detail is carried), because Lynis legitimately
// emits one row per option and the old first-row-wins dedupe lost them.
// A report without hardening_index is refused: an incomplete report is not a
// host that scored zero.
func parseLynisReport(dat string) (report postureReport, findings []postureFinding, rerr error) {
	report.Tool = "lynis"
	sawHardeningIndex := false
	groups := map[string]*lynisTestGroup{}
	for _, raw := range strings.Split(dat, "\n") {
		line := strings.TrimRight(raw, "\r")
		switch {
		case strings.HasPrefix(line, "warning[]="), strings.HasPrefix(line, "suggestion[]="):
			isWarning := strings.HasPrefix(line, "warning[]=")
			prefix := "suggestion[]="
			if isWarning {
				prefix = "warning[]="
			}
			parts := strings.Split(strings.TrimPrefix(line, prefix), "|")
			field := func(i int) string {
				if i >= len(parts) {
					return ""
				}
				return cleanReportField(parts[i])
			}
			id := strings.ToUpper(field(0))
			if id == "" {
				continue
			}
			group := groups[id]
			if group == nil {
				group = &lynisTestGroup{finding: postureFinding{CheckID: id}}
				groups[id] = group
			}
			if group.finding.Title == "" {
				group.finding.Title = field(1)
			}
			group.details = appendUniqueText(group.details, field(2))
			if solution := field(3); solution != "" {
				group.solutions = appendUniqueText(group.solutions, solution)
			}
			if isWarning {
				group.hasWarning = true
			} else {
				group.advices = appendUniqueText(group.advices, field(2))
			}
		default:
			if idx := strings.Index(line, "="); idx > 0 {
				key := strings.TrimSpace(line[:idx])
				val := strings.TrimSpace(line[idx+1:])
				switch key {
				case "lynis_version":
					report.ToolVersion = val
				case "hardening_index":
					sawHardeningIndex = true
					n, err := strconv.Atoi(val)
					if err != nil {
						return postureReport{Tool: "lynis"}, nil, fmt.Errorf("lynis hardening_index is not an integer: %q", val)
					}
					report.Score = n
				case "hostname":
					report.Hostname = val
				case "os_fullname":
					report.OSName = val
				}
			}
		}
	}
	if !sawHardeningIndex {
		return postureReport{Tool: "lynis"}, nil, fmt.Errorf("lynis report has no hardening_index - refusing to grade an incomplete report")
	}
	if err := validatePostureScore("lynis", report.Score); err != nil {
		return postureReport{Tool: "lynis"}, nil, err
	}
	for _, group := range groups {
		if group.hasWarning {
			group.finding.Status = "fail"
			group.finding.Severity = "high"
		} else {
			group.finding.Status = "warn"
			group.finding.Severity = "medium"
		}
		group.finding.Title = capReportText(group.finding.Title, 500)
		group.finding.Detail = joinBoundedText(group.details)
		advice := append([]string{}, group.advices...)
		advice = append(advice, group.solutions...)
		if len(advice) == 0 {
			advice = group.details
		}
		group.finding.Suggestion = joinBoundedText(advice)
		findings = append(findings, group.finding)
	}
	report.Grade = postureGrade(report.Score)
	report.Failed = countFindings(findings, "fail")
	report.Warned = countFindings(findings, "warn")
	sort.Slice(findings, func(i, j int) bool { return findings[i].CheckID < findings[j].CheckID })
	return report, findings, nil
}


// parseLynisScreenTotal extracts "Tests performed: N" from the audit screen
// output tail (the .dat report does not carry the passed-test count).
func parseLynisScreenTotal(screen string) int {
	m := regexp.MustCompile(`Tests performed:\s*(\d+)`).FindStringSubmatch(screen)
	if len(m) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// apotropeJSON is parsed DEFENSIVELY: the tool is young (v0.2.0) and we
// could not generate a real sample on the fleet (its floor is Windows
// 10 21H2+; no such box exists here). Alternate key spellings are accepted
// and unknown shapes fail soft with the raw keys logged for diagnosis.
type apotropeJSON struct {
	Score    *int              `json:"score"`
	Grade    string            `json:"grade"`
	Findings []map[string]any  `json:"findings"`
	Checks   []map[string]any  `json:"checks"` // alternate top-level key
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// apotropeRow accumulates every row naming the same check id. The tool is
// young, so unknown/duplicate statuses are common; a check is passed only when
// every row for it says so, and an explicit severity is preserved.
type apotropeRow struct {
	finding     postureFinding
	rank        int
	rankSet     bool
	hasFail     bool
	hasWarn     bool
	hasPass     bool
	details     []string
	suggestions []string
}

// apotropeSeverity maps the tool's severity spellings onto the backend's four
// values. The rank is -1 when the row carried no usable severity.
func apotropeSeverity(value string) (string, int) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "high", 3
	case "high":
		return "high", 3
	case "medium", "moderate":
		return "medium", 2
	case "low":
		return "low", 1
	case "info", "informational":
		return "info", 0
	default:
		return "", -1
	}
}

func severityForRank(rank int) string {
	switch {
	case rank >= 3:
		return "high"
	case rank == 2:
		return "medium"
	case rank == 1:
		return "low"
	default:
		return "info"
	}
}

func parseApotropeJSON(data string) (postureReport, []postureFinding, error) {
	report := postureReport{Tool: "apotrope"}
	var parsed apotropeJSON
	if err := json.Unmarshal([]byte(data), &parsed); err != nil {
		// Surface the parse error: swallowing it as (report, nil, nil) let
		// an empty ungraded report flow toward grade/push silently.
		return postureReport{Tool: "apotrope"}, nil, fmt.Errorf("apotrope JSON parse failed: %w", err)
	}
	// A missing score is an incomplete report, not a host scoring zero.
	if parsed.Score == nil {
		return postureReport{Tool: "apotrope"}, nil, fmt.Errorf("apotrope report has no score - refusing to grade an incomplete report")
	}
	report.Score = *parsed.Score
	// Score scale is UNVERIFIED: no real Apotrope sample exists on the fleet
	// (its floor is Windows 10 21H2+; no such box here), so the 0-100 range
	// must be re-locked against a real sample when one is available. Until
	// then an out-of-range score is rejected outright instead of being graded
	// F wrongly. Note the backend independently derives grade from score, so
	// the grade carried here is advisory only.
	if err := validatePostureScore("apotrope", report.Score); err != nil {
		return postureReport{Tool: "apotrope"}, nil, err
	}
	report.Grade = strings.ToUpper(strings.TrimSpace(parsed.Grade))
	if report.Grade == "" {
		report.Grade = postureGrade(report.Score)
	}
	rows := parsed.Findings
	if len(rows) == 0 {
		rows = parsed.Checks
	}
	groups := map[string]*apotropeRow{}
	for _, r := range rows {
		id := strings.ToUpper(firstString(r, "checkId", "check_id", "id", "testId"))
		title := firstString(r, "title", "name", "message", "description")
		if id == "" {
			id = strings.ToUpper(title)
		}
		if id == "" {
			continue
		}
		statusRaw := strings.ToLower(firstString(r, "status", "result", "state"))
		status := ""
		switch statusRaw {
		case "":
			// Pre-existing behavior: a row with no status is a warning, not a
			// pass. An empty status must never inflate the pass count.
			status = "warn"
		case "fail", "failed", "critical":
			status = "fail"
		case "warn", "warning":
			status = "warn"
		case "pass", "passed", "ok", "info":
			status = "pass"
		default:
			// skipped/error/unknown: not a pass and not a finding.
			continue
		}
		g := groups[id]
		if g == nil {
			g = &apotropeRow{finding: postureFinding{CheckID: id}}
			groups[id] = g
		}
		if g.finding.Title == "" {
			g.finding.Title = title
		}
		if g.finding.CISID == "" {
			g.finding.CISID = firstString(r, "cisId", "cis_id", "cis", "cisRecommendation")
		}
		g.details = appendUniqueText(g.details, firstString(r, "detail", "description", "message", "explanation"))
		g.suggestions = appendUniqueText(g.suggestions, firstString(r, "suggestion", "fix", "remediation", "recommendation"))
		switch status {
		case "fail":
			g.hasFail = true
		case "warn":
			g.hasWarn = true
		case "pass":
			g.hasPass = true
		}
		if status != "pass" {
			_, rank := apotropeSeverity(firstString(r, "severity", "level"))
			if rank >= 0 && (!g.rankSet || rank > g.rank) {
				g.rank = rank
				g.rankSet = true
			}
		}
	}
	passed := 0
	var findings []postureFinding
	for _, g := range groups {
		if g.hasFail || g.hasWarn {
			if g.hasFail {
				g.finding.Status = "fail"
			} else {
				g.finding.Status = "warn"
			}
			rank := g.rank
			if !g.rankSet {
				if g.hasFail {
					rank = 3
				} else {
					rank = 2
				}
			}
			g.finding.Severity = severityForRank(rank)
			g.finding.Title = capReportText(g.finding.Title, 500)
			g.finding.Detail = joinBoundedText(g.details)
			g.finding.Suggestion = joinBoundedText(g.suggestions)
			findings = append(findings, g.finding)
		} else if g.hasPass {
			// Only a check whose every row says "pass" counts as passed.
			passed++
		}
	}
	report.Passed = passed
	report.Failed = countFindings(findings, "fail")
	report.Warned = countFindings(findings, "warn")
	sort.Slice(findings, func(i, j int) bool { return findings[i].CheckID < findings[j].CheckID })
	return report, findings, nil
}


func countFindings(findings []postureFinding, status string) int {
	n := 0
	for _, f := range findings {
		if f.Status == status {
			n++
		}
	}
	return n
}

// auditMu bounds overlapping posture audits: the daily ticker, the boot
// audit, and on-demand posture_audit commands all funnel through
// runPostureAuditAndPush and must never run two auditors at once.
var auditMu sync.Mutex
var auditRunning bool

// tryBeginAudit claims the audit slot. Returns false when another audit is
// already running (caller must skip honestly). Go 1.20-compatible:
// sync.Mutex + bool, no atomic.Bool.
func tryBeginAudit() bool {
	auditMu.Lock()
	defer auditMu.Unlock()
	if auditRunning {
		return false
	}
	auditRunning = true
	return true
}

// endAudit releases the audit slot claimed by tryBeginAudit.
func endAudit() {
	auditMu.Lock()
	defer auditMu.Unlock()
	auditRunning = false
}

// postureAuditedAtNow returns the current UTC time in RFC3339 for the
// postureReport AuditedAt freshness field. Pure helper for unit tests.
func postureAuditedAtNow() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// postureLastAudit is the persisted last-audit health record surfaced in
// the heartbeat payload.
type postureLastAudit struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	At      string `json:"at"`
	// Queued is true when the report was queued for retry instead of pushed
	// live (platform push failed). Omitted when false so pre-upgrade records
	// keep their exact old shape (backward-compat).
	Queued bool `json:"queued,omitempty"`
}

// postureLastAuditPath is posture/last-audit.json under cfg.DataDir.
func postureLastAuditPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "posture", "last-audit.json")
}

// writePostureLastAudit persists {tool, version, at, queued} as JSON 0600.
// queued is true on the queued-push path (report stored for retry) and false
// on a live push. Callers must only persist when the report is safely stored
// (pushed or queued) - never after a failed enqueue (e.g. full disk), or the
// heartbeat would advertise freshness for a report that exists nowhere.
func writePostureLastAudit(cfg Config, tool, version, at string, queued bool) {
	dir := filepath.Join(cfg.DataDir, "posture")
	_ = os.MkdirAll(dir, 0700)
	b, err := json.Marshal(postureLastAudit{Tool: tool, Version: version, At: at, Queued: queued})
	if err != nil {
		return
	}
	_ = writeFileAtomic(postureLastAuditPath(cfg), b, 0600)
}

// readPostureLastAudit returns the persisted (tool, version, at, queued).
// Empty strings mean unknown (no audit yet or unreadable file); queued is
// false for pre-upgrade records that predate the field. A stored `at` in the
// future means suspected clock skew (wrong host clock or hand-edited state)
// and is logged here at the read site.
func readPostureLastAudit(cfg Config) (tool, version, at string, queued bool) {
	b, err := os.ReadFile(postureLastAuditPath(cfg))
	if err != nil {
		return "", "", "", false
	}
	var rec postureLastAudit
	if err := json.Unmarshal(b, &rec); err != nil {
		return "", "", "", false
	}
	if rec.At != "" && isFutureTimestamp(rec.At, time.Now()) {
		log.Printf("suspected clock skew: stored posture audit time %q is in the future (check system clock/NTP)", rec.At)
	}
	return strings.TrimSpace(rec.Tool), strings.TrimSpace(rec.Version), strings.TrimSpace(rec.At), rec.Queued
}

// posturePushShouldQueue is the posture-report retry policy (pure,
// unit-tested): queue ONLY transport failures (err != nil / no response),
// 408, 5xx, and 429. Other 4xx are poison — the server parsed the report
// and refused it, so replaying would loop a doomed payload forever; fail
// fast instead. 408 is queued (not fail-fasted) because the VMR backend
// never emits it — an observed 408 comes from a proxy/LB timeout in front
// of the server and a retry may succeed.
// 2xx never queues (defensive: callers only consult this on failure).
func posturePushShouldQueue(pushErr error, status int) bool {
	if pushErr != nil || status == 0 {
		return true
	}
	if status == 429 || status == 408 || status >= 500 {
		return true
	}
	return false
}

// runPostureAuditAndPush provisions the platform-appropriate auditor, runs
// it, parses the report, and pushes the result to the platform. Returns a
// human summary line (for the posture_audit command result).
//
// AG-001: this function is only reachable from `execute`, which the heartbeat
// loop calls AFTER decodeCommandEnvelope + verifyCommandEnvelopeAt have both
// passed. That ordering is the control: the auditor provisioning download below
// is reached only by a verified signed envelope, never by an unsigned or
// replayed posture_audit command. The supervisor's own periodic posture sweep
// (not command-driven) calls runPostureAuditAndPush directly - it is local
// scheduling, not remote input.
//
// AG-002: runPostureAuditCommand is the COMMAND-driven wrapper. It refuses a
// signed dry run BEFORE the auditor is provisioned, so "simulate the audit"
// never becomes a 21MB download plus a process launch.
func runPostureAuditCommand(cfg Config, deviceID string, dryRun bool) (string, int) {
	if dryRun {
		return "posture_audit dry run: auditor was not provisioned and no audit was run", 0
	}
	return runPostureAuditAndPush(cfg, deviceID)
}

func runPostureAuditAndPush(cfg Config, deviceID string) (string, int) {
	if !tryBeginAudit() {
		// Exit 0 by design: a concurrent skip means there is nothing to do,
		// not an error - the in-flight audit reports on its own.
		return "posture audit already running - skipping concurrent run", 0
	}
	defer endAudit()
	// Windows floor check BEFORE provisioning: an out-of-scope OS build
	// (Win7, Win10 1507..2009) must not burn a 21MB Apotrope download it
	// can never run (same physics as modern-Go binaries on Win7).
	if runtime.GOOS == "windows" {
		build := windowsBuildNumber()
		if build > 0 && build < apotropeFloorBuild {
			return fmt.Sprintf("posture audit skipped: apotrope requires Windows 10 21H2+ (build %d < %d) - not an error, this OS build is out of the auditor's scope", build, apotropeFloorBuild), 0
		}
	}
	tool := ensurePostureFromServer(cfg)
	if tool == "" {
		return "posture audit skipped: no auditor provisioned for this OS (server mirror has none)", 1
	}
	var report postureReport
	var findings []postureFinding
	start := time.Now()
	if tool == "lynis" {
		rep, f, err := runLynisAudit(cfg)
		if err != nil {
			return "posture audit failed: " + err.Error(), 1
		}
		report, findings = rep, f
	} else {
		rep, f, err := runApotropeAudit(cfg)
		if err != nil {
			return "posture audit failed: " + err.Error(), 1
		}
		report, findings = rep, f
	}
	durationSec := int(time.Since(start).Seconds())
	if durationSec < 0 {
		durationSec = 0
	}
	if report.ToolVersion == "" {
		report.ToolVersion = "unknown"
	}
	report.Findings = findings
	report.AuditedAt = postureAuditedAtNow()
	report.DurationSec = durationSec
	b, err := json.Marshal(report)
	if err != nil {
		return "posture audit failed: result marshal: " + err.Error(), 1
	}
	path := fmt.Sprintf("/api/v1/agents/%s/posture", deviceID)
	resp, err := tryPostBulk(cfg, path, b)
	status := 0
	if resp != nil {
		status = resp.StatusCode
		_ = resp.Body.Close()
	}
	if err == nil && status < 300 {
		writePostureLastAudit(cfg, report.Tool, report.ToolVersion, report.AuditedAt, false)
		return fmt.Sprintf("posture audit completed: score %d (%s), %d failed, %d warnings (%s %s) - report pushed to the platform",
			report.Score, report.Grade, report.Failed, report.Warned, report.Tool, report.ToolVersion), 0
	}
	if !posturePushShouldQueue(err, status) {
		// Fail fast on 4xx: the platform refused the report and will never
		// accept a replay — queueing it would wedge the offline queue behind
		// poison. Freshness is NOT recorded (nothing is stored anywhere).
		log.Printf("posture audit: platform rejected report (status %d) - not queued (fail fast)", status)
		return fmt.Sprintf("posture audit completed (score %d %s) but the platform rejected it (status %d) - not queued", report.Score, report.Grade, status), 1
	}
	{
		// Persist last-audit ONLY when the report is safely stored. An
		// enqueue failure (e.g. full disk) means the report exists nowhere:
		// writing freshness then would lie to the heartbeat consumer.
		if qerr := enqueueTo(cfg, path, b); qerr != nil {
			log.Printf("posture audit: platform push failed (status %d) and queueing failed (%v) - report dropped, last-audit not updated", status, qerr)
			return fmt.Sprintf("posture audit completed (score %d %s) but the platform push failed (status %d) and the report could not be queued (%v)", report.Score, report.Grade, status, qerr), 1
		}
		writePostureLastAudit(cfg, report.Tool, report.ToolVersion, report.AuditedAt, true)
		// Exit 1 by design: the audit ran but the platform is not yet
		// updated - non-zero keeps the on-demand command visibly pending
		// until the queue drains.
		return fmt.Sprintf("posture audit completed (score %d %s) but the platform push failed (status %d) - report queued for retry", report.Score, report.Grade, status), 1
	}
}

func runLynisAudit(cfg Config) (postureReport, []postureFinding, error) {
	bin := findLynisBin(cfg)
	if bin == "" {
		return postureReport{}, nil, fmt.Errorf("lynis not provisioned")
	}
	// The report path must be ABSOLUTE: the child runs with CWD = the lynis
	// directory, so a relative "--report-file data/posture/lynis-report.dat"
	// would land under data/posture/lynis/... while os.ReadFile below resolves
	// it against the agent's CWD. Same class as resolveExecTarget.
	dir, err := filepath.Abs(filepath.Join(cfg.DataDir, "posture"))
	if err != nil {
		return postureReport{}, nil, fmt.Errorf("posture directory: %v", err)
	}
	_ = os.MkdirAll(dir, 0700)
	datPath := filepath.Join(dir, "lynis-report.dat")
	_ = os.Remove(datPath)
	screen, code := runCmdInDir(filepath.Dir(bin), 20*time.Minute, bin, "audit", "system", "--quick", "--no-colors", "--no-log", "--report-file", datPath)
	if code != 0 {
		return postureReport{}, nil, fmt.Errorf("lynis exited %d: %s", code, failReason(screen))
	}
	dat, err := os.ReadFile(datPath)
	if err != nil {
		return postureReport{}, nil, fmt.Errorf("lynis report unreadable: %v", err)
	}
	report, findings, perr := parseLynisReport(string(dat))
	if perr != nil {
		return postureReport{}, nil, perr
	}
	if report.Score == 0 && len(findings) == 0 {
		return postureReport{}, nil, fmt.Errorf("lynis report empty/unparseable")
	}
	if n := parseLynisScreenTotal(screen); n > 0 {
		report.Passed = n - report.Failed - report.Warned
		if report.Passed < 0 {
			report.Passed = 0
		}
	}
	log.Printf("Posture audit (lynis): hardening index %d, %d warnings, %d suggestions.", report.Score, report.Failed, report.Warned)
	return report, findings, nil
}

func runApotropeAudit(cfg Config) (postureReport, []postureFinding, error) {
	bin := findApotropeBin(cfg)
	if bin == "" {
		return postureReport{}, nil, fmt.Errorf("apotrope not provisioned")
	}
	dir := filepath.Join(cfg.DataDir, "posture")
	_ = os.MkdirAll(dir, 0700)
	jsonPath := filepath.Join(dir, "apotrope-report.json")
	_ = os.Remove(jsonPath)
	screen, code := runCmdNoCoerce(10*time.Minute, bin, "--json", jsonPath, "--no-color")
	if code != 0 {
		return postureReport{}, nil, fmt.Errorf("apotrope exited %d: %s", code, failReason(screen))
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return postureReport{}, nil, fmt.Errorf("apotrope report unreadable: %v", err)
	}
	report, findings, perr := parseApotropeJSON(string(data))
	if perr != nil {
		return postureReport{}, nil, perr
	}
	if report.Score == 0 && len(findings) == 0 {
		return postureReport{}, nil, fmt.Errorf("apotrope report empty/unparseable (top-level keys logged at debug)")
	}
	log.Printf("Posture audit (apotrope): score %d (%s), %d failed, %d warnings.", report.Score, report.Grade, report.Failed, report.Warned)
	return report, findings, nil
}

