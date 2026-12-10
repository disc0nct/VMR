package main

// #5: a replayed queue file must never decide the device's identity.
//
// The shipped drainQueue called noteDeviceStatus() on a replayed payload's
// response. A queued file answered 401 wiped the enrolled identity and exited
// for a re-enroll; the fresh agent then replayed the SAME file and wiped the
// new identity too (three times on the live host). A replay is old by
// definition: 4xx quarantines the file, it does not revoke the identity.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueueReplayVerdictQuarantines4xxInsteadOfStopping(t *testing.T) {
	for _, status := range []int{200, 201, 204} {
		if got := queueReplayVerdict(status); got != queueReplayRemove {
			t.Fatalf("status %d: got %v, want remove", status, got)
		}
	}
	// 401/403 are the identity-wipe statuses in the live path; 404/422 are
	// ordinary permanent rejections. All four must quarantine and CONTINUE.
	for _, status := range []int{400, 401, 403, 404, 409, 422} {
		if got := queueReplayVerdict(status); got != queueReplayQuarantine {
			t.Fatalf("status %d: got %v, want quarantine (never a re-enroll)", status, got)
		}
	}
	// A 5xx is the server having a bad day: preserve order and retry later.
	for _, status := range []int{500, 502, 503, 504} {
		if got := queueReplayVerdict(status); got != queueReplayStop {
			t.Fatalf("status %d: got %v, want stop", status, got)
		}
	}
}

// A quarantined (.poison) file must NEVER be replayed by a later drain.
// Live defect: drainQueue iterated every queue entry including .poison
// files, re-POSTing the same rejected body each cycle and renaming it
// .poison.poison... (a 29.9MB inventory re-uploaded against a 413 limit on
// every heartbeat). Positive control first: the first drain really does
// POST once and quarantine; only then does the no-replay claim mean anything.
func TestDrainQueueNeverReplaysPoison(t *testing.T) {
	isolatePool(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(413) // payload too large: will never accept this body
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	_ = os.MkdirAll(queueDir(cfg), 0700)
	bad, _ := json.Marshal(queuedItem{Path: "/api/v1/agents/d9/inventory", Body: json.RawMessage(`{"os":"Linux"}`)})
	if err := os.WriteFile(filepath.Join(queueDir(cfg), "0001_bad.json"), bad, 0600); err != nil {
		t.Fatal(err)
	}

	drainQueue(cfg, "d9")
	if hits != 1 {
		t.Fatalf("positive control: first drain must POST once, got %d hits", hits)
	}
	poisonPath := filepath.Join(queueDir(cfg), "0001_bad.json.poison")
	if _, err := os.Stat(poisonPath); err != nil {
		t.Fatalf("positive control: file must be quarantined after first drain: %v", err)
	}

	drainQueue(cfg, "d9")
	drainQueue(cfg, "d9")
	if hits != 1 {
		t.Fatalf("poison file replayed on later drains: %d total hits, want 1", hits)
	}
	if _, err := os.Stat(poisonPath + ".poison"); err == nil {
		t.Fatal("poison file was re-quarantined (.poison.poison) instead of skipped")
	}
	if _, err := os.Stat(poisonPath); err != nil {
		t.Fatalf("quarantined evidence must be preserved, got %v", err)
	}
	// Quarantined files are dead evidence awaiting TTL expiry: they must not
	// count against the offline queue cap that gates NEW enqueues.
	if n := queueDirSize(queueDir(cfg)); n != 0 {
		t.Fatalf("poison file must be excluded from queue cap accounting, got %d bytes", n)
	}
}

// The fit ladder's last levels: when stripping descriptions is not enough
// (413 again), sub-MEDIUM then sub-HIGH entries are shed — findings loss is
// bounded to the lowest severities and every escalation is logged — rather
// than the host delivering nothing at all. Entries without a severity rank
// by CVSS score (9.5 sheds last, 1.0 sheds first).
func TestPushInventoryShedsBySeverityUntilFit(t *testing.T) {
	isolatePool(t)
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
		if len(bodies) <= 3 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir()}
	entry := func(cve, severity string, cvss float64) map[string]interface{} {
		e := map[string]interface{}{"cve": cve, "pkg": "p-" + cve, "installed": "1.0", "fixed": "2.0", "cvss": cvss, "title": "t-" + cve, "description": "d-" + cve, "target": "/", "kev": false}
		if severity != "" {
			e["severity"] = severity
		}
		return e
	}
	inv := map[string]interface{}{
		"os": "Linux", "osVersion": "Ubuntu 24.04", "arch": "x64", "hostname": "h", "ipAddress": "192.0.2.1",
		"collectors": map[string]interface{}{
			"trivy": []map[string]interface{}{
				entry("CVE-0001-CRIT", "CRITICAL", 9.8),
				entry("CVE-0002-HIGH", "HIGH", 8.0),
				entry("CVE-0003-MED", "MEDIUM", 5.0),
				entry("CVE-0004-LOW", "LOW", 2.0),
				entry("CVE-0005-NOSEV-HICVSS", "", 9.5),
				entry("CVE-0006-NOSEV-LOCROSS", "", 1.0),
			},
		},
	}
	resp, finalBody, err := pushInventory(cfg, "/api/v1/agents/d9/inventory", inv)
	if err != nil {
		t.Fatalf("pushInventory: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("shed ladder must eventually fit: got HTTP %d after %d posts", resp.StatusCode, len(bodies))
	}
	if len(bodies) != 4 {
		t.Fatalf("want 4 posts (full, stripped, shed<MEDIUM, shed<HIGH), got %d", len(bodies))
	}
	last := string(bodies[3])
	for _, keep := range []string{"CVE-0001-CRIT", "CVE-0002-HIGH", "CVE-0005-NOSEV-HICVSS"} {
		if !strings.Contains(last, keep) {
			t.Fatalf("final body must keep %s, got: %s", keep, last)
		}
	}
	for _, shed := range []string{"CVE-0003-MED", "CVE-0004-LOW", "CVE-0006-NOSEV-LOCROSS"} {
		if strings.Contains(last, shed) {
			t.Fatalf("final body must have shed %s, got: %s", shed, last)
		}
	}
	if strings.Contains(last, `"description"`) {
		t.Fatalf("final body must carry no descriptions (stripped at level 1), got: %s", last)
	}
	if !strings.Contains(last, `"title":"t-CVE-0001-CRIT"`) {
		t.Fatalf("final body must keep titles, got: %s", last)
	}
	if string(finalBody) != last {
		t.Fatal("returned body must be the body sent last (callers queue it)")
	}
	// Level-order positive controls: level 2 kept MEDIUM, level 3 did not.
	if !strings.Contains(string(bodies[2]), "CVE-0003-MED") || strings.Contains(string(bodies[2]), "CVE-0004-LOW") {
		t.Fatalf("level-2 body must keep MEDIUM and shed LOW+: %s", bodies[2])
	}
}

// QA-01: a full-size inventory queued while the server was unreachable (so
// the live push never saw a 413) must get the same strip retry on REPLAY —
// otherwise the first replay 413 quarantines it forever and the snapshot is
// lost. Positive control: first replay really answers 413 with prose intact.
func TestDrainQueueStripsAndRetriesOn413(t *testing.T) {
	isolatePool(t)
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
		if len(bodies) == 1 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	invBody := []byte(`{"os":"Linux","collectors":{"trivy":[{"cve":"CVE-2024-0001","pkg":"openssl","installed":"3.0.13","fixed":"3.0.13-1","title":"a title","description":"a description"}]}}`)
	if err := enqueueTo(cfg, "/api/v1/agents/d9/inventory", invBody); err != nil {
		t.Fatal(err)
	}
	drainQueue(cfg, "d9")
	if len(bodies) != 2 {
		t.Fatalf("want 2 replay posts (full, then stripped), got %d", len(bodies))
	}
	if !strings.Contains(string(bodies[0]), `"description":"a description"`) {
		t.Fatal("positive control: first replay must carry the queued body incl. description")
	}
	second := string(bodies[1])
	if strings.Contains(second, `"description"`) {
		t.Fatalf("replay retry must strip descriptions, got: %s", second)
	}
	if !strings.Contains(second, `"title":"a title"`) || !strings.Contains(second, "CVE-2024-0001") {
		t.Fatalf("replay retry must keep title + CVE identity, got: %s", second)
	}
	if n := queueDirSize(queueDir(cfg)); n != 0 {
		t.Fatalf("successfully replayed file must be removed (queue size %d)", n)
	}
	entries, _ := os.ReadDir(queueDir(cfg))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".poison") {
			t.Fatalf("stripped-retry success must not quarantine, found %s", e.Name())
		}
	}
}

// pushInventory must survive a 413: retry once with trivy prose stripped so
// findings still land instead of the oversized body being queued forever.
// The first (full) body is asserted to carry prose — the 413 the stub
// answers is a positive control, not an assumption.
func TestPushInventoryRetriesStrippedOn413(t *testing.T) {
	isolatePool(t)
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
		if len(bodies) == 1 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir()}
	inv := map[string]interface{}{
		"os": "Linux", "osVersion": "Ubuntu 24.04", "arch": "x64", "hostname": "h", "ipAddress": "192.0.2.1",
		"collectors": map[string]interface{}{
			"trivy": []map[string]interface{}{
				{"cve": "CVE-2024-0001", "pkg": "openssl", "installed": "3.0.13", "fixed": "3.0.13-1", "cvss": 7.5, "severity": "HIGH", "title": "a title", "description": "a description", "target": "/", "kev": false},
			},
		},
	}
	resp, finalBody, err := pushInventory(cfg, "/api/v1/agents/d9/inventory", inv)
	if err != nil {
		t.Fatalf("pushInventory: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("stripped retry must land: got HTTP %d after %d posts", resp.StatusCode, len(bodies))
	}
	if len(bodies) != 2 {
		t.Fatalf("want exactly 2 posts (full, then stripped), got %d", len(bodies))
	}
	if !strings.Contains(string(bodies[0]), `"description":"a description"`) {
		t.Fatal("positive control: first post must carry the full payload incl. description")
	}
	second := string(bodies[1])
	if strings.Contains(second, `"description"`) {
		t.Fatalf("retry must strip trivy descriptions (the payload bulk), got: %s", second)
	}
	if !strings.Contains(second, `"title":"a title"`) {
		t.Fatalf("retry must KEEP the bounded title (server catalog fallback), got: %s", second)
	}
	if !strings.Contains(second, "CVE-2024-0001") || !strings.Contains(second, "openssl") {
		t.Fatalf("retry must keep finding identity (cve/pkg), got: %s", second)
	}
	if string(finalBody) != second {
		t.Fatal("returned body must be the body that was actually sent last (callers queue it)")
	}
}
