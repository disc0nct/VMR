package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEffectiveServersOrderAndDedup(t *testing.T) {
	cfg := Config{
		ServerURL:  "http://192.168.1.14:3001/",
		ServerURLs: []string{"http://192.168.1.14:3001", " http://192.168.56.1:3001/ ", "", "http://192.168.1.14:3001"},
	}
	got := effectiveServers(cfg)
	want := []string{"http://192.168.1.14:3001", "http://192.168.56.1:3001"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestEffectiveServersLegacyFallback(t *testing.T) {
	got := effectiveServers(Config{ServerURL: "http://localhost:3001"})
	if len(got) != 1 || got[0] != "http://localhost:3001" {
		t.Fatalf("legacy single-url config broken: %v", got)
	}
}

func TestMergeAppendsUnknowns(t *testing.T) {
	p := &serverPool{}
	p.ensure(Config{ServerURL: "http://a:3001"})
	if !p.merge([]string{"http://b:3001", "http://a:3001/", ""}) {
		t.Fatal("expected merge to report change")
	}
	if p.merge([]string{"http://b:3001"}) {
		t.Fatal("expected merge to report no change on dupes")
	}
	if got := p.snapshot(); len(got) != 2 || got[0] != "http://a:3001" || got[1] != "http://b:3001" {
		t.Fatalf("bad merged order: %v", got)
	}
}

// TestFailoverRotation proves the core ask: primary dead, secondary live.
// Dead URL is a closed localhost port (instant refuse — no slow timeouts).
func TestFailoverRotation(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := Config{ServerURL: "http://127.0.0.1:1", ServerURLs: []string{srv.URL}, DataDir: dir}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	oldPath := configFilePath
	configFilePath = cfgPath
	defer func() { configFilePath = oldPath }()

	// swap default pool for isolation
	oldPool := defaultPool
	defaultPool = &serverPool{}
	defer func() { defaultPool = oldPool }()

	resp, err := tryPost(cfg, "/api/v1/agents/x/heartbeat", []byte(`{}`))
	if err != nil {
		t.Fatalf("failover failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if hits != 1 {
		t.Fatalf("secondary hit %d times, want 1", hits)
	}
	// promotion persisted: live URL must now lead the stored list
	saved, _ := os.ReadFile(cfgPath)
	var m map[string]interface{}
	if err := json.Unmarshal(saved, &m); err != nil {
		t.Fatal(err)
	}
	list, _ := m["serverUrls"].([]interface{})
	if len(list) == 0 || !strings.HasPrefix(list[0].(string), srv.URL) {
		t.Fatalf("promotion not persisted: %v", m["serverUrls"])
	}
	// second call goes straight to the live server (no rotation delay path)
	resp2, err := tryPost(cfg, "/api/v1/agents/x/heartbeat", []byte(`{}`))
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}
	resp2.Body.Close()
	if hits != 2 {
		t.Fatalf("hits=%d, want 2", hits)
	}
}

// TestBulkPostSurvivesSlowServer proves bulk posts (inventory/results) keep the
// long timeout on the first attempt: a server that takes 20s must still succeed.
func TestBulkPostSurvivesSlowServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Second)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	oldPath := configFilePath
	configFilePath = filepath.Join(dir, "config.json")
	defer func() { configFilePath = oldPath }()
	oldPool := defaultPool
	defaultPool = &serverPool{}
	defer func() { defaultPool = oldPool }()

	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	start := time.Now()
	resp, err := tryPost(cfg, "/api/v1/agents/x/inventory", []byte(`{}`))
	if err != nil {
		t.Fatalf("bulk post should survive 20s server: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed < 20*time.Second {
		t.Fatalf("returned too fast (%v) — long client not used?", elapsed)
	}
}

func TestFailoverAllDead(t *testing.T) {

	oldPool := defaultPool
	defaultPool = &serverPool{}
	defer func() { defaultPool = oldPool }()
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	cfg := Config{ServerURL: "http://127.0.0.1:1", ServerURLs: []string{"http://127.0.0.1:2"}}
	if _, err := tryPost(cfg, "/x", []byte(`{}`)); err == nil {
		t.Fatal("expected error when all servers dead")
	}
}

// TestUnknownDeviceReenroll: 3 consecutive device-scoped 404s wipe the stale
// identity and signal exit; other paths/statuses never trigger it.
func TestUnknownDeviceReenroll(t *testing.T) {
	dir := t.TempDir()
	stale := []string{"device_id", "device.crt", "device.key", "device_fingerprint"}
	for _, f := range stale {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{DataDir: dir}
	hb := "/api/v1/agents/d1/heartbeat?wait=25000"
	inv := "/api/v1/agents/d1/inventory"
	if noteDeviceStatus(cfg, hb, 200) || noteDeviceStatus(cfg, inv, 200) {
		t.Fatal("success must reset, not exit")
	}
	if noteDeviceStatus(cfg, hb, 404) || noteDeviceStatus(cfg, hb, 404) {
		t.Fatal("first two 404s must not exit")
	}
	if noteDeviceStatus(cfg, "/api/v1/remediations/t1/result", 404) {
		t.Fatal("task-scoped 404 must not trigger re-enroll")
	}
	if !noteDeviceStatus(cfg, inv, 404) {
		t.Fatal("third consecutive device 404 must signal exit")
	}
	for _, f := range stale {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s not wiped", f)
		}
	}
}

