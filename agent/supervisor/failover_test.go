package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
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

// Security (AG-007): the heartbeat-ADVERTISED list can never add an origin.
// A server response is attacker-controlled data (rogue or MITM'd), so it may
// only confirm what the operator already configured.
func TestMergeIgnoresUnauthorizedAdvertisedURLs(t *testing.T) {
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	p := &serverPool{}
	p.ensure(Config{ServerURL: "http://a:3001"})
	if p.merge([]string{"http://b:3001", "http://a:3001/", ""}) {
		t.Fatal("server-advertised list must not add an origin")
	}
	if got := p.snapshot(); len(got) != 1 || got[0] != "http://a:3001" {
		t.Fatalf("advertised origin entered the pool: %v", got)
	}
	// An operator-configured entry that the pool has not seen yet (e.g. a
	// config that grew between restarts) may still be reconciled.
	p2 := &serverPool{}
	p2.ensure(Config{ServerURL: "http://a:3001", ServerURLs: []string{"http://a:3001", "http://b:3001"}})
	if got := p2.snapshot(); len(got) != 2 {
		t.Fatalf("operator-configured failover list broken: %v", got)
	}
}

// Security: only clean http(s) URLs may enter the rotation pool. A rogue or
// MITM'd server must not be able to point the agent's report stream at
// file://, gopher:// or scheme-less garbage.
func TestValidateServerURL(t *testing.T) {
	allowed := []string{
		"http://vmr:3001",
		"https://vmr.example.com",
		"https://vmr.example.com:8443/base",
	}
	for _, s := range allowed {
		if !validateServerURL(s) {
			t.Errorf("expected %q to be allowed", s)
		}
	}
	rejected := []string{
		"file:///etc/passwd",
		"gopher://vmr:70",
		"ftp://vmr/pub",
		"data:text/html,hi",
		"javascript:alert(1)",
		"//vmr:3001",
		"not a url",
		"http://",
	}
	for _, s := range rejected {
		if validateServerURL(s) {
			t.Errorf("expected %q to be rejected", s)
		}
	}
}

func TestMergeRejectsBadSchemes(t *testing.T) {
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	p := &serverPool{}
	p.ensure(Config{ServerURL: "http://a:3001"})
	// A disallowed scheme is refused for the obvious reason; a well-formed
	// https URL is refused for the AG-007 reason - it is not operator-configured.
	if p.merge([]string{"file:///C:/Windows", "gopher://b:70", "https://b:3001"}) {
		t.Fatal("merge must not change when every advertised URL is unauthorized")
	}
	if got := p.snapshot(); len(got) != 1 || got[0] != "http://a:3001" {
		t.Fatalf("unauthorized origin leaked into pool: %v", got)
	}
}

// The refusal is correct AG-007 behavior, but logging it on EVERY heartbeat
// (~30s, for the life of the host) flooded the journal with a permanent,
// expected refusal: the dev-mode server advertises its pinned loopback
// origin to LAN agents every cycle. Identical refused sets stay silent;
// a changed set (new URL, or cleared-then-reappearing) announces once.
func TestMergeRefusalAnnouncedOncePerDistinctSet(t *testing.T) {
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	var buf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) }()

	p := &serverPool{}
	p.ensure(Config{ServerURL: "http://a:3001"})
	countRefusals := func() int { return strings.Count(buf.String(), "refusing server-advertised URL") }
	countSummaries := func() int { return strings.Count(buf.String(), "advertised address(es) refused") }

	// Positive control: the first refusal really is announced.
	p.merge([]string{"http://localhost:3001"})
	if countRefusals() != 1 || countSummaries() != 1 {
		t.Fatalf("positive control: first refusal must announce once, got refusals=%d summaries=%d (log: %q)", countRefusals(), countSummaries(), buf.String())
	}
	// Identical set on later heartbeats: silent (this was the flood).
	p.merge([]string{"http://localhost:3001"})
	p.merge([]string{"http://localhost:3001/"}) // normBase strips the slash: same set
	if countRefusals() != 1 || countSummaries() != 1 {
		t.Fatalf("identical refusal set must not re-announce, got refusals=%d summaries=%d", countRefusals(), countSummaries())
	}
	// Changed set: announces again with the new URL included.
	p.merge([]string{"http://localhost:3001", "http://evil.example:3001"})
	if countRefusals() != 3 || countSummaries() != 2 {
		t.Fatalf("changed refusal set must re-announce, got refusals=%d summaries=%d (log: %q)", countRefusals(), countSummaries(), buf.String())
	}
	// Cleared set: silent, and resets the announcement memory.
	p.merge([]string{"http://a:3001"})
	if countRefusals() != 3 {
		t.Fatalf("cleared set must not log refusals, got %d", countRefusals())
	}
	// Reappearing refusal after a clear announces once more.
	p.merge([]string{"http://localhost:3001"})
	if countRefusals() != 4 || countSummaries() != 3 {
		t.Fatalf("reappearing refusal must re-announce, got refusals=%d summaries=%d", countRefusals(), countSummaries())
	}
	// And the pool itself never widened throughout.
	if got := p.snapshot(); len(got) != 1 || got[0] != "http://a:3001" {
		t.Fatalf("pool must stay operator-pinned: %v", got)
	}
}

// Security: the pool is bounded and operator-owned. A hostile server
// advertising hundreds of URLs must not grow config.json unboundedly — and
// under AG-007 it may not grow it at all, so both the cap and the pin are
// asserted here.
func TestMergeCapsList(t *testing.T) {
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	p := &serverPool{}
	p.ensure(Config{ServerURL: "http://seed:3001"})
	fresh := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		fresh = append(fresh, fmt.Sprintf("http://fresh-%d:3001", i))
	}
	if p.merge(fresh) {
		t.Fatal("advertised list must not report change")
	}
	got := p.snapshot()
	if len(got) != 1 || got[0] != "http://seed:3001" {
		t.Fatalf("advertised origins entered the pool: %v", got)
	}
	if len(got) > maxServerURLs {
		t.Fatalf("pool exceeded the cap: %v", got)
	}

	// An operator-configured list is still bounded and order-preserving: the
	// cap is a config-hygiene guard, not an authorization mechanism.
	cfg := Config{ServerURL: "http://seed:3001"}
	for i := 0; i < maxServerURLs+4; i++ {
		cfg.ServerURLs = append(cfg.ServerURLs, fmt.Sprintf("http://cfg-%d:3001", i))
	}
	list := effectiveServers(cfg)
	if len(list) != maxServerURLs {
		t.Fatalf("operator list not bounded at %d: got %d", maxServerURLs, len(list))
	}
	if list[0] != "http://cfg-0:3001" {
		t.Fatalf("installer order not kept first: %v", list)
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

// --- AG-007: redirects and failover origins are pinned ---

// TestCrossOriginRedirectNeverLeaksIdentityOrBody (production transport):
// a 301/302/307/308 that points at a DIFFERENT origin must never be followed.
// The privileged half of the request - the X-VMR-Cert-Fingerprint device
// identity and the remediation-result body - must not reach that origin, and
// the request must surface as a transport error so the caller does not treat
// the bounce as a delivered result. The fingerprint RoundTripper re-injects
// the identity header on EVERY hop, so a followed redirect leaks it even
// though net/http strips only Authorization/Cookie.
func TestCrossOriginRedirectNeverLeaksIdentityOrBody(t *testing.T) {
	for _, code := range []int{301, 302, 307, 308} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			secondHits := 0
			second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				secondHits++
				// t.Errorf (not Fatalf): this runs on the server goroutine.
				if r.Header.Get("X-VMR-Cert-Fingerprint") != "" {
					t.Errorf("privileged identity crossed origin: fingerprint=%q", r.Header.Get("X-VMR-Cert-Fingerprint"))
				}
				if r.ContentLength > 0 {
					t.Errorf("privileged body crossed origin: %d bytes", r.ContentLength)
				}
			}))
			defer second.Close()
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, second.URL+"/next", code)
			}))
			defer first.Close()
			cfg := Config{ServerURL: first.URL, ServerURLs: []string{first.URL}, DataDir: t.TempDir()}
			// The PRODUCTION factory — the same constructor httpClient,
			// httpClientShort and tryDoTimeout use. Not a bespoke client.
			client := newAgentHTTPClient(cfg)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, first.URL+"/api/v1/agents/device-1/result", strings.NewReader(`{"exitCode":0}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-VMR-Cert-Fingerprint", "device-fingerprint")
			response, err := client.Do(req)
			if response != nil {
				_ = response.Body.Close()
			}
			if err == nil {
				t.Fatal("production transport followed a cross-origin redirect")
			}
			if secondHits != 0 {
				t.Fatalf("second origin received %d requests", secondHits)
			}
		})
	}
}

// TestFailoverAdvertisedOriginCannotEnterPool: a heartbeat-ADVERTISED
// serverUrls entry is attacker-controlled data from a server that may be
// rogue or MITM'd. It may never add an origin the operator did not configure.
func TestFailoverAdvertisedOriginCannotEnterPool(t *testing.T) {
	oldPath := configFilePath
	configFilePath = ""
	defer func() { configFilePath = oldPath }()

	p := &serverPool{}
	p.ensure(Config{ServerURL: "https://vmr.example.com:8443", ServerURLs: []string{"https://vmr.example.com:8443"}})
	if p.merge([]string{"https://evil.example:8443", "http://vmr.example.com:8443", "https://vmr.example.com:9443"}) {
		t.Fatal("server-advertised list must not change the pool")
	}
	got := p.snapshot()
	if len(got) != 1 || got[0] != "https://vmr.example.com:8443" {
		t.Fatalf("advertised origin entered the pool: %v", got)
	}
}

// TestTLSPrimaryNeverAcceptsHTTP: a TLS primary produces TLS candidates only,
// and every candidate keeps the exact port it was configured with (nothing is
// re-derived or rewritten to the primary's port). An http LAN entry behind an
// https primary is exactly the downgrade this finding closes.
func TestTLSPrimaryNeverAcceptsHTTP(t *testing.T) {
	cfg := Config{
		ServerURL: "https://vmr.example.com:8443",
		ServerURLs: []string{
			"https://vmr.example.com:8443",
			"http://192.168.1.10:3001",
			"https://backup.example.com:8443",
			"https://vmr.example.com:9443",
		},
	}
	got := effectiveServers(cfg)
	want := []string{"https://vmr.example.com:8443", "https://backup.example.com:8443", "https://vmr.example.com:9443"}
	if len(got) != len(want) {
		t.Fatalf("TLS primary pool = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("TLS primary pool = %v, want %v (a candidate must keep its own port)", got, want)
		}
	}
	for _, s := range got {
		if !strings.HasPrefix(s, "https://") {
			t.Fatalf("TLS primary produced an HTTP candidate: %q", s)
		}
	}
	// An http primary keeps the historical http LAN failover (dev/lab only).
	if got := effectiveServers(Config{ServerURL: "http://192.168.1.10:3001", ServerURLs: []string{"http://192.168.1.10:3001", "http://192.168.1.11:3001"}}); len(got) != 2 {
		t.Fatalf("http primary failover broken: %v", got)
	}
}

// TestSameOriginRedirectIsFollowed: the gate is a confinement rule, not a
// "break every redirect" switch. A relative (exact same-origin) redirect on
// the configured origin must still work, or a server that mounts an endpoint
// at a different path would look like a dead agent. The identity header KEEPS
// riding on that hop — it is the same operator-configured origin, which is
// exactly what the cross-origin test proves is not.
func TestSameOriginRedirectIsFollowed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device_fingerprint"), []byte("same-origin-pin"), 0600); err != nil {
		t.Fatal(err)
	}
	var finalHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agents/d/result" {
			http.Redirect(w, r, "/api/v1/agents/d/result/v2", http.StatusTemporaryRedirect)
			return
		}
		finalHits++
		if got := r.Header.Get("X-VMR-Cert-Fingerprint"); got != "same-origin-pin" {
			t.Errorf("same-origin hop must keep the device identity, got %q", got)
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, ServerURLs: []string{srv.URL}, DataDir: dir}
	client := newAgentHTTPClient(cfg)
	resp, err := client.Post(srv.URL+"/api/v1/agents/d/result", "application/json", strings.NewReader(`{"exitCode":0}`))
	if err != nil {
		t.Fatalf("same-origin redirect must be followed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if finalHits != 1 {
		t.Fatalf("final handler hit %d times, want 1", finalHits)
	}
}

// TestProductionClientsAllCarryTheRedirectGate: every constructor the agent
// uses for a privileged VMR-server call must go through the factory, so a new
// call site cannot silently opt out of the redirect gate.
func TestProductionClientsAllCarryTheRedirectGate(t *testing.T) {
	cfg := Config{ServerURL: "https://vmr.example.com:8443", DataDir: t.TempDir()}
	for name, c := range map[string]*http.Client{
		"newAgentHTTPClient":  newAgentHTTPClient(cfg),
		"httpClient":          httpClient(cfg),
		"httpClientShort":     httpClientShort(cfg),
		"pinnedMirrorClient":  pinnedMirrorClient(cfg, 20*time.Second),
		"firstAttemptTimeout": newAgentHTTPClientTimeout(cfg, 10*time.Minute),
	} {
		if c.CheckRedirect == nil {
			t.Errorf("%s must carry the production redirect gate", name)
		}
		if _, ok := c.Transport.(*fingerprintRoundTripper); !ok {
			t.Errorf("%s must ride the pinned transport, got %T", name, c.Transport)
		}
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
