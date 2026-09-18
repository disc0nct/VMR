package main

// Regression tests for the auditor-verified supervisor fixes. All tests are
// pure (no exec, no network except loopback httptest servers, no shared
// state) so they run safely anywhere with `go test ./...`.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- item 1: osquery Linux enrichment must be valid SQL ---

func TestBuildOsqueryQueriesLinuxValid(t *testing.T) {
	q := buildOsqueryQueries("linux")["software"]
	if strings.Contains(q, "FROM programs") {
		t.Fatalf("linux software query must not use Windows-only `programs` table: %s", q)
	}
	if !strings.Contains(q, "deb_packages") || !strings.Contains(q, "rpm_packages") {
		t.Fatalf("linux software query must cover deb+rpm tables: %s", q)
	}
	if !strings.Contains(q, "UNION") {
		t.Fatalf("linux software query must join tables with UNION (bare OR with no WHERE is invalid SQL): %s", q)
	}
	if strings.Contains(q, " OR ") && !strings.Contains(q, "UNION") {
		t.Fatalf("dangling OR without WHERE/UNION: %s", q)
	}
}

func TestBuildOsqueryQueriesWindowsUnchanged(t *testing.T) {
	q := buildOsqueryQueries("windows")["software"]
	if !strings.Contains(q, "FROM programs") {
		t.Fatalf("windows software query must keep FROM programs: %s", q)
	}
	if strings.Contains(q, "deb_packages") {
		t.Fatalf("windows query must not reference deb_packages: %s", q)
	}
}

// --- item 2: firewall_rule firewalld + block semantics ---

func TestFirewallShouldBlock(t *testing.T) {
	if !firewallShouldBlock(nil) {
		t.Fatal("nil params must default to block")
	}
	if !firewallShouldBlock(map[string]interface{}{}) {
		t.Fatal("missing block param must default to block")
	}
	if !firewallShouldBlock(map[string]interface{}{"block": true}) {
		t.Fatal("block=true must block")
	}
	if firewallShouldBlock(map[string]interface{}{"block": false}) {
		t.Fatal("block=false must unblock")
	}
	if !firewallShouldBlock(map[string]interface{}{"block": "no"}) {
		t.Fatal("non-bool block must be ignored (default block)")
	}
}

func TestFirewalldPortArgs(t *testing.T) {
	first, second := firewalldPortArgs("443", true)
	joined := strings.Join(append(append([]string{}, first...), second...), " ")
	if strings.Contains(joined, "&&") {
		t.Fatalf("argv must never contain literal && (no shell): %v %v", first, second)
	}
	if !strings.Contains(strings.Join(first, " "), "--add-port=443/tcp") {
		t.Fatalf("block must use --add-port: %v", first)
	}
	if strings.Join(second, " ") != "--reload" {
		t.Fatalf("second call must be --reload: %v", second)
	}
	first, _ = firewalldPortArgs("443", false)
	if !strings.Contains(strings.Join(first, " "), "--remove-port=443/tcp") {
		t.Fatalf("unblock must actually delete via --remove-port: %v", first)
	}
}

// --- item 5: postcheck — semantic compare + stable hash, no shell-out ---

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.10", "1.9", 1},   // lexicographic compare gets this wrong ("1.10" < "1.9")
		{"9", "10", -1},      // same class of bug
		{"1.2.3", "1.2.3", 0},
		{"2.0", "10.0", -1},
		{"1.0.1", "1.0", 1},
		{"1.0", "1.0.1", -1},
		{"7.68.0", "7.67.0", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Fatalf("compareVersions(%q,%q)=%d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestHandlePostCheckSemanticNoExec(t *testing.T) {
	// No pkg/name param -> no shell-out; exercises the semantic comparison.
	out, code := handlePostCheck(map[string]interface{}{"version": "1.10", "targetVersion": "1.9"})
	if code != 0 {
		t.Fatalf("1.10 satisfies 1.9, want ok: %s", out)
	}
	if out2, code2 := handlePostCheck(map[string]interface{}{"version": "1.9", "targetVersion": "1.10"}); code2 == 0 {
		t.Fatalf("1.9 does not satisfy 1.10, want fail: %s", out2)
	}
}

func TestStablePostHashDeterministic(t *testing.T) {
	a := map[string]interface{}{"version": "1.2", "targetVersion": "1.3", "extra": "x"}
	b := map[string]interface{}{"extra": "x", "targetVersion": "1.3", "version": "1.2"}
	if stablePostHash(a) != stablePostHash(b) {
		t.Fatal("post hash must be stable regardless of map insertion order")
	}
	c := map[string]interface{}{"version": "9.9", "targetVersion": "1.3"}
	if stablePostHash(a) == stablePostHash(c) {
		t.Fatal("post hash must change when content changes")
	}
}

func TestInstalledVersionEmptyNoExec(t *testing.T) {
	if v := installedVersion(""); v != "" {
		t.Fatalf("empty pkg must return empty without shelling out, got %q", v)
	}
}

// --- item 6: precheck helpers ---

func TestServerHostFromURL(t *testing.T) {
	cases := map[string]string{
		"https://vmr.example.com:3001/api": "vmr.example.com",
		"http://192.168.1.14:3001":          "192.168.1.14",
		"http://localhost:3001/":            "localhost",
		"http://[::1]:3001/x":               "::1",
		"":                                  "",
	}
	for in, want := range cases {
		if got := serverHostFromURL(in); got != want {
			t.Fatalf("serverHostFromURL(%q)=%q, want %q", in, got, want)
		}
	}
	if serverHostFromURL("http://127.0.0.1:3001") == "" {
		t.Fatal("must extract real host (loopback only when the URL is loopback)")
	}
}

func TestPrecheckTargetPath(t *testing.T) {
	cfg := Config{DataDir: "/var/lib/vmr"}
	if got := precheckTargetPath(cfg, map[string]interface{}{"path": "/data"}); got != "/data" {
		t.Fatalf("explicit path must win, got %q", got)
	}
	if got := precheckTargetPath(cfg, map[string]interface{}{"mount": "/data"}); got != "/data" {
		t.Fatalf("mount alias must win, got %q", got)
	}
	if got := precheckTargetPath(cfg, nil); got != "/var/lib/vmr" {
		t.Fatalf("fallback must be the real data dir, got %q", got)
	}
	if got := precheckTargetPath(Config{}, nil); got == "" {
		t.Fatalf("OS default must be non-empty, got %q", got)
	}
}

func TestEffectiveFreeMb(t *testing.T) {
	// Override honored ONLY behind the explicit opt-in gate (Fix 8: prod
	// ignores dispatched freeDiskMb). Opt in here to cover the parsing.
	allowPrecheckParamOverride = true
	defer func() { allowPrecheckParamOverride = false }()
	if got := effectiveFreeMb(1234, nil); got != 1234 {
		t.Fatalf("no override must keep real value, got %d", got)
	}
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": float64(999)}); got != 999 {
		t.Fatalf("float64 override must be honored, got %d", got)
	}
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": 777}); got != 777 {
		t.Fatalf("int override must be honored, got %d", got)
	}
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": float64(0)}); got != 1234 {
		t.Fatalf("zero override must be ignored, got %d", got)
	}
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": float64(-5)}); got != 1234 {
		t.Fatalf("negative override must be ignored, got %d", got)
	}
}

// --- item 7: rollback sanitization ---

func TestShQuote(t *testing.T) {
	if got := shQuote("nginx"); got != "'nginx'" {
		t.Fatalf("plain name quoting wrong: %q", got)
	}
	q := shQuote("a'; touch /tmp/pwn; echo '")
	if !strings.HasPrefix(q, "'") || !strings.HasSuffix(q, "'") {
		t.Fatalf("must be single-quoted: %q", q)
	}
	// Every embedded quote must be part of a '\'' escape sequence —
	// otherwise the shell would terminate the quoting (injection).
	inner := strings.ReplaceAll(q[1:len(q)-1], "'\\''", "")
	if strings.Contains(inner, "'") {
		t.Fatalf("unescaped quote allows shell breakout: %q", q)
	}
}

// --- item 8: offline queue ---

func isolatePool(t *testing.T) {
	t.Helper()
	oldPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = oldPool })
	oldPath := configFilePath
	configFilePath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { configFilePath = oldPath })
}

func TestQueueDirSize(t *testing.T) {
	dir := t.TempDir()
	if got := queueDirSize(dir); got != 0 {
		t.Fatalf("empty dir size must be 0, got %d", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b"), []byte("123"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := queueDirSize(dir); got != 8 {
		t.Fatalf("size must sum files, got %d", got)
	}
}

func TestQueueFileExpired(t *testing.T) {
	now := time.Now()
	if !queueFileExpired(now.Add(-8*24*time.Hour), now) {
		t.Fatal("8-day-old file must be expired (7d TTL)")
	}
	if queueFileExpired(now.Add(-time.Hour), now) {
		t.Fatal("1-hour-old file must not be expired")
	}
}

func TestResolveQueuedTarget(t *testing.T) {
	body := []byte(`{"exitCode":0}`)
	env, _ := json.Marshal(queuedItem{Path: "/api/v1/remediations/t1/result", Body: json.RawMessage(body)})
	url, out := resolveQueuedTarget("d9", env)
	if url != "/api/v1/remediations/t1/result" || string(out) != string(body) {
		t.Fatalf("envelope must replay to stored path, got %q %q", url, out)
	}
	legacy := []byte(`{"exitCode":0,"stdout":"hi"}`)
	url, _ = resolveQueuedTarget("d9", legacy)
	if url != "/api/v1/agents/d9/inventory" {
		t.Fatalf("legacy files must fall back to inventory, got %q", url)
	}
}

func TestDrainQueuePreservesEndpoints(t *testing.T) {
	isolatePool(t)
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	if err := enqueueTo(cfg, "/api/v1/agents/d9/inventory", []byte(`{"os":"Linux"}`)); err != nil {
		t.Fatal(err)
	}
	if err := enqueueTo(cfg, "/api/v1/remediations/t1/result", []byte(`{"exitCode":0}`)); err != nil {
		t.Fatal(err)
	}
	drainQueue(cfg, "d9")
	if len(got) != 2 {
		t.Fatalf("want 2 replayed posts, got %v", got)
	}
	if got[0] != "/api/v1/agents/d9/inventory" || got[1] != "/api/v1/remediations/t1/result" {
		t.Fatalf("remediation result replayed to wrong endpoint: %v", got)
	}
	if n := queueDirSize(queueDir(cfg)); n != 0 {
		t.Fatalf("queue must be empty after successful drain, %d bytes remain", n)
	}
}

// Same-tick collision lock: two back-to-back enqueueTo calls can share one
// time.Now() tick (identical UnixNano + identical sha256(time.Now())) so the
// second WriteFile overwrites the first and its endpoint is lost
// (TestDrainQueuePreservesEndpoints flaked ~1/4-5 this way). Rapid-fire N
// enqueues must yield N files and N replayed posts.
func TestEnqueueToSameTickUnique(t *testing.T) {
	isolatePool(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	const n = 50
	for i := 0; i < n; i++ {
		p := "/api/v1/agents/d9/inventory"
		if i%2 == 1 {
			p = "/api/v1/remediations/t1/result"
		}
		if err := enqueueTo(cfg, p, []byte(fmt.Sprintf(`{"i":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(queueDir(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != n {
		t.Fatalf("same-tick enqueues must not collide: want %d queue files, got %d", n, len(entries))
	}
	drainQueue(cfg, "d9")
	if hits != n {
		t.Fatalf("want %d replayed posts, got %d", n, hits)
	}
	if n := queueDirSize(queueDir(cfg)); n != 0 {
		t.Fatalf("queue must be empty after successful drain, %d bytes remain", n)
	}
}

func TestDrainQueueDropsExpired(t *testing.T) {
	isolatePool(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	_ = os.MkdirAll(queueDir(cfg), 0700)
	p := filepath.Join(queueDir(cfg), "old.json")
	if err := os.WriteFile(p, []byte(`{"os":"Linux"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, time.Now().Add(-8*24*time.Hour), time.Now().Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	drainQueue(cfg, "d9")
	if hits != 0 {
		t.Fatal("expired file must be dropped without POST")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("expired file must be deleted")
	}
}

func TestDrainQueueSkipsPoison(t *testing.T) {
	isolatePool(t)
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path)
		if strings.Contains(r.URL.Path, "/remediations/") {
			w.WriteHeader(400) // poison: server will never accept it
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir}
	_ = os.MkdirAll(queueDir(cfg), 0700)
	// Controlled filenames guarantee the poison file drains first.
	bad, _ := json.Marshal(queuedItem{Path: "/api/v1/remediations/t9/result", Body: json.RawMessage(`{"exitCode":0}`)})
	good, _ := json.Marshal(queuedItem{Path: "/api/v1/agents/d9/inventory", Body: json.RawMessage(`{"os":"Linux"}`)})
	if err := os.WriteFile(filepath.Join(queueDir(cfg), "0001_bad.json"), bad, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(queueDir(cfg), "0002_good.json"), good, 0600); err != nil {
		t.Fatal(err)
	}
	drainQueue(cfg, "d9")
	foundGood := false
	for _, p := range got {
		if p == "/api/v1/agents/d9/inventory" {
			foundGood = true
		}
	}
	if !foundGood {
		t.Fatalf("drain must continue past poison files, got %v", got)
	}
	if _, err := os.Stat(filepath.Join(queueDir(cfg), "0001_bad.json.poison")); err != nil {
		t.Fatalf("poison file must be quarantined, got %v (hits=%v)", err, got)
	}
}

// --- item 11: stub identity guard ---

func TestIsStubIdentity(t *testing.T) {
	for _, id := range []string{"", "dev_stub", "dev_stub-anything"} {
		if !isStubIdentity(id) {
			t.Fatalf("%q must be treated as a stub identity (never persist, never run)", id)
		}
	}
	if isStubIdentity("cmtj123abc") {
		t.Fatal("real device id must not be a stub")
	}
}

// --- item 12: script safeguards ---

func TestScriptSizeOK(t *testing.T) {
	if !scriptSizeOK("") || !scriptSizeOK(strings.Repeat("x", maxScriptBytes)) {
		t.Fatal("scripts at or under the 64KB cap must be accepted")
	}
	if scriptSizeOK(strings.Repeat("x", maxScriptBytes+1)) {
		t.Fatal("scripts over the 64KB cap must be rejected")
	}
}

func TestSelectLowPrivRunner(t *testing.T) {
	if got := selectLowPrivRunner(false, true, true, true); got != "" {
		t.Fatalf("non-root needs no backend, got %q", got)
	}
	if got := selectLowPrivRunner(true, true, true, true); got != "runuser" {
		t.Fatalf("want runuser preferred, got %q", got)
	}
	if got := selectLowPrivRunner(true, false, true, true); got != "setpriv" {
		t.Fatalf("want setpriv fallback, got %q", got)
	}
	if got := selectLowPrivRunner(true, false, false, true); got != "su" {
		t.Fatalf("want su last resort, got %q", got)
	}
	if got := selectLowPrivRunner(true, false, false, false); got != "" {
		t.Fatalf("no backend must yield fallback-to-current, got %q", got)
	}
}

func TestLowPrivArgsNoShellInjection(t *testing.T) {
	tmp := "/tmp/vmr-script-1.sh'; touch /tmp/pwn"
	// su -c takes a shell string: the tmp path must be quoted inside it.
	su := lowPrivArgs("su", tmp)
	if !strings.Contains(su[len(su)-1], shQuote(tmp)) {
		t.Fatalf("su command must shell-quote the tmp path: %v", su)
	}
	// runuser/setpriv use direct argv (no shell): tmp passes through verbatim.
	for _, m := range []string{"runuser", "setpriv"} {
		args := lowPrivArgs(m, tmp)
		if len(args) == 0 || args[len(args)-1] != tmp {
			t.Fatalf("%s uses direct argv, tmp must pass through verbatim: %v", m, args)
		}
	}
}

// --- item 13: collector accuracy ---

func TestParseDpkgStatusRespectsStatus(t *testing.T) {
	data := "Package: nginx\nStatus: install ok installed\nVersion: 1.18.0\n\n" +
		"Package: oldpkg\nStatus: deinstall ok config-files\nVersion: 0.9\n\n" +
		"Package: holdpkg\nStatus: hold ok installed\nVersion: 2.0\n\n" +
		"Package: nover\nStatus: install ok installed\n\n"
	pkgs := parseDpkgStatus(data)
	if len(pkgs) != 1 || pkgs[0]["name"] != "nginx" {
		t.Fatalf("only installed entries must be returned, got %v", pkgs)
	}
}

func TestEnrichLinuxPortLine(t *testing.T) {
	m := enrichLinuxPortLine(`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=123,fd=3))`)
	if m["raw"] == "" || m["port"] != "22" || m["proto"] != "tcp" {
		t.Fatalf("must keep raw and parse proto/port: %v", m)
	}
	if !strings.Contains(m["process"], "sshd") {
		t.Fatalf("must capture process triple: %v", m)
	}
	// Unparseable lines keep raw only and must not crash.
	m2 := enrichLinuxPortLine("garbage")
	if m2["raw"] != "garbage" {
		t.Fatalf("fallback must keep raw: %v", m2)
	}
}

func TestEnrichWindowsPortLine(t *testing.T) {
	m := enrichWindowsPortLine("TCP    0.0.0.0:80    0.0.0.0:0    LISTENING    1234")
	if m["raw"] == "" || m["port"] != "80" || m["pid"] != "1234" || m["proto"] != "tcp" {
		t.Fatalf("must keep raw and parse port/pid: %v", m)
	}
}

func TestParseWinStoreLine(t *testing.T) {
	m, ok := parseWinStoreLine("CN=example|2026-01-01T00:00:00Z|CN=ca")
	if !ok || m["subject"] != "CN=example" || m["notAfter"] != "2026-01-01T00:00:00Z" || m["issuer"] != "CN=ca" {
		t.Fatalf("bad parse: %v %v", m, ok)
	}
	if _, ok := parseWinStoreLine("not-a-row"); ok {
		t.Fatal("malformed row must be rejected")
	}
}

func TestCertExpiryIssuer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Date(2027, 5, 1, 12, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-cert"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	na, iss, ok := certExpiryIssuer(pemBytes)
	if !ok {
		t.Fatal("must parse generated cert")
	}
	if na != notAfter.Format(time.RFC3339) {
		t.Fatalf("notAfter=%q, want %q", na, notAfter.Format(time.RFC3339))
	}
	if !strings.Contains(iss, "test-cert") {
		t.Fatalf("issuer must include CN, got %q", iss)
	}
	if _, _, ok := certExpiryIssuer([]byte("not pem")); ok {
		t.Fatal("garbage must not parse")
	}
}
