package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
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
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// VMR Agent Supervisor - Go (cross-platform service wrapper)
// REAL execution: Windows (wusa/PSWindowsUpdate/registry/netsh/sc), Linux (apt/dnf/systemctl).
// Ed25519 command verification against server pubkey. Collector path fixed (relative to binary).

// AgentVersion is stamped at build time via -ldflags (falling back to a
// sha-derived suffix of the binary when unset) so the server's fleet view
// tracks self-updates instead of showing the enroll-time default forever.
// See Makefile/build commands: -X main.AgentVersion=<ver>.
var AgentVersion = "dev"

// effectiveAgentVersion returns the stamped version, or a sha-derived one
// ("0.2.0+<sha12>") when built without ldflags - always distinguishable from
// the old hardcoded "0.1.0".
func effectiveAgentVersion() string {
	if AgentVersion != "" && AgentVersion != "dev" {
		return AgentVersion
	}
	sha := selfSha256()
	if len(sha) >= 12 {
		return "0.2.0+" + sha[:12]
	}
	return "0.2.0"
}

type Config struct {
	ServerURL            string   `json:"serverUrl"`
	ServerURLs           []string `json:"serverUrls,omitempty"` // ordered failover list (primary first); installer-baked, self-healing via heartbeat
	EnrollToken          string   `json:"enrollToken"`
	DataDir              string   `json:"dataDir"`
	HostID               string   `json:"hostId,omitempty"`   // stable display id from enrollment; the device key remains the auth identity
	DeviceID             string   `json:"deviceId,omitempty"` // server-issued device id, persisted at enroll and DECLARED on re-enroll so the server updates this row (cert rotated, findings/hostId kept) instead of minting a duplicate host per reinstall/wipe cycle
	CaPin                string   `json:"caPin"`
	DeviceCertPath       string   `json:"deviceCertPath"`
	DeviceKeyPath        string   `json:"deviceKeyPath"`
	ServerPubKey         string   `json:"serverPubKey"`         // base64url Ed25519 x (verify commands)
	ServerKeyFingerprint string   `json:"serverKeyFingerprint"` // operator/manifest pin for the server key
}

var allowList = map[string]bool{
	"patch_install": true, "pkg_update": true, "software_remove": true, "service_disable": true,
	"registry_set": true, "firewall_rule": true, "config_hardening": true, "script_run_sandboxed": true,
	"run_scan":   true,
	"wua_update": true, // Windows-Update-Agent install path (edition-safe fallback for EOL hosts)
	"precheck":   true, "postcheck": true, "rollback": true,
	"uninstall_agent": true, // operator-initiated device removal: report, self-uninstall, exit
	"self_update":     true, // agent binary self-update: server pushes {binaryUrl, sha256}; staged swap via svc reinstall
	"system_reboot":   true, "pip_update": true, "npm_update": true, "snapshot_create": true,
	"posture_audit":       true, // read-only Lynis/Apotrope audit + report push (on-demand from the UI)
	"offline_pkg_install": true, // offline file install: server-mirrored deb/rpm/apk/arch via sha-pinned URL (Track B)
}

// commandRequiresServerKey is the single unsigned-command gate. Inventory
// collection is the only bootstrap activity that may run before a device has
// received the server's public key; every action that can change the host —
// including run_scan — must present a verified server signature.
func commandRequiresServerKey(action string) bool {
	return strings.TrimSpace(strings.ToLower(action)) != "collect_inventory"
}

func loadConfig(p string) Config {
	b, err := os.ReadFile(p)
	if err != nil {
		return Config{ServerURL: "http://localhost:3001", DataDir: "./data"}
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		log.Printf("WARNING: corrupt config file %s: %v - using defaults", p, err)
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.ServerURL == "" {
		c.ServerURL = "http://localhost:3001"
	}
	return c
}

// cleanDeviceID normalizes a device identity read from disk or the enroll
// response: editors/provisioning leave trailing newlines and an untrimmed
// id 404s every device-scoped call. Used on ALL device_id read paths
// (console main, Windows service). Pure helper for testing.
func cleanDeviceID(s string) string {
	return strings.TrimSpace(s)
}

// resolveEnrollToken merges the -token / -tokenEnv CLI surface into one
// enroll token: the literal -token flag wins (precedence), otherwise the
// -tokenEnv flag names an environment variable whose VALUE is the token
// (so `vmr-agent -server URL -tokenEnv VMR_ENROLL_TOKEN` never places the
// secret on the command line / in shell history). A named-but-empty env var
// is an operator error (fail closed), never a silent empty-token enroll.
// Empty/empty yields ("", nil) so the config-file token survives.
func resolveEnrollToken(flagToken, tokenEnvName string) (string, error) {
	if strings.TrimSpace(flagToken) != "" {
		return strings.TrimSpace(flagToken), nil
	}
	if strings.TrimSpace(tokenEnvName) != "" {
		name := strings.TrimSpace(tokenEnvName)
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("-tokenEnv %q names an env var that is empty or unset", name)
	}
	return "", nil
}

// --- File queue (offline) ---
// Queue files are envelopes: {"path": <POST target>, "body": <payload>}.
// The target is stored at enqueue time so remediation results replay to
// /remediations/:id/result instead of the inventory endpoint. Pre-upgrade
// files without an envelope fall back to the inventory endpoint.
// Head-of-line policy (documented): transport/5xx failures break the drain
// (server down - preserve order, retry next heartbeat); 4xx responses are
// poison (the server will never accept them) so the file is quarantined to
// <name>.poison and the drain continues past it.
func queueDir(cfg Config) string { return filepath.Join(cfg.DataDir, "queue") }

const (
	queueTTL      = 7 * 24 * time.Hour
	maxQueueBytes = 100 * 1024 * 1024 // 100MB cap for the offline queue dir
)

type queuedItem struct {
	Path string          `json:"path"`
	Body json.RawMessage `json:"body"`
}

// queueFileExpired reports whether a queued file is older than the 7-day TTL.
// Pure helper so it is unit-testable.
func queueFileExpired(modTime, now time.Time) bool {
	return now.Sub(modTime) > queueTTL
}

// queueDirSize sums regular file sizes in dir for the enqueue cap. Pure-ish
// (reads the FS only). Quarantined .poison files are EXCLUDED: they are
// dead evidence awaiting TTL expiry, and counting them would let one large
// rejected payload (a 31MB inventory measured live) permanently eat a
// third of the offline queue budget for NEW work.
func queueDirSize(dir string) int64 {
	var total int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".poison") {
			continue
		}
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total
}

func enqueue(cfg Config, payload []byte) error {
	return enqueueTo(cfg, "", payload)
}

// enqueueSeq disambiguates queued filenames within a single time.Now() tick.
// Two back-to-back enqueueTo calls can share one tick (identical UnixNano +
// identical sha256(time.Now().String())), so the second WriteFile would
// overwrite the first and silently drop its endpoint. The atomic counter
// suffix makes every name unique even within one tick (stdlib only, zero-dep).
var enqueueSeq atomic.Uint64

// enqueueTo stores payload with its POST target for replay by drainQueue.
// Empty path means legacy/unknown target (drained as inventory).
func enqueueTo(cfg Config, path string, payload []byte) error {
	dir := queueDir(cfg)
	_ = os.MkdirAll(dir, 0700)
	if size := queueDirSize(dir); size >= maxQueueBytes {
		log.Printf("queue full (%d bytes >= %d) - dropping payload for %s", size, maxQueueBytes, path)
		return fmt.Errorf("queue full (%d bytes)", size)
	}
	if len(payload) == 0 {
		payload = []byte(`{}`)
	}
	env, err := json.Marshal(queuedItem{Path: path, Body: json.RawMessage(payload)})
	if err != nil {
		return err
	}
	seq := enqueueSeq.Add(1)
	sum := sha256.Sum256([]byte(time.Now().String()))
	fn := filepath.Join(dir, fmt.Sprintf("%d_%06d_%s.json", time.Now().UnixNano(), seq%1000000, hex.EncodeToString(sum[:])[:6]))
	return os.WriteFile(fn, env, 0600)
}

// resolveQueuedTarget extracts the replay target + body from a queue file.
// Legacy files (raw payload, no envelope) replay to the inventory endpoint.
func resolveQueuedTarget(deviceID string, b []byte) (string, []byte) {
	var qi queuedItem
	if err := json.Unmarshal(b, &qi); err == nil && qi.Path != "" && len(qi.Body) > 0 {
		return qi.Path, []byte(qi.Body)
	}
	return fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID), b
}

type queueReplayAction int

const (
	queueReplayRemove queueReplayAction = iota
	queueReplayQuarantine
	queueReplayStop
)

// queueReplayVerdict classifies a replayed queue response. It NEVER returns a
// "wipe identity" verdict: a queued payload is old by definition, so its 401
// is not evidence that the CURRENT identity is stale. The shipped code called
// noteDeviceStatus() on this response, so one poison file wiped the enrolled
// identity, exited for a re-enroll, and then wiped the fresh identity with the
// same file - three times on the live host.
func queueReplayVerdict(status int) queueReplayAction {
	switch {
	case status >= 200 && status < 300:
		return queueReplayRemove
	case status >= 400 && status < 500:
		return queueReplayQuarantine
	default:
		return queueReplayStop
	}
}

func drainQueue(cfg Config, deviceID string) {
	dir := queueDir(cfg)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		if queueFileExpired(info.ModTime(), now) {
			log.Printf("dropping expired queue file %s (older than %v)", e.Name(), queueTTL)
			_ = os.Remove(p)
			continue
		}
		if strings.HasSuffix(e.Name(), ".poison") {
			// Quarantined evidence is never replayed. Without this skip the
			// drain re-POSTed the same server-rejected body every cycle,
			// renaming it .poison.poison... forever (live: a 29.9MB inventory
			// against the server's 25MB limit, re-uploaded each heartbeat).
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		url, body := resolveQueuedTarget(deviceID, b)
		var resp *http.Response
		var postErr error
		if strings.Contains(url, "/inventory") {
			// Queued full inventory: bulk timeout + the same fit ladder as
			// the live push (QA-01: a body queued while the server was down
			// never saw a 413 live — without the ladder its first replay
			// 413 would quarantine it forever, snapshot lost).
			resp, body, postErr = postFittingInventory(cfg, url, body)
		} else {
			resp, postErr = tryPost(cfg, url, body)
		}
		if postErr != nil {
			if resp != nil {
				_ = resp.Body.Close()
			}
			break // transport error: server unreachable, preserve order
		}
		status := resp.StatusCode
		_ = resp.Body.Close()
		// A QUEUED payload is never allowed to decide the device's identity.
		// See queueReplayVerdict: the live heartbeat is the path that detects a
		// genuinely stale identity; a replay only gets quarantined.
		switch queueReplayVerdict(status) {
		case queueReplayRemove:
			_ = os.Remove(p)
			log.Printf("drained queue %s -> %s", e.Name(), url)
			continue
		case queueReplayQuarantine:
			// Poison file: the server rejected it and never will accept it.
			// Quarantine aside (evidence preserved) and continue past it.
			log.Printf("quarantining poison queue file %s (HTTP %d from %s)", e.Name(), status, url)
			if err := os.Rename(p, p+".poison"); err != nil {
				_ = os.Remove(p)
			}
			continue
		}
		break // 5xx: retry later, preserve order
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

// --- Production HTTP client factory (AG-007) ---
//
// newAgentHTTPClient is THE constructor for every privileged VMR-server call
// (heartbeat, result, inventory, posture, package, self-update, EST, and the
// failover rotation attempts). It pairs the pinned transport with a redirect
// gate, so a privileged request can only ever reach the operator-configured
// origin it was addressed to.
//
// The gate matters because the transport itself is origin-agnostic: the
// fingerprint RoundTripper re-injects X-VMR-Cert-Fingerprint on EVERY hop, and
// net/http only strips Authorization/Cookie on a cross-host redirect (it
// replays the body for 307/308 and downgrades POST to GET for 301/302). A
// followed redirect is therefore a silent device-identity + privileged-body
// leak. Redirects are refused by default; the only shape that is followed is
// an EXACT same-origin redirect to an allow-listed origin, re-checked through
// isAllowedServerOrigin so the check cannot be skipped by a later hop.

const maxAgentRedirects = 3

// sameOrigin is exact scheme + hostname (case-insensitive) + effective port.
// Never a string prefix: https://vmr:8443.evil.com is NOT https://vmr:8443.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return serverURLPort(a) == serverURLPort(b)
}

// originOf renders scheme://host:port for log lines and allow-list checks.
func originOf(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + serverURLPort(u)
}

// pinnedRedirectPolicy is the production redirect gate. A redirect is followed
// only when it stays on the EXACT origin of the request that produced it AND
// that origin is on the operator/enrollment allow-list; everything else is a
// transport error, so the caller does not treat a bounce as a delivered
// result. The request scheme of the hop being redirected is the primary
// scheme, so a hop can never be downgraded to plaintext either.
func pinnedRedirectPolicy(cfg Config) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return nil
		}
		if len(via) >= maxAgentRedirects {
			return fmt.Errorf("refusing redirect chain longer than %d hops", maxAgentRedirects)
		}
		prev := via[len(via)-1].URL
		if !sameOrigin(req.URL, prev) {
			return fmt.Errorf("refusing cross-origin redirect %s -> %s", originOf(prev), originOf(req.URL))
		}
		if !isAllowedServerOrigin(originOf(req.URL), operatorServerURLs(cfg), strings.ToLower(prev.Scheme)) {
			return fmt.Errorf("refusing redirect to unconfigured server origin %s", originOf(req.URL))
		}
		return nil
	}
}

// newAgentHTTPClient is the production client for the VMR server (120s
// long-poll budget). Every privileged path builds its client HERE.
func newAgentHTTPClient(cfg Config) *http.Client {
	return newAgentHTTPClientTimeout(cfg, 120*time.Second)
}

// newAgentHTTPClientTimeout is newAgentHTTPClient with an explicit per-attempt
// budget (failover first attempt, mirror fetches, short rotation attempts).
func newAgentHTTPClientTimeout(cfg Config, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     buildTransport(cfg),
		CheckRedirect: pinnedRedirectPolicy(cfg),
	}
}

// --- TLS with CA pin (mTLS) - hardened, no InsecureSkipVerify ---
// buildTransport holds the shared TLS + fingerprint wiring; httpClient (long
// timeout, for heartbeat long-poll) and httpClientShort (failover rotation)
// differ only in timeout.
//
// CA-vs-leaf pinning model (hardening fix): the agent pins the server
// LEAF's SubjectPublicKeyInfo (SPKI) — hex(sha256(RawSubjectPublicKeyInfo)) —
// derived from the FIRST certificate of the enroll-time CaChain (the server
// sends a leaf-first chain). SPKI survives leaf re-issuance under the same
// key where a Raw-DER pin would break. The verify callback accepts a pin
// matching ANY presented cert in EITHER form (SPKI current, Raw-DER legacy)
// so CA-pinned and pre-fix Raw-pinned fleets keep verifying; enroll derives
// the leaf SPKI going forward. enrollPinForChainPEM and certPinMatchesAny
// are the single derivation/match pair shared by both sides — they must
// never drift apart (see TestEnrollPinMatchesVerifyPinForFixtureChain).
func pinForDER(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// spkiPinForDER returns hex(sha256(cert.RawSubjectPublicKeyInfo)) for DER
// bytes, or an error when they do not parse as X.509 (fail closed).
func spkiPinForDER(der []byte) (string, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	if len(cert.RawSubjectPublicKeyInfo) == 0 {
		return "", fmt.Errorf("certificate carries no SubjectPublicKeyInfo")
	}
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:]), nil
}

// enrollPinForChainPEM derives the enroll-time pin: the SPKI pin of the
// FIRST CERTIFICATE block of a leaf-first PEM chain. Errors on garbage so
// callers never persist an empty pin.
func enrollPinForChainPEM(chainPEM string) (string, error) {
	block, _ := pem.Decode([]byte(chainPEM))
	if block == nil {
		return "", fmt.Errorf("no PEM CERTIFICATE block in chain")
	}
	pin, err := spkiPinForDER(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("first chain cert unparseable: %w", err)
	}
	return pin, nil
}

// certPinMatchesAny reports whether pin matches ANY presented cert in either
// the current SPKI form or the legacy Raw-DER form (backward compat for
// pins persisted before the SPKI migration).
func certPinMatchesAny(rawCerts [][]byte, pin string) bool {
	for _, der := range rawCerts {
		if pinForDER(der) == pin {
			return true
		}
		if spki, err := spkiPinForDER(der); err == nil && strings.EqualFold(spki, pin) {
			return true
		}
	}
	return false
}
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
		// Pinned chain: the pin identifies the server leaf (SPKI, current)
		// or a legacy Raw-DER pin — accepted against ANY presented cert so
		// CA-pinned and pre-SPKI fleets keep verifying (see pinning model).
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("no peer certificates")
			}
			if !certPinMatchesAny(rawCerts, cfg.CaPin) {
				leafRaw := pinForDER(rawCerts[0])
				leafSPKI, _ := spkiPinForDER(rawCerts[0])
				return fmt.Errorf("server CA pin mismatch: got raw %s spki %s want %s", leafRaw, leafSPKI, cfg.CaPin)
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
					if isCertTimeError(err) {
						log.Printf("suspected clock skew: x509 verify failed on time (%v) - host time is %s (check system clock/NTP)", err, time.Now().UTC().Format(time.RFC3339))
					}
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
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		// Explicit TCP keepalive: detects half-open connections (backend
		// restart, NAT idle timeout) in minutes instead of hours. Without it
		// a dead long-poll socket hung silently and the device read "offline"
		// on the dashboard until the agent process was restarted.
		DialContext: (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	// wrap to inject X-VMR-Cert-Fingerprint header (mTLS fingerprint pin helper, fail-closed only if Device.certFingerprint exists server-side)
	return &fingerprintRoundTripper{base: tr, cfg: cfg}
}

// httpClient is the long-timeout production client (heartbeat long-poll, EST).
// It delegates to the factory so the redirect gate is never bypassed.
func httpClient(cfg Config) *http.Client {
	return newAgentHTTPClient(cfg)
}

// httpClientShort bounds failover rotation attempts so a blackhole IP fails
// fast instead of hanging the full long-poll timeout.
func httpClientShort(cfg Config) *http.Client {
	return newAgentHTTPClientTimeout(cfg, 15*time.Second)
}

// pinnedMirrorClient is the ONE constructor for server-mirror GETs (manager /
// trivy / posture / package manifests and their sha-pinned downloads): every
// mirror fetch goes through buildTransport(cfg) so the VMR-server CA pin,
// private RootCAs pool, mTLS device cert, and fingerprint header stay on — and
// through the production factory so the redirect gate applies here too.
// Public-internet fallbacks (CISA KEV feed, GitHub releases, osquery.io) must
// NOT use this: the VMR pin fails closed on public chains and the fingerprint
// header would leak device identity to a third party — those keep their own
// plain clients with comments (see kevHTTPClient, httpDownloadFile). They are
// unauthenticated and hash-pinned, which is why they may still follow a
// cross-origin CDN redirect.
func pinnedMirrorClient(cfg Config, timeout time.Duration) *http.Client {
	return newAgentHTTPClientTimeout(cfg, timeout)
}

// tamperCheck is informational only: it logs a binary hash prefix for
// debugging. There is no install-time pinned baseline to compare against,
// so this MUST NOT be treated as tamper protection (see agent/README.md).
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
	log.Printf("debug: binary sha256 %s… (informational only, not tamper protection)", hex.EncodeToString(h[:])[:16])
}

// parseTrivyTag extracts the release tag from a GitHub `releases/latest` body.
//
// It returns ok=false for anything it does not recognise, and the caller keeps
// its pinned default. That refusal is the point: this value is interpolated into
// a download URL and then executed, so an unrecognised body must never become a
// version. It is hand-rolled rather than `encoding/json` because this module is
// deliberately zero-dependency, but it is no longer a line scan - see the
// call site for the defect it replaces.
func parseTrivyTag(body string) (string, bool) {
	for _, line := range strings.Split(body, "\n") {
		i := strings.Index(line, `"tag_name"`)
		if i < 0 {
			continue
		}
		// Split on the colon that FOLLOWS the key, not the first colon in the
		// line. On a minified body those are hundreds of characters apart.
		rest := line[i+len(`"tag_name"`):]
		c := strings.Index(rest, ":")
		if c < 0 {
			break
		}
		rest = rest[c+1:]
		// The quoted value is the terminator. Scanning to the next ',' would
		// stop inside a string containing a comma.
		q := strings.Index(rest, `"`)
		if q < 0 {
			break
		}
		rest = rest[q+1:]
		q2 := strings.Index(rest, `"`)
		if q2 < 0 {
			break
		}
		v := strings.TrimPrefix(rest[:q2], "v")
		if !isReleaseVersion(v) {
			return "", false
		}
		return v, true
	}
	return "", false
}

// isReleaseVersion accepts exactly three numeric components and nothing else, so
// a path fragment, a space, a quote or any stray byte is refused rather than
// logged as a version.
func isReleaseVersion(s string) bool {
	if s == "" {
		return false
	}
	dots, digits := 0, 0
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '.':
			dots++
			if digits == 0 {
				return false // leading dot
			}
			digits = 0
		default:
			return false // letters, spaces, quotes, control bytes
		}
	}
	return dots == 2 && digits > 0
}

// run real commands with output capture and timeout
func runCmd(timeout time.Duration, name string, args ...string) (string, int) {
	return runCmdFull(timeout, true, "", name, args...)
}

// runCmdEnv is runCmd with an explicit ENVIRONMENT boundary for values that
// must never be interpolated into a command line or a script string. The
// caller hands the child process a `NAME=value` pair; the child reads it back
// with `$env:NAME` (PowerShell) or `"$NAME"` (sh). No quoting rule, no
// metacharacter, and no future edit to a format string can turn the value into
// code — which is exactly what a `fmt.Sprintf("... %s ...", kb)` inside a
// PowerShell script guarantees it can.
func runCmdEnv(timeout time.Duration, env []string, name string, args ...string) (string, int) {
	return runCmdFullEnv(timeout, true, "", env, name, args...)
}

// collectorQueryTimeout bounds every read-only collector query (A2). A hung
// system tool (systemctl, ss, reg, netstat) must never stall the inventory
// goroutine forever — heartbeat runs concurrently, but inventory would never
// land. No tool-missing coercion: inventory output legitimately contains
// that prose (see runCmdNoCoerce).
const collectorQueryTimeout = 60 * time.Second

// runQuery executes a read-only collector command with a timeout, returning
// raw stdout like exec.Command(...).Output(). A non-zero exit becomes an
// error (collectors already treat err != nil as "tool absent/failed, skip").
func runQuery(name string, args ...string) ([]byte, error) {
	out, code := runCmdNoCoerce(collectorQueryTimeout, name, args...)
	if code != 0 {
		return []byte(out), fmt.Errorf("%s exited %d", name, code)
	}
	return []byte(out), nil
}

// runCmdNoCoerce runs a command WITHOUT the installer tool-missing
// coercion. The coercion pattern-matches output for "command not found" /
// "not recognized" prose - which inventory/query output legitimately
// contains: pip freeze lists Ubuntu's real "command-not-found" package,
// and CVE titles/descriptions (trivy JSON) use the same phrase (live:
// pip inventory on Lubuntu produced zero rows and exit-0 trivy scans were
// discarded as exit 127). Inventory and scanner output is never a
// command-not-found verdict; pass it through untouched. The coercion
// remains for REMEDIATION commands only (runCmd).
func runCmdNoCoerce(timeout time.Duration, name string, args ...string) (string, int) {
	return runCmdFull(timeout, false, "", name, args...)
}

// runCmdInDir is runCmdNoCoerce with an explicit working directory - tools
// that resolve resources relative to CWD need it (live: Lynis 3.1.7 fatals
// with "can't find include directory" unless CWD is its own directory).
func runCmdInDir(dir string, timeout time.Duration, name string, args ...string) (string, int) {
	return runCmdFull(timeout, false, dir, name, args...)
}

// resolveExecTarget makes a relative executable path usable when a working
// directory is supplied as well. exec.Command resolves a RELATIVE name against
// cmd.Dir, not against the process CWD, so the default dataDir "./data" paired
// with Dir "data/posture/lynis" made the agent start
// "data/posture/lynis/data/posture/lynis/lynis" - live, that broke every
// posture audit on a stock install with "fork/exec ... no such file or
// directory". Resolve the path against the process CWD (the caller's frame of
// reference), never against dir. A bare command name has no separator and is
// left alone so exec's PATH lookup still applies.
func resolveExecTarget(dir, name string) (string, string) {
	if dir == "" {
		return dir, name
	}
	if !filepath.IsAbs(dir) {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	}
	if !filepath.IsAbs(name) && strings.ContainsAny(name, `/\`) {
		if abs, err := filepath.Abs(name); err == nil {
			name = abs
		}
	}
	return dir, name
}

func runCmdFull(timeout time.Duration, coerceInstallerToolMissing bool, dir, name string, args ...string) (string, int) {
	return runCmdFullEnv(timeout, coerceInstallerToolMissing, dir, nil, name, args...)
}

// runCmdFullEnv is runCmdFull plus the environment boundary (see runCmdEnv).
func runCmdFullEnv(timeout time.Duration, coerceInstallerToolMissing bool, dir string, env []string, name string, args ...string) (string, int) {
	stdout, _, code := runCmdCapture(timeout, coerceInstallerToolMissing, dir, env, true, nil, name, args...)
	return stdout, code
}

// runCmdSeparate is runCmdNoCoerce with stdout and stderr captured APART.
// Commands whose stdout is a machine-readable document (trivy --format json)
// must never have stderr diagnostics concatenated into it: live, a single
// progress line beginning with 'v' made json.Unmarshal fail and a whole
// scan's vulnerability list silently disappear. Both streams stay bounded.
func runCmdSeparate(timeout time.Duration, name string, args ...string) (string, string, int) {
	return runCmdCapture(timeout, false, "", nil, false, nil, name, args...)
}

// runCmdToFile streams stdout straight into a file. Bounded evidence buffers
// are right for human-readable command output, but a machine-readable
// document can be legitimately huge: live, trivy rootfs emitted 88 MB through
// a 64 MB head/tail buffer, which spliced the middle out and made the JSON
// unparseable - every vulnerability on the host vanished from the scan. The
// file is bounded independently; an oversized document is REFUSED, never
// parsed in its truncated form.
func runCmdToFile(timeout time.Duration, path string, name string, args ...string) (string, int, bool) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "cannot open stdout file: " + err.Error(), 1, false
	}
	w := &boundedFileWriter{file: f, limit: maxTrivyReportBytes}
	_, stderr, code := runCmdCapture(timeout, false, "", nil, false, w, name, args...)
	_ = f.Close()
	exceeded, writeErr := w.status()
	if writeErr != nil {
		// A short/disk-full write can leave a partial document even though the
		// child exited 0 (completed() only reads the process exit status).
		// Force a non-terminal failure so the caller retries instead of
		// parsing a half-written report.
		return stderr + "; report file write failed: " + writeErr.Error(), 1, exceeded
	}
	return stderr, code, exceeded
}

// boundedFileWriter is mutex-guarded: the stdout copier may still be writing
// when a timeout/stop return path reads the status.
type boundedFileWriter struct {
	mu       sync.Mutex
	file     *os.File
	limit    int64
	written  int64
	exceeded bool
	writeErr error
}

func (w *boundedFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.exceeded {
		return len(p), nil // drain the child's stream, but keep nothing more
	}
	if w.written+int64(len(p)) > w.limit {
		w.exceeded = true
		room := w.limit - w.written
		if room > 0 {
			n, err := w.file.Write(p[:room])
			w.written += int64(n)
			if err != nil && w.writeErr == nil {
				w.writeErr = err
			}
		}
		return len(p), nil
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

func (w *boundedFileWriter) status() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exceeded, w.writeErr
}

// runCmdCapture is the single execution/timeout/stop implementation. The
// `combineStreams` form is the historical contract (one evidence buffer); the
// split form returns the two streams so structured stdout can be parsed.
func runCmdCapture(timeout time.Duration, coerceInstallerToolMissing bool, dir string, env []string, combineStreams bool, stdoutWriter io.Writer, name string, args ...string) (string, string, int) {
	dir, name = resolveExecTarget(dir, name)
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	// AG-C022 bounded capture: stdout+stderr stream into a head/tail buffer
	// with a hard per-command byte budget. The old bytes.Buffer grew without
	// any limit, so one runaway child (a package manager in a loop, a tool
	// printing a core dump) could exhaust agent memory on a host that has
	// none to spare - and the timeout path threw even the bounded part away.
	limit := maxCollectorOutputBytes
	var out *headTailBuffer
	if coerceInstallerToolMissing {
		// Remediation evidence only: the result payload is truncated to 4000
		// bytes before it leaves the device, so nothing downstream ever needs
		// more than this - and this is the path whose output is persisted,
		// signed and shown to an operator, so it is redacted line by line on
		// the way in.
		limit = maxRemediationOutputBytes
		out = newRedactingHeadTailBuffer(limit)
	} else if stdoutWriter == nil {
		out = newHeadTailBuffer(limit)
	} else {
		// Structured output goes to a file: allocating the full 64 MB evidence
		// buffer here would be pure churn (done up to three times per trivy
		// scan). A minimal buffer keeps the shared return paths simple.
		out = newHeadTailBuffer(minCaptureLimit)
	}
	errOut := out
	if !combineStreams {
		errOut = newHeadTailBuffer(limit)
	}
	cmd.Stdout = out
	if stdoutWriter != nil {
		cmd.Stdout = stdoutWriter
	}
	cmd.Stderr = errOut
	// Diagnostics (stop/timeout evidence) still show BOTH streams; only the
	// successful stdout return is kept clean for structured parsers.
	allCaptured := func() string {
		if errOut == out {
			return out.String()
		}
		s := out.String()
		if e := errOut.String(); e != "" {
			if s != "" {
				s += "\n"
			}
			s += e
		}
		return s
	}
	// Abnormal exits have no clean stdout document to return. In split mode
	// the evidence still has to arrive in the STDERR slot - runCmdToFile and
	// runCmdSeparate callers read that slot, and a timeout with "no output"
	// would hide the very diagnostics the bounded capture kept.
	diagnosticReturn := func(msg string, code int) (string, string, int) {
		if combineStreams {
			return msg, "", code
		}
		return "", msg, code
	}
	// AG-014: put the child in its own process group BEFORE it starts, so a
	// timeout below can reach every descendant. The previous build had no
	// containment at all and killed only the direct child, so a timed-out
	// `sh -c dpkg ...` / `cmd /C msiexec ...` left the real worker running,
	// still holding the package lock the operator's retry then collides with.
	configureProcessTree(cmd)
	// AG-028: publish the child to the stop scope on BOTH sides of Start, so a
	// stop that arrives while it is starting still reaches it (see the
	// handshake in stopscope.go). Without this the stop is a flag, and a flag
	// cannot terminate a 45-minute wusa pass - it can only stop noticing it.
	scopeID := hostStopScope.attach(cmd)
	if err := cmd.Start(); err != nil {
		hostStopScope.release(scopeID)
		return diagnosticReturn("start error: "+err.Error(), 1)
	}
	defer hostStopScope.release(scopeID)
	stoppedAtStart := hostStopScope.started(scopeID, cmd)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if stoppedAtStart {
		// A stop landed between the decision to run and the run. terminate
		// first so the result is a cancellation, not whatever the kill of an
		// already-stopped service happens to look like.
		terminateProcessTree(cmd)
		return diagnosticReturn(stopEvidence(allCaptured(), coerceInstallerToolMissing), stopAbortedExitCode)
	}
	// completed renders the FINISHED result. It is a closure rather than inline
	// code because the stop branch has to be able to PREFER it: a command that
	// completed in the same instant the stop arrived must report what actually
	// happened, and reporting a cancellation there would be a verdict derived
	// from an event that did not occur.
	completed := func() (string, string, int) {
		code := cmd.ProcessState.ExitCode()
		// Encoding choke point: raw console bytes become valid UTF-8 HERE,
		// before any pattern-matching, markers, JSON, or server POSTs — so a
		// legacy-codepage console (Windows) can never inject mojibake into
		// evidence, findings, or logs. See decode.go.
		decoded := evidenceText(out.String(), coerceInstallerToolMissing)
		stderr := evidenceText(errOut.String(), coerceInstallerToolMissing)
		if !coerceInstallerToolMissing {
			return decoded, stderr, code
		}
		// Tool-missing normalizer (live E2E: winget's CommandNotFoundException
		// arrived with exit 0 via the powershell wrapper and was recorded as a
		// false "success"). An exit-0 result whose output proves the installer
		// binary never ran becomes exit 127 with a clear marker — the server
		// coerces any stragglers via its own stdout guard as belt-and-braces.
		// The TOOL_MISSING line is the machine-readable contract; the [vmr]
		// line keeps the human-readable history.
		if code == 0 && toolMissingInOutput(decoded) {
			return decoded + "\n[vmr] installer command not found — coercing exit 0 -> 127\nTOOL_MISSING: installer command not found (see output)", stderr, 127
		}
		// Even when the wrapper propagates a non-zero exit, the raw shell
		// prose ("not recognized", "command not found") is not machine
		// readable — append the marker so the server guard classifies it.
		if code != 0 && toolMissingInOutput(decoded) && !strings.Contains(decoded, "TOOL_MISSING:") {
			return decoded + "\nTOOL_MISSING: installer command not found (see output)", stderr, code
		}
		return decoded, stderr, code
	}
	select {
	case <-done:
		return completed()
	case <-hostStopScope.stoppedCh():
		// AG-028: the stop reached this command. The executor - not the scope
		// - is what kills its own child, because that is the only arrangement
		// in which it can say what the exit status MEANS. See markStopped: an
		// executor that cannot distinguish "the stop killed this" from "this
		// had already finished" will report one of them as the other, and both
		// of those were measured before this was settled.
		select {
		case <-done:
			return completed()
		default:
		}
		// `found` is the liveness answer: false means the tree-kill located
		// nothing alive, i.e. the process had already exited and its status is
		// the truth rather than a consequence of the stop.
		found := terminateProcessTree(cmd)
		select {
		case <-done:
			if !found {
				return completed()
			}
		case <-time.After(processTreeKillWait):
		}
		// Exit 124 is reused on purpose; what distinguishes this from the
		// timeout branch is the AGENT_STOPPED marker, not the number. The
		// partial evidence is kept for the same reason the timeout branch
		// keeps it.
		return diagnosticReturn(stopEvidence(allCaptured(), coerceInstallerToolMissing), stopAbortedExitCode)
	case <-time.After(timeout):
		// AG-014: terminate the WHOLE TREE. This used to be
		// `cmd.Process.Kill()` with a comment explaining that it "targets the
		// direct child only" and declined process groups for cross-platform
		// risk. That comment was the defect written down: killing only the
		// direct child leaves the real worker (dpkg, msiexec, wusa, DISM)
		// running, still holding the package lock, while the agent reports
		// exit 124 and the operator's retry collides with the orphan. The
		// platform mechanisms are in processtree_{unix,windows}.go. Overlap
		// is still bounded by the posture audit mutex (concurrent audits
		// skip), so timed-out auditors cannot pile up.
		terminateProcessTree(cmd)
		// Partial evidence is KEPT (bounded + redacted): a timeout that
		// reports only "timeout after 15m0s" throws away the very lines an
		// operator needs to tell a hung installer from a hung network mount.
		// Exit code is unchanged at 124 so every existing caller contract
		// (server-side timeout classification included) still holds.
		return diagnosticReturn(timeoutEvidence(allCaptured(), timeout, coerceInstallerToolMissing), 124)
	}
}

// timeoutEvidence renders the bounded, redacted partial output of a command
// that hit its time budget. The marker line is appended so a reader can tell
// the evidence is incomplete.
func timeoutEvidence(captured string, timeout time.Duration, redact bool) string {
	msg := "timeout after " + timeout.String()
	if strings.TrimSpace(captured) == "" {
		return msg
	}
	return msg + " (partial output follows)\n" + evidenceText(captured, redact)
}

// evidenceText runs the encoding choke point and, for remediation evidence
// only, the diagnostic redaction. Collector output is deliberately NOT
// redacted: it is machine-parsed (trivy JSON, dpkg tables) and rewriting it
// would corrupt the parse; it is bounded instead, and it is not persisted as
// operator-facing evidence.
func evidenceText(captured string, redact bool) string {
	decoded := decodeConsoleOutput([]byte(captured))
	if !redact {
		return decoded
	}
	return redactDiagnosticText(decoded)
}

// --- AG-C022: bounded, redacted command evidence --------------------------
//
// Every child process this agent starts produces output that ends up in a log
// line, a result payload, an evidence bundle and (through those) the UI. Two
// properties are therefore load-bearing and are enforced in ONE place:
//
//  1. A hard byte budget. Output is streamed into a head/tail window, so the
//     agent's memory use is a function of the budget and not of how chatty (or
//     how broken) the child is. The head is kept because it carries the
//     command's opening diagnosis; the tail is kept because it carries the
//     result. The middle is the only thing dropped, and the drop is marked so
//     nobody reads a truncated result as a complete one.
//  2. Redaction before the text is ever persisted. Mirrors the server-side
//     `redactDiagnostic` contract (P1 Task 8): URL credentials and query
//     tokens, Authorization values, secret-like key=value pairs, and PEM
//     private-key blocks never leave this process in the clear.

const (
	// maxRemediationOutputBytes is the per-command budget for a REMEDIATION
	// command's stdout+stderr. The result payload is truncated to 4000 bytes
	// before it is signed and posted, so a megabyte of head/tail evidence is
	// already far more than any consumer can use.
	maxRemediationOutputBytes = 1 << 20
	// maxCollectorOutputBytes is the per-command budget for a COLLECTOR query.
	// It is far larger on purpose: collector output is parsed, not read - a
	// real `trivy rootfs --format json` scan of a full Windows image is ~23MB
	// and is JSON-decoded as-is (see runTrivy). It is still a hard bound where
	// the old capture had none at all.
	maxCollectorOutputBytes = 64 << 20
	// outputTruncationMarker is inserted between head and tail when the middle
	// was dropped, so a truncated result can never be mistaken for a complete
	// one.
	outputTruncationMarker = "\n[vmr] ... output truncated by the agent's capture budget ...\n"
	// minCaptureLimit is the floor for a capture budget: below this the
	// head/tail split has nothing useful to keep.
	minCaptureLimit = 64
	// maxTrivyReportBytes bounds the scanner's structured stdout when it is
	// streamed to a file instead of an evidence buffer. The live Debian 12
	// report was 88 MB - larger than maxCollectorOutputBytes - so a smaller
	// ceiling here would silently reintroduce the truncated-JSON failure.
	maxTrivyReportBytes = 768 << 20
)

// headTailBuffer is an io.Writer that keeps the first ~75% and the last ~25%
// of everything written to it and counts what it dropped. It is safe for
// concurrent use: exec copies stdout and stderr from two goroutines, and the
// timeout path reads the buffer while the reader goroutine may still be
// blocked in a child read.
//
// The tail is a RING (offset + length, not a slice shift): with a 16MB tail on
// the collector budget, shifting on every 32KB write would be quadratic in the
// output size, which is the very thing this buffer exists to bound.
//
// redact=true changes WHERE redaction happens, and that placement is the whole
// point: redaction is applied to each LINE as that line completes, so the
// stored bytes are already scrubbed. Redacting the assembled head+tail instead
// would leave a hole exactly at the seam - the ring cuts mid-line, so
// "Bearer topsecret" would be stored as a head fragment "…Bearer topsec" plus a
// tail fragment "ret-filler", neither of which any whole-string pattern can
// recognise. Carrying the partial line across writes closes the same hole at a
// 32KB write boundary.
type headTailBuffer struct {
	mu      sync.Mutex
	headMax int
	tailMax int
	head    []byte
	tail    []byte
	tailOff int // ring write head
	tailLen int
	dropped int64
	redact  bool
	partial []byte // carried incomplete line
}

func newHeadTailBuffer(limit int) *headTailBuffer {
	if limit < minCaptureLimit {
		limit = minCaptureLimit
	}
	headMax := limit * 3 / 4
	tailMax := limit - headMax
	return &headTailBuffer{headMax: headMax, tailMax: tailMax, head: make([]byte, 0, headMax), tail: make([]byte, tailMax)}
}

// newRedactingHeadTailBuffer captures with per-line redaction applied on the
// way in. Remediation EVIDENCE uses this; collector output does not (it is
// machine-parsed - trivy JSON, dpkg tables - and rewriting it would corrupt
// the parse, so it is bounded and left intact).
func newRedactingHeadTailBuffer(limit int) *headTailBuffer {
	b := newHeadTailBuffer(limit)
	b.redact = true
	return b
}

// maxRedactLineBytes bounds the carried partial line, so a child that emits
// megabytes without a newline still cannot grow the buffer without limit. A
// line this long is far past any credential shape.
const maxRedactLineBytes = 64 * 1024

// Write never fails and never reports a short write: exec treats an
// io.ErrShortWrite from Stdout as a copy error, and dropping the child's output
// is not this buffer's decision to make.
func (b *headTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	written := len(p)
	if b.redact {
		b.writeRedacted(p)
		return written, nil
	}
	b.writeRaw(p)
	return written, nil
}

// writeRedacted buffers up to the next newline, redacts the completed line,
// and pushes the scrubbed bytes into the bounded window. Caller holds b.mu.
func (b *headTailBuffer) writeRedacted(p []byte) {
	if len(b.partial) > 0 {
		p = append(b.partial, p...)
		b.partial = nil
	}
	for {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(p) > 0 {
				b.partial = append(b.partial, p...)
				if len(b.partial) >= maxRedactLineBytes {
					b.flushPartial()
				}
			}
			return
		}
		b.writeRaw([]byte(redactDiagnosticText(string(p[:i+1]))))
		p = p[i+1:]
	}
}

// flushPartial scrubs and emits a carried line that never terminated (or grew
// past the carry bound). Caller holds b.mu.
func (b *headTailBuffer) flushPartial() {
	if len(b.partial) == 0 {
		return
	}
	b.writeRaw([]byte(redactDiagnosticText(string(b.partial))))
	b.partial = nil
}

// writeRaw pushes already-scrubbed bytes into the head/tail window. Caller
// holds b.mu.
func (b *headTailBuffer) writeRaw(p []byte) {
	if room := b.headMax - len(b.head); room > 0 {
		n := len(p)
		if n > room {
			n = room
		}
		b.head = append(b.head, p[:n]...)
		p = p[n:]
	}
	for len(p) > 0 {
		b.pushTail(p)
		p = p[len(p):]
	}
}

// pushTail appends as much of p as the ring can hold, dropping the OLDEST bytes
// when it is full. Caller holds b.mu.
func (b *headTailBuffer) pushTail(p []byte) {
	n := len(p)
	if n >= b.tailMax {
		// The chunk alone fills the ring: only its last tailMax bytes matter.
		copy(b.tail, p[n-b.tailMax:])
		b.tailOff = 0
		b.tailLen = b.tailMax
		b.dropped += int64(n - b.tailMax)
		return
	}
	if b.tailLen+n > b.tailMax {
		need := b.tailLen + n - b.tailMax
		b.tailOff = (b.tailOff + need) % b.tailMax
		b.tailLen -= need
		b.dropped += int64(need)
	}
	idx := (b.tailOff + b.tailLen) % b.tailMax
	for i := 0; i < n; i++ {
		b.tail[idx] = p[i]
		idx++
		if idx == b.tailMax {
			idx = 0
		}
	}
	b.tailLen += n
}

// tailBytes renders the ring in order (oldest kept byte first). Caller holds
// b.mu.
func (b *headTailBuffer) tailBytes() []byte {
	out := make([]byte, 0, b.tailLen)
	for i := 0; i < b.tailLen; i++ {
		out = append(out, b.tail[(b.tailOff+i)%b.tailMax])
	}
	return out
}

// String renders head + (truncation marker) + tail.
func (b *headTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A carried partial line is emitted (scrubbed) rather than silently lost,
	// so a child whose last line had no trailing newline is still evidenced.
	if b.redact {
		b.flushPartial()
	}
	if b.dropped == 0 {
		return string(b.head) + string(b.tailBytes())
	}
	return string(b.head) + outputTruncationMarker + string(b.tailBytes())
}

// Truncated reports whether anything was dropped.
func (b *headTailBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped > 0
}

// DroppedBytes reports how many bytes the buffer refused to keep.
func (b *headTailBuffer) DroppedBytes() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}

// CommandCapture is the bounded result of one capture: the text (already
// redacted), whether the budget dropped anything, and whether the read hit its
// deadline.
type CommandCapture struct {
	Output      string
	Truncated   bool
	TimedOut    bool
	TimeoutCode int
	DroppedByte int64
}

// captureTimeoutCode is the exit code a timed-out command reports. It is the
// same 124 runCmdFull has always returned, so a capture is indistinguishable
// from a command run at the call site.
const captureTimeoutCode = 124

// captureCommandOutput streams r into a bounded head/tail buffer with a
// deadline, and returns REDACTED, bounded text.
//
// A timeout is not a discard: whatever arrived before the deadline is
// returned, because a partial diagnosis of a hung remediation is worth more
// than the string "timeout after 15m0s". The deadline is enforced on the
// blocked read too (not only between reads), so a child that emits one line
// and then hangs forever still returns.
func captureCommandOutput(r io.Reader, limit int, timeout time.Duration) CommandCapture {
	buf := newRedactingHeadTailBuffer(limit)
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		chunk := make([]byte, 32*1024)
		for {
			n, err := r.Read(chunk)
			if n > 0 {
				_, _ = buf.Write(chunk[:n])
			}
			if err != nil {
				return
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	timedOut := false
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		select {
		case <-finished:
			timer.Stop()
		case <-timer.C:
			timedOut = true
			close(stop)
		}
	} else {
		<-finished
	}
	cap := CommandCapture{
		Output:      redactDiagnosticText(decodeConsoleOutput([]byte(buf.String()))),
		Truncated:   buf.Truncated(),
		DroppedByte: buf.DroppedBytes(),
	}
	if timedOut {
		cap.TimedOut = true
		cap.TimeoutCode = captureTimeoutCode
	}
	return cap
}

// Diagnostic redaction (agent side). Mirrors the server contract introduced in
// P1 Task 8 (`redactDiagnostic`): same intent, same `[redacted]` marker, so a
// value the device already scrubbed is not re-scrubbed into something else
// downstream, and a value the device missed is still caught server-side.
var (
	// scheme://user:password@host
	reURLCredentials = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]*@`)
	// ?token=... / &api_key=... / &sig=... (query strings only, never a path)
	reURLQuerySecret = regexp.MustCompile(`(?i)([?&](?:access[_-]?token|token|api[_-]?key|password|passwd|secret|sig|signature|session)=)[^&\s#"'<>]+`)
	// Authorization: Bearer <token> / Basic <blob>
	reAuthSchemeValue = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	// token=... / password: ... / api-key = ... (4+ value chars, so a field name
	// that merely reads "password" with no value is left alone)
	reSecretAssignment = regexp.MustCompile(`(?i)\b(access[_-]?token|refresh[_-]?token|token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret)\b([ \t]*[=:][ \t]*)("[^"]*"|'[^']*'|[^\s&,;]+)`)
	// A private key in a log/result is never acceptable, whatever key.
	rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// redactDiagnosticText removes credential-shaped substrings from text that is
// about to be logged, signed into a result payload, or stored as evidence.
// It is deliberately conservative about what counts as a secret: a version
// string, a port, a file path and a KB number must survive untouched, because
// the server parses exactly those out of the same stdout.
func redactDiagnosticText(s string) string {
	if s == "" {
		return s
	}
	s = rePEMPrivateKey.ReplaceAllString(s, "[redacted: private key]")
	s = reURLCredentials.ReplaceAllString(s, "${1}[redacted]@")
	s = reURLQuerySecret.ReplaceAllString(s, "${1}[redacted]")
	s = reAuthSchemeValue.ReplaceAllString(s, "${1} [redacted]")
	s = reSecretAssignment.ReplaceAllString(s, "${1}${2}[redacted]")
	return s
}

// toolMissingInOutput mirrors the server contract
// (backend/lib/auto-verify.ts stdoutIndicatesMissingTool): "command not
// found" / "not recognized" spellings from bash, cmd and PowerShell.
func toolMissingInOutput(out string) bool {
	norm := strings.ToLower(out)
	for _, sep := range []string{" ", "_", "-"} {
		norm = strings.ReplaceAll(norm, sep, "")
	}
	return strings.Contains(norm, "commandnotfound") || strings.Contains(norm, "notrecognized")
}

// toolMissingResult builds the honest TOOL_MISSING response for a dispatched
// action whose package-manager binary is absent. Non-zero exit (127, the
// conventional "command not found") plus a `TOOL_MISSING: <tool> not found`
// marker line so the server guard can classify it without scraping shell
// prose. Pure helper so it is unit-testable. Go 1.20-compatible.
func toolMissingResult(tool string) (string, int) {
	tool = strings.TrimSpace(tool)
	if tool == "" {
		tool = "package-manager"
	}
	return fmt.Sprintf("TOOL_MISSING: %s not found", tool), 127
}

// selectWindowsPkgManager picks the Windows installer backend from probe
// results: winget preferred, choco fallback, "" when neither exists.
// Pure helper so it is unit-testable.
func selectWindowsPkgManager(hasWinget, hasChoco bool) string {
	if hasWinget {
		return "winget"
	}
	if hasChoco {
		return "choco"
	}
	return ""
}

// selectLinuxPkgManager picks the Linux installer backend from probe
// results: apt-get preferred, then dnf, yum, zypper, pacman, apk,
// "" when none exists. Pure helper so it is unit-testable.
func selectLinuxPkgManager(hasApt, hasDnf, hasYum, hasZypper, hasPacman, hasApk bool) string {
	if hasApt {
		return "apt-get"
	}
	if hasDnf {
		return "dnf"
	}
	if hasYum {
		return "yum"
	}
	if hasZypper {
		return "zypper"
	}
	if hasPacman {
		return "pacman"
	}
	if hasApk {
		return "apk"
	}
	return ""
}

// linuxToolMissing builds the honest TOOL_MISSING response for Linux manager
// actions when none of apt/dnf/yum/zypper/pacman/apk exists. Pure helper.
func linuxToolMissing(action string) (string, int) {
	marker, code := toolMissingResult("apt/dpkg/dnf/yum/zypper/pacman/apk")
	return fmt.Sprintf("%s: no package manager found (tried apt-get, dnf, yum, zypper, pacman, apk)\n%s", action, marker), code
}

// aptCachePolicy is the machine-readable subset of `apt-cache policy` used by
// the candidate preflight. The version table is deliberately ignored: its
// repository priorities are not an installed/candidate identity.
type aptCachePolicy struct {
	Package   string
	Installed string
	Candidate string
}

// aptCandidatePreflight is attached to a pkg_update result after the install
// attempt. Empty Installed/Candidate strings are apt's `(none)` value, encoded
// as an explicit empty identity rather than a missing field.
type aptCandidatePreflight struct {
	Source     string `json:"source"`
	Package    string `json:"package"`
	Installed  string `json:"installed"`
	Candidate  string `json:"candidate"`
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	ObservedAt string `json:"observedAt"`
}

type aptCachePolicyRunnerFunc func(time.Duration, bool, string, []string, string, ...string) (string, int)

// The runner is a named seam so the argv/locale/no-coercion boundary can be
// exercised without a package manager. Production always uses runCmdFullEnv.
var aptCachePolicyRunner = aptCachePolicyRunnerFunc(runCmdFullEnv)

// parseAptCachePolicy is pure and fails closed only about readability: it never
// invents a candidate from prose or a version-table row. `(none)` is a real,
// empty identity; a missing Candidate field is not a policy at all.
func parseAptCachePolicy(output string) (aptCachePolicy, bool) {
	var policy aptCachePolicy
	candidateSeen := false
	for _, raw := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if len(raw) == len(line) && strings.HasSuffix(line, ":") {
			policy.Package = strings.TrimSuffix(line, ":")
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.EqualFold(value, "(none)") {
			value = ""
		}
		switch strings.TrimSpace(key) {
		case "Installed":
			policy.Installed = value
		case "Candidate":
			policy.Candidate = value
			candidateSeen = true
		}
	}
	return policy, candidateSeen && policy.Package != ""
}

// probeAptCandidate is best-effort and argv-only. It never shells out, never
// coerces a missing tool into installer prose, and forces the C locale so the
// field names are stable across hosts.
func probeAptCandidate(pkg string) aptCandidatePreflight {
	pkg = strings.TrimSpace(pkg)
	fact := aptCandidatePreflight{
		Source:     "apt-cache-policy",
		Package:    pkg,
		Status:     "unreachable",
		ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if pkg == "" || safeShellToken(pkg) != nil {
		fact.Detail = "package identity is empty or unsafe"
		return fact
	}
	out, code := aptCachePolicyRunner(30*time.Second, false, "", []string{"LC_ALL=C", "LANG=C"}, "apt-cache", "policy", "--", pkg)
	if code != 0 {
		fact.Detail = truncate(redactDiagnosticText("apt-cache policy exited "+strconv.Itoa(code)+": "+strings.TrimSpace(out)), 300)
		return fact
	}
	policy, ok := parseAptCachePolicy(out)
	if !ok {
		fact.Detail = "apt-cache policy returned no readable Candidate field"
		return fact
	}
	fact.Installed = policy.Installed
	fact.Candidate = policy.Candidate
	fact.Status = "ok"
	return fact
}

// aptCandidateProbe is the result-payload seam. The executable path swaps it in
// tests so action scoping is observable without running apt.
var aptCandidateProbe = probeAptCandidate

// pkgPreflightForResult scopes the fact to pkg_update only. There is no new
// action and no preflight for removals, language managers, or patch installs.
func pkgPreflightForResult(action, pkg string) map[string]interface{} {
	if action != "pkg_update" {
		return nil
	}
	pkg = strings.TrimSpace(pkg)
	if pkg == "" || safeShellToken(pkg) != nil {
		return nil
	}
	fact := aptCandidateProbe(pkg)
	if fact.Source == "" || fact.Package == "" || fact.Status == "" {
		return nil
	}
	payload := map[string]interface{}{
		"source":     fact.Source,
		"package":    fact.Package,
		"installed":  fact.Installed,
		"candidate":  fact.Candidate,
		"status":     fact.Status,
		"observedAt": fact.ObservedAt,
	}
	if fact.Detail != "" {
		payload["detail"] = fact.Detail
	}
	return payload
}

// linuxPkgUpdateCmd builds the pkg_update binary+argv for one manager.
// Pure helper so it is unit-testable (no exec). pkg must already pass
// safeShellToken; apt path still needs shQuote at the call site.
func linuxPkgUpdateCmd(mgr, pkg string) (bin string, args []string) {
	switch mgr {
	case "apt-get":
		return "sh", []string{"-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y %s", shQuote(pkg))}
	case "dnf":
		return "dnf", []string{"-y", "update", pkg}
	case "yum":
		return "yum", []string{"-y", "update", pkg}
	case "zypper":
		return "zypper", []string{"--non-interactive", "install", pkg}
	case "pacman":
		return "pacman", []string{"-S", "--noconfirm", pkg}
	case "apk":
		return "apk", []string{"add", pkg}
	default:
		return "", nil
	}
}

// linuxPatchCmd builds the patch_install binary+argv for one manager. pkg is
// the optional scope (pkg_update-style name): pacman scopes with -S <pkg>
// and apk scopes with upgrade <pkg> when present, otherwise both do a full
// system upgrade. zypper always patches the system (patch semantics match
// the apt full-upgrade / dnf --security shape). Pure helper.
func linuxPatchCmd(mgr, pkg string) (bin string, args []string) {
	pkg = strings.TrimSpace(pkg)
	switch mgr {
	case "apt-get":
		return "sh", []string{"-c", "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"}
	case "dnf":
		return "dnf", []string{"-y", "update", "--security"}
	case "yum":
		return "yum", []string{"-y", "update", "--security"}
	case "zypper":
		return "zypper", []string{"--non-interactive", "patch"}
	case "pacman":
		if pkg != "" {
			return "pacman", []string{"-S", "--noconfirm", pkg}
		}
		return "pacman", []string{"-Syu", "--noconfirm"}
	case "apk":
		if pkg != "" {
			return "apk", []string{"upgrade", pkg}
		}
		return "apk", []string{"upgrade"}
	default:
		return "", nil
	}
}

// linuxRemoveCmd builds the software_remove binary+argv for one manager.
// purge:true is apt-only (dpkg purge); on any other manager it fails closed
// with a clear message. Kernel-pinned routing stays server-side (the server
// only sends linux-* purge tasks to apt hosts), so no kernel exception here.
// Pure helper so it is unit-testable.
func linuxRemoveCmd(mgr, pkg string, purge bool) (bin string, args []string, err error) {
	if purge && mgr != "apt-get" {
		return "", nil, fmt.Errorf("software_remove: purge:true is apt-only (dpkg purge) - refusing purge of %s on %s", pkg, mgr)
	}
	switch mgr {
	case "apt-get":
		if purge {
			return "apt-get", []string{"purge", "-y", pkg}, nil
		}
		return "apt-get", []string{"remove", "-y", pkg}, nil
	case "dnf":
		return "dnf", []string{"-y", "remove", pkg}, nil
	case "yum":
		return "yum", []string{"-y", "remove", pkg}, nil
	case "zypper":
		return "zypper", []string{"--non-interactive", "remove", pkg}, nil
	case "pacman":
		return "pacman", []string{"-R", "--noconfirm", pkg}, nil
	case "apk":
		return "apk", []string{"del", pkg}, nil
	default:
		return "", nil, fmt.Errorf("software_remove: unknown manager %q", mgr)
	}
}

// --- Trivy scan (optional; graceful when binary absent) ---
// Runs `trivy rootfs --format json --scanners vuln <root>` (installed-package
// analysis - dpkg/rpm status AND pip/npm/etc site-packages; see the rootfs
// note inside) and extracts Results[].Vulnerabilities.
// Output JSON appended to inventory as collectors.trivy: [{cve, pkg, installed, fixed, cvss, severity, title, description}]
// scanMu serialises scanner runs INSIDE one agent process. `run_scan` can be
// delivered while the heartbeat's periodic inventory is already scanning; two
// `trivy rootfs /` processes double the CPU and I/O and race the DB cache. A
// second caller WAITS (it does not skip) so an operator-requested scan still
// produces fresh data.
var scanMu sync.Mutex

// withScanLock runs fn while holding the process-wide scanner lock. Extracted
// so the serialisation is behaviourally testable without invoking trivy.
func withScanLock(fn func()) {
	scanMu.Lock()
	defer scanMu.Unlock()
	fn()
}

// runTrivy is the serialised entry point; the work lives in runTrivyLocked so
// the lock cannot be forgotten by a caller.
func runTrivy(cfg Config) []map[string]interface{} {
	var out []map[string]interface{}
	withScanLock(func() { out = runTrivyLocked(cfg) })
	return out
}

func runTrivyLocked(cfg Config) []map[string]interface{} {
	trivyBin := os.Getenv("VMR_TRIVY_PATH")
	if trivyBin == "" {
		trivyBin = "trivy"
	}
	if _, terr := exec.LookPath(trivyBin); terr != nil {
		// ensureTools stages the binary into the agent data dir, but its PATH
		// export only lasts for the installing process - check the well-known
		// location explicitly so service restarts still find it.
		staged := filepath.Join(cfg.DataDir, "trivy.exe")
		if runtime.GOOS != "windows" {
			staged = filepath.Join(cfg.DataDir, "trivy")
		}
		if _, serr := os.Stat(staged); serr == nil {
			trivyBin = staged
		}
	}
	if _, terr := exec.LookPath(trivyBin); terr != nil {
		log.Printf("trivy not installed yet - vulnerability scan will run once it is set up.")
		return nil
	}
	// Trivy-crash marker: some OS/binary combos crash DETERMINISTICALLY at
	// startup (live: trivy 0.74 is built with modern Go, which dropped
	// Windows 7 - every scan dies with exit 2 and a runtime register dump,
	// burning three attempts + a DB refresh each cycle). One crash with exit
	// 2 records the scanner binary's sha256; later scans skip while the same
	// binary is staged and re-enable automatically when the mirror ships a
	// different (possibly compatible) build.
	markerPath := filepath.Join(cfg.DataDir, "trivy-crashed.json")
	type crashMarker struct {
		BinarySha256 string `json:"binarySha256"`
		ExitCode     int    `json:"exitCode"`
		Reason       string `json:"reason"`
		At           string `json:"at"`
	}
	binSha := sha256LocalFile(trivyBin)
	if b, err := os.ReadFile(markerPath); err == nil {
		var m crashMarker
		if json.Unmarshal(b, &m) == nil && m.BinarySha256 != "" && m.BinarySha256 == binSha {
			log.Printf("trivy scan skipped on this OS: this scanner build is known to crash here (%s) - OS patching is unaffected. A different scanner build from the server mirror re-enables scanning automatically.", m.Reason)
			return nil
		}
	}
	root := cfg.DataDir
	if runtime.GOOS == "windows" {
		root = `C:\`
	} else {
		root = "/"
	}
	// `rootfs` mode (NOT `fs`): `fs` only analyzes lockfiles (requirements.txt,
	// package.json…), so INSTALLED packages - pip site-packages, npm globals,
	// anything without a lockfile - were silently invisible on live hosts
	// (proven live: Django/requests/urllib3 installed on Lubuntu produced zero
	// findings under `fs` and full CVE lists under `rootfs`). `rootfs` analyzes
	// installed packages the same way image scanning does.
	rootfsArgs := func(extra ...string) []string {
		args := append([]string{"rootfs", "--format", "json", "--scanners", "vuln", "--quiet"}, extra...)
		return append(args, root)
	}
	// Scans NEVER update the DB from the internet by default: the vulnerability
	// DB is seeded at install and refreshed from the VMR server's auto-updating
	// mirror (ensureTrivyDBFresh, runs before every scheduled scan). Trivy's
	// native update-then-scan made the whole scan fail on slow/offline links
	// (live: rootfs exited 1 -> fs fallback also exited 1 -> two ~20-minute
	// wasted attempts before the cached-DB retry); a server-mirrored DB makes
	// per-scan internet refresh redundant.
	// A rootfs report is ONE JSON document, measured 88 MB on the Debian lab
	// host. The 64 MB head/tail evidence buffer silently spliced its middle
	// out and json.Unmarshal discarded every finding. Stream stdout to a
	// bounded temp file instead and parse the whole document.
	trivyFile, ferr := os.CreateTemp("", "vmr-trivy-report-*.json")
	if ferr != nil {
		log.Printf("trivy report temp file: %v", ferr)
		return nil
	}
	trivyPath := trivyFile.Name()
	_ = trivyFile.Close()
	defer os.Remove(trivyPath)

	trivyErr, code, oversized := runCmdToFile(20*time.Minute, trivyPath, trivyBin, rootfsArgs("--skip-db-update")...)
	if code != 0 {
		log.Printf("trivy rootfs (cached DB) exited %d: %s", code, failReason(trivyErr))
		// Ancient trivy without the rootfs subcommand - degrade to fs so the
		// dpkg/lockfile level keeps working instead of losing scans entirely.
		log.Printf("Retrying in fs mode (cached DB).")
		trivyErr, code, oversized = runCmdToFile(20*time.Minute, trivyPath, trivyBin, "fs", "--format", "json", "--scanners", "vuln", "--quiet", "--skip-db-update", root)
	}
	if code != 0 {
		// Last resort: no usable cached DB (fresh install with no seed) and
		// the host does have internet - let trivy bootstrap the DB itself.
		log.Printf("Cached DB unusable (%s) - retrying with a fresh database download (last resort).", failReason(trivyErr))
		trivyErr, code, oversized = runCmdToFile(20*time.Minute, trivyPath, trivyBin, rootfsArgs()...)
	}
	if code != 0 {
		// Exit 2 with a runtime dump = the scanner binary itself cannot run
		// on this OS (Go 1.21+ dropped Windows 7; the crash repeats
		// identically every time). Record the binary sha so future scans
		// skip instead of repeating a doomed cycle; a different staged
		// build clears the marker implicitly.
		if code == 2 {
			m := crashMarker{
				BinarySha256: binSha,
				ExitCode:     code,
				Reason:       "scanner runtime fatal error (exit 2) - build incompatible with this OS",
				At:           time.Now().UTC().Format(time.RFC3339),
			}
			if b, err := json.Marshal(m); err == nil {
				_ = writeFileAtomic(markerPath, b, 0600)
			}
			log.Printf("trivy cannot run on this OS (scanner build crashes with exit 2) - vulnerability scanning disabled for this scanner build; OS patching is unaffected. Staging a compatible trivy build on the server mirror re-enables scanning.")
			return nil
		}
		log.Printf("trivy scan could not complete (exit code %d): %s - will retry on the next scan.", code, failReason(trivyErr))
		return nil
	}
	if oversized {
		log.Printf("trivy report exceeded %d bytes - refusing a partial document instead of reporting zero vulnerabilities.", maxTrivyReportBytes)
		return nil
	}
	raw, rerr := os.ReadFile(trivyPath)
	if rerr != nil {
		log.Printf("trivy report unreadable: %v", rerr)
		return nil
	}
	var parsed trivyReport
	// Parse the COMPLETE stdout document. stderr stays separate (diagnostics
	// on stderr used to be concatenated into the JSON by the old capture).
	if err := json.Unmarshal(raw, &parsed); err != nil {
		head := raw
		if len(head) > 160 {
			head = head[:160]
		}
		log.Printf("trivy parse: %v (stdout %d bytes starts %q; stderr: %s)", err, len(raw), head, failReason(trivyErr))
		return nil
	}
	kevSet := loadKEVSet(cfg) // offline-first: cached CISA catalog, refreshed daily
	vulns := trivyVulnsFromReport(parsed, kevSet)
	log.Printf("trivy: %d vulnerabilities detected", len(vulns))
	return vulns
}

// --- trivy JSON -> server payload (pure, unit-tested in trivy_pkg_identity_test.go) ---

type trivyCvssSource struct {
	V3Score float64 `json:"V3Score"`
}

type trivyVulnEntry struct {
	VulnerabilityID  string                     `json:"VulnerabilityID"`
	PkgName          string                     `json:"PkgName"`
	PkgID            string                     `json:"PkgID"`
	PkgPath          string                     `json:"PkgPath"`
	InstalledVersion string                     `json:"InstalledVersion"`
	FixedVersion     string                     `json:"FixedVersion"`
	Title            string                     `json:"Title"`
	Description      string                     `json:"Description"`
	Severity         string                     `json:"Severity"`
	CVSS             map[string]trivyCvssSource `json:"CVSS"`
}

type trivyResultBlock struct {
	Target          string           `json:"Target"`
	Vulnerabilities []trivyVulnEntry `json:"Vulnerabilities"`
}

type trivyReport struct {
	Results []trivyResultBlock `json:"Results"`
}

// firstNonEmptyStr returns the first non-blank string ("" if none).
func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// isKernelPinnedPkg reports a version-NAMED kernel family package
// (linux-headers-5.15.0-46-generic, linux-image-6.2.0-39, linux-modules-...,
// linux-modules-extra-...). Meta packages (linux-headers-generic) carry no
// version and are NOT pinned. These are the superseded-removal class: they
// cannot be apt-upgraded to another package's version, remediation removes
// them once a newer kernel is installed.
func isKernelPinnedPkg(name string) bool {
	if !strings.HasPrefix(name, "linux-") {
		return false
	}
	rest := strings.TrimPrefix(name, "linux-")
	// QA F7.2 mirror: HWE split names put the flavor before the family
	// ("linux-hwe-5.15-headers-5.15.0-46").
	if m := hweSplitRe.FindStringSubmatch(rest); m != nil {
		rest = m[1]
	}
	for _, fam := range []string{"headers-", "image-", "modules-extra-", "modules-"} {
		if strings.HasPrefix(rest, fam) && len(rest) > len(fam) {
			c := rest[len(fam)]
			if c >= '0' && c <= '9' {
				return true
			}
		}
	}
	return false
}

var hweSplitRe = regexp.MustCompile(`^hwe-\d+\.\d+-(.*)$`)

// kernelPkgRelease extracts the version-release core + flavor from a
// version-named kernel package: "linux-image-5.15.0-139-generic" goes to
// ("5.15.0-139", "generic"); the HWE split shape
// "linux-hwe-5.15-headers-5.15.0-46" goes to ("5.15.0-46", ""); the distro
// suffix shape "...-generic-hwe-20.04" keeps the full flavor tail.
// Returns ("","") when the shape is unrecognized.
func kernelPkgRelease(name string) (core, flavor string) {
	if !strings.HasPrefix(name, "linux-") {
		return "", ""
	}
	rest := strings.TrimPrefix(name, "linux-")
	// QA F7.2 mirror: HWE split names put the flavor before the family
	// ("linux-hwe-5.15-headers-5.15.0-46").
	if m := hweSplitRe.FindStringSubmatch(rest); m != nil {
		rest = m[1]
	}
	ver := ""
	for _, fam := range []string{"headers-", "image-", "modules-extra-", "modules-"} {
		if strings.HasPrefix(rest, fam) && len(rest) > len(fam) {
			ver = rest[len(fam):]
			break
		}
	}
	if ver == "" {
		return "", ""
	}
	return splitKernelRelease(ver)
}

// splitKernelRelease splits "5.15.0-139-generic" into ("5.15.0-139",
// "generic"): the core is the dotted-numeric leading token plus a numeric
// ABI token when present; the rest is flavor (possibly empty).
func splitKernelRelease(v string) (core, flavor string) {
	parts := strings.Split(v, "-")
	if len(parts) == 0 || !isDottedNumeric(parts[0]) {
		return "", ""
	}
	core = parts[0]
	rest := parts[1:]
	if len(rest) > 0 && isNumTok(rest[0]) {
		core += "-" + rest[0]
		rest = rest[1:]
	}
	return core, strings.Join(rest, "-")
}

// isDottedNumeric reports digit/dot tokens with at least one dot
// ("5.15.0" yes; "generic", "5", "" no).
func isDottedNumeric(s string) bool {
	if s == "" {
		return false
	}
	dots := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '.':
			dots = true
		case s[i] >= '0' && s[i] <= '9':
		default:
			return false
		}
	}
	return dots
}

// kernelPkgIsRunning reports whether a version-named kernel package belongs
// to the RUNNING kernel (uname -r): exact version-core equality plus flavor
// agreement (with distro-suffix tolerance, e.g. "generic-hwe-20.04" counts
// as the "generic" family). This replaces the old strings.Contains(name,
// rel), which substring-matched across ABIs ("5.15.0-13" is a string prefix
// of "5.15.0-139", so superseded kernels were misclassified as running and
// never cleaned — or, with a short/container uname, unrelated). An empty or
// unparseable running release never refuses (undetectable → must NOT
// refuse); non-pinned packages never match.
func kernelPkgIsRunning(name, runningRel string) bool {
	if !isKernelPinnedPkg(name) {
		return false
	}
	runningRel = strings.TrimSpace(runningRel)
	if runningRel == "" {
		return false
	}
	pc, pf := kernelPkgRelease(name)
	rc, rf := splitKernelRelease(runningRel)
	if pc == "" || rc == "" || pc != rc {
		return false
	}
	if pf == "" || rf == "" {
		return true // unknown flavor: fail closed (refuse)
	}
	if pf == rf {
		return true
	}
	if strings.HasPrefix(pf, rf+"-") || strings.HasPrefix(rf, pf+"-") {
		return true
	}
	return false
}

// --- AG-030: the running-kernel state is a security input -------------------
//
// Purging a version-named kernel family (linux-image-*, linux-modules-*,
// linux-headers-*) is the one software_remove that can take a host down: remove
// the image, modules or initramfs the kernel is running from and the box does
// not come back. The running-kernel state is therefore resolved ONCE, by TWO
// independent signals, into a CLOSED vocabulary:
//
//	kernelRunning    the running release is CONFIRMED (both signals agree)
//	kernelNotRunning the target family is proven to be a different, superseded one
//	kernelUnknown    nothing was proven
//
// `unknown` is not a degraded "not running". It is what a failed probe, a
// timed-out probe, empty output, an unparsable release, and two signals that
// DISAGREE all resolve to, because the pre-AG-030 code treated every one of
// those as "not the running kernel" and purged anyway. A container-style
// `uname -r` with no flavor is unknown too: it cannot be compared against a
// family name, so it proves nothing.
//
// The values below are the reportable vocabulary shared with the signed result
// (result_proof.go) and with the server's result gate. They are aliased, not
// re-spelled: one vocabulary, one set of wire strings.
const (
	kernelRunning    = KernelStateRunning    // "running"
	kernelNotRunning = KernelStateNotRunning // "not-running"
	kernelUnknown    = KernelStateUnknown    // "unknown"
)

// Bounded provenance. Source names the signal that decided the state; ErrorClass
// is a fixed vocabulary, never a raw error string - a refusal message must be
// loggable, comparable and free of unbounded host output.
const (
	kernelSourceUname = "uname"
	kernelSourceBoot  = "boot"
	kernelSourceBoth  = "uname+boot"

	kernelErrNone        = ""
	kernelErrProbeFailed = "probe_failed"
	kernelErrTimeout     = "timeout"
	kernelErrEmpty       = "empty_output"
	kernelErrDisagree    = "disagreement"
	kernelErrUnparsable  = "unparsable"
	kernelErrUnsupported = "unsupported_platform"
)

// maxKernelReleaseLen bounds any release string this agent will compare, log or
// sign. `uname -r` is at most a few dozen characters; anything longer is a
// misdirected probe, not a release.
const maxKernelReleaseLen = 128

// KernelProbe answers "which kernel release is running?" from one source. A nil
// probe, an error, or a non-release answer is never a negative finding - it is
// an unproven one.
type KernelProbe func() (release string, err error)

// KernelState is the resolved running-kernel state plus its provenance. It
// carries no package information: the family decision belongs to
// purgeKernelWithState, so the state the device SIGNS and the decision it
// EXECUTES are derived from the same value and cannot disagree.
type KernelState struct {
	State      string // kernelRunning | kernelNotRunning | kernelUnknown
	Release    string // the confirmed release, "" unless State == kernelRunning
	Source     string // kernelSourceUname | kernelSourceBoot | kernelSourceBoth
	ErrorClass string // "" or one of the bounded kernelErr* values
}

// unknownKernelState builds a bounded refusal state.
func unknownKernelState(source, errorClass string) KernelState {
	return KernelState{State: kernelUnknown, Release: "", Source: source, ErrorClass: errorClass}
}

// normalizeKernelRelease reduces probe output to a comparable release token:
// the first whitespace-delimited token, length-bounded, and only when it has a
// release shape (leading version digit, then digits/letters/.-_+~). Shell prose
// and error text ("uname: not found") therefore normalize to "" - an empty
// probe result, not a release.
func normalizeKernelRelease(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	rel := fields[0]
	if len(rel) == 0 || len(rel) > maxKernelReleaseLen || !isKernelReleaseShape(rel) {
		return ""
	}
	return rel
}

// isKernelReleaseShape keeps a release comparable: it must start with a version
// digit and carry no path, shell or separator characters.
func isKernelReleaseShape(rel string) bool {
	if rel == "" || rel[0] < '0' || rel[0] > '9' {
		return false
	}
	for i := 0; i < len(rel); i++ {
		c := rel[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '.' || c == '-' || c == '_' || c == '+' || c == '~':
		default:
			return false
		}
	}
	return true
}

// kernelProbeErrorClass classifies a probe failure into the bounded vocabulary.
// A deadline is its own class because "uname hung" and "uname is denied" are
// different operator problems, and neither is a negative finding.
func kernelProbeErrorClass(err error) string {
	if err == nil {
		return kernelErrNone
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return kernelErrTimeout
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline exceeded") {
		return kernelErrTimeout
	}
	return kernelErrProbeFailed
}

// runKernelProbe normalizes one probe's answer. A nil probe is a failed probe,
// not a panic and not a pass. "Said nothing" and "said something that is not a
// release" are different classes: the first is an empty probe, the second is a
// probe answering with prose (an error string, a shell message) and is
// unparsable.
func runKernelProbe(probe KernelProbe) (release string, errorClass string, failed bool) {
	if probe == nil {
		return "", kernelErrProbeFailed, true
	}
	raw, err := probe()
	if err != nil {
		return "", kernelProbeErrorClass(err), true
	}
	if strings.TrimSpace(raw) == "" {
		return "", kernelErrEmpty, true
	}
	release = normalizeKernelRelease(raw)
	if release == "" {
		return "", kernelErrUnparsable, true
	}
	if core, _ := splitKernelRelease(release); core == "" {
		return "", kernelErrUnparsable, true
	}
	return release, kernelErrNone, false
}

// kernelStateFromProbes resolves the running kernel from TWO independent
// signals and returns only running / not-running / unknown.
//
// The two signals must both succeed, both answer a real release, and AGREE.
// Every other outcome - a failed probe, a timeout, empty output, unparsable
// output, or a disagreement between the two - is unknown, carrying the bounded
// source and error class that produced it. This is the AG-030 fix: the old
// single-probe answer collapsed all of those into "not running".
//
// kernelRunning means "this release is the running kernel, confirmed by two
// signals". Whether a given package is that kernel is the purge seam's
// decision (purgeKernelWithState), not this function's.
func kernelStateFromProbes(unameProbe, bootProbe KernelProbe) KernelState {
	unameRel, unameClass, unameFailed := runKernelProbe(unameProbe)
	if unameFailed {
		return unknownKernelState(kernelSourceUname, unameClass)
	}
	bootRel, bootClass, bootFailed := runKernelProbe(bootProbe)
	if bootFailed {
		return unknownKernelState(kernelSourceBoot, bootClass)
	}
	if unameRel != bootRel {
		return unknownKernelState(kernelSourceBoth, kernelErrDisagree)
	}
	return KernelState{State: kernelRunning, Release: unameRel, Source: kernelSourceBoth, ErrorClass: kernelErrNone}
}

// kernelProbeVersionRe pulls the release token out of /proc/version, whose first
// line is "Linux version <release> (builder ...) (compiler) #n SMP ...".
var kernelProbeVersionRe = regexp.MustCompile(`^Linux version (\S+)`)

// kernelReleaseFromProcVersion reads the release the running kernel recorded
// for itself. It is a different file and a different mechanism than the uname
// syscall, which is the point: two probes can only corroborate each other if
// they are genuinely independent.
//
// Readable text that names no release answers ("", nil): the READ succeeded and
// this host simply published nothing usable. Only an unreadable file is an
// error, and bootKernelRelease turns the empty answer into a refusal.
func kernelReleaseFromProcVersion(read func(string) ([]byte, error)) (string, error) {
	raw, err := read("/proc/version")
	if err != nil {
		return "", fmt.Errorf("proc version unreadable: %v", err)
	}
	m := kernelProbeVersionRe.FindSubmatch(bytes.TrimSpace(raw))
	if m == nil {
		return "", nil
	}
	return normalizeKernelRelease(string(m[1])), nil
}

// linuxBootArtifactPaths are the on-disk boot-chain artifacts that must exist
// for a release to be a real, bootable kernel on THIS host. A release string
// that no boot artifact backs is not corroborated, and an uncorroborated
// release is unknown - not "not running".
func linuxBootArtifactPaths(release string) []string {
	return []string{
		filepath.Join("/lib/modules", release),
		filepath.Join("/boot", "vmlinuz-"+release),
		filepath.Join("/boot", "initramfs-"+release+".img"),
		filepath.Join("/boot", "initrd-"+release+".img"),
	}
}

// bootKernelRelease is the INDEPENDENT second signal: the release the kernel
// recorded in /proc/version, corroborated by a boot-chain artifact for that
// exact release.
func bootKernelRelease(readProcVersion func(string) ([]byte, error), artifactExists func(string) bool) (string, error) {
	rel, err := kernelReleaseFromProcVersion(readProcVersion)
	if err != nil {
		return "", err
	}
	if rel == "" {
		return "", fmt.Errorf("boot metadata names no running release")
	}
	for _, path := range linuxBootArtifactPaths(rel) {
		if artifactExists(path) {
			return rel, nil
		}
	}
	return "", fmt.Errorf("no boot artifact for the running release")
}

// Indirection for the production boot signal. Tests substitute both so the
// probe is exercised on a non-Linux host; production never reassigns them.
var (
	linuxProcVersionReader = func(path string) ([]byte, error) { return os.ReadFile(path) }
	linuxArtifactExists    = func(path string) bool { _, err := os.Stat(path); return err == nil }
)

// unameKernelProbe is the primary signal: `uname -r`, bounded by the shared
// collector timeout so a hung call cannot stall a command.
func unameKernelProbe() KernelProbe {
	return func() (string, error) {
		out, err := runQuery("uname", "-r")
		if err != nil {
			return "", err
		}
		return string(out), nil
	}
}

// bootKernelProbe is the independent corroboration required alongside uname.
func bootKernelProbe() KernelProbe {
	return func() (string, error) {
		return bootKernelRelease(linuxProcVersionReader, linuxArtifactExists)
	}
}

// detectRunningKernel is the production resolver. There is no Linux running
// kernel on a Windows host, so it reports unknown rather than pretending the
// question does not apply.
func detectRunningKernel() KernelState {
	if runtime.GOOS != "linux" {
		return unknownKernelState(kernelSourceUname, kernelErrUnsupported)
	}
	return kernelStateFromProbes(unameKernelProbe(), bootKernelProbe())
}

// kernelStateResolver is the single production source of the running-kernel
// state. Tests override it through overrideKernelStateForTest.
var kernelStateResolver = detectRunningKernel

var (
	kernelStateMu    sync.Mutex
	kernelStateVal   KernelState
	kernelStateKnown bool
)

// currentKernelState resolves the running-kernel state once per process. The
// running kernel cannot change without a reboot, and a reboot restarts the
// agent, so caching cannot make a fresh state look stale.
func currentKernelState() KernelState {
	kernelStateMu.Lock()
	defer kernelStateMu.Unlock()
	if !kernelStateKnown {
		kernelStateVal = kernelStateResolver()
		kernelStateKnown = true
	}
	return kernelStateVal
}

// overrideKernelStateForTest forces the resolved state for the duration of a
// test and returns the restore function. Test-only: no production path calls it.
func overrideKernelStateForTest(state KernelState) func() {
	kernelStateMu.Lock()
	defer kernelStateMu.Unlock()
	prevVal, prevKnown := kernelStateVal, kernelStateKnown
	kernelStateVal, kernelStateKnown = state, true
	return func() {
		kernelStateMu.Lock()
		defer kernelStateMu.Unlock()
		kernelStateVal, kernelStateKnown = prevVal, prevKnown
	}
}

// proveSupersededFamily is the positive proof a kernel purge requires: the
// confirmed running release names a DIFFERENT family than the target package,
// and both sides are shaped well enough to compare. An unparsable package
// name, an empty release, or a release with no flavor proves nothing, and the
// pre-AG-030 comparator answered all three with "not running".
func proveSupersededFamily(state KernelState, packageName string) error {
	if !isKernelPinnedPkg(packageName) {
		return fmt.Errorf("%s is not a version-named kernel family package - this gate authorizes kernel purges only", packageName)
	}
	release := strings.TrimSpace(state.Release)
	relCore, relFlavor := splitKernelRelease(normalizeKernelRelease(release))
	if relCore == "" {
		return fmt.Errorf("running kernel release is unproven (source=%s class=%s)", state.Source, state.ErrorClass)
	}
	if relFlavor == "" {
		return fmt.Errorf("running kernel release %s names no kernel family, so the target family cannot be proven different", release)
	}
	pkgCore, _ := kernelPkgRelease(packageName)
	if pkgCore == "" {
		return fmt.Errorf("%s does not parse as a version-named kernel family", packageName)
	}
	if kernelPkgIsRunning(packageName, release) {
		// Same version core AND a compatible flavor - the image, modules and
		// headers of the kernel this host booted from. A different flavor
		// (generic vs lowlatency) is a different kernel build, and a
		// different core is a different kernel entirely: both superseded.
		return fmt.Errorf("%s belongs to the RUNNING kernel family (%s)", packageName, release)
	}
	return nil
}

// kernelPurgeAuthorized is the AUTHORIZATION half of purgeKernelWithState: the
// question "may this kernel family be removed at all?", asked with no mutator
// in hand. The executable path asks it before it even looks for a package
// manager, and purgeKernelWithState asks it again immediately before the
// removal, so the two answers cannot come from different logic.
func kernelPurgeAuthorized(state KernelState, packageName string) error {
	pkg := strings.TrimSpace(packageName)
	switch state.State {
	case kernelUnknown:
		return fmt.Errorf("refusing to purge %s: running kernel state is unknown (source=%s class=%s)", pkg, state.Source, state.ErrorClass)
	case kernelRunning, kernelNotRunning:
	default:
		return fmt.Errorf("refusing to purge %s: running kernel state %q is outside the known vocabulary (source=%s class=%s)", pkg, state.State, state.Source, state.ErrorClass)
	}
	if err := proveSupersededFamily(state, pkg); err != nil {
		return fmt.Errorf("refusing to purge %s: %v", pkg, err)
	}
	return nil
}

// purgeKernelWithState is the ONLY gate a kernel-family removal passes through,
// and it decides BEFORE the mutator is called - never after, never in parallel.
//
// Order is load-bearing:
//  1. unknown (or an unrecognized state) is refused with its source/class;
//  2. the running family is refused;
//  3. only a family PROVEN to be a different, superseded one reaches remove().
//
// `remove` is therefore never called for a wrong state, not even once. A
// mutator error is returned verbatim so the caller reports the real exit code.
func purgeKernelWithState(state KernelState, packageName string, remove func(string) error) error {
	pkg := strings.TrimSpace(packageName)
	if err := kernelPurgeAuthorized(state, pkg); err != nil {
		return err
	}
	if remove == nil {
		return fmt.Errorf("refusing to purge %s: no removal mutator", pkg)
	}
	return remove(pkg)
}

// kernelClaimForPurge is the statement the device SIGNS for a kernel-purge
// result. It is derived from the same value the mutator gate is, so the signed
// claim and the executed decision cannot disagree:
//
//	""             not a kernel-family removal - nothing is claimed
//	"unknown"      nothing was proven (the server refuses this success)
//	"refused"      the target family is the running one
//	"not-running"  the target family is a proven superseded kernel
func kernelClaimForPurge(state KernelState, packageName string) string {
	pkg := strings.TrimSpace(packageName)
	if !isKernelPinnedPkg(pkg) {
		return ""
	}
	// Anything that is not one of the two PROVEN states - unknown, or a value
	// outside the vocabulary - is claimed as unknown. The device never signs a
	// stronger statement than the evidence supports.
	if state.State != kernelRunning && state.State != kernelNotRunning {
		return KernelStateUnknown
	}
	if err := proveSupersededFamily(state, pkg); err != nil {
		return KernelStateRefused
	}
	return KernelStateNotRunning
}

// kernelPurgeMutator is the single call that runs a kernel-family removal. It
// exists as one named var so the executable path can be exercised without a
// package manager (TestExecLinuxRefusesKernelPurgeBeforeAnyMutator) and so
// there is exactly one place a kernel purge can execute.
var kernelPurgeMutator = func(bin string, args ...string) (string, int) {
	return runCmd(15*time.Minute, bin, args...)
}

// overrideKernelPurgeMutator replaces the mutator for a test and returns the
// restore function. Test-only: no production path calls it.
func overrideKernelPurgeMutator(mutator func(string, ...string) (string, int)) func() {
	prev := kernelPurgeMutator
	kernelPurgeMutator = mutator
	return func() { kernelPurgeMutator = prev }
}

// scannerSelfBinaries are the tools the agent itself installs/updates; a
// rootfs scan reports their embedded Go modules as "host vulnerabilities"
// that are unactionable by design (fixed by the trivy/osquery auto-update
// channel, not by patching the host) - classic FP factory, excluded here.
var scannerSelfBinaries = map[string]bool{
	"trivy": true, "trivy.exe": true, "osqueryd": true, "osqueryd.exe": true,
	"apotrope": true, "apotrope.exe": true,
}

// isScannerSelfTarget reports a trivy result whose TARGET is one of our own
// scanner binaries ("usr/local/bin/trivy", "C:\\...\\osqueryd.exe" ...).
func isScannerSelfTarget(target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	base := t
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		base = t[i+1:]
	}
	return scannerSelfBinaries[base]
}

// capRunes caps s at n runes. Rune-based so a cut never splits UTF-8.
// The 500-rune prose cap at the trivy call site is deliberate and tighter
// than the server's 2000-char storage cap: payload is per-TUPLE entries
// (~21k on a busy host, not per-CVE), so a 2000 cap would re-blow the
// server's 25MB inventory limit on every scan and force the stripped
// retry — losing ALL descriptions instead of the tail of most.
func capRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// trivyVulnsFromReport maps parsed trivy JSON to the collector payload.
// Package identity must survive: lockfile/rootfs adapters can leave PkgName
// blank while PkgID/PkgPath still carry it (production readiness 2026-09-15 -
// blank pkg made findings render with an empty Package column server-side).
func trivyVulnsFromReport(parsed trivyReport, kevSet map[string]bool) []map[string]interface{} {
	var vulns []map[string]interface{}
	seenAt := map[string]int{}
	for _, r := range parsed.Results {
		if isScannerSelfTarget(r.Target) {
			continue
		}
		for _, v := range r.Vulnerabilities {
			if isScannerSelfTarget(v.PkgPath) {
				continue
			}
			score := 0.0
			for _, src := range v.CVSS {
				if src.V3Score > score {
					score = src.V3Score
				}
			}
			pkg := firstNonEmptyStr(v.PkgName, v.PkgID, v.PkgPath)
			// Exact-duplicate collapse: one CVE in one package version recurs
			// across every venv/layer copy of it on a busy host (measured
			// live: 21,997 entries / 3,131 unique CVEs; descriptions alone
			// were 24MB of a 31MB inventory the server's 25MB body limit
			// refused with 413, so NO inventory ever landed). The server
			// dedupes by CVE keeping the highest-CVSS entry, so a repeated
			// tuple only matters when its score is higher — replace the kept
			// entry then, drop the repeat otherwise.
			key := v.VulnerabilityID + "\x00" + pkg + "\x00" + v.InstalledVersion + "\x00" + v.FixedVersion
			entry := map[string]interface{}{
				"cve": v.VulnerabilityID, "pkg": pkg, "installed": v.InstalledVersion,
				"fixed": v.FixedVersion, "cvss": score, "severity": v.Severity, "title": capRunes(v.Title, 500),
				"description": capRunes(v.Description, 500), "target": r.Target, "kev": kevSet[strings.ToUpper(v.VulnerabilityID)],
			}
			if at, dup := seenAt[key]; dup {
				if kept, _ := vulns[at]["cvss"].(float64); score > kept {
					vulns[at] = entry
				}
				continue
			}
			seenAt[key] = len(vulns)
			vulns = append(vulns, entry)
		}
	}
	return vulns
}

// sha256LocalFile hashes a local file (streaming; used to key the trivy
// crash marker to the exact staged scanner binary). Returns "" on error.
func sha256LocalFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// failReason extracts a short, printable reason from a failed command's
// output (last non-empty line) for scan-failure log lines. Non-ASCII is
// dropped (Windows consoles render UTF-8 as mojibake) and the result is
// capped. Pure helper, unit-tested.
func failReason(out string) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return "no output"
	}
	lines := strings.Split(out, "\n")
	reason := ""
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			reason = s
			break
		}
	}
	var b strings.Builder
	for _, r := range reason {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	if s == "" {
		return "no printable output"
	}
	return s
}

// --- CISA KEV cache (offline-first) ---
// The catalog is a ~50KB JSON the agent refreshes at most daily; a stale or
// missing cache degrades gracefully (no KEV flags) instead of failing scans.
// This is what makes air-gapped/offline installs keep KEV detection working.
// kevFeedURL is a var (not const) so tests can point it at a loopback
// mirror; the production default is the public CISA feed.
var kevFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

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

// kevHTTPClient builds the KEV refresh client. Same-host feed (air-gapped
// mirror) rides the full shared transport wiring including the VMR-server CA
// pin and the production redirect gate (the pin alone is origin-agnostic, and
// the fingerprint header rides every hop). The PUBLIC feed uses a PLAIN
// client — system roots, no device fingerprint header, no VMR pin, and
// redirects left alone because a public CDN legitimately bounces to another
// host. Sharing buildTransport in that case fails closed in exactly the wrong
// way: its private-only RootCAs pool rejects the public chain
// (unknown-authority → KEV stale fleet-wide), and the fingerprint
// RoundTripper would leak the device identity header to a third party.
func kevHTTPClient(cfg Config) *http.Client {
	if feedSameHostAsServer(cfg) {
		return newAgentHTTPClientTimeout(cfg, 60*time.Second)
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext:     (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		},
	}
}

// feedSameHostAsServer reports whether the KEV feed URL shares its host with
// the configured VMR server (mirror setups). Pure helper for testing.
func feedSameHostAsServer(cfg Config) bool {
	fu, err := url.Parse(kevFeedURL)
	if err != nil || fu.Host == "" {
		return false
	}
	su, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/"))
	if err != nil || su.Host == "" {
		return false
	}
	return strings.EqualFold(fu.Host, su.Host)
}

// refreshKEVCache downloads the catalog when the cache is older than 24h.
// Network failure keeps the stale cache (offline installs depend on this).
func refreshKEVCache(cfg Config) {
	path := kevCachePath(cfg)
	if st, err := os.Stat(path); err == nil {
		// Monotonic-safe freshness: a future mtime is suspected clock skew,
		// never "fresh" (a skewed fresh verdict would pin a stale KEV DB).
		if fresh, skewed := cacheFresh(st.ModTime(), time.Now(), 24*time.Hour); skewed {
			log.Printf("suspected clock skew: KEV cache mtime %s is in the future (check system clock/NTP) - refreshing", st.ModTime().UTC().Format(time.RFC3339))
		} else if fresh {
			return // fresh enough
		}
	}
	client := kevHTTPClient(cfg)
	resp, err := client.Get(kevFeedURL)
	if err != nil {
		log.Printf("KEV catalog refresh failed (%v) - using cached set", err)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode >= 300 {
		log.Printf("KEV catalog refresh failed (status/err) - using cached set")
		return
	}
	set, err := parseKEVFeed(body)
	if err != nil || len(set) == 0 {
		log.Printf("KEV catalog parse failed - using cached set")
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
// Runs `osqueryi -S --json <query pack>`; merges results into software inventory.

// findOsquery resolves the osquery CLI binary. The Windows MSI installs to
// C:\Program Files\osquery WITHOUT touching PATH, so a LookPath-only check
// misses a working install (service Running, agent says "not found", and
// ensureTools re-downloads the MSI on every boot). Priority:
// VMR_OSQUERY_PATH override -> PATH (osqueryi, osqueryd) -> well-known MSI
// locations (windows). Returns "" when nothing usable is found.
func findOsquery() string {
	if p := os.Getenv("VMR_OSQUERY_PATH"); p != "" {
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	for _, name := range []string{"osqueryi", "osqueryd"} {
		if _, err := exec.LookPath(name); err == nil {
			return name
		}
	}
	if runtime.GOOS == "windows" {
		for _, p := range osqueryWindowsCandidates(os.Getenv("ProgramFiles")) {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

// osqueryWindowsCandidates - pure helper (unit-testable): the official MSI
// layout in priority order for the given %ProgramFiles% root. osqueryi.exe
// sits at the MSI root; osqueryd lives one level deeper (service binary,
// also accepts -S shell mode as fallback).
func osqueryWindowsCandidates(programFiles string) []string {
	if programFiles == "" {
		return nil
	}
	return []string{
		filepath.Join(programFiles, "osquery", "osqueryi.exe"),
		filepath.Join(programFiles, "osquery", "osqueryd", "osqueryd.exe"),
	}
}

// parseOsqueryVersion extracts a version token from `osqueryi --version`
// output ("osqueryi version 5.12.1" -> "5.12.1"). Returns "" when no
// version-like token is found. Pure helper so it is unit-testable.
func parseOsqueryVersion(out string) string {
	for _, f := range strings.Fields(out) {
		t := strings.Trim(f, "v(),;\"'")
		if t == "" {
			continue
		}
		dots := 0
		digits := 0
		ok := true
		for _, c := range t {
			if c >= '0' && c <= '9' {
				digits++
			} else if c == '.' {
				dots++
			} else {
				ok = false
				break
			}
		}
		if ok && digits > 0 && dots > 0 {
			return t
		}
	}
	return ""
}

// osqueryVersionString resolves the installed osquery version for
// observability (fail-soft: "unknown" when the binary refuses --version).
// Win7/Go1.20-safe: plain exec, no newer stdlib.
func osqueryVersionString(bin string) string {
	if strings.TrimSpace(bin) == "" {
		return "unknown"
	}
	out, code := runCmd(10*time.Second, bin, "--version")
	if v := parseOsqueryVersion(out); v != "" && code == 0 {
		return v
	}
	if t := strings.TrimSpace(out); t != "" && code == 0 {
		if len(t) > 64 {
			t = t[:64]
		}
		return t
	}
	return "unknown"
}

// enrichOsquerySoftwareRows ensures osquery software rows carry arch/vendor
// completeness like the native collectors (arch defaults to host-normal
// form, never empty; vendor defaults to "osquery"). Mutates arr in place.
func enrichOsquerySoftwareRows(arr []map[string]interface{}) {
	arch := mapArch(runtime.GOARCH)
	if strings.TrimSpace(arch) == "" {
		arch = "unknown"
	}
	for _, r := range arr {
		if r == nil {
			continue
		}
		if v, ok := r["arch"].(string); !ok || strings.TrimSpace(v) == "" {
			r["arch"] = arch
		}
		if v, ok := r["vendor"].(string); !ok || strings.TrimSpace(v) == "" {
			r["vendor"] = "osquery"
		}
	}
}

func runOsquery() (map[string]interface{}, bool) {
	bin := findOsquery()
	if bin == "" {
		log.Printf("osquery not installed yet - device details will be basic until it is set up.")
		return nil, false
	}
	ver := osqueryVersionString(bin)
	log.Printf("osquery ready (%s version %s) - collecting detailed device info.", bin, ver)
	// Software + listening ports + kernel in one batch (each query returns a JSON array)
	queries := buildOsqueryQueries(runtime.GOOS)
	results := map[string]interface{}{}
	totalRows := 0
	// Per-query diagnostics for the zero-row warning below.
	type qDiag struct {
		key  string
		code int
		rows int
		note string
	}
	var diags []qDiag
	for key, q := range queries {
		// runCmdNoCoerce: os_packages JSON on Ubuntu includes the real
		// "command-not-found" package - the installer coercion would flag
		// the exit-0 query as a missing tool and drop the whole result.
		out, code := runCmdNoCoerce(60*time.Second, bin, "-S", "--json", q)
		if code != 0 {
			diags = append(diags, qDiag{key: key, code: code, note: "exit=" + strconv.Itoa(code) + " out=" + truncate(strings.TrimSpace(out), 200)})
			continue
		}
		var arr []map[string]interface{}
		if err := json.Unmarshal([]byte(out), &arr); err != nil {
			diags = append(diags, qDiag{key: key, code: code, note: "parse-fail out=" + truncate(strings.TrimSpace(out), 200)})
			continue
		}
		if key == "software" {
			enrichOsquerySoftwareRows(arr)
		}
		results[key] = arr
		totalRows += len(arr)
		diags = append(diags, qDiag{key: key, code: code, rows: len(arr)})
	}
	if len(results) == 0 || totalRows == 0 {
		// Structured zero-row warning (Win7 gap: osquery 5.12.1 present,
		// nothing merged). Inventory schema unchanged — log only.
		tables := make([]string, 0, len(queries))
		for k := range queries {
			tables = append(tables, k)
		}
		sort.Strings(tables)
		var parts []string
		for _, d := range diags {
			if d.note != "" {
				parts = append(parts, d.key+":"+d.note)
			} else {
				parts = append(parts, d.key+":exit="+strconv.Itoa(d.code)+" rows="+strconv.Itoa(d.rows))
			}
		}
		log.Printf("osquery zero-row: version=%q bin=%q tables=%v totalRows=%d queries=%d details=[%s]", ver, bin, tables, totalRows, len(queries), strings.Join(parts, "; "))
		if len(results) == 0 {
			return nil, false
		}
	}
	return results, true
}

// buildOsqueryQueries returns the valid per-OS osquery pack. The `programs`
// table is Windows-only, so on Linux software inventory queries the
// deb_packages/rpm_packages tables combined with UNION ALL - a single valid
// statement. (The old code appended "OR ..." to "FROM programs" with no
// WHERE/UNION, which was invalid SQL and failed every run on Linux.)
// Pure function so it is unit-testable. Callers keep the silent-continue
// behavior: a failed query is skipped, and total failure returns ok=false.
func buildOsqueryQueries(goos string) map[string]string {
	ports := "SELECT port, protocol, address FROM listening_ports WHERE port NOT IN (0)"
	services := "SELECT display_name AS name, status AS status FROM services WHERE status='RUNNING'"
	if goos == "windows" {
		return map[string]string{
			"software": "SELECT name AS name, version AS version, 'osquery' AS vendor FROM programs",
			"ports":    ports,
			"services": services,
		}
	}
	return map[string]string{
		"software": "SELECT name AS name, version AS version, 'deb' AS vendor FROM deb_packages UNION ALL SELECT name AS name, version AS version, 'rpm' AS vendor FROM rpm_packages",
		"ports":    ports,
		"services": services,
	}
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
	// Agent version travels with every inventory so the server's fleet view
	// tracks self-updates (heartbeat carries it too - belt and braces).
	if top, ok := data["agentVersion"]; !ok || top == nil {
		data["agentVersion"] = effectiveAgentVersion()
	}
	// Device IP travels with every inventory so the fleet view shows the
	// host address instead of "unknown". Best-effort: empty when
	// undiscoverable, and the server never blanks a good stored IP.
	if top, ok := data["ipAddress"]; !ok || top == nil || top == "" {
		if ip := outboundIP(); ip != "" {
			data["ipAddress"] = ip
		}
	}
	return data
}

// outboundIP returns the host outbound IP as a bare literal (no port): a
// UDP dial selects the egress interface address without sending traffic.
// "" when undiscoverable (offline sandbox, no route). Pure stdlib (net),
// cross-platform, safe on the Go 1.20 win7 toolchain.
func outboundIP() string {
	conn, err := net.DialTimeout("udp", "8.8.8.8:80", 2*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr == nil || addr.IP == nil {
		return ""
	}
	return addr.IP.String()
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
// getFreeDiskMb returns free MB for path, or -1 when unknown. Unknown is
// fail-closed: callers must treat -1 as "check failed", never as 2048MB.
func getFreeDiskMb(path string) int {
	if runtime.GOOS == "windows" {
		// real Windows disk check via powershell Get-PSDrive
		drive := strings.TrimSuffix(filepath.VolumeName(path), ":")
		if drive == "" {
			drive = "C"
		}
		out, code := runCmd(10*time.Second, "powershell", "-NoProfile", "-Command", fmt.Sprintf("(Get-PSDrive -Name %s -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Free)/1MB; if(!$?) { (Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\" | Select-Object -ExpandProperty FreeSpace)/1MB }", drive))
		if code == 0 {
			if fields := strings.Fields(strings.TrimSpace(out)); len(fields) > 0 {
				if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
					return int(f)
				}
			}
		}
		return -1
	}
	// linux: real df -m (which internally uses Statfs syscall)
	out, code := runCmd(5*time.Second, "sh", "-c", fmt.Sprintf("df -m %s 2>/dev/null | awk 'NR==2{print $4}'", shQuote(path)))
	if code == 0 {
		if fields := strings.Fields(strings.TrimSpace(out)); len(fields) > 0 {
			if v, err := strconv.Atoi(fields[0]); err == nil {
				return v
			}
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
	return -1
}

// serverHostFromURL extracts the host (no port/scheme) from a server base URL
// for the ping fallback. Pure helper so it is unit-testable.
func serverHostFromURL(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") { // IPv6 literal
		if i := strings.Index(s, "]"); i >= 0 {
			return s[1:i]
		}
		return strings.Trim(s, "[]")
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.Contains(s[i+1:], ":") {
		// strip :port only when a single colon remains (host:port, not bare IPv6)
		if strings.Count(s, ":") == 1 {
			s = s[:i]
		}
	}
	return s
}

// precheckTargetPath picks the mount/dir whose free space actually matters:
// explicit params["path"] (alias "mount"), else the agent data dir, else an
// OS default. Pure helper so it is unit-testable.
func precheckTargetPath(cfg Config, params map[string]interface{}) string {
	if params != nil {
		for _, k := range []string{"path", "mount", "dir"} {
			if v, ok := params[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	if strings.TrimSpace(cfg.DataDir) != "" {
		return cfg.DataDir
	}
	if runtime.GOOS == "windows" {
		return `C:\`
	}
	return "/"
}

// allowPrecheckParamOverride is the test/operator gate for the dispatched
// freeDiskMb override: prod default false — task params must NEVER spoof
// disk readings (a malicious or buggy server task could otherwise fake a
// green precheck and push a patch onto a full disk). Honored only when this
// var is true (unit tests) or the operator sets VMR_ALLOW_PRECHECK_OVERRIDE=1
// (lab rigs feeding synthetic disk numbers). Never from task params in prod.
var allowPrecheckParamOverride = false

// precheckOverrideAllowed reports whether dispatched freeDiskMb overrides
// are honored (test var or explicit operator env opt-in only).
func precheckOverrideAllowed() bool {
	if allowPrecheckParamOverride {
		return true
	}
	return os.Getenv("VMR_ALLOW_PRECHECK_OVERRIDE") == "1"
}

// effectiveFreeMb honors the freeDiskMb test/override param ONLY behind the
// precheckOverrideAllowed gate; in prod the real measured value always wins
// (the real value stays in the logs either way). Pure helper for testing.
func effectiveFreeMb(realMb int, params map[string]interface{}) int {
	if !precheckOverrideAllowed() {
		return realMb
	}
	if params != nil {
		if v, ok := params["freeDiskMb"]; ok {
			switch n := v.(type) {
			case float64:
				if n > 0 {
					return int(n)
				}
			case float32:
				if n > 0 {
					return int(n)
				}
			case int:
				if n > 0 {
					return n
				}
			case int64:
				if n > 0 {
					return int(n)
				}
			case json.Number:
				if f, err := n.Float64(); err == nil && f > 0 {
					return int(f)
				}
			}
		}
	}
	return realMb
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
	// fallback ping (real exec) against the ACTUAL server host, never localhost
	host := serverHostFromURL(serverURL)
	if host == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		_, code := runCmd(5*time.Second, "ping", "-n", "1", host)
		return code == 0
	}
	_, code := runCmd(5*time.Second, "ping", "-c", "1", "-W", "2", host)
	return code == 0
}

func handlePrecheck(cfg Config, params map[string]interface{}) (string, int) {
	minDisk := 500
	if v, ok := params["minDiskMb"].(float64); ok {
		minDisk = int(v)
	} else if v, ok := params["minDiskMb"].(int); ok {
		minDisk = v
	}
	targetPath := precheckTargetPath(cfg, params)
	realMb := getFreeDiskMb(targetPath)
	freeMb := effectiveFreeMb(realMb, params)
	if freeMb != realMb {
		// override honored (test/operator-supplied), real value kept in logs
		log.Printf("precheck override freeDiskMb=%d (real %d on %s)", freeMb, realMb, targetPath)
	}
	diskKnown := freeMb >= 0
	diskOk := diskKnown && freeMb >= minDisk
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
	// real Statfs logging; unknown disk space fails closed (diskKnown=false)
	log.Printf("precheck disk free=%d need=%d path=%s known=%v connectivity=%v versionOk=%v (Statfs+ping)", freeMb, minDisk, targetPath, diskKnown, connectivity, versionOk)
	checks := map[string]interface{}{
		"disk":         map[string]interface{}{"ok": diskOk, "need": minDisk, "have": freeMb, "path": targetPath, "known": diskKnown},
		"connectivity": map[string]interface{}{"ok": connectivity},
		"version":      map[string]interface{}{"ok": versionOk},
	}
	ok := diskOk && connectivity && versionOk
	out, _ := json.Marshal(map[string]interface{}{"ok": ok, "checks": checks})
	if !ok {
		return string(out), 1
	}
	return string(out), 0
}

// shQuote single-quotes s for safe interpolation into an sh -c string.
// Pure helper so it is unit-testable.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// stablePostHash hashes the canonical JSON encoding of v (Go's json.Marshal
// sorts map keys, so unlike fmt.Sprintf("%v") this is deterministic).
func stablePostHash(v interface{}) string {
	if v == nil {
		v = map[string]interface{}{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(fmt.Sprintf("%v", v))
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// splitVerTokens splits a version into alternating numeric/non-numeric tokens.
func splitVerTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	curIsDigit := false
	started := false
	flush := func() {
		if started {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		isDigit := r >= '0' && r <= '9'
		isTokenChar := isDigit || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !isTokenChar {
			flush()
			started = false
			continue
		}
		if !started {
			cur.WriteRune(r)
			curIsDigit = isDigit
			started = true
			continue
		}
		if isDigit == curIsDigit {
			cur.WriteRune(r)
		} else {
			flush()
			cur.WriteRune(r)
			curIsDigit = isDigit
			started = true
		}
	}
	flush()
	return toks
}

func isNumTok(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// compareVersions compares versions semantically (numeric segments compare
// numerically, so 1.10 > 1.9). Returns -1/0/+1. Pure helper for testing.
func compareVersions(a, b string) int {
	ta, tb := splitVerTokens(a), splitVerTokens(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		if ta[i] == tb[i] {
			continue
		}
		if isNumTok(ta[i]) && isNumTok(tb[i]) {
			na, nb := strings.TrimLeft(ta[i], "0"), strings.TrimLeft(tb[i], "0")
			if len(na) != len(nb) {
				if len(na) < len(nb) {
					return -1
				}
				return 1
			}
			if na < nb {
				return -1
			}
			return 1
		}
		if ta[i] < tb[i] {
			return -1
		}
		return 1
	}
	switch {
	case len(ta) < len(tb):
		return -1
	case len(ta) > len(tb):
		return 1
	default:
		return 0
	}
}

// --- Debian dialect version compare (dpkg parity) ---
// The generic compareVersions above misorders Debian-shaped versions the
// backend handles dialect-aware: epochs ("1:1.0" beats any epoch-0 version)
// and tilde pre-releases ("1.0~beta1" sorts BEFORE "1.0"). Postcheck routes
// through compareVersionsDialect (dpkg oracle when the binary exists, this
// Go port otherwise). Documented: dpkg(1) "deb-version" + verrevcmp.

// splitDebianEpoch splits an optional numeric "epoch:" prefix (missing =
// epoch 0). A malformed epoch treats the whole string as upstream.
func splitDebianEpoch(v string) (int, string) {
	if i := strings.Index(v, ":"); i >= 0 {
		ep := v[:i]
		ok := ep != ""
		for k := 0; k < len(ep) && ok; k++ {
			if ep[k] < '0' || ep[k] > '9' {
				ok = false
			}
		}
		if ok {
			n, _ := strconv.Atoi(ep)
			return n, v[i+1:]
		}
		return 0, v
	}
	return 0, v
}

// splitDebianRevision splits the trailing "-revision" (last dash).
func splitDebianRevision(v string) (upstream, revision string) {
	if i := strings.LastIndex(v, "-"); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

func isDigitByteAt(s string, i int) bool { return i < len(s) && isDigitByte(s[i]) }

// debOrderByte is dpkg order(): '~' sorts before everything (even empty),
// ASCII letters sort as themselves, all other bytes sort after letters.
func debOrderByte(c byte, end bool) int {
	if end {
		return 0
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return int(c)
	}
	if c == '~' {
		return -1
	}
	return int(c) + 256
}

// verrevcmp compares upstream/revision strings with dpkg semantics:
// alternating non-digit runs (tilde-aware) and numeric runs.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isDigitByte(a[i])) || (j < len(b) && !isDigitByte(b[j])) {
			ac, bc := debOrderByte(0, true), debOrderByte(0, true)
			if i < len(a) {
				ac = debOrderByte(a[i], false)
			}
			if j < len(b) {
				bc = debOrderByte(b[j], false)
			}
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for isDigitByteAt(a, i) && isDigitByteAt(b, j) {
			if firstDiff == 0 {
				switch {
				case a[i] < b[j]:
					firstDiff = -1
				case a[i] > b[j]:
					firstDiff = 1
				}
			}
			i++
			j++
		}
		if isDigitByteAt(a, i) {
			return 1
		}
		if isDigitByteAt(b, j) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

// compareDebianVersions implements dpkg (epoch, upstream, revision)
// ordering. Returns -1/0/+1.
func compareDebianVersions(a, b string) int {
	ea, ra := splitDebianEpoch(a)
	eb, rb := splitDebianEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	ua, ura := splitDebianRevision(ra)
	ub, urb := splitDebianRevision(rb)
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ura, urb)
}

// compareVersionsDialect routes Debian-shaped versions (epoch ':' or tilde
// '~' on either side) to dpkg semantics and everything else to the generic
// numeric compare. Pure helper for testing.
func compareVersionsDialect(a, b string) int {
	if strings.ContainsAny(a, ":~") || strings.ContainsAny(b, ":~") {
		return compareDebianVersions(a, b)
	}
	return compareVersions(a, b)
}

// dpkgVersionGE shells to `dpkg --compare-versions a ge b` when dpkg exists
// (exact Debian semantics, argv-exec so version strings cannot inject).
// Returns (result, true) when dpkg ran; (false, false) when dpkg is absent
// or the invocation failed (caller falls back to the Go dialect router).
func dpkgVersionGE(a, b string) (bool, bool) {
	dpkg, err := exec.LookPath("dpkg")
	if err != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, dpkg, "--compare-versions", a, "ge", b).Run(); err == nil {
		return true, true
	} else {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return false, true // relation false, dpkg healthy
		}
	}
	return false, false
}

// postcheckVersionOK reports installed >= target: dpkg oracle when
// available, Go dialect router otherwise.
func postcheckVersionOK(installed, target string) bool {
	if ok, valid := dpkgVersionGE(installed, target); valid {
		return ok
	}
	return compareVersionsDialect(installed, target) >= 0
}

// installedVersion queries the ACTUAL installed version of pkg from the OS:
// dpkg-query/dpkg -s, rpm, pacman -Q, or apk info on Linux, registry
// inventory on Windows.
// Returns "" when not installed/unknown (fail-closed for callers).
//
// It is the dialect-blind wrapper around installedVersionDialect, kept for the
// callers that only need the string. Anything that COMPARES an installed
// version must use installedVersionDialect: the version string does not say
// which manager's rules apply, but the probe below does (AG-019).
func installedVersion(pkg string) string {
	v, _ := installedVersionDialect(pkg)
	return v
}

// installedVersionDialect is installedVersion plus the identity of the package
// manager that answered. That identity - not a character in the version string -
// is what selects a comparator: ':' is an rpm epoch and a dpkg epoch, and rpm
// and dpkg disagree about '.' '-' and '_' in a release. Probing the tool is the
// only answer that cannot be wrong about its own input.
//
// The probe order is unchanged (dpkg-query, dpkg, rpm, pacman, apk), so a
// Debian host still answers from dpkg first. The rpm arm now returns the full
// [epoch:]version[-release] identity instead of %{VERSION}: on an RHEL host
// %{VERSION} is a strict PREFIX of every advisory string, so a postcheck
// comparing the two could only ever conclude "older" and report every completed
// remediation as failed (AG-019).
func installedVersionDialect(pkg string) (string, pkgDialect) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return "", dialectUnknown
	}
	if runtime.GOOS == "windows" {
		for _, p := range winPackages() {
			if strings.EqualFold(strings.TrimSpace(p["name"]), pkg) {
				return strings.TrimSpace(p["version"]), dialectUnknown
			}
		}
		return "", dialectUnknown
	}
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		if out, code := runCmd(10*time.Second, "dpkg-query", "-W", "-f=${Version}", pkg); code == 0 {
			if v := strings.TrimSpace(out); v != "" {
				return v, dialectDebian
			}
		}
	}
	if out, code := runCmd(10*time.Second, "dpkg", "-s", pkg); code == 0 {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "Version: ") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Version: ")), dialectDebian
			}
		}
	}
	if v := rpmQueryVersion(pkg); v != "" {
		return v, dialectRPM
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		// pacman -Q <pkg> prints "name version" (argv, no shell).
		if out, code := runCmd(10*time.Second, "pacman", "-Q", pkg); code == 0 {
			if v := parsePacmanQVersion(pkg, out); v != "" {
				return v, dialectArch
			}
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		// apk existence gate (-e exits 0 when installed) then version via
		// -v ("name-version"); both are argv, never a shell string.
		if _, code := runCmd(10*time.Second, "apk", "info", "-e", pkg); code == 0 {
			if out, code := runCmd(10*time.Second, "apk", "info", "-v", pkg); code == 0 {
				if v := parseApkInfoVVersion(pkg, out); v != "" {
					return v, dialectAPK
				}
			}
		}
	}
	return "", dialectUnknown
}

// parsePacmanQVersion extracts the version for pkg from `pacman -Q` output
// ("name version" per line). Returns "" when pkg is absent. Pure helper.
func parsePacmanQVersion(pkg, out string) string {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 {
			continue
		}
		if f[0] == pkg {
			return strings.TrimSpace(f[1])
		}
	}
	return ""
}

// parseApkInfoVVersion extracts the version for pkg from `apk info -v`
// output ("name-version" per line, e.g. "musl-1.2.5-r0" -> "1.2.5-r0").
// The split is the first "-" followed by a digit so dashed names
// ("foo-bar-1.2.3-r0" -> name "foo-bar") stay intact. Returns "" when pkg
// is absent. Pure helper.
func parseApkInfoVVersion(pkg, out string) string {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return ""
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		name, ver := splitApkNameVersion(line)
		if name == pkg && ver != "" {
			return ver
		}
		// Bare existence line from `apk info -e` carries no version.
		if line == pkg {
			continue
		}
	}
	return ""
}

// splitApkNameVersion splits an "name-version" token at the first dash
// followed by a digit. Returns ("", "") when no such split exists.
func splitApkNameVersion(s string) (string, string) {
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			continue
		}
		if i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:]
		}
	}
	return "", ""
}

func handlePostCheck(params map[string]interface{}) (string, int) {
	targetVersion, _ := params["targetVersion"].(string)
	version, _ := params["version"].(string)
	pkgParam, _ := params["pkg"].(string)
	if pkgParam == "" {
		pkgParam, _ = params["name"].(string)
	}
	softwareExists := true
	if v, ok := params["softwareExists"].(bool); ok {
		softwareExists = v
	}
	// The manager that answers the probe also tells us which comparator applies
	// to the comparison below, so the dialect travels with the version instead
	// of being sniffed out of it (AG-019). targetVersion is the advisory string
	// for this same package on this same host, so it is the same dialect.
	dialect := dialectUnknown
	// Real check: when a package is named, query the OS for its ACTUAL
	// installed version instead of trusting the caller-supplied string.
	if pkgParam != "" {
		version, dialect = installedVersionDialect(pkgParam)
	}
	// capture sha256(canonical-JSON(postState)) as per spec (deterministic)
	postState := params["postState"]
	if postState == nil {
		postState = map[string]interface{}{"version": version, "targetVersion": targetVersion}
	}
	postHash := stablePostHash(postState)
	var ok bool
	if !softwareExists {
		// removal postcheck: pass only if the package is really gone
		if pkgParam != "" {
			ok = installedVersion(pkgParam) == ""
		} else {
			ok = true
		}
	} else if targetVersion != "" && version != "" {
		ok = postcheckVersionOKFor(dialect, version, targetVersion)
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
	// Real rollback: wusa /uninstall /kb:XXXX on Windows; apt install
	// pkg=oldVersion, yum/dnf downgrade, zypper install --oldpackage,
	// pacman -U (cached archive), apk add pkg=ver, snap revert on Linux.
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
	// Injection gates (mirror the patch_install / pkg_update safeShellToken
	// gates): kb digits-only, pkg token-safe — both are interpolated into
	// wusa/powershell/sh strings below. Reject, never sanitize-and-run.
	cleanKB, verr := validateRollbackInput(kb, pkg)
	if verr != nil {
		log.Printf("rollback refused: %v", verr)
		return fmt.Sprintf("rollback refused: %v", verr), 1
	}
	// Log AFTER validation and only the values that survived it: an operator's
	// raw param is untrusted input, and this line ends up in vmr-agent.log on
	// every host. The package name is bounded, the version only counted.
	log.Printf("rollback requested kb=%s pkg=%s oldVersion_len=%d", cleanKB, truncate(pkg, 64), len(oldVersion))
	if runtime.GOOS == "windows" {
		if cleanKB != "" {
			out, code := runCmd(30*time.Minute, "wusa", "/uninstall", "/kb:"+cleanKB, "/quiet", "/norestart")
			if code != 0 {
				out2, code2 := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command", fmt.Sprintf("wusa /uninstall /kb:%s /quiet /norestart 2>&1; exit $LASTEXITCODE", cleanKB))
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
	// Linux rollback (pkg-targeted only - never a blind `history undo last`,
	// which would revert an unrelated transaction)
	if pkg != "" && oldVersion != "" {
		// try apt downgrade, then yum/dnf pkg-targeted downgrade, then
		// zypper/pacman/apk legs, then snap revert
		if _, err := exec.LookPath("apt-get"); err == nil {
			out, code := runCmd(30*time.Minute, "sh", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades %s=%s", shQuote(pkg), shQuote(oldVersion)))
			if code == 0 {
				return out, code
			}
			// fallback yum style
		}
		if _, err := exec.LookPath("yum"); err == nil {
			out, code := runCmd(30*time.Minute, "yum", "-y", "downgrade", fmt.Sprintf("%s-%s", pkg, oldVersion))
			if code == 0 {
				return out, code
			}
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			out, code := runCmd(30*time.Minute, "dnf", "-y", "downgrade", fmt.Sprintf("%s-%s", pkg, oldVersion))
			if code == 0 {
				return out, code
			}
		}
		if _, err := exec.LookPath("zypper"); err == nil {
			out, code := runCmd(30*time.Minute, "zypper", rollbackZypperArgs(pkg, oldVersion)...)
			if code == 0 {
				return out, code
			}
		}
		if _, err := exec.LookPath("pacman"); err == nil {
			if path := findPacmanCached(pkg, oldVersion); path != "" {
				out, code := runCmd(30*time.Minute, "pacman", pacmanRollbackArgs(path)...)
				if code == 0 {
					return out, code
				}
			}
		}
		if _, err := exec.LookPath("apk"); err == nil {
			out, code := runCmd(30*time.Minute, "apk", apkRollbackArgs(pkg, oldVersion)...)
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
		// pkg-targeted downgrade (no version known); snap revert as fallback
		if _, err := exec.LookPath("yum"); err == nil {
			return runCmd(10*time.Minute, "yum", "-y", "downgrade", pkg)
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			return runCmd(10*time.Minute, "dnf", "-y", "downgrade", pkg)
		}
		if _, err := exec.LookPath("zypper"); err == nil {
			return runCmd(10*time.Minute, "zypper", rollbackZypperNoVerArgs(pkg)...)
		}
		if _, err := exec.LookPath("apk"); err == nil {
			return runCmd(10*time.Minute, "apk", "add", pkg)
		}
		if _, err := exec.LookPath("snap"); err == nil {
			return runCmd(10*time.Minute, "snap", "revert", pkg)
		}
		return runCmd(10*time.Minute, "sh", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y %s", shQuote(pkg)))
	}
	return "rollback requires pkg or kb param", 1
}

// --- rollback helpers for non-apt managers (pure, unit-tested; ASCII-only) ---

// rollbackZypperArgs builds the versioned zypper downgrade argv:
// zypper install --oldpackage pkg=ver. Pure helper.
func rollbackZypperArgs(pkg, oldVersion string) []string {
	return []string{"--non-interactive", "install", "--oldpackage", pkg + "=" + oldVersion}
}

// rollbackZypperNoVerArgs builds the unversioned zypper reinstall argv.
// Pure helper.
func rollbackZypperNoVerArgs(pkg string) []string {
	return []string{"--non-interactive", "install", "--oldpackage", pkg}
}

// pacmanCachePattern returns the glob for a cached pacman archive for
// pkg@oldVersion. Linux-style forward slashes always (the cache lives on
// Linux hosts; filepath.Join would render backslashes under Go test on
// Windows). Pure helper so it is unit-testable.
func pacmanCachePattern(pkg, oldVersion string) string {
	return "/var/cache/pacman/pkg/" + pkg + "-" + oldVersion + "-*.pkg.tar.*"
}

// findPacmanCached locates a cached pacman archive for pkg@oldVersion
// (pacman -U needs a file path, not a name). Returns "" when none is
// cached. Filesystem read only, no exec.
func findPacmanCached(pkg, oldVersion string) string {
	matches, err := filepath.Glob(pacmanCachePattern(pkg, oldVersion))
	if err != nil || len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[0]
}

// pacmanRollbackArgs builds the pacman downgrade argv for a cached path.
// Pure helper.
func pacmanRollbackArgs(path string) []string {
	return []string{"-U", "--noconfirm", path}
}

// apkRollbackArgs builds the versioned apk downgrade argv: apk add pkg=ver.
// Pure helper.
func apkRollbackArgs(pkg, oldVersion string) []string {
	return []string{"add", pkg + "=" + oldVersion}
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

// buildUninstallResult builds the body the agent POSTs to
// /api/v1/remediations/{taskID}/result for a signed uninstall_agent command.
//
// AG-003: it is a real device-signed result proof, exactly like every other
// action's. The uninstall result used to be a bare
// {exitCode, stdout, preHash, postHash, attestationSig: ""} with no nonce, no
// resultProof, no resultKind and no kernelState, and the server's mandatory
// device-proof gate refused exactly that with 401 - so `deviceProven` stayed
// false, the irreversible device-row removal gated on it could never run, and
// the agent uninstalled itself while the platform kept a dead device forever.
//
// Every signed field comes from `delivery` (the verified envelope), never from
// the result body, so a result can never be re-pointed at another task, device,
// tenant, action or delivery. A device that cannot sign reports a FAILURE
// instead of an unproven success - the same rule `execute` follows. The
// uninstall itself still proceeds: the operator asked for the device to go, and
// refusing to comply would leave an agent the platform has no way to remove.
func buildUninstallResult(cfg Config, deviceID, taskID string, delivery commandDelivery) (map[string]interface{}, error) {
	stdout := fmt.Sprintf("agent self-uninstall on %s (device %s)", runtime.GOOS, deviceID)
	preHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("uninstall_agent"+taskID)))[:24]
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(stdout)))[:24]
	payload := map[string]interface{}{
		"exitCode": 0, "stdout": stdout, "preHash": preHash, "postHash": postHash,
		"attestationSig": "",
		// An uninstall is real work: never a simulation, never a dry run.
		"resultKind": executionResultKind, "simulated": false, "dryRun": false,
	}
	// kernelState stays "" - an uninstall is not a kernel removal, so the device
	// claims nothing about the running kernel.
	if err := mergeSignedResult(cfg, payload, delivery, executionResultKind, false, false, 0, ""); err != nil {
		log.Printf("uninstall result for %s could not be signed (%v) - reporting a failure instead of an unproven success", taskID, err)
		payload["exitCode"] = 1
		payload["stdout"] = truncate("result could not be signed with this device's result key: "+err.Error()+"; "+stdout, 4000)
		delete(payload, "nonce")
		delete(payload, "kernelState")
		delete(payload, "resultProof")
		return payload, err
	}
	return payload, nil
}

// handleUninstall reports the signed result FIRST (the server deletes the device
// row on receipt), then detaches the platform cleanup script and exits.
// Detach-before-exit is required: on Linux the cleanup stops our own systemd
// unit; on Windows it deletes our own service - neither can run while we are
// still alive.
func handleUninstall(cfg Config, deviceID, taskID string, delivery commandDelivery) {
	log.Printf("uninstall_agent: device removed by operator - reporting and self-uninstalling")
	payload, _ := buildUninstallResult(cfg, deviceID, taskID, delivery)
	b, _ := json.Marshal(payload)
	resp, err := tryPost(cfg, fmt.Sprintf("/api/v1/remediations/%s/result", taskID), b)
	if err != nil {
		log.Printf("uninstall report fail: %v (queued; proceeding with uninstall anyway)", err)
		_ = enqueueTo(cfg, fmt.Sprintf("/api/v1/remediations/%s/result", taskID), b)
	} else {
		_ = resp.Body.Close()
		log.Printf("uninstall reported -> %d", resp.StatusCode)
	}
	script := buildUninstallScript(runtime.GOOS, cfg.DataDir)
	// Private staging for the DETACHED cleanup script. The old build wrote it
	// to a PREDICTABLE shared-temp name (`/tmp/vmr-uninstall-<nanos>.sh`) with
	// os.WriteFile, i.e. O_CREATE|O_TRUNC FOLLOWING SYMLINKS, as root: a local
	// user who could guess the name could redirect the write anywhere. The
	// private directory is deliberately NOT cleaned up here - the script has
	// to outlive this process, which exits immediately after detaching.
	dir, derr := privateRunDir("", false)
	if derr != nil {
		log.Printf("uninstall: private cleanup dir fail: %v", derr)
		os.Exit(0)
	}
	if runtime.GOOS == "windows" {
		bat, ferr := createPrivateScriptFile(dir, "uninstall.bat", script, false)
		if ferr != nil {
			log.Printf("uninstall: write cleanup script fail: %v", ferr)
			os.Exit(0)
		}
		// start (no /WAIT) detaches: the new cmd.exe outlives this process
		c := exec.Command("cmd", "/C", "start", "", "/MIN", bat)
		_ = c.Start()
	} else {
		tmp, ferr := createPrivateScriptFile(dir, "uninstall.sh", script, false)
		if ferr != nil {
			log.Printf("uninstall: write cleanup script fail: %v", ferr)
			os.Exit(0)
		}
		var c *exec.Cmd
		if _, err := exec.LookPath("systemd-run"); err == nil {
			// systemd-run puts the cleanup in its OWN transient unit - surviving
			// our service stop. setsid/nohup do NOT escape the unit's cgroup:
			// systemd's control-group kill mode would SIGKILL the script the
			// moment we exit, leaving the unit + data behind.
			c = exec.Command("systemd-run", "--quiet", fmt.Sprintf("--unit=vmr-uninstall-cleanup-%d", time.Now().UnixNano()), "/bin/bash", tmp)
			// Run (not Start): systemd-run returns as soon as the unit is
			// registered with the bus. Starting it async and exiting immediately
			// races the cgroup kill - systemd-run itself dies before enqueuing.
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

// --- AG-002: the signed dry-run seam ----------------------------------------
//
// executeSignedEnvelope is the ONE place a verified command is decided. Its
// order is the control:
//
//	verify (shape -> canonical payloadHash -> Ed25519 -> issue window)
//	  -> branch on the OUTER signed dryRun field
//	    -> dry run: return a bounded simulation plan; the executor is NEVER called
//	    -> otherwise: call the executor
//
// The dry-run branch sits before the allow-list lookup, artifact download,
// package-manager provisioning, precheck mutation, service calls, process
// creation, and any AWX URL construction. Verification is deliberately FIRST so
// a dry run is not a bypass: an unverified, expired, or tampered envelope is
// refused outright whether or not it claims to be a simulation.
//
// `dryRun` is the OUTER SIGNED field. A params key literally named "dryRun" is
// ordinary untrusted data: it can neither re-enable execution inside a signed
// dry run nor manufacture a simulation for a real command.

// CommandExecutor is the mutating seam. It is what must NOT be called for a
// signed dry run.
type CommandExecutor func(action string, params map[string]any) error

// maxSimulationPlanSteps bounds the returned plan. Mirrors the server's
// MAX_SIMULATION_PLAN_STEPS so both languages report the same shape.
const maxSimulationPlanSteps = 8

// ActionResult is the terminal outcome of one command attempt. `Simulated` and
// `DryRun` travel with it through retry, timeout, and result receipt so a
// simulation is never recorded downstream as real work.
type ActionResult struct {
	ResultKind string
	Simulated  bool
	DryRun     bool
	ExitCode   int
	Action     string
	TaskID     string
	Nonce      string
	Plan       []string
}

// dryRunResultKind / executionResultKind are the two terminal kinds. They are
// constants, not free strings, so a typo cannot invent a third vocabulary.
const (
	dryRunResultKind    = "dry_run"
	executionResultKind = "execution"
)

// commandSimulationPlans is the allow-listed plan, keyed by action. Every step
// is a FIXED LITERAL: no param value is echoed in, so a hostile params blob
// cannot smuggle text into a plan an operator reads as trusted. The first entry
// of every plan is the envelope verification the seam already performed.
var commandSimulationPlans = map[string][]string{
	"patch_install":        {"verify signed command envelope", "resolve signed msu artifact record", "skip installer download", "skip wusa/dism installation", "skip post-install KB probe"},
	"pkg_update":           {"verify signed command envelope", "resolve package manager for this host", "skip package upgrade", "skip package manager fact refresh"},
	"pip_update":           {"verify signed command envelope", "resolve pip interpreter", "skip pip upgrade"},
	"npm_update":           {"verify signed command envelope", "resolve npm installation", "skip npm upgrade"},
	"software_remove":      {"verify signed command envelope", "resolve package manager for this host", "skip package removal", "skip purge of cached package artifacts"},
	"service_disable":      {"verify signed command envelope", "skip service stop and start-type change"},
	"registry_set":         {"verify signed command envelope", "skip registry value write"},
	"firewall_rule":        {"verify signed command envelope", "skip firewall rule add and reload"},
	"config_hardening":     {"verify signed command envelope", "skip configuration hardening change"},
	"script_run_sandboxed": {"verify signed command envelope", "skip script write and low-privilege execution"},
	"wua_update":           {"verify signed command envelope", "skip Windows Update Agent installation"},
	"offline_pkg_install":  {"verify signed command envelope", "resolve signed offline bundle record", "skip bundle download and install"},
	"system_reboot":        {"verify signed command envelope", "skip host reboot"},
	"snapshot_create":      {"verify signed command envelope", "skip snapshot creation"},
	"uninstall_agent":      {"verify signed command envelope", "skip agent uninstall and cleanup detach"},
	"self_update":          {"verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"},
	"self_update_windows":  {"verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"},
	"self_update_linux":    {"verify signed command envelope", "resolve signed agent binary artifact record", "skip binary download and staged swap"},
	"rollback":             {"verify signed command envelope", "skip inverse remediation"},
	"precheck":             {"verify signed command envelope", "skip precheck execution"},
	"postcheck":            {"verify signed command envelope", "skip postcheck execution"},
	"posture_audit":        {"verify signed command envelope", "skip auditor provisioning and audit run"},
	"run_scan":             {"verify signed command envelope", "skip inventory collection and scan push"},
}

var defaultCommandSimulationPlan = []string{"verify signed command envelope", "no host change is planned for this action family"}

// commandSimulationPlan is the bounded, action-derived plan for a dry run.
func commandSimulationPlan(action string) []string {
	steps, ok := commandSimulationPlans[action]
	if !ok {
		steps = defaultCommandSimulationPlan
	}
	if len(steps) > maxSimulationPlanSteps {
		steps = steps[:maxSimulationPlanSteps]
	}
	plan := make([]string, 0, len(steps))
	for _, step := range steps {
		plan = append(plan, step)
	}
	return plan
}

// executeSignedEnvelope verifies, then decides, then acts. It is the only
// place a command may be executed, and the ONLY place the dry-run branch is
// taken.
func executeSignedEnvelope(env CommandEnvelopeV1, serverPublicKey ed25519.PublicKey, now time.Time, execute CommandExecutor) (ActionResult, error) {
	// 1. Verification FIRST. A dry run is a decision about a command, not a
	//    way to obtain one: bad shape, wrong hash, wrong key, or an expired
	//    issue window is refused with no simulation and no execution.
	if err := verifyCommandEnvelopeAt(env, serverPublicKey, now); err != nil {
		return ActionResult{ResultKind: "", Simulated: false, DryRun: false, ExitCode: 1, Action: env.Action, TaskID: env.TaskID, Nonce: env.Nonce}, err
	}
	// 2. The signed dry-run branch, before anything at all can touch the host.
	if env.DryRun {
		return ActionResult{
			ResultKind: dryRunResultKind,
			Simulated:  true,
			DryRun:     true,
			ExitCode:   0,
			Action:     env.Action,
			TaskID:     env.TaskID,
			Nonce:      env.Nonce,
			Plan:       commandSimulationPlan(env.Action),
		}, nil
	}
	// 3. Real execution.
	if execute == nil {
		return ActionResult{ResultKind: "", ExitCode: 1, Action: env.Action, TaskID: env.TaskID, Nonce: env.Nonce},
			fmt.Errorf("command envelope: no executor supplied for %s", env.Action)
	}
	if err := execute(env.Action, env.Params); err != nil {
		return ActionResult{ResultKind: executionResultKind, ExitCode: 1, Action: env.Action, TaskID: env.TaskID, Nonce: env.Nonce}, err
	}
	return ActionResult{ResultKind: executionResultKind, Simulated: false, DryRun: false, ExitCode: 0, Action: env.Action, TaskID: env.TaskID, Nonce: env.Nonce}, nil
}

// postResult posts one terminal result for a command, queueing it on
// transport failure. It is the ONE way a result leaves the device: live, or
// durably queued for replay when the platform is unreachable.
//
// It is split out from `reportCommandResult` because the two callers mean
// DIFFERENT things to the attempt journal. A real execution result COMPLETES its
// attempt. An "I cannot say how this ended" report does NOT -- asserting a
// completion there would replace an honest gap with a false one, and the next
// re-delivery would be skipped with "already ran on this device" for a command
// whose outcome this host never learned.
func postResult(cfg Config, taskID string, payload map[string]interface{}) {
	b, err := json.Marshal(payload)
	if err != nil {
		log.Printf("result marshal fail: %v", err)
		return
	}
	path := fmt.Sprintf("/api/v1/remediations/%s/result", taskID)
	resp, perr := tryPost(cfg, path, b)
	if perr != nil {
		log.Printf("report fail: %v (queued)", perr)
		_ = enqueueTo(cfg, path, b)
		return
	}
	defer resp.Body.Close()
	log.Printf("reported %s -> %d", taskID, resp.StatusCode)
}

// scanInventory is the collector `run_scan` runs. It is a package variable so a
// test can drive the RESULT-REPORTING path with a fixed payload: the defect this
// guards was in what `execute` did AFTER the scan, and depending on what this
// host's collectors happen to find (and how long they take) would make the test a
// measurement of the machine rather than of the code.
var scanInventory = collectInventory

// handleRunScan collects a fresh inventory and pushes it, returning the verdict
// `execute` reports.
//
// The verdict is RETURNED rather than posted here because the caller owns the
// report: this handler used to `return` from inside `execute` on both the success
// and the push-failure path, so `reportCommandResult` was never reached and a
// `run_scan` task could never leave `dispatched`. The platform then re-issued the
// lease every heartbeat and the 15-minute sweeper failed the task - 108
// attempt_lease_held rows and a duplicate scan for one operator click.
//
// os.Exit on a stale identity stays here deliberately: the identity files have
// already been wiped, so the process must not keep running with no credentials,
// and there is no task left to report for (the restart re-enrolls).
func handleRunScan(cfg Config, deviceID string) (string, int) {
	inv := scanInventory(cfg)
	scanPath := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
	resp, b, err := pushInventory(cfg, scanPath, inv)
	if err != nil || resp.StatusCode >= 300 {
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		log.Printf("run_scan inventory push failed: %v status %d", err, status)
		_ = enqueueTo(cfg, scanPath, b)
		// A FAILED PUSH IS STILL AN OUTCOME. Reporting it is what lets the task
		// reach a terminal state and the queued payload replay later; saying
		// nothing stranded the task for the sweeper to fail.
		return fmt.Sprintf("scan completed, but the inventory push failed (%v, HTTP %d) - the payload is queued for replay", err, status), 1
	}
	if noteDeviceStatus(cfg, scanPath, resp.StatusCode) {
		_ = resp.Body.Close()
		os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
	}
	_ = resp.Body.Close()
	log.Printf("Scan results sent to the VMR platform (%.1f KB).", float64(len(b))/1024)
	return fmt.Sprintf("scan completed and inventory pushed (%.1f KB)", float64(len(b))/1024), 0
}

// inventoryPayloadBytes marshals the inventory subset both push paths send.
func inventoryPayloadBytes(inv map[string]interface{}) []byte {
	b, _ := json.Marshal(map[string]interface{}{"os": inv["os"], "osVersion": inv["osVersion"], "osBuild": inv["osBuild"], "arch": inv["arch"], "hostname": inv["hostname"], "ipAddress": inv["ipAddress"], "collectors": inv["collectors"]})
	return b
}

// stripTrivyDescriptions returns a copy of an inventory JSON body with every
// collectors.trivy[].description removed — the bulk of an oversized payload
// (measured 24MB of 31MB live) — keeping title (bounded 500 runes, and the
// server's catalog-text fallback) and all CVE/pkg/version identity that
// findings and remediation key on. Works at the JSON level so live pushes
// and queued-replay bodies go through the same code regardless of the Go
// types collectors were assembled from. Returns nil when the body does not
// have the expected shape or stripping would not shrink it (callers must
// not claim a strip happened then).
func stripTrivyDescriptions(body []byte) []byte {
	var root map[string]interface{}
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	collectors, ok := root["collectors"].(map[string]interface{})
	if !ok {
		return nil
	}
	trivy, ok := collectors["trivy"].([]interface{})
	if !ok {
		return nil
	}
	removed := 0
	for _, item := range trivy {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if _, had := entry["description"]; had {
			delete(entry, "description")
			removed++
		}
	}
	if removed == 0 {
		return nil
	}
	out, err := json.Marshal(root)
	if err != nil || len(out) >= len(body) {
		return nil
	}
	return out
}

// trivyEntryRank ranks one collectors.trivy entry for severity shedding:
// CRITICAL 4 > HIGH 3 > MEDIUM 2 > LOW 1 > UNKNOWN 0, from the severity
// string when present, else from the numeric CVSS (trivy adapters that omit
// severity still carry scores).
func trivyEntryRank(entry map[string]interface{}) int {
	switch strings.ToUpper(strings.TrimSpace(fmt.Sprint(entry["severity"]))) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	cvss, _ := entry["cvss"].(float64)
	switch {
	case cvss >= 9:
		return 4
	case cvss >= 7:
		return 3
	case cvss >= 4:
		return 2
	case cvss > 0:
		return 1
	default:
		return 0
	}
}

// shedTrivyBelowSeverity returns a copy of an inventory body with
// collectors.trivy entries ranked below minRank removed — the last fit
// levels for a host whose payload no strip can bound. Shed entries lose
// their findings for this cycle only (the next scan re-derives them; the
// escalation is logged at the call site). Returns nil when nothing would
// be shed or the shape is unexpected.
func shedTrivyBelowSeverity(body []byte, minRank int) []byte {
	var root map[string]interface{}
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	collectors, ok := root["collectors"].(map[string]interface{})
	if !ok {
		return nil
	}
	trivy, ok := collectors["trivy"].([]interface{})
	if !ok || len(trivy) == 0 {
		return nil
	}
	kept := make([]interface{}, 0, len(trivy))
	for _, item := range trivy {
		entry, ok := item.(map[string]interface{})
		if !ok || trivyEntryRank(entry) >= minRank {
			kept = append(kept, item)
		}
	}
	if len(kept) == len(trivy) {
		return nil
	}
	collectors["trivy"] = kept
	out, err := json.Marshal(root)
	if err != nil || len(out) >= len(body) {
		return nil
	}
	return out
}

// postFittingInventory posts one inventory body, escalating down a fit
// ladder on HTTP 413 (the server's inventory body limit): full body →
// trivy descriptions stripped → sub-MEDIUM entries shed → sub-HIGH entries
// shed. Each level derives from the previous and must strictly shrink it
// (no-op levels are skipped), so a host always delivers SOME findings
// instead of none — queueing an oversized body unchanged would only earn a
// poison-quarantine on replay. Returns the final response, the body
// actually sent last (so callers queue exactly what failed), and the
// transport error.
func postFittingInventory(cfg Config, invPath string, body []byte) (*http.Response, []byte, error) {
	b := body
	resp, err := tryPostBulk(cfg, invPath, b)
	steps := []struct {
		name  string
		apply func([]byte) []byte
	}{
		{"trivy descriptions stripped", stripTrivyDescriptions},
		{"sub-MEDIUM trivy entries shed", func(x []byte) []byte { return shedTrivyBelowSeverity(x, 2) }},
		{"sub-HIGH trivy entries shed", func(x []byte) []byte { return shedTrivyBelowSeverity(x, 3) }},
	}
	for _, st := range steps {
		if err != nil || resp == nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
			break
		}
		_ = resp.Body.Close()
		next := st.apply(b)
		if next == nil {
			continue
		}
		log.Printf("inventory push answered 413 (payload %.1f KB over the server limit) - retrying with %s (%.1f KB)", float64(len(b))/1024, st.name, float64(len(next))/1024)
		b = next
		resp, err = tryPostBulk(cfg, invPath, b)
	}
	return resp, b, err
}

// pushInventory posts one freshly collected inventory (live push path).
func pushInventory(cfg Config, invPath string, inv map[string]interface{}) (*http.Response, []byte, error) {
	return postFittingInventory(cfg, invPath, inventoryPayloadBytes(inv))
}

// reportCommandResult is `postResult` plus the durable completion of this
// attempt (AG-022). Every REAL execution result goes through here, so the
// journal learns an outcome for exactly the attempts that produced one.
func reportCommandResult(cfg Config, taskID string, payload map[string]interface{}) {
	postResult(cfg, taskID, payload)
	// AG-022: the durable `completed` write. It is HERE, immediately after the
	// result is handed to the transport (posted or durably queued), which is the
	// precise definition of "this attempt reached a terminal outcome" -- and not
	// one line earlier, which would claim an outcome for a command that then
	// crashed before reporting, and not one line later, which is a window in
	// which a crash leaves the attempt looking unresolved when it was not.
	markAttemptCompleted(cfg, taskID, attemptOutcomeFromPayload(payload))
}

// attemptOutcomeFromPayload renders what the device did, in its own words, for
// the journal's `outcome` field. Derived from the payload rather than restated
// at each call site, so a report cannot claim one thing and record another.
func attemptOutcomeFromPayload(payload map[string]interface{}) string {
	action, _ := payload["attemptAction"].(string)
	code := -1
	switch v := payload["exitCode"].(type) {
	case int:
		code = v
	case float64:
		code = int(v)
	}
	out := fmt.Sprintf("exit %d", code)
	if action != "" {
		out = action + ": " + out
	}
	if ec, _ := payload["errorClass"].(string); ec != "" {
		out += " (" + ec + ")"
	}
	return out
}

// reportDryRunResult is the dry-run receipt. Nothing was executed, so the
// result says so explicitly: resultKind "dry_run", simulated true, exit 0, and
// the bounded plan as stdout. A dry run that reported like a real run would let
// the platform mark a fix verified that never landed.
func reportDryRunResult(cfg Config, action, taskID string, plan []string, delivery commandDelivery) {
	payload := map[string]interface{}{
		"exitCode":       0,
		"stdout":         truncate(strings.Join(plan, "; "), 4000),
		"preHash":        fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(action+taskID)))[:24],
		"postHash":       fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.Join(plan, ";"))))[:24],
		"attestationSig": "",
		"resultKind":     dryRunResultKind,
		"simulated":      true,
		"dryRun":         true,
	}
	mergeSignedResult(cfg, payload, delivery, ResultKindDryRun, true, false, 0, "")
	reportCommandResult(cfg, taskID, payload)
}

// commandRefusalReporter is `reportActionNotAllowed` in the shape the refusal handling needs: a
// test can substitute its own and observe whether the reporting path was actually taken.
type commandRefusalReporter func(cfg Config, deviceID string, env CommandEnvelopeV1)

// handleRefusedCommand deals with a command the agent would not run, and REPORTS IT if - and only
// if - the refusal is provably the platform's own.
//
// It returns true when it took ownership of the refusal (by reporting it), so the caller can
// `continue`; false when the caller should just log it.
//
// WHY THIS IS A FUNCTION AND NOT AN INLINE BLOCK. The defect was never the predicate
// `classifyRefusal` encodes; it was that the heartbeat loop called it, ignored a `false` and a
// `true` alike, and logged. A test of the predicate alone is therefore a test of the part that
// was already right - and it was measured: with the caller reverted to `log.Printf` + `continue`,
// the predicate test still passed. Injecting the reporter makes the thing that was actually
// broken observable, which is the only way a test of this can fail for the right reason.
func handleRefusedCommand(cfg Config, deviceID string, serverPub ed25519.PublicKey, env CommandEnvelopeV1, derr error, now time.Time, report commandRefusalReporter) bool {
	reportable, why := classifyRefusal(env, derr, serverPub, now)
	if !reportable {
		return false
	}
	// Proven server-signed. Now it is safe - and correct - to tell the platform, so the task
	// leaves `dispatched` now instead of after its budget plus MAX_AUTO_RETRIES, and stops
	// consuming a delivery slot on every heartbeat.
	log.Printf("command %s refused: %s (reported to the platform)", env.TaskID, why)
	// Only AFTER the proof above, and never for a forged envelope: markExecuted burns the taskId
	// in the dedup set, so doing it on an unverified refusal would let a LAN caller suppress the
	// REAL command for that task - the AG-001 replay concern, reachable by a different route.
	markExecuted(env.TaskID)
	report(cfg, deviceID, env)
	return true
}

// classifyRefusal decides whether a decode failure may be REPORTED to the platform, and returns
// the reason either way so the caller's log line says which of the two it is.
//
// THE SECURITY PROPERTY LIVES HERE, and it is one conjunction:
//
//	reportable  <=>  the refusal is the ACTION GATE  AND  the envelope's signature VERIFIES
//
// The gate that rejects an ungated action runs inside decodeCommandEnvelope, which is reached
// BEFORE any signature check. The heartbeat endpoint is unauthenticated on the LAN, so if "action
// not allowed" implied "fail that task" without a second condition, anyone who could reach it
// could fail any task on the platform - real taskId, action the agent refuses, and the task is
// marked failed by a command the server never signed. That is remote denial of remediation built
// out of a read-only endpoint.
//
// So the sentinel alone authorises nothing. `proveServerSignedCommand` is what proves the command
// is the server's, because the signature is unforgeable, and it deliberately omits the action gate
// - otherwise it could never succeed on the very envelopes this exists to report. A refusal that
// fails it stays a log line, exactly as it was before.
//
// The other two conditions are not decoration. An envelope with no taskId has nothing to report
// against. And a refusal that is NOT the gate - malformed JSON, a duplicate key, an unknown
// artifact field - is an attacker's noise rather than the platform's mistake, so it is never
// reported even when the signature happens to verify.
func classifyRefusal(env CommandEnvelopeV1, derr error, serverPub ed25519.PublicKey, now time.Time) (reportable bool, reason string) {
	if !errors.Is(derr, ErrCommandActionNotAllowed) {
		return false, "not an action-gate refusal; malformed input is never reported"
	}
	if env.TaskID == "" {
		return false, "refusal carries no taskId, so there is nothing to report against"
	}
	if err := proveServerSignedCommand(env, serverPub, now); err != nil {
		return false, "the envelope did not verify, so this is not provably the server's command: " + err.Error()
	}
	return true, "action " + env.Action + " is not in this build's command allow-list"
}

// reportActionNotAllowed tells the platform that this host will not execute a command the SERVER
// signed, so the task can stop occupying the delivery queue.
//
// IT MAY ONLY BE CALLED WHEN classifyRefusal HAS RETURNED TRUE, and that function returns true only
// for an envelope whose signature verified. That is not a convention, it is the whole safety
// argument: the gate which produces this situation runs before signature verification, so without
// that precondition a caller who can reach the unauthenticated heartbeat could fail any task on
// the platform with a forged envelope.
// `TestAProvableRefusalReachesThePlatformOverARealHeartbeat/a_forged_refusal_is_not_reported` holds
// that property, and it is a heartbeat test on purpose - a test of the predicate alone cannot
// observe whether the report was actually sent.
//
// Every signed field comes from `deliveryFor(env, deviceID)` and never from a string built here,
// so this result cannot be pointed at a different task, device, tenant or action - the same
// guarantee `reportDryRunResult` relies on, and the reason this is not a new bespoke path.
func reportActionNotAllowed(cfg Config, deviceID string, env CommandEnvelopeV1) {
	delivery := deliveryFor(env, deviceID)
	msg := fmt.Sprintf("refused by agent: action %q is not in this build's command allow-list; "+
		"this build will not execute it and the platform should stop dispatching it", env.Action)
	payload := map[string]interface{}{
		"exitCode": 1,
		"stdout":   truncate(msg, 4000),
		// preHash/postHash describe the work that did and did not happen. Both are derived from
		// the refusal itself, so a reader can tell this apart from a command that ran and failed:
		// there is no "after" state, because nothing was touched.
		"preHash":        fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("refused:"+env.Action+env.TaskID)))[:24],
		"postHash":       fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("refused:"+env.Action+env.TaskID)))[:24],
		"attestationSig": "",
		// A real (not simulated) result carrying a non-zero exit code: the command was refused,
		// which is a failure to remediate, and reporting it as anything else would let the
		// platform mark a task done that never ran.
		"resultKind": executionResultKind,
		"simulated":  false,
		"dryRun":     false,
		"errorClass": "action_not_allowed",
	}
	mergeSignedResult(cfg, payload, delivery, executionResultKind, false, false, 1, "action not allowed on this agent build")
	reportCommandResult(cfg, env.TaskID, payload)
}

// commandDelivery is the identity of the ONE delivery a result answers. Every
// signed field comes from here and never from the result body, so a result
// cannot be pointed at a different task, device, tenant, action or delivery.
type commandDelivery struct {
	TaskID   string
	DeviceID string
	TenantID string
	Action   string
	Nonce    string
}

func deliveryFor(env CommandEnvelopeV1, deviceID string) commandDelivery {
	return commandDelivery{
		TaskID:   env.TaskID,
		DeviceID: env.DeviceID,
		TenantID: env.TenantID,
		Action:   env.Action,
		Nonce:    env.Nonce,
	}
}

// mergeSignedResult signs this delivery's outcome with the device-held result
// key and merges {nonce, kernelState, resultProof} into the payload.
//
// It returns an error when the device cannot sign - no stored result key, or a
// key whose stored fingerprint disagrees with it. The caller MUST then report a
// FAILURE instead of an unproven success: the server refuses an unsigned device
// success, and a device that cannot prove its work must say so rather than
// assert a fix it cannot evidence.
func mergeSignedResult(cfg Config, payload map[string]interface{}, delivery commandDelivery, resultKind string, simulated, rebootRequired bool, exitCode int, kernelState string) error {
	pkgPreflightHash, err := pkgPreflightHashForPayload(payload)
	if err != nil {
		return err
	}
	fields, err := signResultForDelivery(cfg, delivery, resultKind, simulated, rebootRequired, exitCode, kernelState, pkgPreflightHash)
	if err != nil {
		return err
	}
	for k, v := range fields {
		payload[k] = v
	}
	return nil
}

func signResultForDelivery(cfg Config, delivery commandDelivery, resultKind string, simulated, rebootRequired bool, exitCode int, kernelState, pkgPreflightHash string) (map[string]interface{}, error) {
	privateKey, _, reused, err := loadResultIdentity(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if !reused {
		// No stored result key: this device never registered one, so it cannot
		// prove anything. Fail closed rather than send an unsigned "success".
		return nil, ErrNoResultKey
	}
	proof := signResultProofV2(ResultProofV2{
		Version:          2,
		TaskID:           delivery.TaskID,
		DeviceID:         delivery.DeviceID,
		TenantID:         delivery.TenantID,
		Action:           delivery.Action,
		Nonce:            delivery.Nonce,
		ResultKind:       resultKind,
		Simulated:        simulated,
		KernelState:      kernelState,
		ExitCode:         exitCode,
		RawExitCode:      exitCode,
		RebootRequired:   rebootRequired,
		CompletedAt:      resultProofInstant(time.Now()),
		PkgPreflightHash: pkgPreflightHash,
	}, delivery.Nonce, privateKey)
	return map[string]interface{}{
		"nonce":       delivery.Nonce,
		"kernelState": kernelState,
		"resultProof": proof,
	}, nil
}

// kernelStateForRemoval reports what the device knew about the RUNNING kernel
// when it removed a version-named kernel package. It is the SIGNED claim, and
// it is derived from the same resolved state the purge gate decided on
// (purgeKernelWithState), so the statement the device signs and the decision it
// executed cannot disagree.
//
// `unknown` is reported honestly whenever the state was not proven - and it is
// what the server then refuses, rather than recording a fix that may have
// removed the kernel the host is running on. A non-kernel removal claims
// nothing ("").
func kernelStateForRemoval(action string, params map[string]interface{}) string {
	if action != "software_remove" {
		return ""
	}
	name, _ := params["name"].(string)
	if name == "" {
		name, _ = params["pkg"].(string)
	}
	return kernelClaimForPurge(currentKernelState(), name)
}

// runSignedEnvelope is the heartbeat's single entry point into command
// execution: it goes through executeSignedEnvelope and then reports whichever
// result came back, so a dry run is reported as a dry run and a real command
// as a real one.
func runSignedEnvelope(cfg Config, deviceID string, env CommandEnvelopeV1, serverPub ed25519.PublicKey) {
	delivery := deliveryFor(env, deviceID)
	result, err := executeSignedEnvelope(env, serverPub, time.Now(), func(action string, params map[string]interface{}) error {
		execute(cfg, deviceID, action, params, env.TaskID, env.Artifacts, env.DryRun, delivery)
		return nil
	})
	if err != nil {
		log.Printf("command %s refused: %v (fail-closed)", env.TaskID, err)
		return
	}
	if result.Simulated {
		log.Printf("command %s (%s) is a signed dry run - nothing was executed", env.TaskID, result.Action)
		reportDryRunResult(cfg, result.Action, env.TaskID, result.Plan, delivery)
		return
	}
	if result.ExitCode != 0 {
		log.Printf("command %s (%s) reported a failure", env.TaskID, result.Action)
	}
}

// --- REAL remediation execution per platform ---
// artifacts is the SIGNED artifact array from the verified envelope. Every
// download this function performs (MSU, mirrored MSI, offline bundle, agent
// binary) is matched against it first: a URL the server did not sign is never
// fetched, so a signed command cannot be turned into "download whatever this
// param says". The envelope was already verified by the caller; nothing here
// re-derives or re-signs it.
//
// dryRun is the envelope's outer signed field, carried in so this function can
// refuse to mutate on its own. executeSignedEnvelope already never calls this
// for a signed dry run; the guard below is the second layer that keeps a
// future caller from turning the seam into a suggestion.
func execute(cfg Config, deviceID, action string, params map[string]interface{}, taskID string, artifacts []CommandArtifactV1, dryRun bool, delivery commandDelivery) {
	if dryRun {
		log.Printf("refusing to execute %s: envelope is a signed dry run", action)
		reportDryRunResult(cfg, action, taskID, commandSimulationPlan(action), delivery)
		return
	}
	// AG-028: register as in flight BEFORE anything can change the host, and
	// refuse outright once a service stop has been requested. A stop that still
	// accepts new work is not a stop, and a command that starts after the drain
	// began would be killed with no record of what it had already done.
	if err := inflightCommands.begin(taskID, action); err != nil {
		log.Printf("command %s (%s) refused: %v", taskID, action, err)
		reportShutdownRefusal(cfg, deviceID, taskID, action, delivery)
		return
	}
	defer inflightCommands.end(taskID)

	// AG-020: the HOST EXECUTION LEASE, for the package family. Taken here,
	// after the in-flight registration and before anything can touch the host,
	// and held across the result POST below - the second package manager must
	// not start before the first one's outcome is recorded, or one operator
	// click yields two results and two finding states.
	//
	// Non-package actions skip this entirely (precheck, postcheck, run_scan,
	// posture_audit, ...), so read-only work is never queued behind a
	// 45-minute patch install.
	if isPackageFamilyAction(action) {
		release, lerr := hostExecutionLease.acquire(taskID, action, effectiveLeaseWait())
		if lerr != nil {
			// A refused command must not run anything and must SAY so, exactly
			// as the shutdown refusal does. Silently dropping it would leave the
			// task dispatched until the server's timeout worker retried it.
			reportHostLeaseRefusal(action, taskID, lerr)
			return
		}
		defer release()
		logHostLeaseEpisode()
	}
	// AG-020 test seam, deliberately OUTSIDE the lease block and keyed by task
	// id. Outside, because a revert that deletes the lease would otherwise make
	// the body never run and the overlap test would fail for "the commands did
	// not run" rather than for "the commands overlapped" - a red for the wrong
	// reason is not a proof. Keyed, because two commands run concurrently and a
	// single shared var was restored by whichever finished first. Empty in
	// production.
	if body := ag020TestBodyFor(taskID); body != nil {
		body()
		return
	}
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
		// The DELIVERY, not just the task id: the uninstall result is a signed
		// proof and a proof has to be bound to the exact nonce it answers.
		handleUninstall(cfg, deviceID, taskID, delivery)
		return // handleUninstall exits the process after detaching cleanup
	}
	// F05/F09 real precheck/postcheck/rollback handlers
	if action == "run_scan" {
		log.Printf("Scan requested by operator - collecting fresh device information...")
		// The handler RETURNS the verdict so this branch falls through to
		// reportCommandResult like every other action. It used to `return` from
		// here, which is why a run_scan task never left `dispatched`.
		stdout, exitCode = handleRunScan(cfg, deviceID)
	} else if action == "precheck" {
		stdout, exitCode = handlePrecheck(cfg, params)
	} else if action == "postcheck" {
		stdout, exitCode = handlePostCheck(params)
	} else if action == "rollback" {
		stdout, exitCode = handleRollback(params)
	} else if action == "self_update" {
		stdout, exitCode = handleSelfUpdate(cfg, params, artifacts, dryRun)
	} else if action == "posture_audit" {
		// On-demand posture audit (UI "Run audit now"): provisions the
		// platform-appropriate auditor (Lynis/Apotrope) from the server
		// mirror, runs it read-only, and pushes the report to the platform.
		stdout, exitCode = runPostureAuditCommand(cfg, deviceID, dryRun)
	} else {
		// Built-in managers (v2): a Windows pkg_update/software_remove on a
		// host with no usable manager silently provisions the
		// build-appropriate one (choco on old builds, winget otherwise)
		// from the server mirror first. Fail-soft — execWindows keeps its
		// original TOOL_MISSING refusal when provisioning can't help.
		if runtime.GOOS == "windows" && (action == "pkg_update" || action == "software_remove") {
			if selectManagerForBuild(windowsBuildNumber(), findWingetBin() != "", findChocoBin() != "") == "" {
				ensureManagersFromServer(cfg)
			}
		}
		switch runtime.GOOS {
		case "windows":
			stdout, exitCode = execWindows(cfg.DataDir, action, pkg, kb, name, svc, regKey, regValue, regData, regType, port, dirFW, script, params, artifacts)
		default: // linux
			stdout, exitCode = execLinux(cfg, action, pkg, name, svc, port, script, params)
		}
	}

	// F-02 candidate fact: probe AFTER the install attempt, while the host's apt
	// metadata and installed database are settled. It is telemetry, never a new
	// action and never a reason to skip the install. Non-apt hosts and old
	// managers carry no fact, which the server treats as fail-open.
	var pkgPreflight map[string]interface{}
	if action == "pkg_update" && runtime.GOOS == "linux" {
		targetPkg := strings.TrimSpace(pkg)
		if targetPkg == "" {
			targetPkg = strings.TrimSpace(name)
		}
		if _, err := exec.LookPath("apt-get"); err == nil {
			pkgPreflight = pkgPreflightForResult(action, targetPkg)
		}
	}

	// AG-023: the swap is PERFORMED BEFORE the payload is built, and the result
	// the platform receives is derived from what the swap actually did.
	//
	// The ORDER is the fix, and it has to be this order rather than "build the
	// payload, swap, then patch the payload": the payload is SIGNED (AG-003), and
	// a signature computed over a receipt that is then edited is a signature
	// over something the device never asserted. It used to be the other way
	// round - report exit 0, then swap - so a host that downloaded, refused the
	// swap and went on running the old binary reported a clean success, and a
	// fleet operator's terminal receipt for the rollout was a receipt for the
	// DOWNLOAD.
	var swap swapOutcome
	swapErrClass := ""
	if action == "self_update" && exitCode == 0 {
		swap = performStagedSwapFn(cfg)
		exitCode, swapErrClass = selfUpdateOutcomeFor(exitCode, swap)
		if swapErrClass != "" {
			// A refused swap means the host is still running the old binary and
			// nothing is scheduled to change that, so the receipt says so in
			// prose too. This is the evidence an operator reads before looking
			// at an agentSha256 that never moves.
			stdout = "self_update download and verification succeeded, but the INSTALL did not: " + swap.Detail
		}
	}
	preHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(action+taskID)))[:24]
	postHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(stdout)))[:24]
	payload := map[string]interface{}{"exitCode": exitCode, "stdout": truncate(stdout, 4000), "preHash": preHash, "postHash": postHash, "attestationSig": ""}
	// AG-002: an executed command reports itself as executed, never as a
	// simulation, so the server's result receipt can tell the two apart.
	payload["resultKind"] = executionResultKind
	payload["simulated"] = false
	payload["dryRun"] = false
	if pkgPreflight != nil {
		payload["pkgPreflight"] = pkgPreflight
	}
	if swapErrClass != "" {
		// The NAME of the branch, on the wire. `exitCode: 1` alone is
		// indistinguishable from a download that failed, and an operator
		// reconciling a fleet rollout needs to tell those apart without
		// reading the agent's rolling log.
		payload["errorClass"] = swapErrClass
		payload["swap"] = map[string]interface{}{
			"stage":   swap.Stage,
			"detail":  truncate(swap.Detail, 800),
			"backup":  swap.Backup,
			"handoff": swap.Handoff,
		}
	}
	// AG-003: sign this delivery's outcome with the device-held result key. A
	// failure needs no proof to be believed (it fixes nothing) and is signed
	// anyway when possible, because a SIGNED failure is authenticated too. A
	// SUCCESS that cannot be signed is downgraded to a failure: the platform
	// refuses unproven successes, and this device would rather report honestly
	// than assert a fix it cannot evidence.
	kernelState := kernelStateForRemoval(action, params)
	// AG-016: derived from the code the installer actually returned, which the
	// wusa/wua arms no longer flatten. This is the SIGNED field, so the
	// server no longer has to infer a pending reboot from prose.
	rebootRequired := rebootRequiredFor(exitCode)
	if err := mergeSignedResult(cfg, payload, delivery, executionResultKind, false, rebootRequired, exitCode, kernelState); err != nil {
		if isRebootSuccess(exitCode) {
			log.Printf("result for %s could not be signed (%v) - reporting a failure instead of an unproven success", taskID, err)
			payload["exitCode"] = 1
			payload["resultKind"] = executionResultKind
			payload["stdout"] = truncate("result could not be signed with this device's result key: "+err.Error()+"; "+stdout, 4000)
			_ = mergeSignedResult(cfg, payload, delivery, executionResultKind, false, false, 1, kernelState)
		} else {
			log.Printf("result for %s could not be signed (%v) - reporting the failure unsigned", taskID, err)
		}
	}
	// R1 feedback loop: manager-gated actions carry fresh manager facts so
	// the server can reconcile Agent.managersJson on result ingest. This is
	// what unblocks re-dispatch after a mid-task mirror-provision without an
	// agent restart (the running process's PATH predates the install, but
	// resultManagerFacts reads disk truth via well-known locations).
	if action == "pkg_update" || action == "software_remove" || action == "pip_update" || action == "npm_update" || action == "offline_pkg_install" {
		payload["managers"] = resultManagerFacts()
	}
	reportCommandResult(cfg, taskID, payload)
	// self_update: on success the process MUST exit - the swap helper waits for
	// our PID, then restarts the service. Without exiting, the old image keeps
	// heartbeating from memory while the disk binary is already replaced and
	// the update never lands (Windows Start-Service on a running service is a
	// no-op; only the explicit exit makes the restart real).
	//
	// It exits when the swap HANDED OFF, and not otherwise. A refused swap
	// leaves a working agent with a staged file it has already given up on;
	// exiting there would turn a failed update into an offline host, which is
	// a strictly worse outcome than the one being fixed.
	if action == "self_update" && exitCode == 0 && (swap.OK || swap.Handoff) {
		time.Sleep(500 * time.Millisecond)
		log.Printf("Restarting to finish the agent update...")
		exitProcess(0)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// firewallShouldBlock interprets the firewall_rule "block" param.
// Default is block=true; only an explicit boolean false unblocks.
// Pure helper so it is unit-testable.
func firewallShouldBlock(params map[string]interface{}) bool {
	if params != nil {
		if v, ok := params["block"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
			// String form (HTTP/JSON round-trip): "true"/"false". Anything else
			// (missing/empty) keeps the secure default: block.
			if s, ok := v.(string); ok {
				ls := strings.ToLower(strings.TrimSpace(s))
				if ls == "false" {
					return false
				}
			}
		}
	}
	return true
}

// safeRuleName accepts a stable operator-provided firewall rule name:
// letters/digits/space/dot/underscore/dash, 1-64 chars, no metacharacters
// (the name reaches netsh argv unquoted-by-shell, defense in depth).
func safeRuleName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ' ' || r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// firewalldPortArgs returns the firewall-cmd argv for (un)blocking a TCP port
// as two separate invocations (add/remove + reload) - never a literal "&&",
// which exec passes as a plain argument (no shell) and always fails.
// Pure helper so it is unit-testable.
func firewalldPortArgs(port string, block bool) (first []string, second []string) {
	if block {
		first = []string{"--permanent", "--add-port=" + port + "/tcp"}
	} else {
		first = []string{"--permanent", "--remove-port=" + port + "/tcp"}
	}
	second = []string{"--reload"}
	return first, second
}

// maxScriptBytes caps script_run_sandboxed payloads (RCE-as-root guard).
const maxScriptBytes = 64 * 1024

// scriptSizeOK rejects oversized scripts before they are written to disk.
// Pure helper so it is unit-testable.
func scriptSizeOK(script string) bool {
	return len(script) <= maxScriptBytes
}

// selectLowPrivRunner picks how to drop privileges for script execution when
// running as root: runuser > setpriv > su, else "" (no backend available).
// Pure helper (filesystem-agnostic) so it is unit-testable.
func selectLowPrivRunner(isRoot bool, hasRunuser, hasSetpriv, hasSu bool) string {
	if !isRoot {
		return ""
	}
	switch {
	case hasRunuser:
		return "runuser"
	case hasSetpriv:
		return "setpriv"
	case hasSu:
		return "su"
	default:
		return ""
	}
}

// lowPrivArgs builds the argv that runs tmpFile as user `nobody` via method.
// Pure helper so it is unit-testable; the shape lives in lowPrivRunnerPrefix /
// lowPrivRunnerArg so runPrivilegedScript can share it.
func lowPrivArgs(method, tmpFile string) []string {
	return lowPrivRunnerArg(method, tmpFile)
}

// lowPrivRunner detects the available privilege-drop backend on this host.
func lowPrivRunner() string {
	_, runuserErr := exec.LookPath("runuser")
	_, setprivErr := exec.LookPath("setpriv")
	_, suErr := exec.LookPath("su")
	return selectLowPrivRunner(os.Geteuid() == 0, runuserErr == nil, setprivErr == nil, suErr == nil)
}

// lowPrivRunnerPrefix returns the argv PREFIX that runs a script as `nobody`
// via method, with the script path left to be appended. Pure helper so it is
// unit-testable, and so runPrivilegedScript can hand a complete argv to
// exec.Command without a shell.
func lowPrivRunnerPrefix(method string) []string {
	switch method {
	case "runuser":
		return []string{"runuser", "-u", "nobody", "--", "sh"}
	case "setpriv":
		return []string{"setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups", "sh"}
	case "su":
		return []string{"su", "nobody", "-s", "/bin/sh", "-c"}
	default:
		return nil
	}
}

// lowPrivRunnerArg completes the prefix with the script path: runuser and
// setpriv take the path as a plain argv element, su takes a shell string
// (quoted). Pure helper so it is unit-testable; lowPrivArgs delegates to it.
func lowPrivRunnerArg(method, path string) []string {
	switch method {
	case "runuser", "setpriv":
		return append(lowPrivRunnerPrefix(method), path)
	case "su":
		return append(lowPrivRunnerPrefix(method), "sh "+shQuote(path))
	default:
		return []string{"sh", path}
	}
}

// ScriptIdentityMode declares WHICH identity a signed script is allowed to
// run as. The zero value is the strictest one, so a caller that forgets to
// think about it gets a refusal instead of root.
type ScriptIdentityMode int

const (
	// IdentityLowPriv: a real privilege-drop backend must be supplied in
	// Runner. With none available the script is REFUSED - the agent must not
	// silently execute a signed script with its own root identity.
	IdentityLowPriv ScriptIdentityMode = iota
	// IdentityAgent: the caller has DECIDED the agent's own identity is the
	// only one available. Windows service processes have no privilege-drop
	// backend at all, and some actions (config_hardening) exist precisely to
	// change system state the drop target cannot reach. The decision is a
	// named, greppable statement at the call site - never an implicit `else`.
	IdentityAgent
	// IdentityUnprivilegedAgent: the agent's own identity is ALREADY
	// unprivileged (a non-root agent), so running as the agent is not an
	// escalation and no drop backend is required.
	IdentityUnprivilegedAgent
)

// PrivilegedScriptInput describes ONE execution of a signed script.
type PrivilegedScriptInput struct {
	// TempBase is the parent of the private per-run directory (os.TempDir()
	// when empty). Only the parent is shared; the per-run directory is
	// random, private, and created fresh for every execution.
	TempBase string
	// Runner is the argv PREFIX that executes the script; the private script
	// path is APPENDED to it. Never a shell string.
	Runner []string
	// Script is the body. It must satisfy scriptSizeOK.
	Script string
	// FileName is the script's name inside the private directory. A bare file
	// name only - anything path-like is refused.
	FileName string
	// Env is the environment boundary handed to the child (see runCmdEnv).
	Env []string
	// Timeout is the execution budget; scriptRunTimeout when zero.
	Timeout time.Duration
	// KeepTemp leaves the private directory in place for a DETACHED helper
	// that has to outlive this process (self-uninstall). Everything else
	// cleans up on every exit path.
	KeepTemp bool
	// IdentityMode says which identity the script may run as.
	IdentityMode ScriptIdentityMode
}

const (
	// scriptRunTimeout is the execution budget for a signed script.
	//
	// AG-014: it WAS 15 minutes, and the server's budget for the same action
	// (`script_run_sandboxed` in backend/src/modules/remediation/timeouts.ts) is
	// 10. Those are two numbers for one budget, in two languages, in two files,
	// with no shared derivation and no guard - which is the row's root cause
	// verbatim, and it was LIVE: a legitimate slow script runs for 15 minutes
	// here while the platform's timeout sweeper fails the task at 10, re-queues
	// a retry that collides with the still-running original, and the late result
	// then resurrects a task the platform already failed. The agent is the side
	// that has to move, because the sweeper's number is the CONTRACT: whatever
	// it says, a task is failed at that point whether the agent agrees or not.
	//
	// 9 minutes is 10 minus a deliberate margin, not a rounder number: the agent
	// still has to hash, sign, POST the result and release the host lease after
	// the child exits, and a budget that consumed the whole contract would let a
	// task that finished in time still lose its result. If the server budget
	// moves, THIS is the number to move with it, and
	// TestAG014TheAgentScriptBudgetFitsInsideTheServerContract is what says so -
	// it parses the TypeScript and compares the two.
	scriptRunTimeout = 9 * time.Minute
	// privDirPrefix / privScriptName are the private-staging names. The
	// directory name also carries os.MkdirTemp's random suffix, so it cannot
	// be predicted or pre-created by another local user.
	privDirPrefix   = "vmr-priv-"
	privScriptName  = "script.sh"
	privScriptPS1   = "script.ps1"
	refusalNoRunner = "privileged script refused: no low-privilege runner on this host - refusing to execute a signed script as the agent's own identity (install runuser/setpriv/su, or run the action on a host where the agent is not root)"
)

// privateRunDir creates the per-run directory for one script execution.
// traversable=true (a real privilege-drop backend runs the script as a
// DIFFERENT uid, which must be able to path into the directory) makes it 0755:
// traversable and readable, never writable or listable by anyone else.
// traversable=false keeps it 0700 for a script the agent's own identity runs.
func privateRunDir(base string, traversable bool) (string, error) {
	if base == "" {
		base = os.TempDir()
	}
	// Random name + O_EXCL-style create: nothing else on the host can guess
	// the path, and a name that already exists is an error, never a reuse.
	dir, err := os.MkdirTemp(base, privDirPrefix)
	if err != nil {
		return "", fmt.Errorf("private script dir: %w", err)
	}
	mode := os.FileMode(0700)
	if traversable {
		mode = 0755
	}
	if err := os.Chmod(dir, mode); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("private script dir mode: %w", err)
	}
	return dir, nil
}

// privateStagingDir is THE staging directory for a DOWNLOADED payload that a
// privileged consumer will later execute or install: the trivy tarball
// extracted into /usr/local/bin, the osquery .deb handed to dpkg, the mirrored
// MSI handed to msiexec, the offline bundle handed to dpkg/rpm/pacman/apk.
//
// It is the same hardened helper the signed-script path already used, and it
// is named separately for one reason: those four sites are exactly where the
// rule was written once and then not repeated. AG-011's evidence block names
// only the script paths, so the four privileged DOWNLOAD paths kept writing to
// a predictable os.TempDir() name while a private-directory helper sat unused
// a few hundred lines away. Every privileged staging site now goes through one
// named function.
//
// Why a DIRECTORY and not createPrivateScriptFile's O_EXCL create: the payload
// is not a Go string, and at two of the four sites the process doing the
// writing is an external binary (wget), which truncates and rewrites whatever
// it is pointed at. The agent cannot impose O_EXCL on another process's create,
// and a 0700 unpredictable parent is the only control that covers a file the
// agent does not write itself. O_EXCL is therefore the wrong tool here, not a
// simpler one - and at the two downloader sites it would actively break the
// write, because downloadFileHashedWithClient renames its own .tmp onto the
// destination and refuses to overwrite a pre-created name.
//
// traversable is always FALSE here: unlike the privilege-drop script path, the
// consumer of a staged download runs as the SAME privileged identity that
// staged it, so there is never a second uid that has to path into the
// directory. Centralising the decision is the point - a call site cannot
// accidentally pick the 0755 mode.
//
// base is the parent only; the returned directory is fresh and random per
// call. The caller owns its lifetime and must remove it on every exit path.
func privateStagingDir(base string) (string, error) {
	dir, err := privateRunDir(base, false)
	if err != nil {
		return "", fmt.Errorf("private staging dir: %w", err)
	}
	return dir, nil
}

// privateStagedPath builds the path of ONE file inside a private staging
// directory and refuses anything that would let the file escape it. The name
// may be deterministic (a digest prefix makes a post-mortem greppable); the
// DIRECTORY is the unpredictable, 0700 boundary, and a predictable name inside
// it is not reachable by anyone who has not already entered the directory.
//
// dir is a REQUIRED parameter rather than an optional base so that a call site
// cannot silently fall back to os.TempDir(): the defect being fixed is a
// staging path written without a private parent, and a defaulted argument is
// exactly how that comes back.
func privateStagedPath(dir, name string) (string, error) {
	if dir == "" {
		return "", errors.New("private staging refused: no staging directory (a shared-temp path is not staging)")
	}
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return "", fmt.Errorf("private staging refused: file name %q must be a plain name", name)
	}
	return filepath.Join(dir, name), nil
}

// createPrivateScriptFile writes body to dir/name with NO-FOLLOW, EXCLUSIVE
// semantics and returns the path.
//
// O_EXCL is the whole point: the create FAILS when anything already exists at
// the path, a symlink included. The previous os.WriteFile
// (O_CREATE|O_WRONLY|O_TRUNC) FOLLOWS a symlink, so a local user who could
// guess or plant a name in the shared temp directory could have a root agent
// write its script (or anything else) through that link.
func createPrivateScriptFile(dir, name, body string, runnerIsOtherUID bool) (string, error) {
	path := filepath.Join(dir, name)
	mode := os.FileMode(0600)
	if runnerIsOtherUID {
		// 0644 inside a 0755 private dir: the drop target can read it (a
		// root-owned 0600 file is unreadable for `nobody` - proven live), and
		// nobody else can write or replace it.
		mode = 0644
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return "", fmt.Errorf("create private script: %w", err)
	}
	fail := func(e error) (string, error) {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write private script: %w", e)
	}
	if _, err := io.WriteString(f, body); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	// No-follow close: the path must still be the regular file just created
	// (a swap between create and use would have to be a hard link, which
	// still resolves to our own bytes) and must sit inside the private dir.
	fi, err := os.Lstat(path)
	if err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("private script vanished after create: %w", err)
	}
	if !fi.Mode().IsRegular() {
		_ = os.Remove(path)
		return "", fmt.Errorf("private script is not a regular file (mode %s)", fi.Mode().String())
	}
	if filepath.Dir(filepath.Clean(path)) != filepath.Clean(dir) {
		_ = os.Remove(path)
		return "", fmt.Errorf("private script escaped its private directory")
	}
	return path, nil
}

// runPrivilegedScript is the ONE way this agent executes a signed script.
//
// It is built on three refusals rather than three best-efforts:
//
//	private storage - a fresh random 0700 (or 0755, when a different uid has
//	  to read it) directory per execution, an O_EXCL file inside it, an
//	  fsync before execution, and removal on EVERY exit path. No predictable
//	  name, no shared-temp file, no symlink to follow.
//	no low-privilege fallback - with no runuser/setpriv/su backend the script
//	  is refused (refusalNoRunner) instead of running as root. The previous
//	  build logged a line and ran `sh` anyway, i.e. a "sandboxed" action that
//	  silently executed as SYSTEM.
//	bounded evidence - the child's output is captured through the bounded,
//	  redacted path (see runCmdFullEnv), and a timeout keeps the redacted
//	  partial evidence instead of discarding it.
//
// Returns the captured evidence, the child's exit code, and an error ONLY for
// a refusal or a staging failure. A non-zero exit is evidence, not an error.
func runPrivilegedScript(in PrivilegedScriptInput) (string, int, error) {
	runnerIsOtherUID := false
	switch in.IdentityMode {
	case IdentityLowPriv:
		if len(in.Runner) == 0 {
			return "", 1, errors.New(refusalNoRunner)
		}
		runnerIsOtherUID = true
	case IdentityAgent:
		if len(in.Runner) == 0 {
			return "", 1, errors.New("privileged script refused: IdentityAgent still needs the interpreter argv that executes the script")
		}
	case IdentityUnprivilegedAgent:
		if len(in.Runner) == 0 {
			in.Runner = []string{"sh"}
		}
	default:
		return "", 1, fmt.Errorf("privileged script refused: unknown identity mode %d", int(in.IdentityMode))
	}
	if in.Script == "" {
		return "", 1, errors.New("privileged script refused: empty script")
	}
	// Size cap before anything touches the disk (RCE-as-root guard).
	if !scriptSizeOK(in.Script) {
		return "", 1, fmt.Errorf("privileged script rejected: %d bytes exceeds the %d-byte cap", len(in.Script), maxScriptBytes)
	}
	name := in.FileName
	if name == "" {
		name = privScriptName
	}
	if name != filepath.Base(name) || name == "." || name == ".." {
		return "", 1, fmt.Errorf("privileged script refused: file name %q must be a plain name inside the private directory", in.FileName)
	}
	dir, err := privateRunDir(in.TempBase, runnerIsOtherUID)
	if err != nil {
		return "", 1, err
	}
	if !in.KeepTemp {
		defer os.RemoveAll(dir)
	}
	path, err := createPrivateScriptFile(dir, name, in.Script, runnerIsOtherUID)
	if err != nil {
		return "", 1, err
	}
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = scriptRunTimeout
	}
	argv := make([]string, 0, len(in.Runner)+1)
	argv = append(argv, in.Runner...)
	argv = append(argv, path)
	out, code := runCmdFullEnv(timeout, true, "", in.Env, argv[0], argv[1:]...)
	return out, code, nil
}

// isUnprivilegedAgentIdentity reports whether the agent's own identity is
// already unprivileged on this host, so running a signed script as the agent
// is not a privilege escalation. Never true on Windows: the service account is
// the agent's identity there and the Windows call sites state their mode
// explicitly.
func isUnprivilegedAgentIdentity() bool {
	return runtime.GOOS != "windows" && os.Geteuid() != 0
}

// identityModeForThisHost is the mode the Linux script_run_sandboxed path
// uses: an unprivileged agent needs no drop backend, a root one does.
func identityModeForThisHost() ScriptIdentityMode {
	if isUnprivilegedAgentIdentity() {
		return IdentityUnprivilegedAgent
	}
	return IdentityLowPriv
}

// isStubIdentity reports a failed-enrollment placeholder identity ("dev_stub"
// or empty). Such identities must never be persisted and the agent must never
// run with one (it would poll deaf, unable to verify commands).
func isStubIdentity(deviceID string) bool {
	return deviceID == "" || strings.HasPrefix(deviceID, "dev_stub")
}

// downloadAndVerifyMsu fetches a KB installer from the VMR server (or any
// URL the task carries), staging it into the agent data dir. The SHA-256
// from the signed task params is MANDATORY (fail closed - the agent never
// downloads and executes a patch with no integrity check) and must match:
// the server is the only trust anchor, same model as the agent binary itself.
// Transport stays plain (public-fallback client): the task-carried URL may be
// an external vendor host where the VMR pin fails closed — integrity comes
// from the mandatory sha256, not the TLS pin.
func downloadAndVerifyMsu(dataDir, kb, url, shaHex string) error {
	shaHex = strings.ToLower(strings.TrimSpace(shaHex))
	if shaHex == "" {
		return fmt.Errorf("msuSha256 required for patch_install download")
	}
	tmp := filepath.Join(dataDir, fmt.Sprintf("kb-%s.download", strings.TrimPrefix(strings.ToLower(kb), "kb")))
	got, err := downloadFileHashed(tmp, url, msuMaxDownloadBytes)
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("msu download failed: %w", err)
	}
	if got != shaHex {
		os.Remove(tmp)
		return fmt.Errorf("msu sha256 mismatch: want %s got %s", shaHex, got)
	}
	staged := filepath.Join(dataDir, fmt.Sprintf("kb-%s.msu", strings.TrimPrefix(strings.ToLower(kb), "kb")))
	if err := os.Rename(tmp, staged); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// rebootRequiredExitCode is the Windows installer code for "installed, and the
// change is not active until the host reboots". It is the ONE machine-readable
// spelling of that fact on this side of the wire, and it is a code rather than
// a string because a string is prose: three consumers already branch on it.
const rebootRequiredExitCode = 3010

// rebootRequiredFor is the agent's single derivation of "this result means the
// host still owes a reboot". Every exit-code consumer goes through it, so a
// new installer arm cannot invent a second spelling.
func rebootRequiredFor(code int) bool { return code == rebootRequiredExitCode }

// isRebootSuccess reports whether an exit code is a SUCCESS that also leaves
// the host pending a reboot. 3010 is not a failure: rebooting fleet hosts is
// the operator's call, and the server already records a 3010 as a success with
// rebootRequired set, so collapsing it to 0 throws away the only signal that
// says the fix is installed but NOT yet active.
func isRebootSuccess(code int) bool { return code == 0 || code == rebootRequiredExitCode }

// --- Service lifecycle: stop accepting, drain, then exit (AG-028) -----------
//
// The SCM stop path used to be a delayed process kill: on Stop/Shutdown it
// slept three seconds and called os.Exit(0), so a command that had already
// changed the host but had not yet posted its result was simply cut off, and
// the server was left to time it out and re-dispatch it.
//
// The registry below is the application lifecycle protocol the row asks for.
// It is deliberately small and deliberately OBSERVABLE: the whole defect class
// here is an absence - work that vanished with no record - so the one thing it
// must never do is exit quietly while a task is still in flight.

// svcStopGrace is how long a service stop waits for in-flight commands before
// the process is allowed to end. It is longer than the old fixed three seconds
// sleep on purpose: three seconds is not a drain, it is a guess.
const svcStopGrace = 25 * time.Second

// inflightRegistry tracks the commands currently executing on this host.
type inflightRegistry struct {
	mu       sync.Mutex
	stopping bool
	active   map[string]string // taskID -> action
	drained  chan struct{}     // signalled when active empties
	// scope is the cancellation HANDLE set. requestStop drives it, so a stop
	// reaches the child process trees the in-flight commands are blocked on -
	// which is the part a boolean cannot do. See stopscope.go for why this is
	// a process-tree handle and not a per-task context.CancelFunc.
	scope *stopScope
}

// abandonedCommand is one in-flight command a drain could not finish.
//
// It is a struct and not a formatted string because the string form is a LOG
// line and the struct is the INPUT TO A POST. Two representations of the same
// list drift, and the one that drifts is the one the platform never sees.
type abandonedCommand struct {
	TaskID string
	Action string
}

func (a abandonedCommand) String() string { return a.TaskID + " (" + a.Action + ")" }

func newInflightRegistry(scope *stopScope) *inflightRegistry {
	return &inflightRegistry{active: map[string]string{}, scope: scope}
}

var inflightCommands = newInflightRegistry(hostStopScope)

// ErrShuttingDown is returned by begin once a stop has been requested.
var ErrShuttingDown = errors.New("agent is shutting down")

// begin registers a command as in flight, and REFUSES once a stop has been
// requested. The refusal is the point: a stop that still accepts new work is
// not a stop.
func (r *inflightRegistry) begin(taskID, action string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return ErrShuttingDown
	}
	if r.active == nil {
		r.active = map[string]string{}
	}
	r.active[taskID] = action
	return nil
}

func (r *inflightRegistry) end(taskID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active, taskID)
}

// requestStop is idempotent: the SCM can deliver Stop and Shutdown, and an
// operator can stop the service twice. Idempotence is asserted, not assumed.
//
// It also CANCELS, which is the half that was missing. It used to set a flag
// and nothing else, so it told the registry to refuse new work and left
// everything already running to run to completion: a 45-minute patch install
// outlived a 25-second grace period because nothing held a handle on it. The
// scope is that handle. Returns the number of running process trees the stop
// REACHED - 0 on a repeat, which is how a caller distinguishes "this stop
// reached the work" from "was already stopping".
func (r *inflightRegistry) requestStop() int {
	r.mu.Lock()
	r.stopping = true
	r.mu.Unlock()
	if r.scope != nil {
		return r.scope.markStopped()
	}
	return 0
}

func (r *inflightRegistry) isStopping() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

// drain waits up to grace for every in-flight command to finish, and returns
// the ones that did not. The unfinished list is the observable: a stop that
// cannot finish its work must at least SAY which work it abandoned, or the
// server's timeout is the only record that anything happened here.
//
// It returns the SAME list it is given to abandonInFlight, so the log line and
// the POST cannot describe different sets of tasks.
func (r *inflightRegistry) drain(grace time.Duration) (bool, []abandonedCommand) {
	deadline := time.Now().Add(grace)
	for {
		r.mu.Lock()
		pending := make([]abandonedCommand, 0, len(r.active))
		for id, action := range r.active {
			pending = append(pending, abandonedCommand{TaskID: id, Action: action})
		}
		r.mu.Unlock()
		if len(pending) == 0 {
			return true, nil
		}
		if !time.Now().Before(deadline) {
			return false, sortedAbandoned(pending)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// reportShutdownRefusal tells the platform that a command arrived after the
// agent had begun stopping, so the task stops occupying the delivery queue
// instead of waiting out a timeout. A refusal nobody can observe is not a
// lifecycle protocol.
func reportShutdownRefusal(cfg Config, deviceID, taskID, action string, delivery commandDelivery) {
	msg := fmt.Sprintf("refused by agent: this host is stopping for maintenance and accepted no new work, so %s did not run. Its outcome is UNKNOWN - re-check the host before retrying", action)
	payload := map[string]interface{}{
		"exitCode":       1,
		"stdout":         truncate(msg, 4000),
		"preHash":        fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("shuttingdown:"+action+taskID)))[:24],
		"postHash":       fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("shuttingdown:"+action+taskID)))[:24],
		"attestationSig": "",
		"resultKind":     executionResultKind,
		"simulated":      false,
		"dryRun":         false,
		"errorClass":     "agent_stopping",
	}
	mergeSignedResult(cfg, payload, delivery, executionResultKind, false, false, 1, "agent stopping: command not started")
	reportCommandResult(cfg, taskID, payload)
}

// wusaExitCode normalizes an installer exit code into the agent's result
// contract: 0 = installed, 3010 = installed + reboot required, anything else =
// failure. AG-016: 3010 is PRESERVED, not flattened to 0.
//
// The previous build returned 0 here and appended the human note
// "REBOOT REQUIRED", which is the defect this function's contract is written
// against:
//
//   - execute() computes the structured, SIGNED field as
//     `rebootRequired := exitCode == 3010`, so flattening 3010 to 0 upstream
//     made that field structurally unreachable for every WUSA install - a
//     verdict derived from a code that could never arrive;
//   - the server sets rebootRequired from exactly `exitCode === 3010`, so the
//     flattened 0 made the device show "no pending reboot" for a patch that had
//     not taken effect yet;
//   - the note is still appended, so an operator reading stdout saw the truth
//     while every structured consumer read the opposite.
//
// kbPostcheck already branches on `code != 0 && code != 3010`, and the staged
// .msu cleanup already accepts `code == 0 || code == 3010`: the 3010 contract
// was written everywhere EXCEPT here.
func wusaExitCode(code int) (int, string) {
	if code == rebootRequiredExitCode {
		return rebootRequiredExitCode, "installed successfully - REBOOT REQUIRED (exit 3010)"
	}
	return code, ""
}

// wuaRebootMarker is the line the WUA PowerShell program (wuaUpdateScript)
// writes when the COM installer reports RebootRequired. It is parsed here, in
// Go, and the parsed fact is promoted to the machine-readable exit code so the
// structured result field is set the same way it is for WUSA.
const wuaRebootMarker = "wua_reboot_required"

// wuaOutcome derives the result contract from a WUA run: a successful install
// that needs a reboot becomes 3010, everything else keeps the code PowerShell
// returned.
//
// Deliberately narrow, because the previous shape was the opposite - the
// script PRINTED `wua_reboot_required` and then exited 0, so the marker was
// the only trace of a pending reboot anywhere in the result:
//
//   - a real failure (any code other than 0/3010) is NEVER upgraded, whatever
//     the output says: prose must not turn a failed install into a success;
//   - the marker only counts as a whole line, because a KB title or an
//     installer message that merely CONTAINS the word cannot mean "this update
//     needs a reboot";
//   - the note is wusaExitCode's, so the human wording has one derivation.
func wuaOutcome(out string, code int) (int, string) {
	if !isRebootSuccess(code) {
		return code, ""
	}
	if !hasLineEqual(out, wuaRebootMarker) {
		return code, ""
	}
	return wusaExitCode(rebootRequiredExitCode)
}

// hasLineEqual reports whether any line of s, trimmed of surrounding
// whitespace, is exactly want. A substring test is not enough: these markers
// travel through captured installer output that also contains update titles.
func hasLineEqual(s, want string) bool {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

// kbPostcheck applies the shared device-truth check after any wusa run:
// on failure it retries via DISM (wusa dies with WU_E_NOT_SUPPORTED on EOL
// builds whose WU agent is dead - DISM/CBS works offline), and DISM Error 50
// ("request not supported") is the known MSU-container quirk fixed by
// extracting the inner .cab. On success/final-failure it probes Get-HotFix:
// exit 0/3010 only counts as success if the KB is actually present in the
// QFE database. A superseded / not-applicable / deferred package exits 0
// while installing NOTHING - without this probe the platform would report
// "Verified" for a patch that never landed (mismatch observed in the field).
func kbPostcheck(out string, code int, kb string, dataDir string) (string, int) {
	if !isRebootSuccess(code) {
		// wusa failed: retry with DISM on the same staged MSU. On EOL builds
		// the WU agent inside wusa is dead (WU_E_NOT_SUPPORTED / 0x80240017)
		// while CBS+DISM work fully offline. Also covers generic wusa breakage.
		msu := filepath.Join(dataDir, fmt.Sprintf("kb-%s.msu", strings.TrimPrefix(strings.ToLower(kb), "kb")))
		if _, statErr := os.Stat(msu); statErr == nil {
			log.Printf("patch_install: wusa exit %d - DISM fallback for %s", code, msu)
			dOut, dCode := runCmd(30*time.Minute, "dism", "/online", "/add-package", "/packagepath:"+msu, "/quiet", "/norestart")
			out = out + "\n--- DISM msu fallback ---\n" + dOut
			code = dCode
			if dCode != 0 && strings.Contains(dOut, "Error: 50") {
				// DISM 10240-era can reject newer MSU containers ("request is
				// not supported") - extract the inner .cab and add that instead.
				log.Printf("patch_install: DISM Error 50 (MSU container) - extracting inner cab")
				cabDir := filepath.Join(dataDir, "kb-cab-"+strings.TrimPrefix(strings.ToLower(kb), "kb"))
				_ = os.MkdirAll(cabDir, 0700)
				eOut, eCode := runCmd(5*time.Minute, "expand", msu, "-F:*", cabDir)
				out = out + "\n--- expand msu ---\n" + eOut
				if eCode == 0 {
					if cab := findInnerCab(cabDir); cab != "" {
						cOut, cCode := runCmd(30*time.Minute, "dism", "/online", "/add-package", "/packagepath:"+cab, "/quiet", "/norestart")
						out = out + "\n--- DISM cab fallback ---\n" + cOut
						code = cCode
					}
				}
			}
		}
	}
	if !isRebootSuccess(code) {
		return out, code
	}
	id := cleanKbId(kb)
	_, qfeCode := runCmd(60*time.Second, "powershell", "-NoProfile", "-Command",
		fmt.Sprintf("if (Get-HotFix -Id %s -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }", id))
	out = out + fmt.Sprintf("\nkbPresent=%v (Get-HotFix %s)", qfeCode == 0, id)
	if qfeCode == 0 {
		norm, note := wusaExitCode(code)
		if note != "" {
			out = out + "\n" + note
		}
		return out, norm
	}
	log.Printf("patch_install: wusa exit %d but KB %s absent from Get-HotFix - reporting install failure", code, id)
	return out, 1
}

// findInnerCab picks the installable .cab from an extracted MSU: the largest
// KB-named cab (skips WSUSSCAN.cab, the scan-only stub). Empty when none.
func findInnerCab(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	best := ""
	bestSize := int64(-1)
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if e.IsDir() || !strings.HasSuffix(name, ".cab") || strings.Contains(name, "wsusscan") {
			continue
		}
		if st, serr := e.Info(); serr == nil && st.Size() > bestSize {
			bestSize = st.Size()
			best = filepath.Join(dir, e.Name())
		}
	}
	return best
}

// cleanKbId normalizes a KB reference to the bare digit form Get-HotFix -Id
// expects ("KB4499164" / "kb:4499164" -> "4499164"). Pure helper.
func cleanKbId(kb string) string {
	k := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(kb)), "kb")
	k = strings.TrimPrefix(k, ":")
	return strings.TrimSpace(k)
}

// wuaKBEnvVar is the environment boundary the Windows-Update-Agent script
// reads its KB filter from. The value NEVER appears in the script text: it
// travels in the child process's environment and is read back with
// `$env.VMR_WUA_KB`. See runCmdEnv.
const wuaKBEnvVar = "VMR_WUA_KB"

// defenderSignatureKB is the Microsoft Defender signature KB. It is not
// installable through the generic WUA COM installer (WU_E_MSP_UNEXPECTED), so a
// request for it falls back to the owner path, Update-MpSignature.
const defenderSignatureKB = "2267602"

// validateWUAKB is the numeric KB grammar for every WUA code path, and it runs
// BEFORE any script is constructed.
//
// Why a second grammar when safeShellToken already exists: safeShellToken
// accepts letters, dots, dashes and spaces, which is right for a package NAME
// and wrong for a KB article. The WUA install path feeds the KB to PowerShell,
// so the only value that may appear is `KB`/`kb:` followed by digits. An empty
// value is legitimate and means "no KB filter" (install everything the searcher
// reports as applicable).
//
// Reject, never sanitize-and-run: there is no "safe" repair of a KB that
// contains a quote or a semicolon, and a repaired value would be evidence the
// operator never asked for. The refusal never echoes the value either: it is
// untrusted input, and this message reaches vmr-agent.log AND the result
// payload the platform stores as evidence.
func validateWUAKB(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return "", nil
	}
	clean := cleanKbId(raw)
	if !isDigitsOnly(clean) {
		return "", fmt.Errorf("kb is not a KB number (%d-character value; want KB5031354 or 5031354)", len(raw))
	}
	return clean, nil
}

// wuaUpdateScript renders the WUA COM install script. It takes NO caller value
// as an interpolated string: the KB filter is read from the environment
// boundary and the upgrade filter is a compile-time constant chosen by a
// boolean. There is therefore no string in this function that a signed
// parameter can reach. Pure helper so it is unit-testable.
func wuaUpdateScript(allowUpgrades bool) string {
	// NOTE: the WUA search criteria language has no KB filter operator
	// (KBArticleIDs contains -> WU_E_INVALIDCRITERIA 0x80240032), so the
	// KB match is applied client-side in the PowerShell loop below.
	search := "IsInstalled=0 and IsHidden=0"
	upgradeFilter := "-and -not ($u.BrowseOnly)"
	if allowUpgrades {
		upgradeFilter = ""
	}
	return fmt.Sprintf("$ErrorActionPreference = 'Stop'\n"+
		"$session = New-Object -ComObject Microsoft.Update.Session\n"+
		"$searcher = $session.CreateUpdateSearcher()\n"+
		"$res = $searcher.Search(\"%s\")\n"+
		"Write-Host (\"found: \" + $res.Updates.Count)\n"+
		"$coll = New-Object -ComObject Microsoft.Update.UpdateColl\n"+
		"$kbFilter = $env:%s\n"+
		"for ($i=0; $i -lt $res.Updates.Count; $i++) {\n"+
		"  $u = $res.Updates.Item($i)\n"+
		"  $isUpgrade = ($u.Categories | Where-Object { $_.Name -eq 'Upgrades' }) -ne $null\n"+
		"  if ($isUpgrade %s) { Write-Host (\"skipped (feature upgrade): \" + $u.Title); continue }\n"+
		"  if ($kbFilter) {\n"+
		"    $kbHit = $false\n"+
		"    foreach ($kb in $u.KBArticleIDs) { if ($kb -eq $kbFilter) { $kbHit = $true } }\n"+
		"    if (-not $kbHit) { Write-Host (\"skipped (KB mismatch): \" + $u.Title); continue }\n"+
		"  }\n"+
		"  if (-not $u.EulaAccepted) { $u.AcceptEula() | Out-Null }\n"+
		"  $coll.Add($u) | Out-Null\n"+
		"  Write-Host (\"queued: \" + $u.Title)\n"+
		"}\n"+
		"Write-Host (\"queued count: \" + $coll.Count)\n"+
		"if ($coll.Count -eq 0) { Write-Host 'wua_no_applicable'; exit 7 }\n"+
		"$installer = $session.CreateUpdateInstaller()\n"+
		"$installer.Updates = $coll\n"+
		"$res2 = $installer.Install()\n"+
		"Write-Host (\"wua_result: \" + $res2.ResultCode + \" rebootRequired: \" + $res2.RebootRequired)\n"+
		"for ($i=0; $i -lt $coll.Count; $i++) {\n"+
		"  $r3 = $res2.GetUpdateResult($i)\n"+
		"  Write-Host (\"item[$i]: rc=\" + $r3.ResultCode + \" hresult=0x\" + ('{0:X8}' -f $r3.HResult) + \" title=\" + $coll.Item($i).Title)\n"+
		"}\n"+
		"if ($res2.RebootRequired) { Write-Host 'wua_reboot_required' }\n"+
		"if ($res2.ResultCode -ne 2 -and $res2.ResultCode -ne 3) { exit 1 }\n"+
		"Write-Host 'wua_install_ok'\n", search, wuaKBEnvVar, upgradeFilter)
}

// wuaUpdateInvocation pairs the script with the environment that carries its
// KB filter. Pure helper: this is the whole crossing point between a signed
// parameter and the PowerShell process, and it is a map entry, not a
// formatted string. kbFilter must already have passed validateWUAKB.
func wuaUpdateInvocation(kbFilter string, allowUpgrades bool) (string, []string) {
	return wuaUpdateScript(allowUpgrades), []string{wuaKBEnvVar + "=" + kbFilter}
}

// safeShellToken rejects strings containing shell/PS metacharacters that
// could enable injection when interpolated into -Command or sh -c strings.
// Allows alphanumerics, dots, hyphens, underscores, plus signs, and spaces
// (for multi-word names like "Google Chrome").
//
// The error names the offending CHARACTER and the length of the value, never
// the value itself: every caller logs this error, and the value is untrusted
// operator input that has no business being copied into vmr-agent.log (a
// payload is exactly what an attacker would like echoed back).
func safeShellToken(s string) error {
	if s == "" {
		return fmt.Errorf("empty")
	}
	for i, c := range s {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == '+' || c == ' '
		if !ok {
			return fmt.Errorf("unsafe character %q at position %d of a %d-character value", c, i, len(s))
		}
	}
	return nil
}

// isDigitsOnly reports whether s is a non-empty all-digit string. Pure helper.
func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validateRollbackInput gates rollback params with the same policy as the
// patch_install / pkg_update gates: kb must reduce to bare digits (the value is
// interpolated into the wusa argv AND the powershell fallback string), pkg must
// pass safeShellToken (single-quoted into winget/powershell strings, and passed
// as yum/dnf/snap argv). Returns the digits-only kb ("" when kb is empty). Both
// empty, a non-numeric kb, or an unsafe pkg are all rejected. Pure helper.
//
// The KB leg is validateWUAKB: ONE numeric KB grammar for every WUA path, so
// rollback cannot drift from wua_update/patch_install. Neither error echoes the
// rejected value - both strings are untrusted and both are logged.
func validateRollbackInput(kb, pkg string) (string, error) {
	clean, err := validateWUAKB(kb)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(pkg) != "" {
		if err := safeShellToken(pkg); err != nil {
			return "", fmt.Errorf("bad pkg: %v", err)
		}
	}
	if clean == "" && strings.TrimSpace(pkg) == "" {
		return "", fmt.Errorf("rollback requires kb or pkg")
	}
	return clean, nil
}

// isCertTimeError reports whether err looks like a certificate validity-window
// failure (expired / not-yet-valid) rather than a chain/signature problem —
// the former usually means the HOST clock is wrong, not the server cert, so
// callers log suspected clock skew. Pure helper.
func isCertTimeError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "expired") ||
		strings.Contains(s, "not yet valid") ||
		strings.Contains(s, "not valid yet") ||
		strings.Contains(s, "validity")
}

// isFutureTimestamp reports whether an RFC3339 timestamp lies after now — a
// wrong system clock or a hand-edited state file. Unparseable/empty input is
// not skew (fail soft). Pure helper.
func isFutureTimestamp(at string, now time.Time) bool {
	if strings.TrimSpace(at) == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(at))
	if err != nil {
		return false
	}
	return ts.After(now)
}

// cacheFresh reports whether a cache file with modTime is still fresh against
// maxAge. A future modTime means suspected clock skew: never fresh (a skewed
// "fresh" verdict would pin a stale KEV DB fleet-wide), skewed=true so the
// caller logs once. Pure helper.
func cacheFresh(modTime, now time.Time, maxAge time.Duration) (fresh, skewed bool) {
	if modTime.After(now) {
		return false, true
	}
	return now.Sub(modTime) < maxAge, false
}

// --- system_reboot helpers (pure, unit-tested; ASCII-only) ---
// Contract: params {delaySeconds?: number (default 60, max 3600), message?: string}.
// Linux: shutdown -r +<minutes> (ceil to minutes, min 1). Windows: shutdown /r
// /t <seconds> (clamped to 600, the Windows /t maximum) with /c message
// truncated to 100 chars.
func parseRebootDelay(params map[string]interface{}) (int, error) {
	const defDelay = 60
	const maxDelay = 3600
	if params == nil {
		return defDelay, nil
	}
	v, ok := params["delaySeconds"]
	if !ok || v == nil {
		return defDelay, nil
	}
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case float32:
		f = float64(n)
	case int:
		f = float64(n)
	case int32:
		f = float64(n)
	case int64:
		f = float64(n)
	case uint:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint64:
		f = float64(n)
	case json.Number:
		ff, err := n.Float64()
		if err != nil {
			return 0, fmt.Errorf("system_reboot: delaySeconds must be a number")
		}
		f = ff
	default:
		return 0, fmt.Errorf("system_reboot: delaySeconds must be a number")
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("system_reboot: delaySeconds must be a finite number")
	}
	if f < 0 {
		return 0, fmt.Errorf("system_reboot: delaySeconds must be non-negative")
	}
	if f > maxDelay {
		f = maxDelay
	}
	return int(f), nil
}

// rebootMinutes converts seconds to shutdown(8) +minutes (ceil, min 1).
func rebootMinutes(delaySeconds int) int {
	if delaySeconds < 60 {
		return 1
	}
	return (delaySeconds + 59) / 60
}

// clampWindowsRebootDelay clamps to the Windows shutdown /t range 0..600.
func clampWindowsRebootDelay(delaySeconds int) int {
	if delaySeconds > 600 {
		return 600
	}
	if delaySeconds < 0 {
		return 0
	}
	return delaySeconds
}

// truncateRebootMessage truncates to n runes (Windows /c limit handling).
func truncateRebootMessage(msg string, n int) string {
	r := []rune(msg)
	if len(r) <= n {
		return msg
	}
	return string(r[:n])
}

// validateRebootMessage rejects shell metacharacters in the wall message.
// Spaces are allowed; ; & | $ ` \ " ' and control chars are refused.
func validateRebootMessage(msg string) error {
	for _, c := range msg {
		switch c {
		case ';', '&', '|', '$', '`', '\\', '"', '\'':
			return fmt.Errorf("system_reboot: message contains unsafe character %q", c)
		case '\n', '\r', '\x00':
			return fmt.Errorf("system_reboot: message contains unsafe character")
		}
	}
	return nil
}

// buildRebootLinuxArgs returns shutdown(8) argv for the given delay/message.
func buildRebootLinuxArgs(delaySeconds int, message string) []string {
	args := []string{"-r", fmt.Sprintf("+%d", rebootMinutes(delaySeconds))}
	if strings.TrimSpace(message) != "" {
		args = append(args, message)
	}
	return args
}

// buildRebootWindowsArgs returns shutdown.exe argv for the given delay/message.
func buildRebootWindowsArgs(delaySeconds int, message string) []string {
	t := clampWindowsRebootDelay(delaySeconds)
	args := []string{"/r", "/t", strconv.Itoa(t)}
	if strings.TrimSpace(message) != "" {
		args = append(args, "/c", truncateRebootMessage(message, 100))
	}
	return args
}

// isDisplayToken reports whether a `who` field looks like an X display
// (":0", ":0.0", "host:0") as opposed to a time ("03:41") or a bare IP.
func isDisplayToken(cand string) bool {
	if cand == "" || !strings.Contains(cand, ":") {
		return false
	}
	// A leading colon can only be a local display (":0") - times never
	// start with one. Validate the screen number after it.
	if strings.HasPrefix(cand, ":") {
		return validScreen(cand[1:])
	}
	// clock times ("03:41", "03:41:22") are not displays
	isTime := true
	colonCount := 0
	for _, c := range cand {
		if c == ':' {
			colonCount++
		} else if c < '0' || c > '9' {
			isTime = false
			break
		}
	}
	if isTime && colonCount >= 1 && colonCount <= 2 {
		return false
	}
	// otherwise the part after the last colon must be a screen number
	return validScreen(cand[strings.LastIndex(cand, ":")+1:])
}

// validScreen reports whether s is a screen number ("0", "0.0").
func validScreen(s string) bool {
	if s == "" {
		return false
	}
	num := s
	if dot := strings.Index(s, "."); dot >= 0 {
		var rest string
		num, rest = s[:dot], s[dot+1:]
		if num == "" || rest == "" {
			return false
		}
		for _, c := range rest {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	if num == "" {
		return false
	}
	for _, c := range num {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// parseWhoDisplays extracts {user, display} pairs from `who` output for
// graphical logins. The display sits in the LINE field on some systems
// ("user :0 ...") and in the trailing COMMENT on others
// ("user tty1 ... (:0)") - check both. Pure + tested.
func parseWhoDisplays(whoOut string) [][2]string {
	var out [][2]string
	seen := map[string]bool{}
	for _, line := range strings.Split(whoOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		user := fields[0]
		disp := ""
		for _, f := range fields[1:] {
			cand := strings.Trim(f, "()")
			if isDisplayToken(cand) {
				disp = cand
				break
			}
		}
		if disp == "" {
			continue
		}
		key := user + "\x00" + disp
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, [2]string{user, disp})
		if len(out) >= 10 {
			break
		}
	}
	return out
}

// notifyDesktopReboot sends a best-effort GUI popup to every logged-in
// graphical user BEFORE the shutdown is scheduled. shutdown(8) only emits a
// wall broadcast, which never surfaces as a popup on LXQt/GNOME/KDE desktops
// (proven live: operator watching the host saw no warning). Uses notify-send
// as the target user with their display/bus; missing notify-send, missing
// display, or any error degrades to a log line - the shutdown itself (with
// its wall broadcast) still proceeds. Returns a one-line report for stdout.
func notifyDesktopReboot(delaySeconds int, msg string) string {
	if msg == "" {
		msg = "System reboot scheduled by VMR"
	}
	title := fmt.Sprintf("Reboot in %ds - VMR", delaySeconds)
	body := msg
	whoOut, code := runCmd(10*time.Second, "who")
	if code != 0 || strings.TrimSpace(whoOut) == "" {
		return "desktop-notify: no logged-in users found"
	}
	sessions := parseWhoDisplays(whoOut)
	if len(sessions) == 0 {
		return "desktop-notify: no graphical sessions (wall broadcast only)"
	}
	notifyBin, err := exec.LookPath("notify-send")
	if err != nil {
		return "desktop-notify: unavailable (notify-send missing; wall broadcast only)"
	}
	sent := 0
	var lastErr string
	for _, s := range sessions {
		user, disp := s[0], s[1]
		uidOut, uidCode := runCmd(10*time.Second, "id", "-u", user)
		uid := strings.TrimSpace(uidOut)
		if uidCode != 0 || uid == "" {
			lastErr = "uid lookup failed for " + user
			continue
		}
		env := []string{
			"DISPLAY=" + disp,
			"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + uid + "/bus",
		}
		// runuser preferred (already used by the low-priv runner), su fallback.
		var out string
		var c int
		if _, err := exec.LookPath("runuser"); err == nil {
			out, c = runCmd(10*time.Second, "runuser", "-u", user, "--", "env", env[0], env[1], notifyBin, "-u", "critical", "-t", "0", title, body)
		} else {
			out, c = runCmd(10*time.Second, "su", user, "-s", "/bin/sh", "-c", "DISPLAY="+disp+" DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+uid+"/bus "+notifyBin+" -u critical -t 0 "+shQuote(title)+" "+shQuote(body))
		}
		_ = out
		if c == 0 {
			sent++
		} else {
			lastErr = "notify-send failed for " + user
		}
	}
	if sent > 0 {
		return fmt.Sprintf("desktop-notify: popup sent to %d session(s)", sent)
	}
	if lastErr == "" {
		lastErr = "unknown error"
	}
	return "desktop-notify: failed (" + lastErr + "; wall broadcast only)"
}

func handleSystemReboot(goos string, params map[string]interface{}) (string, int) {
	delay, err := parseRebootDelay(params)
	if err != nil {
		return err.Error(), 1
	}
	msg := ""
	if params != nil {
		if raw, exists := params["message"]; exists && raw != nil {
			s, ok := raw.(string)
			if !ok {
				return "system_reboot: message must be a string", 1
			}
			msg = s
		}
	}
	if msg != "" {
		if err := validateRebootMessage(msg); err != nil {
			return err.Error(), 1
		}
	}
	if goos == "windows" {
		delay = clampWindowsRebootDelay(delay)
		args := buildRebootWindowsArgs(delay, msg)
		out, code := runCmd(30*time.Second, "shutdown", args...)
		if code != 0 {
			return out, code
		}
		return fmt.Sprintf("reboot scheduled in %ds\n%s", delay, out), 0
	}
	args := buildRebootLinuxArgs(delay, msg)
	// Desktop popup FIRST (best-effort): wall alone never reaches GUI users.
	notifyReport := notifyDesktopReboot(delay, msg)
	out, code := runCmd(30*time.Second, "shutdown", args...)
	if code != 0 {
		return out, code
	}
	return fmt.Sprintf("reboot scheduled in %ds\n%s\n%s", delay, notifyReport, out), 0
}

// --- pip_update / npm_update helpers (pure, unit-tested; ASCII-only) ---

// validatePkgStrict validates a package name with safeShellToken and rejects
// spaces (package names are single tokens; spaces are only allowed for
// display names like winget ids, never for pip/npm).
func validatePkgStrict(action, pkg string) error {
	if strings.Contains(pkg, " ") || strings.Contains(pkg, "\t") || strings.Contains(pkg, "\n") {
		return fmt.Errorf("%s: pkg contains unsafe characters", action)
	}
	if err := safeShellToken(pkg); err != nil {
		return fmt.Errorf("%s: pkg contains unsafe characters", action)
	}
	return nil
}

func validateTargetVersion(action, ver string) error {
	if strings.Contains(ver, " ") || strings.Contains(ver, "\t") || strings.Contains(ver, "\n") {
		return fmt.Errorf("%s: targetVersion contains unsafe characters", action)
	}
	if err := safeShellToken(ver); err != nil {
		return fmt.Errorf("%s: targetVersion contains unsafe characters", action)
	}
	return nil
}

// pipTarget renders "pkg" or "pkg==ver" (ver "latest"/empty means upgrade).
func pipTarget(pkg, targetVersion string) string {
	v := strings.TrimSpace(targetVersion)
	if v == "" || strings.EqualFold(v, "latest") {
		return pkg
	}
	return pkg + "==" + v
}

// buildPipArgs returns the pip subcommand argv: install --quiet [--upgrade]
// <target>. Callers prepend "-m pip" for python interpreters or use directly
// for pip3/pip binaries.
func buildPipArgs(pkg, targetVersion string) []string {
	target := pipTarget(pkg, targetVersion)
	v := strings.TrimSpace(targetVersion)
	if v == "" || strings.EqualFold(v, "latest") {
		return []string{"install", "--quiet", "--upgrade", target}
	}
	return []string{"install", "--quiet", target}
}

// pipInstallArgv builds the full binary+argv for one interpreter candidate.
func pipInstallArgv(interp, pkg, targetVersion string) (string, []string) {
	tail := buildPipArgs(pkg, targetVersion)
	if isPipBinaryCandidate(interp) {
		return interp, tail
	}
	return interp, append([]string{"-m", "pip"}, tail...)
}

// pipShowArgv builds the post-install verify command for one interpreter.
func pipShowArgv(interp, pkg string) (string, []string) {
	if isPipBinaryCandidate(interp) {
		return interp, []string{"show", pkg}
	}
	return interp, []string{"-m", "pip", "show", pkg}
}

// parsePipShow extracts Name/Version lines from `pip show` output.
func parsePipShow(out string) (name, version string, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}

// pipVerifyOK reports whether `pip show` output proves the package present.
func pipVerifyOK(out string, code int, pkg string) bool {
	if code != 0 {
		return false
	}
	name, _, ok := parsePipShow(out)
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(pkg))
}

// pipCandidates lists interpreter binaries tried for pip_update in order.
// Includes the Windows `py` launcher (PEP 397) so Store/per-user installs
// with no `python` on PATH still resolve. pipInstallArgv/pipShowArgv treat
// any non-pip entry as `-m pip` based, so `py` works unchanged.
//
// THIS IS THE ONE LIST (AG-027). Capability discovery, the executor's fallback
// chain, and the failure message below all read it, because the defect was three
// answers to "can this host run pip?". Before, the executor tried five
// candidates while managerCapabilities probed only `pip3`/`pip`, and the server
// gate requires the `pip` key - so a host with only `python -m pip` or only the
// `py` launcher was told it had no pip, and a perfectly valid remediation was
// refused for a capability the agent could actually exercise.
func pipCandidates() []string { return []string{"python3", "python", "pip3", "pip", "py"} }

// isPipBinaryCandidate reports whether a pipCandidates entry is a STANDALONE pip
// binary rather than an interpreter that needs `-m pip`. One predicate, because
// pipInstallArgv and pipShowArgv previously each restated the same `interp ==
// "pip3" || interp == "pip"` test and a third answer is a third chance to drift.
func isPipBinaryCandidate(interp string) bool { return interp == "pip3" || interp == "pip" }

// runNpmCmd runs npm portably: direct exec on Linux, `cmd /c npm` on
// Windows where npm is a .cmd shim CreateProcess cannot run directly
// (Go 1.20, Win7). Go 1.20-compatible.
func runNpmCmd(timeout time.Duration, args ...string) (string, int) {
	if runtime.GOOS == "windows" {
		full := append([]string{"/c", "npm"}, args...)
		return runCmd(timeout, "cmd", full...)
	}
	return runCmd(timeout, "npm", args...)
}

func handlePipUpdate(pkg string, params map[string]interface{}) (string, int) {
	p := strings.TrimSpace(pkg)
	if p == "" {
		if params != nil {
			if s, _ := params["name"].(string); strings.TrimSpace(s) != "" {
				p = strings.TrimSpace(s)
			}
		}
	}
	if p == "" {
		return "pip_update requires pkg", 1
	}
	if err := validatePkgStrict("pip_update", p); err != nil {
		log.Printf("pip_update: pkg rejected: %v", err)
		return err.Error(), 1
	}
	targetVersion := ""
	if params != nil {
		if s, ok := params["targetVersion"].(string); ok {
			targetVersion = strings.TrimSpace(s)
		} else if raw, exists := params["targetVersion"]; exists && raw != nil {
			return "pip_update: targetVersion must be a string", 1
		}
	}
	if targetVersion != "" && !strings.EqualFold(targetVersion, "latest") {
		if err := validateTargetVersion("pip_update", targetVersion); err != nil {
			log.Printf("pip_update: targetVersion rejected: %v", err)
			return err.Error(), 1
		}
	}
	var lastOut string
	// AG-027: the route is recorded so the failure names it. "install failed"
	// with no route named is the message that generated this finding - an
	// operator cannot tell a broken interpreter from a missing one, and the
	// candidate list they would guess at is the one that just drifted.
	lastRoute := ""
	tried := 0
	for _, interp := range pipCandidates() {
		if _, err := exec.LookPath(interp); err != nil {
			continue
		}
		tried++
		lastRoute = interp
		bin, argv := pipInstallArgv(interp, p, targetVersion)
		instOut, instCode := runCmd(15*time.Minute, bin, argv...)
		if instCode != 0 {
			lastOut = instOut
			continue
		}
		sbin, sargv := pipShowArgv(interp, p)
		showOut, showCode := runCmd(60*time.Second, sbin, sargv...)
		combined := instOut + "\n--- pip show " + p + " ---\n" + showOut
		if n, v, ok := parsePipShow(showOut); ok {
			combined = combined + fmt.Sprintf("\nName: %s\nVersion: %s", n, v)
		}
		if !pipVerifyOK(showOut, showCode, p) {
			return combined + fmt.Sprintf("\npip_update: package %s not present after install", p), 1
		}
		return combined, 0
	}
	if tried == 0 {
		marker, code := toolMissingResult("pip")
		// AG-027: the "tried ..." list is DERIVED from pipCandidates(), not
		// restated. A literal here is a second answer to "which interpreters
		// does this agent try", and the two are exactly what drifted before.
		return fmt.Sprintf("pip_update: no python/pip found (tried %s)\n%s",
			strings.Join(pipCandidates(), ", "), marker), code
	}
	return lastOut + fmt.Sprintf("\npip_update: package %s install failed via %s (candidates tried: %s)",
		p, lastRoute, strings.Join(pipCandidates(), ", ")), 1
}

// npmTarget renders "pkg" or "pkg@ver" (ver "latest"/empty means upgrade).
func npmTarget(pkg, targetVersion string) string {
	v := strings.TrimSpace(targetVersion)
	if v == "" || strings.EqualFold(v, "latest") {
		return pkg
	}
	return pkg + "@" + v
}

// buildNpmArgs returns npm global install argv with audit/fund disabled.
func buildNpmArgs(pkg, targetVersion string) []string {
	return []string{"install", "-g", "--no-audit", "--no-fund", npmTarget(pkg, targetVersion)}
}

// npmVerifyOK reports whether `npm ls -g` output proves the package present.
func npmVerifyOK(out string, code int, pkg string) bool {
	if code != 0 {
		return false
	}
	return strings.Contains(out, pkg)
}

func handleNpmUpdate(pkg string, params map[string]interface{}) (string, int) {
	p := strings.TrimSpace(pkg)
	if p == "" {
		if params != nil {
			if s, _ := params["name"].(string); strings.TrimSpace(s) != "" {
				p = strings.TrimSpace(s)
			}
		}
	}
	if p == "" {
		return "npm_update requires pkg", 1
	}
	if err := validatePkgStrict("npm_update", p); err != nil {
		log.Printf("npm_update: pkg rejected: %v", err)
		return err.Error(), 1
	}
	targetVersion := ""
	if params != nil {
		if s, ok := params["targetVersion"].(string); ok {
			targetVersion = strings.TrimSpace(s)
		} else if raw, exists := params["targetVersion"]; exists && raw != nil {
			return "npm_update: targetVersion must be a string", 1
		}
	}
	if targetVersion != "" && !strings.EqualFold(targetVersion, "latest") {
		if err := validateTargetVersion("npm_update", targetVersion); err != nil {
			log.Printf("npm_update: targetVersion rejected: %v", err)
			return err.Error(), 1
		}
	}
	if !npmBinPresent() {
		marker, code := toolMissingResult("npm")
		return fmt.Sprintf("npm_update: npm not found\n%s", marker), code
	}
	instOut, instCode := runNpmCmd(15*time.Minute, buildNpmArgs(p, targetVersion)...)
	if instCode != 0 {
		return instOut, instCode
	}
	showOut, showCode := runNpmCmd(60*time.Second, "ls", "-g", p, "--depth=0")
	combined := instOut + "\n--- npm ls -g " + p + " ---\n" + showOut
	if !npmVerifyOK(showOut, showCode, p) {
		return combined + fmt.Sprintf("\nnpm_update: package %s not present after install", p), 1
	}
	return combined, 0
}

// --- offline_pkg_install helpers (pure parts unit-tested; ASCII-only) ---
// Contract: params {pkg, kind: 'deb'|'rpm'|'apk'|'arch', sha256: 64-hex,
// url: server absolute URL, targetVersion?}.
// The sha256 is MANDATORY (fail closed, mirroring packages.go msiSha
// precedent): the agent never installs downloaded bytes without an
// integrity check. deb installs with dpkg -i then apt-get install -f;
// rpm installs with rpm -U then a manager dep fix; arch installs with
// pacman -U the staged file; apk installs with apk add the staged file.
// Post-install evidence mirrors pip_update (installed-version attestation).

const offlineMaxDownloadBytes int64 = 500 * 1024 * 1024

// validateOfflinePkgParams validates the offline_pkg_install contract.
// Returns pkg, kind (lowercased deb|rpm|apk|arch), sha (lowercased hex), url,
// targetVersion. Pure helper so it is unit-testable.
func validateOfflinePkgParams(params map[string]interface{}) (pkg, kind, sha, url, targetVersion string, err error) {
	if params == nil {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install requires pkg, kind, sha256, url")
	}
	pkg, _ = params["pkg"].(string)
	if strings.TrimSpace(pkg) == "" {
		pkg, _ = params["name"].(string)
	}
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install requires pkg")
	}
	if verr := safeShellToken(pkg); verr != nil {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install: pkg contains unsafe characters")
	}
	kind, _ = params["kind"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind != "deb" && kind != "rpm" && kind != "apk" && kind != "arch" {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install requires kind deb|rpm|apk|arch")
	}
	sha, _ = params["sha256"].(string)
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !msiShaRe.MatchString(sha) {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install refused: sha256 missing or malformed (signed task params required)")
	}
	url, _ = params["url"].(string)
	url = strings.TrimSpace(url)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install refused: url must be http(s)")
	}
	if s, ok := params["targetVersion"].(string); ok {
		targetVersion = strings.TrimSpace(s)
	} else if raw, exists := params["targetVersion"]; exists && raw != nil {
		return "", "", "", "", "", fmt.Errorf("offline_pkg_install: targetVersion must be a string")
	}
	if targetVersion != "" && !strings.EqualFold(targetVersion, "latest") {
		if verr := validateTargetVersion("offline_pkg_install", targetVersion); verr != nil {
			return "", "", "", "", "", verr
		}
	}
	return pkg, kind, sha, url, targetVersion, nil
}

// offlineStagedFileName is the FILE name for a sha-pinned offline bundle INSIDE
// a private staging directory. The digest prefix is kept on purpose: the
// directory is the unpredictable 0700 boundary, and a deterministic name inside
// it is not reachable by a local user who has not already entered the
// directory. Keeping the digest makes a post-mortem staging path identifiable.
// Pure helper so it is unit-testable.
func offlineStagedFileName(sha, kind string) string {
	ext := ".deb"
	switch kind {
	case "rpm":
		ext = ".rpm"
	case "apk":
		ext = ".apk"
	case "arch":
		ext = ".pkg.tar.zst"
	}
	short := sha
	if len(short) > 16 {
		short = short[:16]
	}
	return "vmr-offline-" + short + ext
}

// offlineStagedPath returns the download path for a sha-pinned file INSIDE the
// given private staging directory. dir is REQUIRED: the previous form derived
// the path from os.TempDir() and the digest, so the path was a pure function of
// a server-supplied digest - predictable with no race at all, which is a
// stronger version of the AG-011 defect than the script path it was fixed
// beside. Nothing depended on that determinism (no manifest, cache key or
// signed name references this file; only this function and its own tests did),
// so removing it costs nothing. Pure helper so it is unit-testable.
func offlineStagedPath(dir, sha, kind string) (string, error) {
	return privateStagedPath(dir, offlineStagedFileName(sha, kind))
}

// offlineShaMismatchMsg mirrors the msi sha-mismatch wording for the
// offline path. Pure helper so it is unit-testable.
func offlineShaMismatchMsg(want, got string) string {
	return fmt.Sprintf("offline_pkg_install sha256 mismatch: want %s got %s", want, got)
}

// offlineInstallCmd builds the single-shot install binary+argv for the
// file-based kinds (arch/apk). deb/rpm keep their multi-step sequences
// inline in installOfflineStagedPackage. Pure helper so command shape is
// unit-testable without shelling out. staged is a plain file name inside a
// private staging directory, pkg was safeShellToken-gated in
// validateOfflinePkgParams; both travel as argv, never through a shell.
func offlineInstallCmd(kind, staged string) (bin string, args []string) {
	switch kind {
	case "arch":
		return "pacman", []string{"-U", "--noconfirm", staged}
	case "apk":
		return "apk", []string{"add", staged}
	default:
		return "", nil
	}
}

// isServerBundleURL reports whether rawURL points at the VMR server itself
// (primary ServerURL or any failover ServerURLs entry). Server bundles ride
// the pinned mirror client (private CA pin via buildTransport); genuinely
// external URLs keep the plain client. Empty config means server-owned by
// construction (offline bundles are always server-mirrored), so it returns
// true to stay on the pinned path. Pure helper so it is unit-testable.
//
// A1: origin comparison is scheme + hostname (case-insensitive) + effective
// port — NOT a string prefix. The old HasPrefix let
// http://vmr:3001.evil.com/x pass as "server" when ServerURL was
// http://vmr:3001. Default ports are normalized (https:443, http:80) so an
// explicit :443 does not dodge the gate.
func isServerBundleURL(cfg Config, rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return false
	}
	var candidates []string
	if s := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/"); s != "" {
		candidates = append(candidates, s)
	}
	for _, s := range cfg.ServerURLs {
		if s = strings.TrimRight(strings.TrimSpace(s), "/"); s != "" {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		return true
	}
	for _, c := range candidates {
		cu, cerr := url.Parse(c)
		if cerr != nil {
			continue
		}
		if !strings.EqualFold(parsed.Scheme, cu.Scheme) {
			continue
		}
		if !strings.EqualFold(parsed.Hostname(), cu.Hostname()) {
			continue
		}
		if serverURLPort(parsed) != serverURLPort(cu) {
			continue
		}
		return true
	}
	return false
}

// serverURLPort normalizes the effective port (explicit or scheme-default)
// so http://h and http://h:80 compare equal but http://h:8080 does not.
func serverURLPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// offlineStageEnv is the seam for the offline-install staging path. It exists
// so the ONE claim worth proving about this site - that the file the
// privileged package manager reads lives in an unpredictable 0700 directory
// nobody else can pre-create - is observable on a host with no dpkg, no rpm and
// no network. The seam injects the DOWNLOADER and the INSTALLER; the staging
// directory, the staging path, the digest check and the ordering all stay in
// production code.
//
// Nothing here is a global and nothing is read from the environment, so the
// production path is the zero value: os.TempDir() as the parent, the real
// pinned download, the real package manager.
type offlineStageEnv struct {
	// TempBase is the parent of the private staging directory; os.TempDir()
	// when empty. Only the parent is shared.
	TempBase string
	// Download fetches url to dst and returns the sha256 of the bytes written.
	Download func(cfg Config, dst, url string) (string, error)
	// Install runs the privileged package manager against a staged file.
	Install func(cfg Config, kind, staged string) (string, int)
}

// installOfflineStagedPackage runs the real package-manager sequence for the
// staged bundle. It is the production Install, extracted so the staging path
// above it can be tested without a Debian, RPM, Arch or Alpine host.
func installOfflineStagedPackage(cfg Config, kind, staged string) (string, int) {
	if kind == "deb" {
		dOut, dCode := runCmd(30*time.Minute, "dpkg", "-i", staged)
		fOut, fCode := runCmd(15*time.Minute, "sh", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -f -y")
		combined := dOut + "\n--- apt-get install -f ---\n" + fOut
		instCode := dCode
		if fCode != 0 && dCode == 0 {
			instCode = fCode
		}
		if dCode != 0 && fCode == 0 {
			instCode = 0
		}
		return combined, instCode
	}
	if kind == "arch" || kind == "apk" {
		// File-based kinds: staged bundle via the native manager as argv
		// (never through a shell; pkg was safeShellToken-gated above and
		// staged is a plain name inside a private directory).
		if bin, args := offlineInstallCmd(kind, staged); bin != "" {
			return runCmd(30*time.Minute, bin, args...)
		}
		return fmt.Sprintf("offline_pkg_install: unknown kind %q", kind), 1
	}
	rOut, rCode := runCmd(30*time.Minute, "rpm", "-U", staged)
	combined := rOut
	instCode := rCode
	// Dependency fix: install the same file through the available
	// repo-aware manager so missing deps resolve (best-effort).
	fixOut := ""
	fixCode := 0
	fixed := false
	if _, err := exec.LookPath("dnf"); err == nil {
		fixOut, fixCode = runCmd(30*time.Minute, "dnf", "-y", "install", staged)
		fixed = true
	} else if _, err := exec.LookPath("yum"); err == nil {
		fixOut, fixCode = runCmd(30*time.Minute, "yum", "-y", "install", staged)
		fixed = true
	} else if _, err := exec.LookPath("zypper"); err == nil {
		fixOut, fixCode = runCmd(30*time.Minute, "zypper", "--non-interactive", "install", staged)
		fixed = true
	}
	if fixed {
		combined = combined + "\n--- manager dep fix ---\n" + fixOut
		if rCode == 0 || fixCode == 0 {
			instCode = 0
		} else {
			instCode = fixCode
		}
	}
	return combined, instCode
}

func handleOfflinePkgInstall(cfg Config, params map[string]interface{}) (string, int) {
	return handleOfflinePkgInstallWithEnv(cfg, params, offlineStageEnv{})
}

func handleOfflinePkgInstallWithEnv(cfg Config, params map[string]interface{}, env offlineStageEnv) (string, int) {
	pkg, kind, sha, url, targetVersion, verr := validateOfflinePkgParams(params)
	if verr != nil {
		log.Printf("offline_pkg_install refused: %v", verr)
		return verr.Error(), 1
	}
	// Bundle URL is always the VMR server itself: fetch through the pinned
	// mirror client (private CA pin + mTLS + fingerprint via
	// buildTransport, same as posture sync / manager mirror provisioning).
	// SSRF hardening: once ServerURL/ServerURLs are known, a non-server host
	// is refused outright — offline bundles never leave the VMR origin
	// (server-side offlineBundleParamsError pins the same origin at create/
	// dispatch; this is defense-in-depth if a row predates that pin).
	// Empty config keeps the historical pinned-path fallback (isServerBundleURL
	// returns true with no candidates). sha256 below still verifies bytes.
	if !isServerBundleURL(cfg, url) {
		msg := "offline_pkg_install refused: bundle URL is not a configured VMR server origin"
		log.Print(msg)
		return msg, 1
	}
	download := env.Download
	if download == nil {
		download = func(cfg Config, dst, url string) (string, error) {
			return downloadFileHashedPinned(cfg, dst, url, offlineMaxDownloadBytes)
		}
	}
	install := env.Install
	if install == nil {
		install = installOfflineStagedPackage
	}
	// PRIVATE staging. The old path was
	// os.TempDir()/vmr-offline-<sha[:16]><ext>: a PURE FUNCTION of a
	// server-supplied digest, in a shared directory, as root. No race to win -
	// the name was knowable in advance - and the file a root package manager
	// then installed from it. A fresh unpredictable 0700 directory is the
	// whole fix; the name inside it keeps the digest so a staging path in a log
	// still identifies its artifact.
	dir, derr := privateStagingDir(env.TempBase)
	if derr != nil {
		log.Printf("offline_pkg_install refused: %v", derr)
		return derr.Error(), 1
	}
	// The whole directory goes, on every exit path, including the refusals
	// below. A staged bundle is evidence the server already holds.
	defer os.RemoveAll(dir)
	staged, perr := offlineStagedPath(dir, sha, kind)
	if perr != nil {
		log.Printf("offline_pkg_install refused: %v", perr)
		return perr.Error(), 1
	}
	got, derr := download(cfg, staged, url)
	if derr != nil {
		os.Remove(staged)
		return fmt.Sprintf("offline_pkg_install download failed: %v", derr), 1
	}
	if got != sha {
		os.Remove(staged)
		msg := offlineShaMismatchMsg(sha, got)
		log.Printf("offline_pkg_install refused: %s", msg)
		return msg, 1
	}
	combined, instCode := install(cfg, kind, staged)
	if instCode != 0 {
		os.Remove(staged)
		return combined + fmt.Sprintf("\noffline_pkg_install: %s install failed", pkg), instCode
	}
	ver := installedVersion(pkg)
	combined = combined + fmt.Sprintf("\n--- installed version %s ---\n%s", pkg, ver)
	if n := strings.TrimSpace(pkg); n != "" && ver != "" {
		combined = combined + fmt.Sprintf("\nName: %s\nVersion: %s", n, ver)
	}
	if targetVersion != "" && !strings.EqualFold(targetVersion, "latest") && ver != "" && ver != targetVersion {
		combined = combined + fmt.Sprintf("\nnote: installed %s differs from targetVersion %s", ver, targetVersion)
	}
	if ver == "" {
		os.Remove(staged)
		return combined + fmt.Sprintf("\noffline_pkg_install: package %s not present after install", pkg), 1
	}
	os.Remove(staged)
	return combined, 0
}

// --- snapshot_create helpers (pure, unit-tested; ASCII-only) ---
// Linux detection order: (a) btrfs root, (b) LVM root, (c) dpkg-state fallback
// with additive rpm -qa capture (Track B: rpm hosts get an rpm set next to
// the dpkg selections file; dpkg behavior is unchanged).
// LVM snapshots use a fixed 2G size (-L 2G). Windows uses Checkpoint-Computer
// (restore points must be enabled or the checkpoint fails with exit 1).

// snapshotLvmRequiredBytes is the fixed snapshot size plus 10% headroom for
// metadata/extent rounding. `lvcreate -L 2G` needs at least this much free in
// the volume group.
const snapshotLvmRequiredBytes int64 = 2*1024*1024*1024 + 1024*1024*1024/5

// parseVgFreeBytes reads `vgs --noheadings --units b -o vg_free` output.
//
// The command prints e.g. "  5368709120B\n" (some builds add a leading space
// and a trailing unit). Returns ok=false when the output is not a number, so
// the caller can FAIL OPEN (a missing vgs must not block every snapshot) while
// a positively-too-small volume group is refused.
func parseVgFreeBytes(out string) (int64, bool) {
	s := strings.TrimSpace(out)
	s = strings.TrimSuffix(s, "B")
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "b")
	s = strings.ReplaceAll(s, ",", "")
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// snapshotFreeSpaceRefusal is the preflight decision: a non-empty message means
// REFUSE, an empty one means proceed. Pure so the threshold is testable.
func snapshotFreeSpaceRefusal(vg string, freeBytes int64, ok bool) string {
	if !ok {
		return ""
	}
	if freeBytes >= snapshotLvmRequiredBytes {
		return ""
	}
	return fmt.Sprintf("snapshot preflight refused: volume group %s has %d bytes free; a 2G snapshot plus headroom needs %d bytes. Free space on the volume group (or extend it), then retry.", vg, freeBytes, snapshotLvmRequiredBytes)
}

func isBtrfsRoot(statOut string, subvolumeShowOK bool) bool {
	return strings.TrimSpace(statOut) == "btrfs" && subvolumeShowOK
}

func isLvmRoot(findmntSource string, hasLvs bool) bool {
	if !hasLvs {
		return false
	}
	s := strings.TrimSpace(findmntSource)
	return strings.HasPrefix(s, "/dev/mapper/") || strings.HasPrefix(s, "/dev/vg")
}

// parseSnapshotKind maps detection evidence to a snapshot kind.
func parseSnapshotKind(statOut, findmntSource string, btrfsOK, hasLvs bool) string {
	if isBtrfsRoot(statOut, btrfsOK) {
		return "btrfs"
	}
	if isLvmRoot(findmntSource, hasLvs) {
		return "lvm"
	}
	return "dpkg-state"
}

func btrfsSnapshotPath(ts int64) string {
	return fmt.Sprintf("/.snapshots/vmr-%d", ts)
}

func lvmSnapshotName(shortid string) string {
	return fmt.Sprintf("vmr-%s", shortid)
}

func dpkgSelectionsPath(ts int64) string {
	return fmt.Sprintf("/var/lib/vmr/snapshot-%d.selections", ts)
}

// rpmSnapshotPath returns the additive rpm -qa capture path for the same
// snapshot timestamp. Pure helper so it is unit-testable.
func rpmSnapshotPath(ts int64) string {
	return fmt.Sprintf("/var/lib/vmr/snapshot-%d.rpm", ts)
}

// rpmQaArgs returns the rpm capability probe for the snapshot fallback
// (rpm -qa set). Pure helper so it is unit-testable.
func rpmQaArgs() []string {
	return []string{"-qa"}
}

func handleSnapshotLinux() (string, int) {
	statOut, _ := runCmd(10*time.Second, "stat", "-f", "-c", "%T", "/")
	btrfsOK := false
	if _, err := exec.LookPath("btrfs"); err == nil {
		if _, code := runCmd(10*time.Second, "btrfs", "subvolume", "show", "/"); code == 0 {
			btrfsOK = true
		}
	}
	findmntOut, _ := runCmd(10*time.Second, "findmnt", "-no", "SOURCE", "/")
	_, lvsErr := exec.LookPath("lvs")
	kind := parseSnapshotKind(statOut, findmntOut, btrfsOK, lvsErr == nil)
	switch kind {
	case "btrfs":
		ts := time.Now().UnixNano()
		dest := btrfsSnapshotPath(ts)
		_, _ = runCmd(10*time.Second, "mkdir", "-p", "/.snapshots")
		out, code := runCmd(5*time.Minute, "btrfs", "subvolume", "snapshot", "/", dest)
		stdout := fmt.Sprintf("snapshotId=%s\nkind=btrfs\n%s", dest, out)
		return stdout, code
	case "lvm":
		source := strings.TrimSpace(findmntOut)
		shortid := fmt.Sprintf("%d", time.Now().UnixNano()%1000000)
		name := lvmSnapshotName(shortid)
		// F-17: preflight the volume group's free extents BEFORE `lvcreate`.
		// The Ubuntu host failed with exit 5 ("Volume group has insufficient
		// free space") only AFTER the task was dispatched and approved, which
		// burns an operator approval and reports a failure the platform could
		// have predicted. Only a POSITIVE too-small reading refuses: a missing
		// `vgs` or an unparseable number fails open and lets lvcreate decide.
		if vgOut, vgCode := runCmd(10*time.Second, "lvs", "--noheadings", "-o", "vg_name", source); vgCode == 0 {
			vg := strings.TrimSpace(vgOut)
			if vg != "" {
				if freeOut, freeCode := runCmd(10*time.Second, "vgs", "--noheadings", "--units", "b", "-o", "vg_free", vg); freeCode == 0 {
					free, ok := parseVgFreeBytes(freeOut)
					if refusal := snapshotFreeSpaceRefusal(vg, free, ok); refusal != "" {
						return fmt.Sprintf("snapshotId=%s\nkind=lvm\nsource=%s\npreflight=insufficient-vg-free\nvg=%s\nfreeBytes=%d\nrequiredBytes=%d\n%s", name, source, vg, free, snapshotLvmRequiredBytes, refusal), 5
					}
				}
			}
		}
		// Fixed 2G snapshot size (documented): covers pre-remediation churn.
		out, code := runCmd(5*time.Minute, "lvcreate", "-s", "-n", name, "-L", "2G", source)
		stdout := fmt.Sprintf("snapshotId=%s\nkind=lvm\nsource=%s\nsize=2G\n%s", name, source, out)
		return stdout, code
	default:
		ts := time.Now().UnixNano()
		path := dpkgSelectionsPath(ts)
		_ = os.MkdirAll("/var/lib/vmr", 0755)
		out, code := runCmd(60*time.Second, "sh", "-c", fmt.Sprintf("dpkg --get-selections > %s", shQuote(path)))
		stdout := fmt.Sprintf("snapshotId=%s\nkind=dpkg-state\n%s", path, out)
		// Additive rpm capability: capture the rpm -qa set next to the dpkg
		// selections file (best-effort, never fails the snapshot).
		if _, err := exec.LookPath("rpm"); err == nil {
			rpmPath := rpmSnapshotPath(ts)
			rOut, _ := runCmd(60*time.Second, "sh", "-c", fmt.Sprintf("rpm -qa | sort > %s", shQuote(rpmPath)))
			stdout = stdout + fmt.Sprintf("\nrpmSnapshotId=%s\nkind=rpm-state\n%s", rpmPath, rOut)
		}
		return stdout, code
	}
}

func handleSnapshotWindows() (string, int) {
	id := fmt.Sprintf("vmr-%d", time.Now().UnixNano())
	out, code := runCmd(10*time.Minute, "powershell", "-NoProfile", "-Command",
		`Checkpoint-Computer -Description "VMR pre-remediation" -RestorePointType MODIFY_SETTINGS`)
	if code != 0 {
		return fmt.Sprintf("snapshotId=%s\nkind=restore-point\n%s\nrestore points must be enabled (Enable-ComputerRestore on the system drive) - checkpoint failed", id, out), 1
	}
	return fmt.Sprintf("snapshotId=%s\nkind=restore-point\n%s", id, out), 0
}

// artifacts is the SIGNED artifact array from the verified command envelope
// (variadic so the pure per-action helpers stay callable from tests without
// one). Each download path below matches its URL against it before a socket
// opens; the download helpers themselves stay pure so they remain unit-testable.
func execWindows(dataDir string, action, pkg, kb, name, svc, regKey, regValue, regData, regType, port, dirFW, script string, params map[string]interface{}, artifactSets ...[]CommandArtifactV1) (string, int) {
	var artifacts []CommandArtifactV1
	if len(artifactSets) > 0 {
		artifacts = artifactSets[0]
	}
	switch action {
	case "patch_install":
		if kb == "" {
			return "patch_install requires kb param", 1
		}
		// Agent-side defense-in-depth: the agent runs as SYSTEM, and legacy
		// servers may not validate params server-side. Refuse shell/PS
		// metacharacters before ANY wusa/powershell interpolation.
		if err := safeShellToken(kb); err != nil {
			log.Printf("patch_install: kb rejected: %v", err)
			return "patch_install: kb contains unsafe characters", 1
		}
		// Order: staged .msu (absolute path) -> msuUrl download -> legacy
		// PSWindowsUpdate -> bare `wusa /kb:` (which can only UNINSTALL - kept
		// as the last resort so old behavior never changes shape).
		msuPath, _ := params["msuPath"].(string)
		msuURL, _ := params["msuUrl"].(string)
		shaHex, _ := params["msuSha256"].(string)
		runWusaFile := func(msu string) (string, int) {
			out, code := runCmd(30*time.Minute, "wusa", msu, "/quiet", "/norestart")
			norm, note := wusaExitCode(code)
			if note != "" {
				out = out + "\n" + note
			}
			// Cleanup: remove the staged .msu after successful install (exit 0
			// or 3010). Only files inside the agent's data dir are touched -
			// external msuPath files are left for the operator.
			if isRebootSuccess(code) {
				if strings.EqualFold(filepath.Dir(msu), dataDir) {
					os.Remove(msu)
					out = out + "\nstaged msu cleaned up"
				}
			}
			return out, norm
		}
		if msuPath != "" {
			out, code := runWusaFile(msuPath)
			return kbPostcheck(out, code, kb, dataDir)
		}
		if msuURL != "" {
			// AG-001: the MSU URL must be a signed artifact of THIS command.
			if derr := verifySignedArtifact(artifacts, msuURL, shaHex, 0); derr != nil {
				return fmt.Sprintf("patch_install refused: %v - KB %s not installed", derr, kb), 1
			}
			if derr := downloadAndVerifyMsu(dataDir, kb, msuURL, shaHex); derr != nil {
				return fmt.Sprintf("patch_install via msuUrl failed: %v - KB %s not installed", derr, kb), 1
			}
			out, code := runWusaFile(filepath.Join(dataDir, fmt.Sprintf("kb-%s.msu", strings.TrimPrefix(strings.ToLower(kb), "kb"))))
			return kbPostcheck(out, code, kb, dataDir)
		}
		// Legacy fallbacks for tasks without msu params (older servers).
		out, code := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command",
			fmt.Sprintf("if (Get-Module -ListAvailable PSWindowsUpdate) { Install-WindowsUpdate -KBArticleID %s -AcceptAll -AutoReboot:$false } else { wusa /quiet /norestart %s }", kb, "/kb:"+strings.TrimPrefix(strings.ToLower(kb), "kb")))
		if !isRebootSuccess(code) {
			out2, code2 := runCmd(30*time.Minute, "wusa", "/quiet", "/norestart", "/kb:"+strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(kb), "kb"), ":"))
			_, note := wusaExitCode(code2)
			if note != "" {
				out2 = out2 + "\n" + note
			}
			out = out + "\n" + out2
			code = code2
		}
		return kbPostcheck(out, code, kb, dataDir)
	case "wua_update":
		// Windows-Update-Agent install: drives the same COM API the OS itself
		// uses (Microsoft.Update.Session). This is the path for hosts where
		// offline MSUs do not apply (edition-scoped/EOL catalogs): the WU
		// service knows what is actually applicable to THIS image. Windows only.
		// Feature upgrades (e.g. "Feature update to Windows 10 20H2") are
		// EXCLUDED unless params.allowUpgrades=true: they need the full setup
		// container and fail inside the simple COM installer.
		// Parameter grammar FIRST, platform second: a KB that cannot be a KB
		// number is refused on every host, and it is refused before a single
		// line of PowerShell is built. The agent runs as SYSTEM here, so this
		// is the boundary that matters even if a legacy server sent it.
		// The signed params are the source of truth; the positional `kb` is the
		// same value for every caller and is only a fallback.
		kbParam := kb
		if v, ok := params["kb"].(string); ok {
			kbParam = v
		}
		kbFilter, kbErr := validateWUAKB(kbParam)
		if kbErr != nil {
			log.Printf("wua_update refused: %v", kbErr)
			return fmt.Sprintf("wua_update refused: %v", kbErr), 1
		}
		if runtime.GOOS != "windows" {
			return "wua_update requires windows", 1
		}
		allowUpgrades, _ := params["allowUpgrades"].(bool)
		// The KB filter crosses into PowerShell through the ENVIRONMENT, never
		// through a double-quoted script string: no quoting rule and no future
		// edit to the script template can turn it into code.
		ps, env := wuaUpdateInvocation(kbFilter, allowUpgrades)
		std, code := runCmdEnv(45*time.Minute, env, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps)
		// Defender signature updates (KB2267602 family) are NOT installable
		// through the generic WUA COM installer - Microsoft Defender manages
		// its own signatures (WU_E_MSP_UNEXPECTED 0x80246013, proven live).
		// The owner-path is Update-MpSignature; when the requested KB is the
		// sig family (or no KB given and WUA had nothing applicable), fall
		// back to it before reporting failure.
		if !isRebootSuccess(code) {
			if kbFilter == defenderSignatureKB {
				log.Printf("wua_update: WUA refused Defender sig (KB2267602) - falling back to Update-MpSignature")
				sigOut, sigCode := runCmd(30*time.Minute, "powershell", "-NoProfile", "-Command",
					"try { Update-MpSignature -UpdateSource MicrosoftUpdateServer -ErrorAction Stop; Write-Host 'sig_update_ok' } catch { Write-Host ('sig_update_failed: ' + $_.Exception.Message); exit 1 }\n"+
						"(Get-MpComputerStatus).AntivirusSignatureVersion")
				return std + "\n--- Update-MpSignature fallback ---\n" + sigOut, sigCode
			}
		}
		// AG-016: the script exits 0 even when the COM installer says a reboot
		// is required, so the pending reboot existed ONLY as a printed line.
		// Promote it to the exit code the server already understands, or the
		// structured rebootRequired field stays false for every WUA install.
		norm, note := wuaOutcome(std, code)
		if note != "" {
			std = std + "\n" + note
		}
		return std, norm
	case "pkg_update", "software_remove":
		if name == "" {
			name = pkg
		}
		if name == "" {
			return "pkg_update requires pkg/name param", 1
		}
		// Same injection guard as patch_install: name is interpolated into the
		// winget/choco command strings below.
		if err := safeShellToken(name); err != nil {
			log.Printf("%s: name rejected: %v", action, err)
			return fmt.Sprintf("%s: name contains unsafe characters", action), 1
		}
		// Mirrored-package fast path (v2): the server stamped msiUrl +
		// msiSha256 into the signed params, so install the mirrored bytes
		// with msiexec — no winget/choco needed at all. Takes precedence
		// over the manager path; falls through to it when unstamped.
		if msiURL, _ := params["msiUrl"].(string); msiURL != "" {
			return installMsiFromURL(msiURL, params, artifacts)
		}
		// Tool-missing honesty: no silent success when neither installer
		// exists (Win7 hosts often have neither). Non-zero + TOOL_MISSING
		// so the server guard classifies it instead of recording success.
		_, wgErr := exec.LookPath("winget")
		_, chErr := exec.LookPath("choco")
		mgr := selectWindowsPkgManager(wgErr == nil, chErr == nil)
		if action == "software_remove" {
			// AG-030: the same fail-closed rule on the Windows path. There is no
			// Linux running kernel here, so the running-kernel state is
			// `unknown` by construction - and a kernel-family package must never
			// reach a package manager or msiexec under an unproven state, on
			// any platform. Refused before the removal chain starts.
			if isKernelPinnedPkg(name) {
				log.Printf("software_remove refused: kernel-family package %s on windows - no running kernel can be proven", name)
				return "software_remove: refusing to remove a Linux kernel-family package on a Windows host (no running kernel to prove)", 1
			}
			// Removal honesty chain (field-test round 3): managers only uninstall
			// what THEY installed. Mirror-staged/MSI apps live in the Add/Remove
			// Programs registry instead - try the manager (when present), then the
			// msiexec registry fallback before declaring failure. msiexec is
			// always available on Windows, so no TOOL_MISSING path here.
			var mgrOut string
			var mgrCode int
			switch mgr {
			case "choco":
				mgrOut, mgrCode = runCmd(30*time.Minute, "choco", "uninstall", "-y", "--no-progress", name)
				if mgrCode == 0 {
					return mgrOut, 0
				}
			case "winget":
				wpw := []string{"-NoProfile", "-Command", fmt.Sprintf("winget uninstall --id '%s' --silent 2>&1; exit $LASTEXITCODE", name)}
				mgrOut, mgrCode = runCmd(30*time.Minute, "powershell", wpw...)
				if mgrCode == 0 {
					return mgrOut, 0
				}
			}
			fbOut, fbCode := msiUninstallByDisplayName(name)
			if fbCode == 0 {
				return mgrOut + "\n--- manager missed it; MSI registry uninstall ok ---\n" + fbOut, 0
			}
			return mgrOut + "\n--- manager missed it; MSI registry fallback: ---\n" + fbOut, fbCode
		}
		if mgr == "" {
			marker, code := toolMissingResult("winget/choco")
			return fmt.Sprintf("%s: no installer found (tried winget, choco)\n%s", action, marker), code
		}
		if mgr == "choco" {
			if action == "pkg_update" {
				return runCmd(30*time.Minute, "choco", "upgrade", "-y", "--no-progress", name)
			}
			return runCmd(30*time.Minute, "choco", "uninstall", "-y", "--no-progress", name)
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
		// Rollback branch (field-test round 3: the generic inverse re-ran the
		// disable): restore the service to demand-start and try to start it.
		if rb, _ := params["rollback"].(bool); rb {
			outR, codeR := runCmd(5*time.Minute, "sc", "config", svc, "start=", "demand")
			outS, _ := runCmd(5*time.Minute, "sc", "start", svc)
			return outR + "\n" + outS + "\nservice_disable rolled back (start=demand, start attempted)", codeR
		}
		// Stop first so a running service actually stops, then disable future
		// starts. Exit aggregation (field-test round 3): `sc stop` failing with
		// 1062 (service not running) is the desired end state, not a failure -
		// but the old code dropped ALL stop failures on the floor and reported
		// the config exit code alone, so a real stop denial could masquerade
		// as success. Non-1062 stop failures now surface (unless config also
		// succeeded AND the service is verifiably not RUNNING).
		out1, code1 := runCmd(5*time.Minute, "sc", "stop", svc)
		out2, code2 := runCmd(5*time.Minute, "sc", "config", svc, "start=", "disabled")
		out := out1 + "\n" + out2
		if code1 != 0 && !strings.Contains(out1, "1062") {
			q, qc := runCmd(1*time.Minute, "sc", "query", svc)
			if qc == 0 && strings.Contains(q, "1  STOPPED") {
				return out + "\nstop command errored but service is STOPPED (state verified)", 0
			}
			return out + "\nservice_disable: stop failed and service is not verifiably stopped", code1
		}
		return out, code2
	case "registry_set":
		if regKey == "" || regValue == "" {
			return "registry_set requires key+value params", 1
		}
		// Hive transparency (field-test round 3): the service runs as SYSTEM,
		// so an operator-written "HKCU\..." lands in the SYSTEM profile, not
		// the console user's. Echo the effective location so the task result
		// documents reality instead of silently mis-scoping.
		note := ""
		upper := strings.ToUpper(strings.TrimSpace(regKey))
		if strings.HasPrefix(upper, "HKCU") || strings.HasPrefix(upper, "HKEY_CURRENT_USER") {
			note = "\nnote: HKCU resolves to the service account (SYSTEM) hive here; for a specific interactive user pass the full HKU\\<SID>\\... path"
		}
		// Rollback branch: the server merged the captured pre-change value into
		// preState (oldValue / oldMissing below). Restore exactly what was there.
		if rb, _ := params["rollback"].(bool); rb {
			if om, _ := params["oldMissing"].(bool); om {
				outD, codeD := runCmd(5*time.Minute, "reg", "delete", regKey, "/v", regValue, "/f")
				return outD + "\nregistry_set rolled back (value deleted - key held no prior value)", codeD
			}
			if oldData, okd := params["oldValue"].(string); okd && oldData != "" {
				outU, codeU := runCmd(5*time.Minute, "reg", "add", regKey, "/v", regValue, "/t", regType, "/d", oldData, "/f")
				return outU + "\nregistry_set rolled back to prior value", codeU
			}
			return "registry_set rollback: no prior value captured in preState", 1
		}
		// Capture the prior value (best-effort) so a later rollback restores
		// reality instead of replaying the intended write. reg query output:
		//   ValueName    REG_TYPE    Data
		oldOut, oldCode := runCmd(1*time.Minute, "reg", "query", regKey, "/v", regValue)
		oldEcho := "oldMissing=1"
		if oldCode == 0 {
			for _, line := range strings.Split(oldOut, "\n") {
				li := strings.TrimSpace(line)
				if !strings.Contains(li, "REG_") || !strings.HasPrefix(li, regValue) {
					continue
				}
				if idx := strings.LastIndex(li, "    "); idx >= 0 {
					oldEcho = "oldValue=" + strings.TrimSpace(li[idx:])
				} else {
					parts := strings.Fields(li)
					if len(parts) >= 3 {
						oldEcho = "oldValue=" + parts[len(parts)-1]
					} else {
						oldEcho = "oldValue="
					}
				}
				break
			}
		}
		out, code := runCmd(5*time.Minute, "reg", "add", regKey, "/v", regValue, "/t", regType, "/d", regData, "/f")
		return out + note + "\nwritten: " + regKey + "\\value=" + regValue + "\n" + oldEcho, code
	case "firewall_rule":
		if port == "" {
			return "firewall_rule requires port param", 1
		}
		// Optional stable name (validated); default remains the VMR-<dir>-<port>
		// convention. Rollback reconstructs the SAME name from the stored
		// preState params, so honoring the name keeps add/remove paired
		// (field-test round 3: name param was silently ignored server-side).
		ruleName := fmt.Sprintf("VMR-%s-%s", dirFW, port)
		if cn, ok := params["name"].(string); ok && safeRuleName(cn) {
			ruleName = cn
		}
		// Delete branch (rollback): remove by the exact resolved name.
		if del, _ := params["delete"].(bool); del {
			outD, codeD := runCmd(5*time.Minute, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
			return outD + "\nrule deleted: " + ruleName, codeD
		}
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=" + dirFW, "action=block", "protocol=TCP", "localport=" + port}
		if !firewallShouldBlock(params) {
			args[5] = "action=allow"
		}
		out, code := runCmd(5*time.Minute, "netsh", args...)
		return out + "\nrule: " + ruleName, code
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
		// Private staging, size cap and bounded evidence are all enforced
		// inside runPrivilegedScript, so this call site cannot forget one.
		//
		// Windows has no privilege-drop backend for a service process, so the
		// script runs as the service account. That is a DECISION (stated, not
		// defaulted): the action remains privileged code execution gated by
		// the Ed25519 command signature, and the size cap plus private
		// no-follow staging are its bounds. It is not a sandbox.
		out, code, err := runPrivilegedScript(PrivilegedScriptInput{
			Runner:       []string{"powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"},
			Script:       script,
			FileName:     privScriptPS1,
			Timeout:      scriptRunTimeout,
			IdentityMode: IdentityAgent,
		})
		if err != nil {
			log.Printf("script_run_sandboxed refused: %v", err)
			return "script_run_sandboxed refused: " + err.Error(), 1
		}
		return out, code
	case "system_reboot":
		return handleSystemReboot("windows", params)
	case "pip_update":
		p := pkg
		if p == "" {
			p = name
		}
		return handlePipUpdate(p, params)
	case "npm_update":
		p := pkg
		if p == "" {
			p = name
		}
		return handleNpmUpdate(p, params)
	case "snapshot_create":
		return handleSnapshotWindows()
	case "offline_pkg_install":
		return "offline_pkg_install not applicable on windows (linux only)", 1
	case "run_scan":
		return "scan handled by supervisor inventory cycle", 0
	default:
		return "unsupported action: " + action, 1
	}
}

func execLinux(cfg Config, action, pkg, name, svc, port, script string, params map[string]interface{}) (string, int) {
	switch action {
	case "patch_install":
		// apt full-upgrade / dnf-yum update --security / zypper patch /
		// pacman -Syu (scoped to pkg when given) / apk upgrade (scoped).
		// Honest when no manager exists: non-zero + TOOL_MISSING.
		_, aptErr := exec.LookPath("apt-get")
		_, dnfErr := exec.LookPath("dnf")
		_, yumErr := exec.LookPath("yum")
		_, zypErr := exec.LookPath("zypper")
		_, pacErr := exec.LookPath("pacman")
		_, apkErr := exec.LookPath("apk")
		mgr := selectLinuxPkgManager(aptErr == nil, dnfErr == nil, yumErr == nil, zypErr == nil, pacErr == nil, apkErr == nil)
		if mgr == "" {
			return linuxToolMissing("patch_install")
		}
		// Scoped pacman/apk upgrades take an optional pkg/name; validate it
		// like pkg_update since it becomes argv.
		scope := strings.TrimSpace(pkg)
		if scope == "" {
			scope = strings.TrimSpace(name)
		}
		if scope != "" {
			if err := safeShellToken(scope); err != nil {
				log.Printf("patch_install: pkg rejected: %v", err)
				return "patch_install: pkg contains unsafe characters", 1
			}
		}
		timeout := 45 * time.Minute
		if mgr == "pacman" || mgr == "apk" {
			timeout = 30 * time.Minute
		}
		bin, args := linuxPatchCmd(mgr, scope)
		return runCmd(timeout, bin, args...)
	case "pkg_update":
		if name == "" {
			name = pkg
		}
		if name == "" {
			return "pkg_update requires pkg/name", 1
		}
		// name is interpolated into the `sh -c` string below (apt path) and
		// passed as argv to dnf/yum/zypper/pacman/apk - refuse shell
		// metacharacters either way.
		if err := safeShellToken(name); err != nil {
			log.Printf("pkg_update: name rejected: %v", err)
			return "pkg_update: name contains unsafe characters", 1
		}
		_, aptErr := exec.LookPath("apt-get")
		_, dnfErr := exec.LookPath("dnf")
		_, yumErr := exec.LookPath("yum")
		_, zypErr := exec.LookPath("zypper")
		_, pacErr := exec.LookPath("pacman")
		_, apkErr := exec.LookPath("apk")
		mgr := selectLinuxPkgManager(aptErr == nil, dnfErr == nil, yumErr == nil, zypErr == nil, pacErr == nil, apkErr == nil)
		if mgr == "" {
			return linuxToolMissing("pkg_update")
		}
		// shQuote (not the bare gate-checked name): safeShellToken admits
		// spaces (multi-word display names), which would split into extra
		// apt argv without quoting.
		bin, args := linuxPkgUpdateCmd(mgr, name)
		timeout := 30 * time.Minute
		if mgr == "apt-get" {
			timeout = 30 * time.Minute
		}
		return runCmd(timeout, bin, args...)
	case "software_remove":
		if name == "" {
			return "software_remove requires name", 1
		}
		if err := safeShellToken(name); err != nil {
			log.Printf("software_remove: name rejected: %v", err)
			return "software_remove: name contains unsafe characters", 1
		}
		// Kernel-pinned packages (linux-headers-5.15.0-46-generic etc.) are the
		// superseded-removal remediation class: apt cannot "upgrade" a version-
		// named package, so the server routes them here with purge:true.
		//
		// AG-030: a kernel-family removal is the ONE removal that can make the
		// host unbootable, so it is gated by purgeKernelWithState BEFORE a
		// package manager is even located. An UNKNOWN running-kernel state
		// (probe failed, timed out, empty, or two signals disagreeing) and the
		// running family itself are both refused here, and a refusal happens
		// before any manager runs. Only a family proven to be superseded reaches
		// the single kernelPurgeMutator call at the bottom of this case.
		purge, _ := params["purge"].(bool)
		kernelPinned := isKernelPinnedPkg(name)
		if kernelPinned {
			// The authorization question, asked with no mutator in hand and
			// BEFORE a package manager is located. The removal itself happens
			// once, below, through the single kernelPurgeMutator call.
			if err := kernelPurgeAuthorized(currentKernelState(), name); err != nil {
				log.Printf("software_remove refused: %v", err)
				return err.Error(), 1
			}
		}
		_, aptErr2 := exec.LookPath("apt-get")
		_, dnfErr2 := exec.LookPath("dnf")
		_, yumErr2 := exec.LookPath("yum")
		_, zypErr2 := exec.LookPath("zypper")
		_, pacErr2 := exec.LookPath("pacman")
		_, apkErr2 := exec.LookPath("apk")
		mgr2 := selectLinuxPkgManager(aptErr2 == nil, dnfErr2 == nil, yumErr2 == nil, zypErr2 == nil, pacErr2 == nil, apkErr2 == nil)
		if mgr2 == "" {
			return linuxToolMissing("software_remove")
		}
		bin2, args2, rerr := linuxRemoveCmd(mgr2, name, purge)
		if rerr != nil {
			log.Printf("software_remove refused: %v", rerr)
			return rerr.Error(), 1
		}
		if kernelPinned {
			// The gate above already proved the family superseded; this is the
			// one and only place a kernel purge executes.
			return kernelPurgeMutator(bin2, args2...)
		}
		return runCmd(15*time.Minute, bin2, args2...)
	case "offline_pkg_install":
		return handleOfflinePkgInstall(cfg, params)
	case "service_disable":
		if svc == "" {
			return "service_disable requires service", 1
		}
		if rb, _ := params["rollback"].(bool); rb {
			return runCmd(5*time.Minute, "systemctl", "enable", "--now", svc)
		}
		return runCmd(5*time.Minute, "systemctl", "disable", "--now", svc)
	case "registry_set":
		return "registry_set not applicable on linux (use config_hardening)", 1
	case "firewall_rule":
		if port == "" {
			return "firewall_rule requires port", 1
		}
		// delete:true (server rollback inverse) un-blocks: route through the
		// existing unblock paths instead of layering a second rule.
		del, _ := params["delete"].(bool)
		block := firewallShouldBlock(params) && !del
		if _, err := exec.LookPath("ufw"); err == nil {
			if block {
				return runCmd(5*time.Minute, "ufw", "deny", port+"/tcp")
			}
			// Unblock path: actually delete the deny rule again.
			return runCmd(5*time.Minute, "ufw", "delete", "deny", port+"/tcp")
		}
		if _, err := exec.LookPath("firewall-cmd"); err == nil {
			// Two separate invocations: block = --add-port, unblock =
			// --remove-port, then reload. ("--reload" must never be passed
			// as a literal "&&" argv - exec has no shell.)
			first, second := firewalldPortArgs(port, block)
			out1, code1 := runCmd(5*time.Minute, "firewall-cmd", first...)
			if code1 != 0 {
				return out1, code1
			}
			out2, code2 := runCmd(5*time.Minute, "firewall-cmd", second...)
			return out1 + "\n" + out2, code2
		}
		if block {
			return runCmd(5*time.Minute, "iptables", "-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
		}
		return runCmd(5*time.Minute, "iptables", "-D", "INPUT", "-p", "tcp", "--dport", port, "-j", "DROP")
	case "config_hardening":
		if script != "" {
			// IdentityAgent ON PURPOSE: this action exists to change system
			// state the drop target cannot reach (see lib/posture-catalog.ts,
			// which uses it for /etc edits and service enablement). What it
			// does NOT get is a shared predictable temp file, a symlink, an
			// uncapped script, or unbounded output.
			out, code, err := runPrivilegedScript(PrivilegedScriptInput{
				Runner:       []string{"sh"},
				Script:       script,
				Timeout:      scriptRunTimeout,
				IdentityMode: IdentityAgent,
			})
			if err != nil {
				log.Printf("config_hardening refused: %v", err)
				return "config_hardening refused: " + err.Error(), 1
			}
			return out, code
		}
		return "config_hardening requires script param on linux", 1
	case "script_run_sandboxed":
		if script == "" {
			return "script_run_sandboxed requires script", 1
		}
		// A root agent MUST have a real privilege-drop backend. There is no
		// fallback: the previous build logged "no low-privilege backend" and
		// ran the script as root anyway, which is the opposite of what
		// "sandboxed" claims. A non-root agent's own identity is already
		// unprivileged, so it needs no backend (IdentityUnprivilegedAgent).
		method := lowPrivRunner()
		out, code, err := runPrivilegedScript(PrivilegedScriptInput{
			Runner:       lowPrivRunnerPrefix(method),
			Script:       script,
			Timeout:      scriptRunTimeout,
			IdentityMode: identityModeForThisHost(),
		})
		if err != nil {
			log.Printf("script_run_sandboxed refused: %v", err)
			return "script_run_sandboxed refused: " + err.Error(), 1
		}
		return out, code
	case "system_reboot":
		return handleSystemReboot("linux", params)
	case "pip_update":
		p := pkg
		if p == "" {
			p = name
		}
		return handlePipUpdate(p, params)
	case "npm_update":
		p := pkg
		if p == "" {
			p = name
		}
		return handleNpmUpdate(p, params)
	case "snapshot_create":
		return handleSnapshotLinux()
	case "run_scan":
		return "scan handled by supervisor inventory cycle", 0
	default:
		return "unsupported action: " + action, 1
	}
}

// shouldAdoptPubKey: adopt the server-advertised Ed25519 key ONLY when we have
// none (trust-on-first-use). A key change mid-identity must go through a fresh
// enrollment, never a heartbeat - otherwise a rogue server could swap keys and
// sign arbitrary commands.
func shouldAdoptPubKey(current, advertised string) bool {
	return current == "" && advertised != ""
}

// serverKeyFingerprintMatches binds an installer/manifest-declared key
// fingerprint to the Ed25519 public key used for command verification. An
// absent expectation preserves the historical TOFU path for old configs; a
// present but mismatched pin is always a refusal.
func serverKeyFingerprintMatches(expected, publicKeyB64 string) bool {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "" {
		return true
	}
	pub := base64UrlDecode(strings.TrimSpace(publicKeyB64))
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sum := sha256.Sum256(pub)
	got := hex.EncodeToString(sum[:])
	return len(got) == len(expected) && strings.EqualFold(got, expected)
}

// persistConfig writes cfg back to <dataDir>/config.json (0600, atomic).
func persistConfig(cfg Config) {
	// Never let a caller that constructed a partial Config erase the display id
	// already on disk. This is the same class of bug as overwriting it with an
	// empty value after enrollment.
	if cfg.HostID == "" {
		if existing := loadConfig(filepath.Join(cfg.DataDir, "config.json")); existing.HostID != "" {
			cfg.HostID = existing.HostID
		}
	}
	// Same guard for DeviceID: a partial-Config persist must never erase the
	// re-enroll declaration source (omitempty would drop the key entirely).
	if cfg.DeviceID == "" {
		if existing := loadConfig(filepath.Join(cfg.DataDir, "config.json")); existing.DeviceID != "" {
			cfg.DeviceID = existing.DeviceID
		}
	}
	if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		if err := writeFileAtomic(filepath.Join(cfg.DataDir, "config.json"), j, 0600); err != nil {
			log.Printf("ERROR: cannot persist config.json: %v", err)
		}
	}
}

// identityJournalName is the durable record of a promotion that has been
// staged but not yet finished. Its presence at the start of a write means a
// previous run was interrupted between staging and promotion.
const identityJournalName = "identity.pending.json"

// identityPendingSuffix marks a staged (not yet promoted) identity file. A
// staged file carries NO live name, so a crash can never leave a reader looking
// at a half-written device.crt.
const identityPendingSuffix = ".vmrpending"

// identityPromoteHook is a TEST-ONLY seam: when non-nil it runs before each
// promotion, so a test can fail a specific rename and assert what a restart
// recovers. nil in production.
var identityPromoteHook func(step int, name string) error

// persistIdentitySet durably writes a device identity set - the device key, the
// issued cert, the CA chain, the cert pin, the Ed25519 result key and its
// fingerprint - as ONE unit.
//
// AG-029: the doc comment here used to claim "every file is staged and fsynced
// FIRST and only a complete set is moved into place", and the code did not do
// that. It called writeFileAtomic per file in a loop, so:
//
//   - a failure or crash part-way through left a MIXED set on disk - the new
//     cert beside the old result key - which is the half identity the comment
//     promised could not happen;
//   - worse, the `cleanup()` closure removed the files it had ALREADY renamed
//     into place. A failure on the last file deleted the device's working key,
//     cert, chain and result key, turning a partial write into a total loss of
//     identity on a device the server has already rebound to a new pin.
//
// The protocol is now the one the comment described:
//
//  1. finish any promotion a previous run left unfinished (roll FORWARD);
//  2. stage EVERY file under a non-live name, fsynced;
//  3. write a durable journal naming every staged file;
//  4. rename them all into place;
//  5. delete the journal.
//
// A crash before step 3 leaves the old identity untouched and only garbage
// temps, which step 1 clears. A crash during step 4 leaves a journal, so the
// next write completes the remaining renames - roll FORWARD, because the server
// has already rebound Device.certFingerprint to the new value and the old pair
// is dead whether or not this device finished writing it.
func persistIdentitySet(dataDir string, files map[string][]byte) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	// (1) An interrupted promotion is completed, never abandoned.
	recoverIdentityPromotion(dataDir)

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	promoteOrderLast(names)

	// (2) Stage every file. A staging failure removes only the temps THIS call
	// created, which are not live files and were never readable as an identity.
	var staged []string
	for _, name := range names {
		p, err := stageIdentityFile(dataDir, name, files[name], 0600)
		if err != nil {
			removeAll(staged)
			return err
		}
		staged = append(staged, p)
	}

	// (3) The journal is what makes step 4 recoverable. It must be durable
	// BEFORE the first rename, or a crash in between is indistinguishable from
	// a crash before staging.
	journal := identityJournal{Staged: map[string]string{}}
	for _, p := range staged {
		name := filepath.Base(p)
		journal.Staged[strings.TrimSuffix(name, identityPendingSuffix)] = name
	}
	if err := writeFileAtomic(filepath.Join(dataDir, identityJournalName), mustJSON(journal), 0600); err != nil {
		removeAll(staged)
		return fmt.Errorf("identity set: write promotion journal: %w", err)
	}

	// (4) Promote.
	if err := promoteStagedIdentity(dataDir, names, staged); err != nil {
		// The journal stays on purpose: it is the receipt that lets the NEXT
		// write finish this promotion. Deleting it here is what would strand
		// the device with a mixed set.
		return err
	}
	// (5) Done.
	if err := os.Remove(filepath.Join(dataDir, identityJournalName)); err != nil && !os.IsNotExist(err) {
		log.Printf("identity set: promotion finished but the journal could not be removed (%v) - the next write will find it and finish again", err)
	}
	return nil
}

// identityJournal is the on-disk form of a pending promotion: final name ->
// staged file name, both relative to the data dir.
type identityJournal struct {
	Staged map[string]string `json:"staged"`
}

// promoteStagedIdentity renames each staged file onto its live name, in the
// given order. A failure part-way leaves the journal in place and the caller
// reports it; the set is completed by recoverIdentityPromotion.
func promoteStagedIdentity(dataDir string, names, staged []string) error {
	for i, p := range staged {
		name := names[i]
		if identityPromoteHook != nil {
			if err := identityPromoteHook(i, name); err != nil {
				return fmt.Errorf("identity set: promote %s: %w", name, err)
			}
		}
		if err := os.Rename(p, filepath.Join(dataDir, name)); err != nil {
			return fmt.Errorf("identity set: promote %s: %w", name, err)
		}
	}
	return nil
}

// recoverIdentityPromotion completes or discards whatever a previous call left
// behind, and is called at the START of every identity write.
//
// Two cases, and the difference matters:
//
//   - a journal exists: a promotion was staged and possibly half-applied.
//     Roll FORWARD - rename every staged file the journal still names. The
//     server has already rebound the device to the new fingerprint, so the old
//     pair is unusable, and finishing is the only recovery that leaves the
//     device enrolled. Files already promoted are simply absent from the
//     staging area and are skipped, which is what makes this idempotent.
//   - no journal: any leftover staging temp is garbage from a crash BEFORE the
//     journal was durable, so the live identity was never touched. Remove it,
//     or a later run would mistake it for work in progress.
func recoverIdentityPromotion(dataDir string) {
	journalPath := filepath.Join(dataDir, identityJournalName)
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		clearOrphanedIdentityTemps(dataDir)
		return
	}
	var journal identityJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		// An unparseable journal cannot be acted on safely. Refuse to guess:
		// remove it and the temps, which returns the device to whatever is
		// live, and say so loudly.
		log.Printf("identity set: promotion journal is unreadable (%v) - discarding it and its staging files; the live identity is untouched but may be a mix from an interrupted promotion", err)
		clearOrphanedIdentityTemps(dataDir)
		_ = os.Remove(journalPath)
		return
	}
	// Deterministic order, and the result key last, matching the promotion
	// order so a half-recovered set is as close as it can get to the intended
	// one.
	names := make([]string, 0, len(journal.Staged))
	for name := range journal.Staged {
		names = append(names, name)
	}
	promoteOrderLast(names)
	for _, name := range names {
		staged := filepath.Join(dataDir, journal.Staged[name])
		if _, err := os.Stat(staged); err != nil {
			continue // already promoted by the interrupted run
		}
		if err := os.Rename(staged, filepath.Join(dataDir, name)); err != nil {
			// Keep the journal: the next attempt retries this rename.
			log.Printf("identity set: could not finish promoting %s on recovery (%v) - leaving the journal for the next write", name, err)
			return
		}
	}
	if err := os.Remove(journalPath); err != nil && !os.IsNotExist(err) {
		log.Printf("identity set: recovery finished but the journal could not be removed (%v)", err)
	}
	clearOrphanedIdentityTemps(dataDir)
}

// clearOrphanedIdentityTemps removes staging files that no journal accounts
// for. They can only exist from a crash before the journal was durable, so the
// live identity was never touched by them.
func clearOrphanedIdentityTemps(dataDir string) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), identityPendingSuffix) {
			_ = os.Remove(filepath.Join(dataDir, e.Name()))
		}
	}
}

// stageIdentityFile writes data to a NON-LIVE name inside dataDir and returns
// it. It is writeFileAtomic without the final rename: nothing can read a staged
// file as an identity, which is what makes step 4's window survivable.
func stageIdentityFile(dataDir, name string, data []byte, perm os.FileMode) (string, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return "", fmt.Errorf("identity set: refusing to stage %q as a file name", name)
	}
	staged := filepath.Join(dataDir, name+identityPendingSuffix)
	if err := writeFileAtomic(staged, data, perm); err != nil {
		return "", fmt.Errorf("identity set: stage %s: %w", name, err)
	}
	return staged, nil
}

func removeAll(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

func mustJSON(v interface{}) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// resultKeyLastRank orders the identity set so the result key and its
// fingerprint are moved into place after everything else.
func resultKeyLastRank(name string) int {
	switch name {
	case resultKeyFile, resultKeyFingerprintFile:
		return 1
	default:
		return 0
	}
}

// promoteOrderLast sorts identity file names into promotion order: alphabetical
// for determinism, and the result key LAST.
//
// The comparator here is the opposite of what it was, and that is a real
// correction rather than a style change. The previous form sorted DESCENDING by
// rank (`rank(i) > rank(j)`), so the result key and its fingerprint - the only
// members with rank 1 - were promoted FIRST, directly contradicting the
// comment three lines above it that said "the result key is written LAST on
// purpose". The declared intent is fail-closed: a device with a cert but no
// result key can enroll and heartbeat but can never report a SUCCESS, so a
// half-finished promotion must be unable to produce a device that claims
// results it cannot prove. It is the ONE ordering the promotion and the recovery
// must share, so it is one function.
func promoteOrderLast(names []string) {
	sort.Strings(names)
	sort.SliceStable(names, func(i, j int) bool {
		return resultKeyLastRank(names[i]) < resultKeyLastRank(names[j])
	})
}

// writeFileAtomic durably writes data to path via tmp+fsync+rename with the
// given perm: a crash mid-write leaves either the old or the new COMPLETE
// file, never torn JSON. All agent state files (provisioned.json,
// last-audit.json, crash markers, config.json, server-list patches) must use
// it instead of direct os.WriteFile. Go 1.20-compatible.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	syncParentDir(dir)
	return nil
}

// syncParentDir fsyncs dir so the rename itself is durable (best-effort;
// Windows cannot open directories — skipped there).
func syncParentDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// heartbeatBackoff returns the sleep duration after consecutive heartbeat
// failures: 30s doubling per failure (shift capped at 5) up to 480s. Without it
// a fleet-wide backend restart turns every agent into a ~5s retry hammer.
// heartbeatBackoff returns the sleep duration after consecutive heartbeat
// failures. Fast-start ladder (Tier: reconnect hardening): 2s, 5s, 15s, then
// exponential 30s..480s. Previously it started at 30s and doubled - a backend
// restart left agents sleeping up to 8 minutes, showing "offline" on the
// dashboard while the server was already healthy again.
func heartbeatBackoff(fails int) time.Duration {
	switch {
	case fails <= 1:
		return 2 * time.Second
	case fails == 2:
		return 5 * time.Second
	case fails == 3:
		return 15 * time.Second
	}
	shift := fails - 4
	if shift > 5 {
		shift = 5
	}
	d := 30 * time.Second << uint(shift)
	if d <= 0 || d > 480*time.Second {
		return 480 * time.Second
	}
	return d
}

// heartbeatMaxBodyBytes caps one heartbeat response at 2MB: commands are
// small JSON, so anything past this is a rogue/misconfigured server or a
// resource-exhaustion attempt — truncate instead of buffering unboundedly.
const heartbeatMaxBodyBytes = 2 << 20

// heartbeatShouldBackoff reports whether a heartbeat HTTP status counts as a
// failure for the reconnect ladder: transport errors are handled by the
// caller, 5xx and 4xx (including early 404s — the 404x3 re-enroll exit stays
// in noteDeviceStatus) back off. 2xx never does. Pure helper.
func heartbeatShouldBackoff(status int) bool {
	return status >= 400
}

// readHeartbeatBody reads one heartbeat response bounded by
// heartbeatMaxBodyBytes. Pure-ish (reads the given body only).
func readHeartbeatBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, heartbeatMaxBodyBytes))
}

// lastInventoryHash caches sha256(same bytes the last inventory push sent)
// from runAgent.doInventory. Heartbeats carry it so the server can tell
// whether its stored inventory is current — without re-collecting (a full
// collectInventory includes a trivy scan and must never run per-heartbeat).
// Empty until the first push: the heartbeat then omits the field entirely
// (never the old "stub" placeholder).
var lastInventoryHashMu sync.Mutex
var lastInventoryHash string

// hashInventoryBytes hashes the exact pushed inventory bytes ("sha256:<hex>").
// Pure helper so it is unit-testable.
func hashInventoryBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func setLastInventoryHash(h string) {
	lastInventoryHashMu.Lock()
	defer lastInventoryHashMu.Unlock()
	lastInventoryHash = h
}

func getLastInventoryHash() string {
	lastInventoryHashMu.Lock()
	defer lastInventoryHashMu.Unlock()
	return lastInventoryHash
}

// heartbeat sends the long-poll heartbeat and dispatches any pushed commands.
// Second return is false when the backend is unreachable/unhealthy (transport
// error or 5xx) - the caller applies reconnect backoff on consecutive failures.
func heartbeat(cfg Config, deviceID string) (Config, bool) {
	// AG-020: publish the identity the host-lease refusal report needs. This is
	// the only place that knows both, and a package-level var is how the
	// refusal path reaches them without threading a parameter through every
	// command handler for the sake of one error message.
	agentLeaseConfig = cfg
	agentLeaseDeviceID = deviceID
	// Long-poll: hold up to 25s for pushed commands (sub-second dispatch) - falls back to data-only response.
	// tryPost rotates across the server failover list on network errors.
	hb := map[string]interface{}{"status": "online", "agentSha256": selfSha256(), "agentVersion": effectiveAgentVersion()}
	if h := getLastInventoryHash(); h != "" {
		hb["inventoryHash"] = h
	}
	// Disk telemetry (field-test round 3): the server schedule precheck gates
	// on free space it could never actually measure. Report MB free on the
	// volume hosting the agent data dir with every heartbeat; server stamps
	// its own arrival time.
	if mb, ok := freeMBSystemForDir(cfg.DataDir); ok {
		hb["disk"] = map[string]interface{}{"freeMb": mb}
	}
	// Provision-failure alerting (v1): report the local provision streak (if
	// any) so the server can fire manager.provision_failed after N
	// consecutive failures. Omitted when clean — no heartbeat bloat.
	if pb := provisionHeartbeatBlock(cfg); pb != nil {
		hb["provision"] = pb
	}
	// Posture health: last stored audit (tool/version/at/queued) so the
	// platform can show freshness without waiting for the next report.
	// Omitted when unknown (no audit yet). postureQueued is only sent when
	// true (report queued for retry, not yet live on the platform).
	if pTool, pVer, pAt, pQueued := readPostureLastAudit(cfg); pTool != "" || pVer != "" || pAt != "" {
		if pAt != "" {
			hb["postureLastAuditAt"] = pAt
		}
		if pTool != "" {
			hb["postureTool"] = pTool
		}
		if pVer != "" {
			hb["postureToolVersion"] = pVer
		}
		if pQueued {
			hb["postureQueued"] = true
		}
	}
	// Cert-renewal overdue marker: present only when the EST renewal path
	// flagged the device cert as overdue (absent -> key omitted entirely).
	if m, ok := readCertRenewalOverdue(cfg.DataDir); ok {
		hb["certRenewalOverdue"] = m
	}
	// AG-022: this device's unresolved command attempts, on the wire.
	//
	// A COUNT, not just a list, and not a log line. The platform withholds
	// re-deliveries while an attempt lease is open, so "the device went quiet
	// after a reboot" and "the device has a command it cannot say the outcome
	// of" are otherwise the same observation from outside - and the second one is
	// the case where an operator must look at the host before anyone retries.
	// Omitted entirely when there is nothing to say, so a clean device's
	// heartbeat is unchanged.
	if total, pending := unresolvedAttempts(cfg, 8); total > 0 {
		list := make([]map[string]interface{}, 0, len(pending))
		reported := 0
		for _, r := range pending {
			list = append(list, map[string]interface{}{
				"taskId":  r.TaskID,
				"action":  r.Action,
				"started": r.Started,
			})
			if r.Reported {
				reported++
			}
		}
		hb["unresolvedAttempts"] = map[string]interface{}{
			"count":    total,
			"shown":    list,
			"reported": reported,
			"note":     "this device began these attempts and recorded no outcome; it will not re-run a non-idempotent one on its own",
		}
	}
	b, _ := json.Marshal(hb)
	hbPath := fmt.Sprintf("/api/v1/agents/%s/heartbeat?wait=25000", deviceID)
	resp, err := tryPostPoll(cfg, hbPath, b)
	if err != nil {
		log.Printf("Could not reach the VMR server (%v) - commands are queued and will be delivered when the connection returns.", err)
		return cfg, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		log.Printf("VMR server is starting up or busy (HTTP %d) - retrying shortly.", resp.StatusCode)
		return cfg, false
	}
	if noteDeviceStatus(cfg, hbPath, resp.StatusCode) {
		os.Exit(1) // stale identity wiped above; supervisor restart re-enrolls
	}
	// 4xx backs off (the 404x3 re-enroll exit stays in noteDeviceStatus
	// above): a persistently rejected heartbeat (revoked identity, poison
	// payload shape) must ride the reconnect ladder, not hammer per-cycle.
	if heartbeatShouldBackoff(resp.StatusCode) {
		log.Printf("heartbeat rejected (HTTP %d) - backing off", resp.StatusCode)
		return cfg, false
	}
	body, _ := readHeartbeatBody(resp.Body)
	drainQueue(cfg, deviceID)
	// Built-in managers (v2): a Windows host reporting no usable manager
	// silently provisions the build-appropriate one in the background (at
	// most hourly) so the next pkg_update passes the server gate without
	// operator action. Async — never delays command processing.
	if runtime.GOOS == "windows" &&
		selectManagerForBuild(windowsBuildNumber(), findWingetBin() != "", findChocoBin() != "") == "" &&
		managersRetryDue(cfg) {
		recordManagersAttempt(cfg)
		go ensureManagersFromServer(cfg)
	}

	// AG-001: the command list is decoded as raw JSON, not into a struct. The
	// canonical decoder has to see the exact bytes to reject a legacy/unsigned
	// command, a duplicate key, or an unknown field - a permissive struct decode
	// would silently accept the old {id, action, params, payloadHash, signature}
	// shape that this task removes.
	var res struct {
		Commands        []json.RawMessage `json:"commands"`
		ServerURLs      []string          `json:"serverUrls"`
		ServerPublicKey string            `json:"serverPublicKey"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		log.Printf("heartbeat: ignoring malformed response: %v", err)
	}
	// AG-007: the platform may ADVERTISE addresses, but it can never ADD one.
	// merge only honors an advertised entry whose exact origin the operator
	// already configured, so a rogue or MITM'd heartbeat cannot steer the
	// agent's report stream. Refused entries are logged inside merge.
	if len(res.ServerURLs) > 0 {
		if defaultPool.merge(res.ServerURLs) {
			log.Printf("Server list reconciled with the VMR platform (%d advertised address(es)).", len(res.ServerURLs))
		}
	}
	// Self-healing: a reinstalled config.json (installer rewrote it while keeping
	// device_id) has no serverPubKey - without it every signed command is refused
	// fail-closed. Adopt the advertised key once (TOFU) and persist it.
	if shouldAdoptPubKey(cfg.ServerPubKey, res.ServerPublicKey) {
		if !serverKeyFingerprintMatches(cfg.ServerKeyFingerprint, res.ServerPublicKey) {
			log.Printf("refusing advertised server key: it does not match the installer/manifest fingerprint")
		} else {
			cfg.ServerPubKey = res.ServerPublicKey
			persistConfig(cfg)
			log.Printf("Secure channel established - commands from the VMR platform are now signature-verified.")
		}
	}
	if cfg.ServerPubKey != "" && !serverKeyFingerprintMatches(cfg.ServerKeyFingerprint, cfg.ServerPubKey) {
		log.Printf("server key fingerprint mismatch - refusing all commands until the installer trust is corrected")
		return cfg, false
	}
	// AG-001 verification order (this is the whole point of the task):
	//   decode -> verify signature + issue window -> allow list -> dedup -> execute
	// Nothing before verification may touch the filesystem, a download, posture
	// tool provisioning, or the executor. Inventory collection stays on the
	// pre-enrollment path; there is deliberately no run_scan exception.
	// AG-002 adds the dry-run branch INSIDE that order: runSignedEnvelope ->
	// executeSignedEnvelope verifies, then reads the outer signed dryRun field,
	// and only a non-dry-run verified command ever reaches `execute`.
	serverPub := ed25519.PublicKey(base64UrlDecode(cfg.ServerPubKey))
	if cfg.ServerPubKey != "" && len(serverPub) != ed25519.PublicKeySize {
		log.Printf("server key is not a 32-byte Ed25519 key - refusing all commands")
		return cfg, false
	}
	for _, rawCmd := range res.Commands {
		env, derr := decodeCommandEnvelope(rawCmd)
		if derr != nil {
			// handleRefusedCommand, not an inline block, and the extraction is not cosmetic.
			// An inline `classifyRefusal(...)` + `if reportable` was measured against a revert
			// and the test stayed GREEN: it exercised the decision function in isolation, so
			// reverting the CALLER - which is where the defect actually lived - changed nothing
			// the test could see. The defect was never the predicate; it was that the heartbeat
			// treated every decode failure as a log line. So the unit under test is now the
			// whole handling of a refusal, reporting included, with the reporter injected so a
			// test can observe whether it fired.
			if handleRefusedCommand(cfg, deviceID, serverPub, env, derr, time.Now(), reportActionNotAllowed) {
				continue
			}
			log.Printf("command refused: not a canonical signed envelope: %v", derr)
			continue
		}
		if env.DeviceID != deviceID {
			log.Printf("command %s refused: addressed to device %s, not %s", env.TaskID, env.DeviceID, deviceID)
			continue
		}
		if !commandRequiresServerKey(env.Action) {
			// Only pre-enrollment inventory collection reaches here, and it is
			// never delivered as a command.
			log.Printf("command %s refused: action is not signature-gated", env.TaskID)
			continue
		}
		if len(serverPub) == 0 {
			log.Printf("command %s refused: no pinned server key", env.TaskID)
			continue
		}
		// AG-001 SECURITY ORDER: the signature and the issue window are verified
		// HERE, synchronously, BEFORE the dedup check and before ANY dedup state
		// is written. The heartbeat is unauthenticated on the LAN, so an on-path
		// attacker can read a genuine taskId and replay it inside a structurally
		// valid envelope carrying a garbage signature. If markExecuted() ran
		// before verification, that forged command would burn the taskId in the
		// dedup set, and the REAL signed command would then be dropped as a
		// "duplicate" on the next heartbeat - a silent, permanent denial of
		// remediation that no signature check would ever catch, because the
		// signature was never the thing being consulted.
		//
		// executeSignedEnvelope still re-verifies before executing; this earlier
		// gate is what keeps unverified input from touching dedup state at all.
		if verr := verifyCommandEnvelopeAt(env, serverPub, time.Now()); verr != nil {
			log.Printf("command %s refused: %v (fail-closed, dedup untouched)", env.TaskID, verr)
			continue
		}
		if inFlightOrDone(env.TaskID) {
			log.Printf("command %s already executed recently - skipping duplicate delivery", env.TaskID)
			continue
		}
		// AG-022: the DURABLE half of the dedup, and the half that survives
		// this process.
		//
		// `inFlightOrDone` above is the memory map, and a memory map dies with
		// the process: after a restart, a reboot or a service redeploy the
		// platform re-delivers a task this host already ran, and the only thing
		// that used to stop it was a variable that had just been zeroed. The
		// three dispositions come from the journal on disk, which is why this
		// is a separate check and not a bigger map.
		//
		// `done` is the ordinary duplicate: the attempt reached a terminal
		// outcome and the platform already has it, so re-running it is never
		// useful. `unresolved` is the one the row is about: this host began the
		// attempt and never recorded an outcome, so the honest answer is to
		// REPORT that and let the platform decide -- not to re-run a possibly
		// half-applied reboot/uninstall/package removal, and not to go quiet
		// and strand the task.
		switch disp, rec := durableAttemptDisposition(cfg, env.TaskID); disp {
		case attemptDone:
			log.Printf("command %s already ran on this device (attempt completed %s) - skipping duplicate delivery",
				env.TaskID, rec.Ended)
			continue
		case attemptUncertain:
			if attemptReRunnable(env.Action) {
				// Read-only or observational: a second run produces the same
				// answer and changes nothing, so re-running is strictly better
				// than waiting out the platform's retry budget. Falls through to
				// the normal accept path below, which records a fresh attempt.
				log.Printf("command %s (%s): a previous attempt began at %s with no recorded outcome, but this "+
					"action is read-only - re-running it", env.TaskID, env.Action, rec.Started)
			} else {
				log.Printf("command %s (%s): a previous attempt began at %s with no recorded outcome on this "+
					"device. NOT re-running it - reporting the uncertainty so the platform reconciles it",
					env.TaskID, env.Action, rec.Started)
				reportUncertainAttempt(cfg, deviceID, rec)
				_ = markAttemptReported(cfg, env.TaskID)
				continue
			}
		}
		log.Printf("Received task from the platform: %s %s%s", humanActionName(env.Action),
			summarizeCommandParams(env.Params), dryRunSuffix(env.DryRun))
		markExecuted(env.TaskID)
		// AG-022: the durable `started` write. It is here, AFTER the signature
		// check above (an unverified envelope must never reach dedup state,
		// durable or otherwise) and BEFORE the executor can touch the host -- a
		// record written after the work began cannot distinguish a crash
		// mid-command from a crash before anything ran.
		markAttemptStarted(cfg, env.TaskID, env.Action)
		go runSignedEnvelope(cfg, deviceID, env, serverPub)
	}
	return cfg, true
}

// --- AG-024 (agent half): task params are UNTRUSTED INPUT, not diagnostics ---
//
// This log line used to be `log.Printf("...: %s %v", action, env.Params)`.
//
// Two defects, and the second is the one that matters:
//
//  1. UNBOUNDED. Task params carry operator-authored script bodies, MSI URLs and
//     free-text values. `%v` printed all of it, so a single command could write
//     megabytes of operator content into a ROLLING file on every host - and
//     rolling means it is not deleted when the task is, so the copy outlives the
//     thing that justified it.
//  2. UNREDACTED. This is the one place in the agent where a value the operator
//     typed is written to disk with no pass through `redactDiagnosticText`, which
//     every other diagnostic path in this file already applies. The row's blast
//     radius names the rolling log specifically as "a second copy" of anything
//     the server-side redaction removed.
//
// The rendering below is therefore STRUCTURED (sorted `key=value` pairs rather
// than Go's `map[...]` formatting), BOUNDED per field and in total, and
// REDACTED - and the redaction is an ALLOW-LIST, not a blocklist.
//
// WHY AN ALLOW-LIST, MEASURED. The obvious fix is to run the rendering through
// the shared `redactDiagnosticText`, and it does not work: that vocabulary
// matches `apiKey`, `token`, `password` and not `apiToken`, so a param named
// `apiToken` was rendered verbatim into the log and the test caught it on its
// first run. The vocabulary is SHARED with `backend/src/lib/diagnostic-redaction.ts`
// and pinned in both directions by `redaction_contract_test.go`, so it cannot be
// widened from this side without breaking that guard - and a key name is an
// infinite space, so no blocklist closes it. An allow-list closes it by default.
//
// WHAT THAT COSTS, STATED PLAINLY. A param key that is not on the list has its
// VALUE hidden and its NAME kept. The names are what diagnose "which task shape
// arrived and which field was empty", and the values remain available where they
// belong - the signed result payload and the platform. Losing a value from a
// LOCAL ROLLING LOG in exchange for never writing an unrecognised one there is
// the trade the row asks for ("structured allow-listed diagnostics ... separate
// sensitive evidence access").

// loggedParamValueKeys are the param keys whose VALUES are safe to write to the
// agent's own rolling log: identifiers, versions, counts, enums, and paths.
//
// It is deliberately NOT the set of keys the agent reads. The set it READS is
// larger and includes `script`, `msiUrl` and `msuUrl` - operator-authored content
// and URLs, which is precisely what must not land in a rolling file. Reading a
// param and logging it are different permissions.
var loggedParamValueKeys = map[string]bool{
	"allowUpgrades": true, "block": true, "delete": true, "direction": true,
	"kb": true, "kind": true, "minDiskMb": true, "name": true, "oldMissing": true,
	"oldValue": true, "oldVersion": true, "pkg": true, "port": true, "purge": true,
	"rollback": true, "service": true, "targetVersion": true, "type": true,
	"value": true, "version": true, "freeDiskMb": true,
}

// maxLoggedParamValue bounds ONE field's rendered value.
const maxLoggedParamValue = 200

// maxLoggedParamsTotal bounds the whole rendering, so a task with a hundred keys
// cannot produce a line that is itself a disk-exhaustion vector.
const maxLoggedParamsTotal = 1200

// maxLoggedParamFields bounds the field count, and says so when it truncates: a
// silently shortened diagnostic looks identical to a task with three params.
const maxLoggedParamFields = 24

// summarizeCommandParams renders untrusted task params for the agent log.
func summarizeCommandParams(params map[string]interface{}) string {
	if len(params) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// The BODY and the NOTES are accumulated separately, and the notes are
	// appended AFTER the total cap is applied. The first version truncated the
	// finished line, which meant a task with many fields lost the very sentence
	// saying it had been truncated - so the signal vanished exactly when it
	// mattered most. A bound that is silently reached is the same defect as no
	// bound, and a bound whose own notice is bounded away is worse.
	var body strings.Builder
	shown := 0
	truncatedFields := 0
	redactedFields := 0
	for _, k := range keys {
		if shown >= maxLoggedParamFields {
			truncatedFields = len(keys) - shown
			break
		}
		if shown > 0 {
			body.WriteString(", ")
		}
		if !loggedParamValueKeys[k] {
			// The NAME is the diagnostic; the VALUE is not this log's business.
			redactedFields++
			body.WriteString(k + "=[redacted: not on the logged-value allow-list]")
			shown++
			continue
		}
		fmt.Fprintf(&body, "%s=%s", k, truncate(paramLogValue(params[k]), maxLoggedParamValue))
		shown++
	}

	// The shared redactor still runs on the ALLOWED values: a
	// `value=password=hunter2` must not slip through because `value` is on the
	// list. Two independent mechanisms, because each covers what the other
	// cannot.
	rendered := redactDiagnosticText(body.String())

	var notes strings.Builder
	if truncatedFields > 0 {
		fmt.Fprintf(&notes, " [%d more field(s) not shown - the %d-field cap was reached, "+
			"not an empty task]", truncatedFields, maxLoggedParamFields)
	}
	if redactedFields > 0 {
		fmt.Fprintf(&notes, " [AG-024: %d field(s) logged by name only]", redactedFields)
	}
	if len(rendered) > maxLoggedParamsTotal {
		notes.WriteString(" [truncated at the total cap]")
		rendered = rendered[:maxLoggedParamsTotal] + "..."
	}
	return "{" + rendered + notes.String() + "}"
}

// paramLogValue renders one untrusted param value defensively: a nested map or
// slice is a STRUCTURE, not a string, and `%v` on one would re-introduce the
// unbounded shape this function exists to remove.
func paramLogValue(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case map[string]interface{}, []interface{}:
		return "[structured value omitted]"
	case fmt.Stringer:
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

// dryRunSuffix marks the operator-visible log line for a simulation, so a
// dry-run heartbeat is never mistaken in the logs for real remediation.
func dryRunSuffix(dryRun bool) string {
	if dryRun {
		return " [signed dry run - will not execute]"
	}
	return ""
}

// seenCommands dedups task deliveries: an id goes in when its execution
// STARTS and stays (results are idempotent per task id - the server only
// accepts the first result, so re-execution is never useful). Bounded at
// 4096 entries with FIFO eviction; a practical heartbeat-rate bound.
var seenMu sync.Mutex
var seenOrder []string
var seenSet = map[string]bool{}

func inFlightOrDone(id string) bool {
	seenMu.Lock()
	defer seenMu.Unlock()
	return seenSet[id]
}

func markExecuted(id string) {
	seenMu.Lock()
	defer seenMu.Unlock()
	if seenSet[id] {
		return
	}
	seenSet[id] = true
	seenOrder = append(seenOrder, id)
	for len(seenOrder) > 4096 {
		old := seenOrder[0]
		seenOrder = seenOrder[1:]
		delete(seenSet, old)
	}
}

// enrollRetryDelay is the in-process pause before the process exits to be
// restarted. A supervisor's RestartSec is short (5s in the shipped unit), so a
// failed enrollment used to restart immediately and hammer /api/v1/enroll
// until the per-IP limiter answered 429 to everything - including the retry
// that would have succeeded. A 429 or a 5xx is retryable and waits; a 4xx
// (bad or expired token) is not, and exits at once so the operator can act.
func enrollRetryDelay(err error) time.Duration {
	if err == nil {
		return 0
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "http 429") && !strings.Contains(msg, "http 5") && !strings.Contains(msg, "transport") {
		return 0
	}
	// Jitter keeps two hosts enrolled at the same moment from retrying in
	// lockstep against the same limiter window.
	jitter := time.Duration(time.Now().UnixNano() % int64(30*time.Second))
	return 30*time.Second + jitter
}

// declaredDeviceIDForEnroll returns the previously issued device id this
// agent should declare when (re-)enrolling, or "" for a first enrollment.
// The value comes only from this agent's own persisted config — written at
// enroll time and deliberately spared by the 404 identity wipe (which
// removes device.key/crt/fingerprint/device_id but not config.json) —
// never from the wire. Charset mirrors the server's ENROLL_DEVICE_ID_RE so
// a corrupt local value degrades to first-enrollment instead of a 400 loop.
func declaredDeviceIDForEnroll(cfg Config) string {
	id := strings.TrimSpace(cfg.DeviceID)
	if id == "" || isStubIdentity(id) || len(id) > 128 {
		return ""
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == ':', r == '-':
		default:
			return ""
		}
	}
	return id
}

// enrollTokenJTI extracts the jti claim from the enroll JWT this agent
// itself holds. The payload is public (the server verifies the signature
// before trusting anything); the jti is the challenge the R2-04 reclaim
// proof binds to. Validation mirrors the server's BARE_TOKEN exactly
// (charset [A-Za-z0-9._:-]{1,256} on the RAW claim, no trimming) so a token
// this agent signs for is always one the server will derive the same
// challenge from; padded base64url segments are tolerated on decode.
func enrollTokenJTI(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return ""
		}
	}
	var claims struct {
		Jti string `json:"jti"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	jti := claims.Jti
	if len(jti) == 0 || len(jti) > 256 {
		return ""
	}
	for _, r := range jti {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == ':', r == '-':
		default:
			return ""
		}
	}
	return jti
}

// csrKeyFingerprint is SHA-256 (hex) of a CSR public key's SPKI DER — the
// R2-04 proof binds to the key being enrolled. Mirror of
// csrPublicKeyFingerprint in backend lib/pki.ts.
func csrKeyFingerprint(csrDER []byte) (string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:]), nil
}

// enrollRejectCode reads the flat {error, code} envelope's code field from
// an enrollment refusal body ("" when absent/unparseable).
func enrollRejectCode(body []byte) string {
	var env struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return ""
	}
	return env.Code
}

func enroll(cfg Config) (string, string, string, error) {
	// Generate real RSA keypair + CSR (like Wazuh agent enrollment).
	// Every failure returns a non-nil error alongside the "dev_stub"
	// placeholder (belt-and-braces: callers check BOTH err != nil and
	// isStubIdentity before persisting or running).
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Printf("keygen fail: %v", err)
		return "dev_stub", "", "", fmt.Errorf("enroll: keygen failed: %w", err)
	}
	hostname, _ := os.Hostname()
	// Adoption before declaration (R2-01): enrollments persist ids into
	// <dataDir>/config.json (persistConfig), but callers load cfg from the
	// -config path — in the default console layout those differ, and the
	// Windows-service caller never adopts at all. Filling DeviceID from the
	// data-dir config HERE makes every enroll caller declare consistently.
	if cfg.DeviceID == "" {
		if loaded := loadConfig(filepath.Join(cfg.DataDir, "config.json")); loaded.DeviceID != "" {
			cfg.DeviceID = loaded.DeviceID
		}
	}
	// Declared re-enrollment: when this agent already HAS an issued device
	// id (persisted config — survives the identity wipe), declare it so the
	// server rotates the cert onto the SAME row instead of creating a
	// duplicate host. The server binds a declared enroll to CSR CN ==
	// deviceId exactly, so the CN follows the declaration; first enrollments
	// keep CN = hostname and declare nothing.
	declaredID := declaredDeviceIDForEnroll(cfg)
	cn := hostname
	if declaredID != "" {
		cn = declaredID
		log.Printf("re-enrolling with declared device identity %s", declaredID)
	}
	// AG-003: the result key is generated HERE, on the device, BEFORE the
	// enrollment request goes out - the server never generates or transports a
	// result private key.
	resultPrivate, resultPublic, resultKeyExisted, err := loadResultIdentity(cfg.DataDir)
	if err != nil {
		log.Printf("enroll: result key unavailable: %v", err)
		return "dev_stub", "", "", fmt.Errorf("enroll: result key unavailable: %w", err)
	}
	// R2-04 possession proof: when re-enrolling declared with a PRE-EXISTING
	// result key (not minted by this attempt), sign the reclaim text bound
	// to this token's jti AND this attempt CSR's key fingerprint — the
	// server verifies it against the key it has registered for the declared
	// row before rotating the cert pin, and a captured (token, proof) pair
	// cannot be replayed under a different CSR. Mirror of
	// DECLARED_RECLAIM_PREFIX in backend lib/result-proof.ts. Computed
	// inside attempt() because the CSR (and its fingerprint) is per-attempt.
	// attempt posts one enrollment request (CSR CN + optional declaration).
	// The RSA key is generated once above and reused across a fallback retry.
	attempt := func(attemptCN, attemptDeclaredID string) (int, []byte, error) {
		template := &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName:         attemptCN,
				Organization:       []string{"VMR"},
				OrganizationalUnit: []string{"device"},
			},
		}
		csrDER, cerr := x509.CreateCertificateRequest(rand.Reader, template, key)
		if cerr != nil {
			return 0, nil, fmt.Errorf("enroll: CSR create failed: %w", cerr)
		}
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
		// JSON body: use json.Marshal for proper escaping (PEM newlines become \n in JSON, server unescapes them)
		body := map[string]string{"enrollToken": cfg.EnrollToken, "csr": string(csrPEM)}
		for k, val := range basicSystemInfo() { // stamp the device row with the REAL identity at enroll
			body[k] = val
		}
		if attemptDeclaredID != "" {
			body["deviceId"] = attemptDeclaredID
			if resultKeyExisted {
				if jti := enrollTokenJTI(cfg.EnrollToken); jti != "" {
					if fp, ferr := csrKeyFingerprint(csrDER); ferr == nil {
						body["declaredProof"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(resultPrivate, []byte("declared-reclaim-v1|"+jti+"|"+attemptDeclaredID+"|"+fp)))
					}
				}
			}
		}
		bodyBytes, merr := json.Marshal(body)
		if merr != nil {
			return 0, nil, fmt.Errorf("enroll: request marshal failed: %w", merr)
		}
		log.Printf("enrolling with real CSR (%d bytes)...", len(csrPEM))
		resp, perr := tryPost(cfg, "/api/v1/enroll", bodyBytes)
		if perr != nil {
			return 0, nil, perr
		}
		defer resp.Body.Close()
		rb, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, rb, nil
	}
	status, b, err := attempt(cn, declaredID)
	if err != nil {
		log.Printf("enroll fail: %v", err)
		return "dev_stub", "", "", fmt.Errorf("enroll: transport failed: %w", err)
	}
	// R2-04 fallback: the server refused the declared reclaim because this
	// agent's result key is not the one registered for that row (catastrophic
	// local identity loss — the old key is gone). Retry ONCE undeclared
	// (fresh row) rather than looping stub-exits forever; the log line keeps
	// the loss visible to the operator.
	if status == 401 && declaredID != "" && enrollRejectCode(b) == "ENROLLMENT_RECLAIM_PROOF_REQUIRED" {
		log.Printf("declared re-enroll as %s refused (no valid possession proof) - falling back to undeclared enrollment (new device row)", declaredID)
		declaredID = ""
		status, b, err = attempt(hostname, "")
		if err != nil {
			log.Printf("enroll fail: %v", err)
			return "dev_stub", "", "", fmt.Errorf("enroll: transport failed: %w", err)
		}
	}
	if status >= 300 {
		log.Printf("enroll HTTP %d: %s", status, truncate(string(b), 200))
		return "dev_stub", "", "", fmt.Errorf("enroll: server refused (HTTP %d): %s", status, truncate(string(b), 200))
	}
	var res struct {
		DeviceId           string `json:"deviceId"`
		HostId             string `json:"hostId"`
		DeviceCert         string `json:"deviceCert"`
		CaChain            string `json:"caChain"`
		ServerPublicKey    string `json:"serverPublicKey"`
		CertFingerprint    string `json:"certFingerprint"`
		ResultKeyChallenge string `json:"resultKeyChallenge"`
	}
	_ = json.Unmarshal(b, &res)
	if res.DeviceId == "" {
		log.Printf("enroll: no deviceId in response")
		return "dev_stub", "", "", fmt.Errorf("enroll: no deviceId in response: %s", truncate(string(b), 200))
	}
	// Persist the issued ids into config: HostID for the startup banner, and
	// DeviceID as the declaration source for any FUTURE re-enroll (it must
	// survive into config.json here — the identity wipe removes the
	// device_id FILE but spares this config, which is exactly the gap the
	// declaration closes).
	cfg.DeviceID = res.DeviceId
	if res.HostId != "" {
		cfg.HostID = res.HostId
	}
	persistConfig(cfg)
	// AG-003: ONE atomic identity set - device key, cert, CA chain, cert pin,
	// result key and its fingerprint. A device that persisted a cert without its
	// result key could never report a success, so the set is written as a unit
	// (the result key last) instead of file by file.
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	identity := map[string][]byte{"device.key": keyPEM}
	if res.DeviceCert != "" {
		identity["device.crt"] = []byte(res.DeviceCert)
	}
	if res.CaChain != "" {
		identity["ca.crt"] = []byte(res.CaChain)
	}
	if res.CertFingerprint != "" {
		identity["device_fingerprint"] = []byte(res.CertFingerprint)
	}
	for name, data := range resultIdentityFiles(resultPrivate, resultPublic) {
		identity[name] = data
	}
	if err := persistIdentitySet(cfg.DataDir, identity); err != nil {
		// A partial identity is worse than none: the process cannot prove results
		// and must not pretend it is enrolled. Fail closed and retry.
		log.Printf("enroll: ERROR persisting the device identity set: %v", err)
		return "dev_stub", "", "", fmt.Errorf("enroll: cannot persist device identity: %w", err)
	}
	var persistErr error
	if res.CaChain != "" {
		// if CaPin not set, derive the LEAF SPKI pin from the first chain
		// cert (leaf-first ordering) for future pin verification — shared
		// derivation with the verify side (enrollPinForChainPEM), never the
		// CA cert (a CA pin could never match the presented leaf).
		if cfg.CaPin == "" {
			if pin, perr := enrollPinForChainPEM(res.CaChain); perr != nil {
				log.Printf("enroll: cannot derive CA pin (%v) - continuing with CA-chain verification only", perr)
			} else {
				// persist CaPin to config.json for next boots
				cfg.CaPin = pin
				if j, err := json.MarshalIndent(cfg, "", "  "); err == nil {
					if err := writeFileAtomic(filepath.Join(cfg.DataDir, "config.json"), j, 0600); err != nil {
						log.Printf("enroll: ERROR persisting config.json: %v", err)
						persistErr = err
					}
				}
			}
		}
	}
	// The result key is registered in ONE follow-up call: the enrollment proof
	// binds the device id, and on a first enrollment the SERVER mints that id,
	// so the device can only prove possession once it knows its own identity. The
	// challenge in the enroll response is short-lived and bound to this device
	// and tenant. Failure here is NOT fatal - the device is enrolled, it just
	// cannot claim a successful result until this succeeds (fail-closed).
	if strings.TrimSpace(res.ResultKeyChallenge) != "" {
		if err := registerResultKeyWithRotation(cfg, res.DeviceId, res.ResultKeyChallenge, resultPrivate, resultPublic); err != nil {
			log.Printf("enroll: WARNING result key not registered (%v) - this device cannot report a successful result until it is", err)
		} else {
			log.Printf("result key registered (fingerprint %s…)", resultKeyFingerprintHex(resultPublic)[:16])
		}
	}
	fpPrefix := res.CertFingerprint
	if len(fpPrefix) > 16 {
		fpPrefix = fpPrefix[:16]
	}
	log.Printf("enrolled as %s (fingerprint %s…)", res.DeviceId, fpPrefix)
	if persistErr != nil {
		return res.DeviceId, res.ServerPublicKey, res.CertFingerprint, fmt.Errorf("enroll persist failures: %w", persistErr)
	}
	return res.DeviceId, res.ServerPublicKey, res.CertFingerprint, nil
}

// registerResultKeyWithRotation redeems the enrollment challenge, and on the ONE
// refusal that means "this key already belongs to another device" it generates a
// fresh key and tries once more.
//
// A cloned VM image carries the source host's result key, so the server refuses
// to bind the same public half to a second device - the key IS the signing
// identity, and honouring it would let one host sign successful results for the
// other. The shipped agent only logged a warning and carried on, so the clone
// could never report a successful result: the live campaign had to move the key
// row between devices in the database by hand. Regenerating on this refusal is
// what makes a clone self-heal - the new host gets its own identity, and the
// host that already owned the key keeps it.
func registerResultKeyWithRotation(cfg Config, deviceID, challenge string, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) error {
	err := registerResultKey(cfg, deviceID, challenge, privateKey, publicKey)
	if err == nil || !strings.Contains(err.Error(), "RESULT_KEY_ALREADY_BOUND") {
		return err
	}
	log.Printf("enroll: this host's result key is bound to another device - generating a key of its own and retrying.")
	newPub, newPriv, genErr := ed25519.GenerateKey(nil)
	if genErr != nil {
		return fmt.Errorf("%v; regenerating a result key failed: %w", err, genErr)
	}
	if perr := persistIdentitySet(cfg.DataDir, resultIdentityFiles(newPriv, newPub)); perr != nil {
		return fmt.Errorf("%v; persisting the new result key failed: %w", err, perr)
	}
	if rerr := registerResultKey(cfg, deviceID, challenge, newPriv, newPub); rerr != nil {
		return fmt.Errorf("%v; retry with a fresh key failed: %w", err, rerr)
	}
	log.Printf("result key registered with a freshly generated key (fingerprint %s…)", resultKeyFingerprintHex(newPub)[:16])
	return nil
}

// registerResultKey redeems the enrollment challenge for the device's result
// key. The private key is used here and never transmitted: only the public half
// and a proof of possession over the challenge cross the wire.
func registerResultKey(cfg Config, deviceID, challenge string, privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) error {
	body, err := json.Marshal(map[string]string{
		"deviceId":           deviceID,
		"challenge":          challenge,
		"resultKeyId":        resultKeyID(publicKey),
		"resultPublicKeyB64": resultKeyBase64(publicKey),
		"resultKeyProof":     signEnrollmentResultKeyProof(challenge, deviceID, resultKeyTenantHint(challenge), privateKey),
	})
	if err != nil {
		return fmt.Errorf("marshal result-key request: %w", err)
	}
	resp, err := tryPost(cfg, "/api/v1/agent/result-key", body)
	if err != nil {
		return fmt.Errorf("result-key transport failed: %w", err)
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("server refused (HTTP %d): %s", resp.StatusCode, truncate(string(reply), 200))
	}
	return nil
}

// resultKeyTenantHint extracts the tenant the challenge is bound to, so the
// device signs the SAME message the server re-derives (the proof binds the
// tenant as well as the challenge and the device).
func resultKeyTenantHint(challenge string) string {
	parts := strings.Split(strings.TrimSpace(challenge), ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Scope    string `json:"scope"`
		DeviceID string `json:"deviceId"`
		TenantID string `json:"tenantId"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	if claims.Scope != "result-key" || claims.DeviceID == "" {
		return ""
	}
	return claims.TenantID
}

// NOTE: self-update exists (handleSelfUpdate) but is intentionally NOT
// scheduled: the server pushes a signed self_update command when its dist
// binary hash differs from the hash the agent reports in every heartbeat.
// The swap itself is a staged, sha256-verified reinstall via the existing
// Windows service / systemd path (handleUninstall-style service reinstall),
// so no manifest ticker is needed here.

// selfSha256 hashes the RUNNING agent binary once and caches it. The server
// compares this against its dist artifact hash to decide whether to push a
// self_update command.
var selfShaOnce struct {
	once sync.Once
	sha  string
}

func selfSha256() string {
	selfShaOnce.once.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			log.Printf("selfSha256: cannot resolve executable: %v", err)
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			log.Printf("selfSha256: open %s: %v", exe, err)
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			log.Printf("selfSha256: hash %s: %v", exe, err)
			return
		}
		selfShaOnce.sha = hex.EncodeToString(h.Sum(nil))
	})
	return selfShaOnce.sha
}

// handleSelfUpdate downloads the new agent binary from binaryUrl (the server
// stamps a repo-relative /api/v1/agent/download/... path; we resolve it
// against the configured server base), verifies sha256 (mandatory,
// fail-closed), and stages it as <dataDir>/vmr-agent.update. The actual
// swap+restart happens right after the result is reported: a detached helper
// waits for this process to exit, copies the staged binary over the running
// one (rename dance on Windows), and restarts the agent. AG-001: the URL must
// also match a record in the SIGNED artifact array, so a signed self_update
// cannot be re-pointed at a different binary. AG-002: dryRun refuses at the
// artifact gate, so a simulation never opens a socket or touches the binary.
func handleSelfUpdate(cfg Config, params map[string]interface{}, artifacts []CommandArtifactV1, dryRun bool) (string, int) {
	rawURL, _ := params["binaryUrl"].(string)
	shaHex, _ := params["binarySha256"].(string)
	if rawURL == "" || shaHex == "" {
		return "self_update requires binaryUrl + binarySha256", 1
	}
	if err := verifySignedArtifactForCommand(dryRun, artifacts, rawURL, shaHex, 0); err != nil {
		return "self_update refused: " + err.Error(), 1
	}
	// Resolve the (usually relative) artifact path against the server base and
	// restrict it to this server's agent-download namespace (no SSRF pivot).
	base, err := url.Parse(strings.TrimRight(cfg.ServerURL, "/"))
	if err != nil {
		return "self_update: bad server url", 1
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "self_update: bad binaryUrl", 1
	}
	if u.Host != "" && u.Host != base.Host {
		return "self_update: binaryUrl host mismatch", 1
	}
	if !strings.HasPrefix(u.Path, "/api/v1/agent/download/") {
		return "self_update: binaryUrl must be an agent download path", 1
	}
	abs := base.ResolveReference(u).String()
	staged := filepath.Join(cfg.DataDir, "vmr-agent.update")
	got, err := downloadFileHashedPinned(cfg, staged, abs, 200*1024*1024)
	if err != nil {
		os.Remove(staged)
		return fmt.Sprintf("self_update download failed: %v", err), 1
	}
	if got != strings.ToLower(shaHex) {
		os.Remove(staged)
		return fmt.Sprintf("self_update sha256 mismatch: want %s got %s", shaHex, got), 1
	}
	// Sanity: staged file must be a plausible agent binary (size + magic).
	if err := checkBinaryPlausible(staged); err != nil {
		os.Remove(staged)
		return fmt.Sprintf("self_update staged binary implausible: %v", err), 1
	}
	// Record the signed expectation beside the staged file: the swap path
	// re-hashes immediately before rename/exec (TOCTOU) against THIS value,
	// not against a re-read task param that no longer exists at swap time.
	if err := writeFileAtomic(stagedUpdateExpectPath(cfg), []byte(strings.ToLower(shaHex)), 0600); err != nil {
		os.Remove(staged)
		return fmt.Sprintf("self_update: cannot record staged expectation: %v", err), 1
	}
	log.Printf("New agent version downloaded and verified - installing after this task completes.")
	return "self_update staged ok", 0
}

// minAgentBinaryBytes is the plausibility floor for a staged agent binary.
const minAgentBinaryBytes = 2 * 1024 * 1024

// stagedUpdateExpectPath is the sidecar holding the signed sha256 the staged
// update must still match at swap time.
func stagedUpdateExpectPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "vmr-agent.update.sha256")
}

// hashFileSHA256 streams path through SHA-256 (never buffers the whole file).
func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkBinaryPlausible rejects staged files that cannot be the agent binary:
// under the size floor, or with the wrong executable magic (MZ on Windows,
// ELF elsewhere — the arch/executability pre-check before any rename/exec).
// Pure-ish (reads the file only).
func checkBinaryPlausible(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Size() < minAgentBinaryBytes {
		return fmt.Errorf("size %d below %d-byte floor", fi.Size(), minAgentBinaryBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("cannot read magic: %v", err)
	}
	if runtime.GOOS == "windows" {
		if magic[0] != 'M' || magic[1] != 'Z' {
			return fmt.Errorf("not a Windows executable (missing MZ magic)")
		}
		return nil
	}
	if magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F' {
		return fmt.Errorf("not an ELF executable (missing ELF magic)")
	}
	return nil
}

// verifyStagedUpdate re-hashes the staged file against the recorded signed
// expectation immediately before the swap (TOCTOU close) and re-checks
// plausibility. Missing expectation, hash drift, or implausibility all fail
// closed — the swap must not run. Callers remove the staged file on error.
func verifyStagedUpdate(cfg Config) error {
	staged := filepath.Join(cfg.DataDir, "vmr-agent.update")
	b, err := os.ReadFile(stagedUpdateExpectPath(cfg))
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return fmt.Errorf("no recorded staged expectation (refusing untrusted swap)")
	}
	want := strings.ToLower(strings.TrimSpace(string(b)))
	got, err := hashFileSHA256(staged)
	if err != nil {
		return fmt.Errorf("staged file unreadable: %v", err)
	}
	if got != want {
		return fmt.Errorf("staged sha256 drift: want %s got %s (changed after download)", want, got)
	}
	if err := checkBinaryPlausible(staged); err != nil {
		return fmt.Errorf("staged binary implausible: %v", err)
	}
	return nil
}

// maxAgentBackups bounds versioned pre-update backups on disk.
const maxAgentBackups = 2

// backupAgentBinary copies the running binary to a versioned backup
// (<dataDir>/vmr-agent.bak-<unixnano>) and prunes older backups beyond
// maxAgentBackups. The swap restores the newest backup when its own health
// check fails; leftovers let an operator roll back by hand. Returns the
// backup path. Pure-ish (filesystem only, no exec).
func backupAgentBinary(exePath, dataDir string) (string, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return "", err
	}
	dst := filepath.Join(dataDir, fmt.Sprintf("vmr-agent.bak-%d", time.Now().UnixNano()))
	if err := copyFilePreserve(exePath, dst); err != nil {
		return "", err
	}
	baks, _ := filepath.Glob(filepath.Join(dataDir, "vmr-agent.bak-*"))
	sort.Strings(baks)
	for len(baks) > maxAgentBackups {
		_ = os.Remove(baks[0])
		baks = baks[1:]
	}
	return dst, nil
}

// psQuote single-quotes s for safe interpolation into a PowerShell script
// (same doubling rule as managers.go installWingetFromServer).
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// buildSelfSwapScript renders the detached Windows swap helper: it waits for
// our PID to die, RE-VERIFIES the staged hash (Get-FileHash vs the signed
// expectation — TOCTOU close on the Windows path), renames the running exe
// aside to the versioned backup, moves the staged binary in, verifies the
// landed hash, and restores the backup on mismatch before restarting the
// service. All paths are psQuote'd (single quotes doubled). Pure helper.
func buildSelfSwapScript(staged, exe, cfgPath string, pid int, wantSHA, backup string) string {
	return fmt.Sprintf(`# VMR agent self-update swap (auto-generated)
$staged = %s
$exe = %s
$cfgPath = %s
$want = '%s'
$backup = %s
$pid0 = %d
for ($i=0; $i -lt 60; $i++) {
  $proc = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
  if (-not $proc) { break }
  Start-Sleep -Seconds 1
}
if (Test-Path $staged) {
  $h = (Get-FileHash -Algorithm SHA256 -Path $staged).Hash.ToLower()
  if ($h -ne $want) { Write-Host "swap aborted: staged hash drift ($h)"; exit 1 }
  if (Test-Path $exe) { Move-Item $exe $backup -Force }
  Move-Item $staged $exe -Force
  $landed = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLower()
  if ($landed -ne $want) {
    Write-Host "swap failed hash check after move - restoring backup"
    Move-Item $backup $exe -Force
    exit 1
  }
  Start-Sleep -Seconds 1
  $svc = Get-Service -Name 'VMR Agent' -ErrorAction SilentlyContinue
  if ($svc) { Restart-Service -Name 'VMR Agent' -Force }
  else { Start-Process -FilePath $exe -ArgumentList @('-config', $cfgPath) -WindowStyle Hidden }
}
`, psQuote(staged), psQuote(exe), psQuote(cfgPath), strings.ToLower(wantSHA), psQuote(backup), pid)
}

// AG-023: the swap is a SEPARATE OPERATION with its own outcome, and until it
// returns a value the platform cannot tell a staged update from an installed
// one.
//
// Before this, `performStagedSwap` returned NOTHING and logged on each of its
// nine failure branches, and `execute` called `reportCommandResult` BEFORE
// calling it. The two facts together mean a fleet operator could read a green
// `self_update_succeeded` for a host that downloaded, refused the swap, and
// carried on running the old binary forever. The staged file is a receipt for
// the DOWNLOAD, and this row's subject is that a download receipt was being
// read as a rollout receipt.
//
// The three states, and why there are three and not two:
//
//	swapReplaced  - the new bytes are IN PLACE and their hash was verified
//	                against the signed expectation. The only genuinely
//	                terminal state, and still not `verified`: post-restart
//	                liveness is a different fact, observed by the platform
//	                from the agentSha256 on the next heartbeat.
//	swapHandoff   - a DETACHED helper is running and will do the move after
//	                this process exits. The swap has been started and is NOT
//	                observed. Reporting this as a plain success is the same
//	                defect one level down, so it gets its own name.
//	swapFailed*   - a named branch refused. The detail is the branch, because
//	                "the swap did not happen" is not something an operator can
//	                act on and "the landed hash did not match the signed
//	                expectation, backup restored" is.
type swapOutcome struct {
	// Stage is the branch that produced this outcome. It is a closed
	// vocabulary, and it is what travels to the platform.
	Stage string
	// OK is true only for swapReplaced. A handoff is not OK and not failed.
	OK bool
	// Handoff is true when a detached helper took the work over.
	Handoff bool
	// Backup is the versioned pre-update backup path, when one exists. It is
	// reported so an operator's rollback does not have to go looking.
	Backup string
	// Detail is the human sentence, also logged.
	Detail string
}

// The stage vocabulary. Every failure branch in performStagedSwapAt returns
// exactly one of these, and a branch that returned a bare `return` (or a bare
// nil) is the defect this type exists to make impossible.
const (
	swapNotStaged      = "not_staged"
	swapRefused        = "refused_untrusted_staged"
	swapExeUnresolved  = "executable_unresolved"
	swapBackupFailed   = "backup_failed"
	swapHelperWrite    = "helper_write_failed"
	swapHelperSpawn    = "helper_spawn_failed"
	swapCopyFailed     = "stage_copy_failed"
	swapChmodFailed    = "chmod_failed"
	swapHashDrift      = "staged_hash_drift"
	swapImplausible    = "staged_implausible"
	swapHealthCheck    = "health_check_failed"
	swapRenameFailed   = "rename_failed"
	swapLandedMismatch = "landed_hash_mismatch"
	swapRestoreFailed  = "restore_failed"
	swapReplaced       = "replaced"
	swapHandoff        = "handoff_started"
)

func (o swapOutcome) errorClass() string {
	if o.OK {
		return ""
	}
	return "self_update_swap_" + o.Stage
}

// selfUpdateOutcomeFor maps (staging exit code, swap outcome) to the exit code
// and errorClass the platform is told.
//
// This is the ONE place the mapping exists, and it is deliberately not inline in
// `execute`: the mapping is the protocol, and a restatement of it at the call
// site is how a fourth rule appears that nothing tests.
//
// The rules, and each one answers a specific wrong reading:
//
//   - a staging failure is reported as itself, unchanged. The download arm
//     already produced a specific message and a non-zero code; rewriting it
//     would erase the reason.
//   - a confirmed replacement is a success, with no class.
//   - a HANDOFF is reported as exit 0 with a NAMED class. It is not downgraded
//     to a failure, and that is a decision with a cost worth stating: the
//     platform's `agent.self_update_succeeded` audit is keyed on the exit code
//     alone (backend/src/modules/remediation/routes.ts), so a failure here would
//     file a false FAILED for every Windows host whose update then lands
//     correctly. Instead the named class is what lets the platform - and an
//     operator reading the result - see that the update is in flight and
//     unobserved, which is the true state. The terminal receipt for this
//     operation is the next heartbeat's agentSha256, and that half is already
//     built (inventory/routes.ts `selfUpdateState`).
//   - a NAMED FAILURE is exit 1 with the branch as its class. This is the case
//     the row is about: today it is exit 0 plus a line in a rolling log the
//     platform never reads.
func selfUpdateOutcomeFor(stageExit int, o swapOutcome) (exitCode int, errorClass string) {
	if stageExit != 0 {
		return stageExit, ""
	}
	if o.OK {
		return 0, ""
	}
	if o.Handoff {
		return 0, o.errorClass()
	}
	return 1, o.errorClass()
}

// performStagedSwapFn is the indirection `execute` calls.
//
// It exists for the same reason `performStagedSwapAt` does, one level up: the
// receipt this row is about is produced by `execute`, and `execute` calls the
// swap, so a test that could not redirect that call would have to stage a real
// self_update - a real 2 MB+ download and a real install of a real binary - to
// observe a receipt. Restoring a real function rather than a closure over the
// swap is what keeps the seam honest; `TestAG023AHostThatDownloadedButDidNotInstallReportsAFailureNotASuccess`
// fails if the receipt is built before the swap.
// exitProcess ends this agent process.
//
// It is a variable so the "a self_update exits only when the swap HANDED OFF"
// decision is observable. `os.Exit` cannot be intercepted, and a test that
// provoked a real one took the whole `go test` binary down with it ("panic:
// unexpected call to os.Exit(0) during test") - which reports a crash rather
// than a verdict, and reports it for the wrong reason. Production is `os.Exit`;
// a test substitutes a recorder and asserts whether the exit was warranted.
var exitProcess = os.Exit

var performStagedSwapFn = performStagedSwap

// performStagedSwap resolves the running binary and performs the swap.
//
// The indirection exists so the swap is testable against real files: every
// failure branch below is relative to the path `os.Executable()` returns, so
// without a parameter there is no way to point a test at a temp file that is
// not the running test binary. (Wave 3 identified this refactor and declined
// to land it alone; it is landed here together with the protocol change, which
// is what makes it worth anything.)
func performStagedSwap(cfg Config) swapOutcome {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("self_update swap: cannot resolve executable: %v", err)
		return swapOutcome{Stage: swapExeUnresolved, Detail: "cannot resolve the running agent executable: " + err.Error()}
	}
	return performStagedSwapAt(cfg, exe)
}

// spawnDetached starts a background process and reports only whether it STARTED.
//
// It is a variable, not an inline `exec.Command(...).Start()`, so a test can
// observe the Windows handoff DECISION without a real helper moving a real
// binary. Only the decision is under test - that an unobservable handoff is
// named as a handoff rather than reported as a completed swap - and the spawn
// itself is one `Start()` call. Reverting this var to an inline call would make
// the handoff case untestable, which is a real cost, so it is stated here
// rather than left to be discovered.
var spawnDetached = func(name string, args ...string) error {
	return exec.Command(name, args...).Start()
}

// performStagedSwapAt performs the staged swap of `exePath`, and reports what
// actually happened.
//
// Windows: the helper is a PowerShell script (hash re-verify + rename dance +
// restore-on-mismatch, then service restart); Linux: a synchronous verified
// rename + systemctl restart (no detached helper — see the cgroup note below).
// Both are fire-and-forget past the verified rename, which is exactly why the
// handoff is reported as its own state rather than as success.
func performStagedSwapAt(cfg Config, exePath string) swapOutcome {
	staged := filepath.Join(cfg.DataDir, "vmr-agent.update")
	if _, err := os.Stat(staged); err != nil {
		return swapOutcome{Stage: swapNotStaged, Detail: "no staged update to install"}
	}
	// TOCTOU close: re-hash immediately before rename/exec against the signed
	// expectation recorded at stage time. Anything untrusted aborts the swap.
	if err := verifyStagedUpdate(cfg); err != nil {
		log.Printf("self_update swap: %v - removing staged file, aborting swap", err)
		os.Remove(staged)
		os.Remove(stagedUpdateExpectPath(cfg))
		return swapOutcome{Stage: swapRefused, Detail: "staged bytes no longer match the signed expectation: " + err.Error()}
	}
	b, _ := os.ReadFile(stagedUpdateExpectPath(cfg))
	wantSHA := strings.ToLower(strings.TrimSpace(string(b)))
	// Versioned backup BEFORE any rename: the swap restores it when its own
	// health check fails, and it survives on disk for an operator rollback.
	// No backup, no swap (fail closed).
	backup, berr := backupAgentBinary(exePath, cfg.DataDir)
	if berr != nil {
		log.Printf("self_update swap: cannot back up running binary (%v) - aborting swap", berr)
		return swapOutcome{Stage: swapBackupFailed, Detail: "cannot back up the running binary, refusing to swap: " + berr.Error()}
	}
	pid := os.Getpid()
	switch runtime.GOOS {
	case "windows":
		cfgPath := configFilePath
		if cfgPath == "" {
			cfgPath = filepath.Join(cfg.DataDir, "config.json")
		}
		script := filepath.Join(cfg.DataDir, "self_swap.ps1")
		// The helper re-verifies the hash itself (Get-FileHash vs wantSHA)
		// and restores the versioned backup on a post-move mismatch — see
		// buildSelfSwapScript. Paths are psQuote'd (quote doubling).
		content := buildSelfSwapScript(staged, exePath, cfgPath, pid, wantSHA, backup)
		if err := os.WriteFile(script, []byte(content), 0600); err != nil {
			log.Printf("self_update swap: write helper: %v", err)
			return swapOutcome{Stage: swapHelperWrite, Backup: backup,
				Detail: "cannot write the detached swap helper: " + err.Error()}
		}
		if err := spawnDetached("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", script); err != nil {
			log.Printf("self_update swap: spawn helper: %v", err)
			return swapOutcome{Stage: swapHelperSpawn, Backup: backup,
				Detail: "the detached swap helper did not start, so nothing will be installed: " + err.Error()}
		}
		log.Printf("Update helper running - the agent will restart on the new version in a moment.")
		// NOT a completed swap, and deliberately not reported as one: the
		// helper has not moved a byte yet, and it will only do so after this
		// process exits.
		return swapOutcome{Stage: swapHandoff, Handoff: true, Backup: backup,
			Detail: "a detached helper is installing the new binary after this process exits; not yet observed"}
	default: // linux
		// Synchronous swap: renaming a file over a running executable is safe
		// on Linux (the running process keeps the old inode mapped). No
		// detached helper is used - and none is wanted: a helper spawned here
		// lives in the service's cgroup, so systemd kills it during the very
		// restart it is supposed to perform, and the staged binary silently
		// never lands (proven live: vmr-agent.update stranded, old binary
		// kept running across two self_update cycles).
		newPath := exePath + ".new"
		if err := copyFilePreserve(staged, newPath); err != nil {
			log.Printf("self_update swap: stage copy: %v", err)
			return swapOutcome{Stage: swapCopyFailed, Backup: backup,
				Detail: "cannot copy the staged bytes next to the running binary: " + err.Error()}
		}
		if err := os.Chmod(newPath, 0755); err != nil {
			log.Printf("self_update swap: chmod: %v", err)
			os.Remove(newPath)
			return swapOutcome{Stage: swapChmodFailed, Backup: backup,
				Detail: "cannot make the staged copy executable: " + err.Error()}
		}
		// Health check BEFORE the rename: the copied bytes must still match
		// the signed expectation (TOCTOU), carry a valid executable magic,
		// and actually execute (argv "-h" makes flag.Parse print usage and
		// exit 0 before any side effect — proving arch/executability without
		// running the agent). Any failure restores nothing yet (exe is
		// untouched) and aborts.
		if h, herr := hashFileSHA256(newPath); herr != nil || h != wantSHA {
			log.Printf("self_update swap: staged copy hash drift (want %s got %s) - aborting", wantSHA, h)
			os.Remove(newPath)
			return swapOutcome{Stage: swapHashDrift, Backup: backup,
				Detail: fmt.Sprintf("the copied bytes drifted from the signed expectation (want %s got %s)", wantSHA, h)}
		}
		if err := checkBinaryPlausible(newPath); err != nil {
			log.Printf("self_update swap: staged copy implausible (%v) - aborting", err)
			os.Remove(newPath)
			return swapOutcome{Stage: swapImplausible, Backup: backup,
				Detail: "the copied bytes are not a plausible agent binary: " + err.Error()}
		}
		if _, code := runCmd(30*time.Second, newPath, "-h"); code != 0 {
			log.Printf("self_update swap: staged binary health check failed (exit %d) - aborting, running binary untouched", code)
			os.Remove(newPath)
			return swapOutcome{Stage: swapHealthCheck, Backup: backup,
				Detail: fmt.Sprintf("the staged binary failed its own health check (exit %d); the running binary is untouched", code)}
		}
		if err := os.Rename(newPath, exePath); err != nil {
			log.Printf("self_update swap: rename: %v", err)
			os.Remove(newPath)
			return swapOutcome{Stage: swapRenameFailed, Backup: backup,
				Detail: "cannot replace the running binary: " + err.Error()}
		}
		// Post-rename verify: the landed bytes must equal the signed
		// expectation, else restore the versioned backup over exe at once.
		if h, herr := hashFileSHA256(exePath); herr != nil || h != wantSHA {
			log.Printf("self_update swap: landed hash mismatch (want %s got %s) - restoring backup %s", wantSHA, h, backup)
			if rerr := copyFilePreserve(backup, exePath); rerr != nil {
				log.Printf("self_update swap: RESTORE FAILED (%v) - operator must copy %s over %s by hand", rerr, backup, exePath)
				return swapOutcome{Stage: swapRestoreFailed, Backup: backup,
					Detail: fmt.Sprintf("the installed bytes did not match the signed expectation (want %s got %s) AND the "+
						"backup could not be restored: copy %s over %s by hand", wantSHA, h, backup, exePath)}
			}
			return swapOutcome{Stage: swapLandedMismatch, Backup: backup,
				Detail: fmt.Sprintf("the installed bytes did not match the signed expectation (want %s got %s); the "+
					"previous binary was restored from %s", wantSHA, h, backup)}
		}
		os.Remove(staged)
		os.Remove(stagedUpdateExpectPath(cfg))
		log.Printf("self_update swap: binary replaced and verified, restarting vmr-agent service (backup kept at %s)", backup)
		if err := spawnDetached("systemctl", "restart", "vmr-agent"); err != nil {
			// The bytes ARE in place and verified; only the restart was not
			// started. Reporting the swap as failed here would be the mirror
			// image of the original defect - claiming a failure for work that
			// was done - so the stage records what actually failed.
			log.Printf("self_update swap: systemctl restart not started (non-systemd?): %v", err)
			return swapOutcome{Stage: swapReplaced, OK: true, Handoff: true, Backup: backup,
				Detail: "the new binary is installed and verified, but the service restart was not started (" +
					err.Error() + "); restart the agent by hand or the old process keeps running"}
		}
		// The caller exits right after this; under systemd the restart above
		// SIGTERMs us and the unit comes back on the new binary. Without
		// systemd the operator restarts the agent manually. Post-restart
		// liveness is observed server-side: the next heartbeat carries the
		// new agentSha256, otherwise the server re-pushes self_update.
		return swapOutcome{Stage: swapReplaced, OK: true, Backup: backup,
			Detail: "the new binary is installed and verified"}
	}
}

// copyFilePreserve copies src to dst (overwriting) preserving no metadata
// except what the caller chmods afterwards. Small helper so the self-update
// swap path stays dependency-free.
func copyFilePreserve(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// --- Trivy from the SERVER (air-gapped-safe, primary source) ---
// The VMR server mirrors trivy binaries + a DB seed under /agent/trivy/*.
// The agent asks the SERVER first; only when the server has no mirror does
// it fall back to the public GitHub releases (online hosts). This keeps
// firewalled/offline endpoints fully functional - the operator syncs
// agent/dist/trivy/ once via scripts/sync-trivy.ps1.
// Result: "server" (installed from VMR server), "present".
// trivyManifest mirrors the server's GET /agent/trivy/manifest response.
type trivyManifest struct {
	Available bool   `json:"available"`
	Version   string `json:"version"`
	Binary    *struct {
		File      string `json:"file"`
		SizeBytes int64  `json:"sizeBytes"`
		Sha256    string `json:"sha256"`
	} `json:"binary"`
	DB *struct {
		File      string `json:"file"`
		SizeBytes int64  `json:"sizeBytes"`
		Sha256    string `json:"sha256"`
	} `json:"db"`
}

// fetchTrivyManifest retrieves the server mirror's trivy manifest.
// Shared by provisioning (ensureTrivyFromServer) and DB refresh
// (ensureTrivyDBFresh).
func fetchTrivyManifest(cfg Config) (*trivyManifest, error) {
	mfURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/trivy/manifest?os=" + runtime.GOOS + "&arch=" + runtime.GOARCH
	client := pinnedMirrorClient(cfg, 20*time.Second)
	resp, err := client.Get(mfURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("server mirror has no trivy manifest (HTTP %d)", resp.StatusCode)
	}
	var mf trivyManifest
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		return nil, err
	}
	return &mf, nil
}

// ensureExecutable makes a staged binary runnable. Windows has no exec bit, so
// the answer there is always true. On Unix the mode is set explicitly: the
// download core stages 0600, which is correct for a private intermediate file
// and wrong for a program the agent is about to execute.
func ensureExecutable(path string) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	if err := os.Chmod(path, 0755); err != nil {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().Perm()&0111 != 0
}

func ensureTrivyFromServer(cfg Config) (string, bool) {
	dataDir := cfg.DataDir
	name := "trivy"
	if runtime.GOOS == "windows" {
		name = "trivy.exe"
	}
	staged := filepath.Join(dataDir, name)
	if _, err := os.Stat(staged); err == nil {
		// A staged binary is only "present" when it can actually be EXECUTED.
		// The shared download core stages 0600 (private until its hash is
		// verified) and that mode survives the rename, so trivy was reported
		// ready while the kernel refused to exec it and every scan died with
		// permission denied. Repair the mode on every boot; an unrepairable
		// file is removed so the download below replaces it.
		if ensureExecutable(staged) {
			return "present", true
		}
		log.Printf("Staged trivy binary is not executable - removing it and re-provisioning.")
		_ = os.Remove(staged)
	}
	// Manifest: what does the server mirror for our platform?
	mf, err := fetchTrivyManifest(cfg)
	if err != nil {
		log.Printf("Could not reach the VMR server for the trivy package (%v) - will try public download instead.", err)
		return "", false
	}
	if !mf.Available || mf.Binary == nil {
		log.Printf("VMR server mirror has no trivy build for %s/%s - will try public download instead.", runtime.GOOS, runtime.GOARCH)
		return "", false
	}
	binURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/trivy/binary?os=" + runtime.GOOS + "&arch=" + runtime.GOARCH
	// sha256 is pinned by the server manifest (hashed server-side over the
	// exact mirrored bytes) - the same fail-closed model as MSU/self-update.
	got, err := downloadFileHashedPinned(cfg, staged, binURL, 300*1024*1024)
	if err != nil {
		os.Remove(staged)
		log.Printf("Downloading trivy from the VMR server failed (%v) - will try public download instead.", err)
		return "", false
	}
	if mf.Binary.Sha256 != "" && got != strings.ToLower(mf.Binary.Sha256) {
		os.Remove(staged)
		log.Printf("Trivy download failed its integrity check (expected %.12s, got %.12s) - deleted and will retry later.", mf.Binary.Sha256, got)
		return "", false
	}
	if !ensureExecutable(staged) {
		os.Remove(staged)
		log.Printf("Trivy download is not executable after staging - deleted and will retry later.")
		return "", false
	}
	log.Printf("Trivy %s installed from the VMR server (%.1f MB) - scanner is ready.", mf.Version, float64(mf.Binary.SizeBytes)/1048576)
	// DB seed: trivy needs a vulnerability DB; on offline hosts it cannot
	// download one itself. The server optionally mirrors trivy-db.tar.gz.
	if mf.DB != nil && mf.DB.SizeBytes > 0 {
		dbURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/trivy/db"
		dbDir := filepath.Join(dataDir, ".trivy-db-seed")
		_ = os.MkdirAll(dbDir, 0700)
		seed := filepath.Join(dbDir, "trivy-db.tar.gz")
		dbGot, derr := downloadFileHashedPinned(cfg, seed, dbURL, 1024*1024*1024)
		if derr == nil && (mf.DB.Sha256 == "" || dbGot == strings.ToLower(mf.DB.Sha256)) {
			log.Printf("Vulnerability database seed received (%.1f MB) - unpacking...", float64(mf.DB.SizeBytes)/1048576)
			// Trivy's cache dir: %LocalAppData%\trivy (win) or ~/.cache/trivy (linux).
			cache := trivyCacheDir()
			// AG-012: the same staged publication as ensureTrivyDBFresh, through
			// the ONE function both call sites share. This is the FIRST mirror
			// on a fresh host, so there is no live tree to move aside - but the
			// staging discipline still matters, because an empty or partial
			// expansion must not become the cache trivy then reads.
			_ = cache
			if err := publishTrivyDBSeed(cfg, seed); err != nil {
				log.Printf("Could not unpack the vulnerability database (%v) - trivy will download it on first scan instead.", err)
			} else {
				log.Printf("Vulnerability database ready (no internet download needed).")
				writeTrivyDBMeta(cfg, strings.ToLower(mf.DB.Sha256))
			}
			os.Remove(seed)
		} else if derr != nil {
			log.Printf("Vulnerability database seed could not be downloaded (%v) - trivy will fetch it on first scan.", derr)
		} else {
			os.Remove(seed)
			log.Printf("Vulnerability database seed failed its integrity check - trivy will fetch a fresh copy on first scan.")
		}
	}
	os.Setenv("PATH", os.Getenv("PATH")+string(os.PathListSeparator)+dataDir)
	return "server", true
}

// trivyCacheDir returns trivy's default cache location per OS.
// Windows: %LocalAppData%\trivy (verified live with trivy 0.74 - the DB
// lands in AppData\Local\trivy\db, NOT Roaming).
func trivyCacheDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LocalAppData"), "trivy")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "/root"
	}
	return filepath.Join(home, ".cache", "trivy")
}

// trivyDBMetaPath records which DB seed the agent last unpacked, so
// ensureTrivyDBFresh can tell when the server mirror has something newer.
func trivyDBMetaPath(cfg Config) string {
	return filepath.Join(cfg.DataDir, "trivy-db-meta.json")
}

func writeTrivyDBMeta(cfg Config, sha string) {
	type dbMeta struct {
		Sha256    string `json:"sha256"`
		FetchedAt string `json:"fetchedAt"`
	}
	b, err := json.Marshal(dbMeta{Sha256: sha, FetchedAt: time.Now().UTC().Format(time.RFC3339)})
	if err == nil {
		_ = os.WriteFile(trivyDBMetaPath(cfg), b, 0600)
	}
}

// findTrivyBin resolves the trivy binary exactly like runTrivy does:
// VMR_TRIVY_PATH override, then PATH, then the staged data-dir copy.
// Returns "" when the scanner is not provisioned yet.
func findTrivyBin(cfg Config) string {
	if p := os.Getenv("VMR_TRIVY_PATH"); p != "" {
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
	}
	name := "trivy"
	if runtime.GOOS == "windows" {
		name = "trivy.exe"
	}
	if _, err := exec.LookPath(name); err == nil {
		return name
	}
	staged := filepath.Join(cfg.DataDir, name)
	if _, err := os.Stat(staged); err == nil {
		return staged
	}
	return ""
}

// ensureTrivyDBFresh keeps the agent's cached vulnerability DB in sync with
// the server's auto-updating mirror. Scans run with --skip-db-update (see
// runTrivy), so THIS is the only DB freshness path: compare the mirror
// manifest's DB sha256 against the last-seeded one and re-extract when the
// server has something newer. Runs before every scheduled scan so the scan
// that follows uses the fresh copy. Silent no-op when the mirror is
// unreachable (a stale DB beats no DB) or the binary is not provisioned yet
// (ensureTrivyFromServer owns that path, including the first seed).
func ensureTrivyDBFresh(cfg Config) {
	if findTrivyBin(cfg) == "" {
		return
	}
	mf, err := fetchTrivyManifest(cfg)
	if err != nil || mf == nil || !mf.Available || mf.DB == nil || mf.DB.Sha256 == "" {
		return
	}
	var local struct {
		Sha256 string `json:"sha256"`
	}
	if b, err := os.ReadFile(trivyDBMetaPath(cfg)); err == nil {
		_ = json.Unmarshal(b, &local)
	}
	if local.Sha256 == strings.ToLower(mf.DB.Sha256) {
		return
	}
	dbDir := filepath.Join(cfg.DataDir, ".trivy-db-seed")
	_ = os.MkdirAll(dbDir, 0700)
	seed := filepath.Join(dbDir, "trivy-db.tar.gz")
	dbURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/agent/trivy/db"
	got, err := downloadFileHashedPinned(cfg, seed, dbURL, 1024*1024*1024)
	if err != nil {
		os.Remove(seed)
		log.Printf("Vulnerability database update from the VMR server failed (%v) - keeping the current copy.", err)
		return
	}
	if got != strings.ToLower(mf.DB.Sha256) {
		os.Remove(seed)
		log.Printf("Vulnerability database update failed its integrity check - keeping the current copy.")
		return
	}
	// AG-012: staged extraction + atomic publish, not extraction into the LIVE
	// cache. The budget bounds how much an archive may write; only the swap
	// makes the write atomic, and a mixed old/new DB reads to trivy as a
	// corrupt database - a host that had a working scanner loses it.
	if err := publishTrivyDBSeed(cfg, seed); err != nil {
		os.Remove(seed)
		log.Printf("Could not publish the updated vulnerability database (%v) - keeping the current copy.", err)
		return
	}
	os.Remove(seed)
	writeTrivyDBMeta(cfg, strings.ToLower(mf.DB.Sha256))
	log.Printf("Vulnerability database updated from the VMR server (%.1f MB) - next scans use the fresh copy.", float64(mf.DB.SizeBytes)/1048576)
}

// extractTarGz unpacks a .tar.gz archive into destDir with path-traversal
// guards (mirrors unzipFile's safety model). Preserves directory structure;
// skips absolute/parent-escaping names.
// --- Bounded archive expansion (AG-012) -------------------------------------
//
// The transport cap is NOT an expansion cap. downloadFileHashed* refuses a
// body over its byte limit, and a 64MB nupkg is a perfectly ordinary payload -
// but the same nupkg, or the same tarball, can expand to hundreds of
// gigabytes, and every extractor below wrote an UNBOUNDED io.Copy straight
// into a live tool tree. A validly hashed but hostile archive therefore filled
// the boot volume on a host that had nothing to spare, which is the whole
// blast radius the transport limit was supposed to close.
//
// Three properties the accounting has to have, or it is decoration:
//
//   - it runs WHILE streaming, so the work stops at the bound rather than after
//     it (a post-hoc os.Stat on the destination would already have written the
//     bytes);
//   - a DECLARED size is a hint, not evidence: tar headers and zip central
//     directories are attacker-controlled, so the declared size may only
//     REJECT early, never authorise;
//   - reaching the bound is REPORTED, in the error, with the limit and the
//     amount observed. A limit that is silently hit is the same defect as no
//     limit, one level down.

// archiveBudget bounds ONE archive expansion. Per-file, per-archive-total and
// per-entry-count, because each catches a different shape: a single huge entry,
// many small ones, and a "42,000 empty files" inode bomb.
type archiveBudget struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxFiles      int
}

// defaultArchiveBudget is sized for the largest archive this agent legitimately
// expands - a mirrored Trivy DB tarball or a posture tool tree, both of which
// are hundreds of MB expanded - and is deliberately far above the transport
// caps that fetch them, because a compressed-to-expanded ratio of 100:1 is
// normal for a vulnerability database and a ratio of 1,000,000:1 is not.
var defaultArchiveBudget = archiveBudget{
	MaxFileBytes:  2 << 30, // one 2GB entry (a Trivy DB blob)
	MaxTotalBytes: 8 << 30, // 8GB expanded in total
	MaxFiles:      200000,  // tool trees, never six figures of files
}

// archiveExpansion is the running accounting for one extraction. It is the ONE
// place the bound is enforced, because three extractors each inventing their own
// accounting is how two of them end up unbounded.
type archiveExpansion struct {
	budget archiveBudget
	total  int64
	files  int
}

// refuse renders a budget rejection. It names the limit AND what was observed:
// "the limit is 8GB" alone is not an answer an operator can act on, and a
// rejection that does not say what tripped it will be mistaken for a corrupt
// download.
func refuse(what string, got, limit int64) error {
	return fmt.Errorf("archive refused: %s is %d bytes, over the %d-byte limit for this archive type (a validly hashed archive can still be a decompression bomb)", what, got, limit)
}

func (a *archiveExpansion) admitFile() error {
	a.files++
	if a.files > a.budget.MaxFiles {
		return fmt.Errorf("archive refused: entry %d exceeds the %d-entry limit (an inode bomb, or an archive that is not what it claims)", a.files, a.budget.MaxFiles)
	}
	return nil
}

// copyEntry writes one archive entry, refusing to exceed either bound. It
// copies at most the smaller of (room left in the archive budget) and (the
// per-file limit), PLUS one byte: the extra byte is what turns "exactly at the
// limit" (allowed) into "over the limit" (refused) without trusting a header.
func (a *archiveExpansion) copyEntry(dst io.Writer, src io.Reader) (int64, error) {
	if err := a.admitFile(); err != nil {
		return 0, err
	}
	room := a.budget.MaxTotalBytes - a.total
	if room < 0 {
		room = 0
	}
	cap := a.budget.MaxFileBytes
	if room < cap {
		cap = room
	}
	n, err := io.Copy(dst, io.LimitReader(src, cap+1))
	if err != nil {
		return n, err
	}
	if n > a.budget.MaxFileBytes {
		return n, refuse("one entry", n, a.budget.MaxFileBytes)
	}
	if n > room {
		return n, refuse("expanded content", a.total+n, a.budget.MaxTotalBytes)
	}
	a.total += n
	return n, nil
}

// publishTrivyDBSeed is THE ONE place a mirrored vulnerability database is put
// into the live Trivy cache, and both call sites go through it.
//
// It exists as a named function rather than as two `publishTarGz(...)` calls
// because of how the closure was tested. The first version of the AG-012 fix
// left two call sites pointing at the new primitive, and reverting them to
// `extractTarGz(seed, trivyCacheDir())` left the suite GREEN - the tests drove
// `publishTarGz` directly and said nothing about whether the production paths
// used it. That is this campaign's repeated "a test of the predicate cannot
// catch an inactive caller", and the cure here is structural: with ONE call
// site there is nothing left to be inactive, and the test can drive the real
// path instead of the primitive under it.
func publishTrivyDBSeed(cfg Config, seed string) error {
	return publishTarGz(seed, trivyCacheDir(), defaultArchiveBudget)
}

// extractTarGz unpacks a .tar.gz into destDir under the production budget.
// AG-012: bounded while streaming, and a rejected entry does not leave a
// truncated file behind.
func extractTarGz(src, destDir string) error {
	return extractTarGzBounded(src, destDir, defaultArchiveBudget)
}

// publishTarGz is the STAGED-SWAP publication AG-012 asks for, and it exists
// because the budget alone is not the fix.
//
// The row's second claim is that "archive publication is not a bounded staging
// transaction", and the two Trivy-DB call sites are where that bites: they
// extracted a hash-verified archive DIRECTLY into the LIVE scanner cache. A
// budget bounds how much an archive may write; it cannot make the write
// ATOMIC. Every one of these outcomes was reachable with a perfectly valid
// archive and a crash, a full disk, or a single bad entry:
//
//   - the process dies between two entries, and the cache holds a mix of the
//     old DB and the new one - which trivy reads as a corrupt database and
//     reports, so a host that had a working scanner loses it;
//   - the budget refuses entry N, the earlier N-1 entries are already in the
//     live cache, and the same mixed state results;
//   - a concurrent scan starts while the extraction is half done.
//
// So: extract into a private staging directory, validate it is non-empty, and
// publish by RENAME. Rename within a filesystem is atomic, so a reader sees
// either the whole old tree or the whole new one. The previous cache is moved
// aside first and removed only after the new tree is in place, which means a
// failure at any point leaves the OLD tree intact and still in use.
//
// The staging directory is a SIBLING of the destination, not a child: a rename
// across directories is still atomic on one filesystem, and a sibling keeps the
// staging tree off any path a scanner enumerates.
//
// A failure to remove the superseded tree is reported, never swallowed: a
// silently accumulating pile of old DB copies is the same class of defect as a
// silently reached bound.
func publishTarGz(src, destDir string, budget archiveBudget) error {
	destDir = filepath.Clean(destDir)
	parent := filepath.Dir(destDir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return fmt.Errorf("staging parent: %w", err)
	}
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(destDir)+".staging-")
	if err != nil {
		return fmt.Errorf("staging dir: %w", err)
	}
	// A staging tree is removed on EVERY exit path, including the publish
	// failure below, so a failed refresh never leaves a full-size copy of a
	// multi-hundred-MB database beside the live one.
	defer os.RemoveAll(staging)

	if err := extractTarGzBounded(src, staging, budget); err != nil {
		return fmt.Errorf("staged extraction: %w", err)
	}
	// An archive that expanded to nothing is not a database. Publishing it
	// would replace a working cache with an empty directory, which is strictly
	// worse than keeping the old copy - and it is a shape a hostile or
	// truncated mirror can produce.
	entries, err := os.ReadDir(staging)
	if err != nil {
		return fmt.Errorf("staged read: %w", err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("refusing to publish: the archive expanded to an empty directory")
	}

	// The live tree may not exist yet (first mirror on a fresh host), in which
	// case there is nothing to move aside.
	// The rename target must NOT exist, so this path is composed rather than
	// created. The name is derived from the destination plus the pid, so two
	// agents on one host cannot collide, and a crash mid-publish leaves at most
	// one dot-prefixed directory that trivy does not enumerate.
	superseded := ""
	if _, statErr := os.Stat(destDir); statErr == nil {
		superseded = filepath.Join(parent, fmt.Sprintf(".%s.superseded-%d", filepath.Base(destDir), os.Getpid()))
		_ = os.RemoveAll(superseded) // a previous crash may have left one
		if err := os.Rename(destDir, superseded); err != nil {
			// Could not move the old tree aside. The live cache is still
			// intact and still correct, so this is a refusal to update, not a
			// corruption - say so and keep the old DB.
			os.RemoveAll(superseded)
			return fmt.Errorf("refusing to publish over a live tree that could not be moved aside: %w", err)
		}
	}

	if err := os.Rename(staging, destDir); err != nil {
		// Put the old tree back. A failed restore is reported LOUDLY, because
		// at this point the host has no scanner cache at all and the operator
		// needs to know that rather than discovering it as "0 vulnerabilities".
		if superseded != "" {
			if rbErr := os.Rename(superseded, destDir); rbErr != nil {
				return fmt.Errorf("publish rename failed (%v) AND the previous cache could not be restored (%v) - "+
					"this host has no vulnerability database until trivy downloads one", err, rbErr)
			}
		}
		return fmt.Errorf("publish rename: %w", err)
	}
	// The new tree is live. Only now is the old one disposable.
	if superseded != "" {
		if rmErr := os.RemoveAll(superseded); rmErr != nil {
			log.Printf("AG-012: published a new tree at %s but could not remove the superseded copy %s (%v) - "+
				"this will consume disk on every refresh until it is cleared", destDir, superseded, rmErr)
		}
	}
	return nil
}

func extractTarGzBounded(src, destDir string, budget archiveBudget) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	destClean := filepath.Clean(destDir)
	expansion := &archiveExpansion{budget: budget}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar read: %w", err)
		}
		name := hdr.Name
		if name == "" || name == "." || name == ".." {
			continue
		}
		target := filepath.Clean(filepath.Join(destDir, name))
		if !strings.HasPrefix(target, destClean+string(filepath.Separator)) && target != destClean {
			continue // traversal attempt: skip entry
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode&0777))
			if err != nil {
				return err
			}
			if _, err := expansion.copyEntry(out, tr); err != nil {
				out.Close()
				// The entry is incomplete, and this destination is a live
				// cache: a truncated DB blob reads as a corrupt scanner.
				os.Remove(target)
				return err
			}
			out.Close()
		}
	}
}

// ensureTools silently installs trivy and osquery if not present.
// Detects OS + package manager, runs the right install commands.
// Skips silently on failure (agent still works without them) and only tries once per boot.
var toolsInstalled = false

// humanActionName maps an agent action code to plain words for logs.
func humanActionName(action string) string {
	names := map[string]string{
		"patch_install":        "Install Windows patch",
		"pkg_update":           "Update package",
		"software_remove":      "Remove software",
		"service_disable":      "Disable service",
		"registry_set":         "Set registry value",
		"firewall_rule":        "Apply firewall rule",
		"config_hardening":     "Apply security hardening",
		"script_run_sandboxed": "Run operator script",
		"run_scan":             "Security scan",
		"wua_update":           "Windows Update install",
		"precheck":             "Pre-installation check",
		"postcheck":            "Post-installation check",
		"rollback":             "Roll back change",
		"uninstall_agent":      "Uninstall this agent",
		"self_update":          "Update the agent itself",
		"system_reboot":        "Reboot the system",
		"pip_update":           "Update Python packages",
		"npm_update":           "Update npm packages",
		"snapshot_create":      "Create restore point",
	}
	if n, ok := names[action]; ok {
		return n
	}
	return action
}

func ensureTools(cfg Config) {
	if toolsInstalled {
		return
	}
	toolsInstalled = true

	goos := runtime.GOOS
	log.Printf("Checking security tools (trivy, osquery) on %s...", goos)

	trivyBin := os.Getenv("VMR_TRIVY_PATH")
	if trivyBin == "" {
		trivyBin = "trivy"
	}

	_, trivyErr := exec.LookPath(trivyBin)
	trivyFound := trivyErr == nil
	if !trivyFound && goos == "windows" {
		// Same staged location runTrivy falls back to (survives restarts).
		if _, serr := os.Stat(filepath.Join(os.Getenv("ProgramData"), "VMR", "trivy.exe")); serr == nil {
			trivyFound = true
		}
	}
	// findOsquery covers PATH + the MSI's non-PATH install location
	// (C:\Program Files\osquery) + the VMR_OSQUERY_PATH override - a
	// LookPath-only check made installed osquery invisible and triggered a
	// redundant MSI re-download on every boot.
	osqueryFound := findOsquery() != ""
	// PRIMARY SOURCE: the VMR server's own mirror (air-gapped-safe, sha-pinned).
	// Runs before any public-internet fallback; a fresh enroll gets its full
	// trivy stack from the server it just registered with.
	if !trivyFound {
		if source, ok := ensureTrivyFromServer(cfg); ok {
			trivyFound = true
			log.Printf("ensureTools: trivy provisioned from %s", source)
		}
	}
	if trivyFound && osqueryFound {
		log.Printf("Security tools ready - trivy and osquery are installed.")
		return
	}

	switch goos {
	case "linux":
		ensureToolsLinux(cfg, trivyFound, osqueryFound)
	case "windows":
		ensureToolsWindows(trivyFound, osqueryFound)
	default:
		log.Printf("ensureTools: unsupported OS %s - skipping", goos)
	}
}

func ensureToolsLinux(cfg Config, trivyFound, osqueryFound bool) {
	// Detect package manager
	_, aptErr := exec.LookPath("apt-get")
	hasApt := aptErr == nil
	_, dnfErr := exec.LookPath("dnf")
	hasDnf := dnfErr == nil
	_, yumErr := exec.LookPath("yum")
	hasYum := yumErr == nil
	isRoot := os.Geteuid() == 0
	_, sudoErr := exec.LookPath("sudo")
	hasSudo := sudoErr == nil

	// ONE direct-argv executor for every install step on this host. It applies
	// the privilege prefix and the timeout, and it NEVER builds a command
	// string. The old `run` helper split a hand-written string with
	// strings.Fields, which is argv construction by accident: a step that
	// ASSUMED a shell shipped its operators as literal arguments to the package
	// manager (AG-026). Every step below is an explicit debToolStep now.
	execStep := linuxArgvRunner(isRoot, hasSudo)

	if hasApt {
		trivyFound, osqueryFound = ensureAptToolsWith(trivyFound, osqueryFound, aptToolEnv{
			Run: execStep,
			// Air-gapped Linux: the distro has no osquery package, so the
			// server-mirrored .deb is tried BEFORE apt (which answers 404 for
			// a package it does not carry) and before the public fallback
			// (which AG-009 correctly refuses without an operator key).
			MirrorOsqueryDeb: func() (string, bool) { return fetchOsqueryDebFromServer(cfg) },
		})
	} else if hasDnf || hasYum {
		mgr := redHatManager(hasDnf, hasYum)
		log.Printf("ensureTools: %s detected, installing trivy/osquery...", mgr)
		if !trivyFound {
			// AG-026: TWO separate argv steps, and the scanner is only called
			// present once the artifact resolves. The old code joined the two
			// with `&&` into one string and set trivyFound from the exit code.
			prov, perr := provisionTrivyRedHat(cfg, isRoot, hasSudo)
			if perr != nil {
				// The stage is in the typed error, so the log says WHICH step
				// failed rather than a 200-character tail of package-manager
				// output. A retryable repository outage and a host that will
				// never provision this way are different problems.
				log.Printf("ensureTools: Red Hat trivy provisioning failed, scanner stays absent: %v", perr)
			} else {
				log.Printf("ensureTools: trivy installed via %s (%s)", prov.Manager, prov.Binary)
				trivyFound = true
			}
		}
		if !osqueryFound {
			if execStep(mgr, []string{"install", "-y", "osquery"}, 600*time.Second) == nil {
				log.Printf("ensureTools: osquery installed via %s", mgr)
				osqueryFound = true
			}
		}
	}

	// AG-009: the public-fallback count rides on the line an operator already
	// reads at the end of provisioning, so "did this host take the
	// execute-what-you-fetched path" is answered without reading a log. The
	// summary is omitted entirely when nothing happened - a zero printed on
	// every healthy host is noise that trains people to skip the line.
	log.Printf("Tool check complete: trivy=%v, osquery=%v.%s", trivyFound, osqueryFound, publicFallbackSummary())
}

// --- Debian-family tool provisioning (AG-011's fourth corner) --------------
//
// This is the one remaining privileged-download path with no private staging
// directory, and it is the mirror image of the audit-deletes finding: the
// AG-011 fix hardened the script path and left the download path alone.
//
// The old code, for both tools, was a literal shared-temp name and a pair of
// steps:
//
//	wget -qO /tmp/trivy.tar.gz <url>   ;  tar -C /usr/local/bin -xzf /tmp/trivy.tar.gz trivy
//	wget -qO /tmp/osquery.deb   <url>  ;  dpkg -i /tmp/osquery.deb
//
// wget TRUNCATES AND REWRITES the file it is pointed at, and /tmp is a shared
// world-writable directory, so the name is both fixed and re-creatable: a local
// user who wins the window between the fetch step and the extract/install step
// substitutes the archive whose contents a root agent then unpacks into
// /usr/local/bin. That is a race to win, NOT a demonstrated local privilege
// escalation, and this fix does not claim to have demonstrated one. What is
// certain is the design defect: a privileged consumer reads a file from a
// shared, world-known path.
//
// The fix is a fresh unpredictable 0700 directory per installation attempt
// (privateStagingDir, the same helper the signed-script path uses), with the
// fetch writing into it and the consumer reading from that same private path.

// debToolStep is ONE argv call in a privileged Debian-family provisioning
// sequence, with its own budget. Steps are recorded rather than assembled into
// a command string so that the exact PATH the privileged consumer reads is
// observable on a host with no Debian, no wget, no network and no root.
type debToolStep struct {
	Name    string
	Args    []string
	Timeout time.Duration
}

// runDebToolSteps runs the steps in order and stops at the first failure. The
// order is the contract: a consumer step is only reached when the fetch that
// produced its input succeeded, so a failed download can never be followed by
// an install of whatever happens to be at the path.
func runDebToolSteps(execStep func(name string, args []string, timeout time.Duration) error, steps []debToolStep) error {
	for i, s := range steps {
		if err := execStep(s.Name, s.Args, s.Timeout); err != nil {
			return fmt.Errorf("step %d (%s): %w", i+1, s.Name, err)
		}
	}
	return nil
}

// trivyStagedFileName / osqueryStagedFileName are the names staged inside the
// private directory. They are constants, not inputs, and a constant name inside
// an unpredictable 0700 directory is not reachable by another local user.
const (
	trivyStagedFileName   = "trivy.tar.gz"
	osqueryStagedFileName = "osquery.deb"
)

// trivyReleaseSteps builds the three argv calls that install the upstream
// scanner: fetch the tarball INTO the private staging directory, extract the
// binary from THAT same path, then make it executable. Pure so the argv and
// the staging path are testable without a Debian host.
func trivyReleaseSteps(dir, url string) ([]debToolStep, error) {
	tarball, err := privateStagedPath(dir, trivyStagedFileName)
	if err != nil {
		return nil, err
	}
	return []debToolStep{
		{Name: "wget", Args: []string{"-qO", tarball, url}, Timeout: 300 * time.Second},
		{Name: "tar", Args: []string{"-C", "/usr/local/bin", "-xzf", tarball, "trivy"}, Timeout: 60 * time.Second},
		{Name: "chmod", Args: []string{"+x", "/usr/local/bin/trivy"}, Timeout: 5 * time.Second},
	}, nil
}

// osqueryDirectDebSteps builds the fallback sequence for a host where
// `apt-get install -y osquery` did not work: fetch the .deb into the private
// staging directory, install it, then let the manager resolve dependencies.
// Pure so the argv and the staging path are testable without a Debian host.
func osqueryDirectDebSteps(dir, url string) ([]debToolStep, error) {
	deb, err := privateStagedPath(dir, osqueryStagedFileName)
	if err != nil {
		return nil, err
	}
	return []debToolStep{
		{Name: "wget", Args: []string{"-qO", deb, url}, Timeout: 300 * time.Second},
		{Name: "dpkg", Args: []string{"-i", deb}, Timeout: 120 * time.Second},
		{Name: "apt-get", Args: []string{"install", "-y", "-f"}, Timeout: 120 * time.Second},
	}, nil
}

// aptToolEnv is the seam for the Debian-family provisioning path. Run is the
// same executor linuxArgvRunner builds in production; TempBase is the parent
// of the private staging directory (os.TempDir() when empty). Nothing is
// global and nothing is read from the environment, so Run is the only field
// production has to supply.
type aptToolEnv struct {
	TempBase string
	Run      func(name string, args []string, timeout time.Duration) error
	// MirrorOsqueryDeb stages the server-mirrored osquery .deb and returns its
	// path. nil (or ("", false)) keeps the apt/public fallback order; it is a
	// callback rather than a path because the download belongs to the caller
	// that holds the server config. Linux only.
	MirrorOsqueryDeb func() (string, bool)
}

// ensureAptToolsWith provisions the scanner and the query tool on an apt host
// and reports the capability result. It is the whole hasApt branch of
// ensureToolsLinux, extracted so the staging contract is observable on a
// Windows test box: the branch used to be unreachable there because
// exec.LookPath("apt-get") is false.
//
// The staging directory is created per INSTALLATION ATTEMPT and removed on
// every exit path, so a failed attempt leaves nothing for the next one to
// collide with and nothing readable on the host afterwards.
func ensureAptToolsWith(trivyFound, osqueryFound bool, env aptToolEnv) (bool, bool) {
	log.Printf("ensureTools: apt detected, installing trivy/osquery...")

	// A nil executor is a programming error, not a fallback: silently skipping
	// every step would report the same log line this function always prints
	// while provisioning nothing. msiStageEnv and offlineStageEnv default their
	// injected fields instead; the asymmetry is deliberate, because here a
	// "provisioned" log line with no steps run is the AG-031 shape.
	if env.Run == nil {
		log.Printf("ensureTools: apt provisioning skipped - no executor was supplied")
		return trivyFound, osqueryFound
	}

	if !trivyFound {
		log.Printf("ensureTools: installing trivy from GitHub Releases (primary source)...")
		// https://github.com/aquasecurity/trivy/releases
		archStr := "64bit"
		if runtime.GOARCH == "arm64" {
			archStr = "ARM64"
		}
		// Fetch latest release tag from GitHub API, fallback to known stable.
		//
		// The parse used to scan line by line and split on the FIRST ':' in
		// the line. GitHub's releases/latest is MINIFIED - one line, zero
		// newlines - so the whole document was a single "line", the first ':'
		// belonged to "url":"https://...", and the result was the ENTIRE
		// remaining document (measured: an 81 KB response produced an 81 KB
		// "version" and a 162 KB download URL, which `strings.Fields` then
		// shattered into 16 argv entries). The old `tag != ""` guard accepted
		// it, so the log printed "latest trivy from GitHub API" and the
		// download could not succeed - a success message derived from
		// something that did not happen.
		//
		// Now the value is VALIDATED. `parseTrivyTag` returns ok=false rather
		// than substituting an unvalidated string, and the pinned default
		// stands. The validation is the load-bearing half: without it the same
		// log line stays reachable with any future parse.
		// This default is REACHABLE and it is NOT signature-bound, unlike the Windows
		// no-winget/choco pin further down. It is what an air-gapped or
		// API-unreachable host falls back to, and the download below still goes
		// through publicFallbackPermit/AcceptVerified, so an operator running
		// the public-fallback gate at all must have this exact URL pinned. Bumping
		// it here therefore has the same coupling as that one - see the comment
		// there - with the added twist that this value is only a DEFAULT, so a
		// reachable GitHub silently overrides it and an operator may never notice
		// a re-sign is needed until their network is cut.
		trivyVer := "0.74.0"
		verOut, verCode := runCmd(15*time.Second, "wget", "-qO", "-", "https://api.github.com/repos/aquasecurity/trivy/releases/latest")
		if verCode == 0 {
			if tag, ok := parseTrivyTag(verOut); ok {
				trivyVer = tag
				log.Printf("ensureTools: latest trivy from GitHub API: v%s", tag)
			} else {
				// Say WHY, and say which version is actually being used, so the
				// next reader is not left with a silent pin.
				log.Printf("ensureTools: GitHub API response had no usable tag_name (v%s pinned) - not treating an unvalidated string as a version", trivyVer)
			}
		}
		// Asset naming: trivy_{ver}_Linux-{64bit|ARM64}.tar.gz
		dlURL := fmt.Sprintf("https://github.com/aquasecurity/trivy/releases/download/v%s/trivy_%s_Linux-%s.tar.gz", trivyVer, trivyVer, archStr)
		if installTrivyFromReleaseWith(env, dlURL) {
			log.Printf("ensureTools: trivy installed via GitHub Releases v%s", trivyVer)
			trivyFound = true
		} else {
			log.Printf("ensureTools: trivy GitHub download failed")
		}
	}

	if !osqueryFound && env.MirrorOsqueryDeb != nil {
		// The server mirror first: it is the only source that works on an
		// air-gapped Debian/Ubuntu host, where apt has no osquery package and
		// the public .deb is refused by AG-009 without an operator signing key.
		if path, ok := env.MirrorOsqueryDeb(); ok {
			log.Printf("ensureTools: installing osquery from the VMR server mirror...")
			if installOsqueryFromMirroredDebWith(env, path) {
				log.Printf("ensureTools: osquery installed from the server mirror")
				osqueryFound = true
			} else {
				log.Printf("ensureTools: osquery server-mirror install failed - falling back")
			}
			_ = os.Remove(path)
		}
	}

	if !osqueryFound {
		log.Printf("ensureTools: installing osquery...")
		if env.Run("apt-get", []string{"install", "-y", "osquery"}, 300*time.Second) == nil {
			log.Printf("ensureTools: osquery installed via apt")
			osqueryFound = true
		} else {
			// Direct download from pkg.osquery.io (NOT the broken S3 repo)
			archStr := "amd64"
			if runtime.GOARCH == "arm64" {
				archStr = "arm64"
			}
			dlURL := fmt.Sprintf("https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_%s.deb", archStr)
			if installOsqueryFromDirectDebWith(env, dlURL) {
				log.Printf("ensureTools: osquery installed via direct .deb")
				osqueryFound = true
			} else {
				log.Printf("ensureTools: osquery direct .deb install failed")
			}
		}
	}
	return trivyFound, osqueryFound
}

// installTrivyFromReleaseWith is privileged staging SITE 1 of 4: fetch the
// upstream scanner tarball into a private per-attempt directory and extract the
// binary from THAT path into /usr/local/bin.
//
// The directory is created here rather than passed in, deliberately: if the
// caller chose the directory the "the site stages privately" claim would be
// unfalsifiable from a test, because a planner handed any directory at all
// always produces a path inside it. Creating it here is what makes the staging
// observable, and it is the reason env carries TempBase instead of a directory.
//
// The directory is removed on EVERY exit path, including a failed fetch: a
// half-written tarball nobody else can read is still a file the next attempt
// has to reason about, and this agent re-runs provisioning on every boot.
func installTrivyFromReleaseWith(env aptToolEnv, dlURL string) bool {
	if env.Run == nil {
		log.Printf("ensureTools: trivy install skipped - no executor was supplied")
		return false
	}
	dir, derr := privateStagingDir(env.TempBase)
	if derr != nil {
		log.Printf("ensureTools: trivy private staging refused: %v", derr)
		return false
	}
	defer os.RemoveAll(dir)
	steps, serr := trivyReleaseSteps(dir, dlURL)
	if serr != nil {
		log.Printf("ensureTools: trivy staging refused: %v", serr)
		return false
	}
	// AG-009: the switch AND the operator's signed pin list are read BEFORE the
	// fetch, not after, so a refused fallback never reaches the internet at all.
	// publicFallbackPermit still answers the wave-3 switch refusal itself and
	// unchanged; what it adds on top is that an enabled fallback with no signed
	// manifest is refused too, so enabling it is no longer one boolean.
	if perr := publicFallbackPermit("trivy", dlURL); perr != nil {
		return false
	}
	// AND THE ANNOUNCEMENT IS BELOW THE GATE. It used to sit above this check,
	// so a host with VMR_AGENT_PUBLIC_FALLBACK=refuse logged "Downloading trivy
	// from the public source" and then, fourteen lines later, declared that no
	// bytes had been fetched - a download claimed and contradicted in the same
	// log, to the operator who disabled it precisely to stop that. The wave-3
	// change had already moved this identical line inside the gate on both
	// Windows sites; this is the same fix for the same sentence on the two
	// Debian sites, so the four provisioning sites no longer disagree.
	log.Printf("Downloading trivy from the public source (server mirror had none)...")
	// The FETCH leg only. The consumer legs (tar, chmod) must not run against a
	// file this agent cannot account for.
	if err := runDebToolSteps(env.Run, steps[:1]); err != nil {
		log.Printf("ensureTools: trivy fetch failed: %v", err)
		return false
	}
	if aerr := publicFallbackAcceptVerified("trivy", dlURL, mustStagePath(dir, trivyStagedFileName)); aerr != nil {
		return false
	}
	return runDebToolSteps(env.Run, steps[1:]) == nil
}

// installOsqueryFromMirroredDebWith installs a .deb the server mirror already
// staged (and whose sha256 fetchOsqueryDebFromServer verified). It is NOT the
// public-fallback path: no URL is fetched here, so the AG-009 public gate does
// not apply. A dependency fix-up is attempted after dpkg; a failure there is
// logged but does not undo the installed package (dpkg has committed it).
func installOsqueryFromMirroredDebWith(env aptToolEnv, path string) bool {
	if env.Run == nil || strings.TrimSpace(path) == "" {
		return false
	}
	if err := env.Run("dpkg", []string{"-i", path}, 180*time.Second); err != nil {
		log.Printf("ensureTools: osquery dpkg -i failed: %v", err)
		return false
	}
	if err := env.Run("apt-get", []string{"install", "-y", "-f"}, 180*time.Second); err != nil {
		log.Printf("ensureTools: osquery dependency fix-up failed (package is installed): %v", err)
	}
	return true
}

// installOsqueryFromDirectDebWith is privileged staging SITE 2 of 4: fetch the
// .deb into a private per-attempt directory and install it from there, then let
// the manager resolve dependencies. Same contract as site 1 - the directory is
// created here, and removed on every exit path.
func installOsqueryFromDirectDebWith(env aptToolEnv, dlURL string) bool {
	if env.Run == nil {
		log.Printf("ensureTools: osquery install skipped - no executor was supplied")
		return false
	}
	dir, derr := privateStagingDir(env.TempBase)
	if derr != nil {
		log.Printf("ensureTools: osquery private staging refused: %v", derr)
		return false
	}
	defer os.RemoveAll(dir)
	steps, serr := osqueryDirectDebSteps(dir, dlURL)
	if serr != nil {
		log.Printf("ensureTools: osquery staging refused: %v", serr)
		return false
	}
	// AG-009: same switch, same signed-manifest requirement, same ordering and
	// same reason as the trivy site above.
	if perr := publicFallbackPermit("osquery", dlURL); perr != nil {
		return false
	}
	if err := runDebToolSteps(env.Run, steps[:1]); err != nil {
		log.Printf("ensureTools: osquery fetch failed: %v", err)
		return false
	}
	if aerr := publicFallbackAcceptVerified("osquery", dlURL, mustStagePath(dir, osqueryStagedFileName)); aerr != nil {
		return false
	}
	return runDebToolSteps(env.Run, steps[1:]) == nil
}

// --- AG-009: the operator-signed public-tool manifest ---------------------
//
// WHAT THIS IS. An operator-supplied, Ed25519-signed PIN LIST: the exact URLs
// this host may fetch a public artifact from, and the exact sha256 each is
// allowed to be. Every public download-and-execute site consults it BEFORE the
// fetch and re-checks the bytes against it AFTER the fetch.
//
// WHY IT IS THE SMALLEST HONEST VERSION OF THE ROW. `VMR_AGENT_PUBLIC_FALLBACK`
// on its own is a single boolean that turns an endpoint into an executor of
// whatever an unauthenticated network hands back - and the trivy VERSION is
// scraped from api.github.com, so the attacker chooses which build is fetched,
// not merely its bytes. Pinning the URL closes that half too: an attacker who
// answers the release probe may steer the version, but the URL they steer to
// has to be a line the operator signed, and the bytes that come back have to
// hash to the digest on that line. What they keep is the ability to make the
// host re-download an approved build; what they lose is the ability to decide
// what that build contains.
//
// WHICH HALF OF THE KEY THE AGENT HOLDS, and why it is the public half.
// `VMR_AGENT_PUBLIC_FALLBACK_KEY` names the operator's ARTIFACT-SIGNING key -
// the same key whose private half produced the manifest signature - and the
// agent keeps only its public half. Shipping the private half to every
// enrolled host would mean one compromised host can sign a manifest the whole
// fleet then trusts, which is a worse version of the defect this row is
// closing rather than a fix for it.
//
// EVERY MISSING THING IS A REFUSAL, NEVER A FALLBACK. No key, no manifest, an
// unreadable key, a signature that does not verify, an entry for a different
// URL, a digest that does not match: each is a refusal with its own reason,
// counted, and named in the log. There is no branch in this section that
// returns "allowed" without a signature that verified over a digest list that
// named this exact URL. A verifier that returns true when it found nothing to
// verify is the most dangerous shape this codebase can ship, because it looks
// like verification in a log line.

const (
	// publicFallbackKeyEnvVar names the operator's artifact-signing PUBLIC key.
	// It is REQUIRED by the enabled path: without it there is nothing to verify
	// a downloaded artifact against, and "nothing to verify against" is a
	// refusal, not a licence.
	publicFallbackKeyEnvVar = "VMR_AGENT_PUBLIC_FALLBACK_KEY"
	// publicFallbackManifestEnvVar names the signed pin list itself.
	publicFallbackManifestEnvVar = "VMR_AGENT_PUBLIC_FALLBACK_MANIFEST"

	// publicToolManifestMagic is the first line of a manifest, and it is CHECKED
	// rather than skipped, so a file that merely happens to be pointed at - a
	// shell profile, a package list - is refused instead of being scanned for
	// lines that look like pins.
	publicToolManifestMagic = "vmr-agent-public-tool-manifest v1"
	// publicToolManifestSigPrefix marks the single trailing signature line.
	publicToolManifestSigPrefix = "ed25519-signature"

	// publicToolManifestMaxBytes bounds what the agent will read into memory.
	// A pin list for five tools is a few hundred bytes; a multi-megabyte one is
	// a mistake or an attack, and a hostile local file should not be able to
	// make provisioning expensive.
	publicToolManifestMaxBytes = 1 << 20
)

// publicToolManifest is a SIGNATURE-VERIFIED pin list: the URLs this host may
// fetch a public artifact from, and the exact sha256 each is allowed to be.
//
// There is deliberately no way to construct one of these without a signature
// that verified, so a caller cannot assemble an approving manifest in memory
// and hand it to the gate. The zero value does not "approve nothing and
// therefore allow": an unparsed manifest is an error, never an entry.
type publicToolManifest struct {
	entries map[string][]string
	keyFP   string
}

// approvedDigests is the set of sha256 hex digests this manifest pins for one
// URL. It is a set on purpose: a URL may be approved for more than one build
// (an operator re-pinning), and the refusal message needs to name what was
// expected.
func (m *publicToolManifest) approvedDigests(rawURL string) []string {
	if m == nil {
		return nil
	}
	return m.entries[rawURL]
}

// approves is the whole trust decision, in one place: an exact URL match AND
// an exact digest match. There is no prefix, wildcard or "closest match"
// branch, because every one of those is a way for a signed document about
// artifact A to authorise artifact B.
func (m *publicToolManifest) approves(rawURL, digest string) bool {
	for _, want := range m.approvedDigests(rawURL) {
		if want == digest {
			return true
		}
	}
	return false
}

// publicFallbackPermit is the PRE-FETCH half of the gate, and it is the half
// that keeps a refused host off the network entirely: it answers before the
// first byte moves, so an unpinned URL is never even requested.
//
// The env switch is still read first and still owns its own refusal, so the
// wave-3 operator switch keeps the exact sentence and counter it had.
func publicFallbackPermit(tool, rawURL string) error {
	if perr := publicFallbackPolicy(); perr != nil {
		publicFallbackRefuse(tool, perr)
		return perr
	}
	m, err := loadPublicToolManifest()
	if err != nil {
		return publicFallbackRefuse(tool, err)
	}
	if len(m.approvedDigests(rawURL)) == 0 {
		return publicFallbackRefuse(tool, fmt.Errorf(
			"the operator's signed manifest approves NO artifact for %s, so nothing this URL returns "+
				"can be verified. This is a REFUSAL, not a fallback: an unpinned URL is exactly the "+
				"unauthenticated download this gate exists to stop", rawURL))
	}
	return nil
}

// publicFallbackAcceptVerified is the POST-FETCH half. It re-reads the
// manifest rather than carrying the pre-fetch one forward, because the file is
// operator-supplied local state and re-reading costs nothing; the threat this
// row is about is the network, not a race on a file the operator placed.
//
// The digest is measured from the STAGED FILE - the exact path the privileged
// consumer is about to read - and never from anything the downloader claimed
// about it, for the same reason publicfallback.go hashes the file.
func publicFallbackAcceptVerified(tool, rawURL, path string) error {
	m, err := loadPublicToolManifest()
	if err != nil {
		return publicFallbackRefusedStaged(tool, err)
	}
	sum, err := hashFileSHA256(path)
	if err != nil {
		return publicFallbackRefusedStaged(tool, fmt.Errorf(
			"the staged artifact could not be hashed, so nothing about it can be accounted for: %w", err))
	}
	if n := fileSizeOrZero(path); n > publicToolMaxDownloadBytes {
		return publicFallbackRefusedStaged(tool, fmt.Errorf(
			"the staged artifact is %d bytes, over the %d-byte public-tool cap; refusing before the "+
				"privileged consumer reads it", n, publicToolMaxDownloadBytes))
	}
	if !m.approves(rawURL, sum) {
		return publicFallbackRefusedStaged(tool, fmt.Errorf(
			"the bytes staged for %s hash to sha256:%s, which the operator's signed manifest does NOT "+
				"approve for that URL (pinned: %s)", rawURL, sum, strings.Join(m.approvedDigests(rawURL), ", ")))
	}
	// The accounting lives HERE rather than in a call to publicFallbackFetched,
	// and the reason is that publicFallbackFetched's episode ends with the
	// sentence "The bytes are UNVERIFIED against any signature". That sentence
	// was true when it was written and is FALSE here. Logging a verified fetch
	// through a helper that says it is unverified would put a contradiction in
	// the operator's only record of which bytes their host executed, so the
	// count, the per-tool tally and the log line are produced together and say
	// what is actually true.
	atomic.AddInt64(&publicFallbackTaken, 1)
	publicFallbackCountsMu.Lock()
	publicFallbackCounts[tool]++
	total := publicFallbackCounts[tool]
	publicFallbackCountsMu.Unlock()
	log.Printf("AG-009: public fallback TAKEN for %s - url=%s sha256:%s bytes=%d VERIFIED against the "+
		"operator's signed manifest (key %s; %d digest(s) pinned for this URL). The bytes are "+
		"signature-verified and were executed exactly as pinned. (this tool %d time(s) on this host, "+
		"%d fallback fetch(es) total)", tool, rawURL, sum, fileSizeOrZero(path), m.keyFP,
		len(m.approvedDigests(rawURL)), total, atomic.LoadInt64(&publicFallbackTaken))
	return nil
}

// publicFallbackRefusedStaged is the POST-FETCH refusal, and it is a separate
// function from publicFallbackRefuse for one reason: that helper's sentence is
// "No bytes were fetched and nothing was executed", which is FALSE here. The
// bytes WERE fetched; they were not executed. The honest report says so,
// because the only difference between the two cases is whether this host
// reached the internet at all, which is exactly what an operator reading the
// log needs to know.
//
// It shares the counter and the greppable prefix with the pre-fetch refusal so
// one search finds both, and it keeps the two sentences distinguishable.
func publicFallbackRefusedStaged(tool string, cause error) error {
	atomic.AddInt64(&publicFallbackRefusals, 1)
	log.Printf("AG-009: public fallback REFUSED for %s - %v. The bytes WERE fetched and are being "+
		"discarded; nothing was executed. (refusals on this host so far: %d)", tool, cause,
		atomic.LoadInt64(&publicFallbackRefusals))
	return cause
}

// loadPublicToolManifest reads, signature-verifies and parses the operator's
// pin list. It returns a manifest only when ed25519.Verify has returned true
// over the exact bytes on disk; every other outcome is an error that names
// which of those steps failed.
func loadPublicToolManifest() (*publicToolManifest, error) {
	keyPath := strings.TrimSpace(os.Getenv(publicFallbackKeyEnvVar))
	if keyPath == "" {
		return nil, fmt.Errorf(
			"%s is not set, so there is no key to verify a public artifact against and nothing "+
				"downloaded from the internet can be trusted. This is a REFUSAL, not a fallback: "+
				"provision the tool from the VMR server mirror, or set %s to the operator's "+
				"artifact-signing PUBLIC key and %s to the manifest it signs",
			publicFallbackKeyEnvVar, publicFallbackKeyEnvVar, publicFallbackManifestEnvVar)
	}
	key, err := readPublicToolManifestKey(keyPath)
	if err != nil {
		return nil, err
	}
	manifestPath := strings.TrimSpace(os.Getenv(publicFallbackManifestEnvVar))
	if manifestPath == "" {
		return nil, fmt.Errorf(
			"%s is not set, so no signed pin list names the artifacts this host may execute. This "+
				"is a REFUSAL, not a fallback: with no list there is nothing to verify the fetched "+
				"bytes against, and a host with no key material must not download executables",
			publicFallbackManifestEnvVar)
	}
	body, sig, err := splitPublicToolManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, body, sig) {
		return nil, fmt.Errorf(
			"the manifest at %s is NOT signed by the key at %s (the signature does not verify over "+
				"its own body). Refusing rather than falling back to an unsigned download",
			manifestPath, keyPath)
	}
	m, err := parsePublicToolManifest(body, publicToolManifestKeyFingerprint(key))
	if err != nil {
		return nil, fmt.Errorf("the manifest at %s is signed but unusable: %w", manifestPath, err)
	}
	return m, nil
}

// readPublicToolManifestKey loads the operator's public key. An unreadable or
// malformed key is a REFUSAL, never "verify nothing and continue": the shape of
// that failure is a verifier returning true about an absence.
func readPublicToolManifestKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the artifact-signing key at %s could not be read (%v); refusing "+
			"rather than skipping verification", path, err)
	}
	key, err := decodePublicToolManifestKey(raw)
	if err != nil {
		return nil, fmt.Errorf("the artifact-signing key at %s is %v; refusing rather than "+
			"skipping verification", path, err)
	}
	return key, nil
}

// decodePublicToolManifestKey accepts the raw 32 bytes, or the same bytes hex
// or base64 encoded - the three shapes an operator actually has on disk. It
// returns an error for anything else, and the caller turns that error into a
// refusal.
func decodePublicToolManifestKey(raw []byte) (ed25519.PublicKey, error) {
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	text := strings.TrimSpace(string(raw))
	if len(text) == ed25519.PublicKeySize*2 {
		if b, err := hex.DecodeString(text); err == nil {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(text); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, fmt.Errorf("not a %d-byte Ed25519 public key in raw, hex or base64 form (got %d bytes)",
		ed25519.PublicKeySize, len(raw))
}

// publicToolManifestKeyFingerprint is what the log names instead of the key, so
// an operator can tell WHICH signing key a fetch was verified against without
// the agent printing key material into its log.
func publicToolManifestKeyFingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return "ed25519:" + hex.EncodeToString(sum[:6])
}

// splitPublicToolManifest separates the signed body from the single trailing
// signature line.
//
// The body is every byte on disk BEFORE the signature line - not a
// re-serialisation of the parsed document. A verifier that hashes a canonical
// form it built itself is verifying its own parser, so the bytes the operator
// signed are the bytes that must be checked.
func splitPublicToolManifest(path string) (body, sig []byte, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("the signed manifest at %s could not be read (%v); refusing "+
			"rather than skipping verification", path, err)
	}
	if len(raw) > publicToolManifestMaxBytes {
		return nil, nil, fmt.Errorf("the manifest at %s is %d bytes, over the %d-byte bound a pin "+
			"list needs; refusing rather than reading it", path, len(raw), publicToolManifestMaxBytes)
	}
	lines := bytes.Split(raw, []byte("\n"))
	last := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if len(bytes.TrimSpace(lines[i])) > 0 {
			last = i
			break
		}
	}
	if last < 0 {
		return nil, nil, fmt.Errorf("the manifest at %s is EMPTY: there is no signed body and no "+
			"signature, so there is nothing to verify", path)
	}
	sigLine := string(bytes.TrimSpace(lines[last]))
	if !strings.HasPrefix(sigLine, publicToolManifestSigPrefix) {
		return nil, nil, fmt.Errorf("the manifest at %s has no %q line; an unsigned pin list is not "+
			"a pin list, and treating one as approved would be a verifier returning true about an "+
			"absence", path, publicToolManifestSigPrefix+" <base64url>")
	}
	offset := 0
	for i := 0; i < last; i++ {
		offset += len(lines[i]) + 1
	}
	encoded := strings.TrimSpace(strings.TrimPrefix(sigLine, publicToolManifestSigPrefix))
	sig, err = base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("the signature on the manifest at %s is not a %d-byte Ed25519 "+
			"signature in base64url form", path, ed25519.SignatureSize)
	}
	return raw[:offset], sig, nil
}

// parsePublicToolManifest turns a verified body into pins. Every malformed
// line refuses the WHOLE manifest rather than being skipped: a skipped line is
// a pin the operator believes is in force and is not, which is the same class
// of defect as a missing one.
func parsePublicToolManifest(body []byte, keyFP string) (*publicToolManifest, error) {
	lines := strings.Split(string(body), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != publicToolManifestMagic {
		return nil, fmt.Errorf("it does not begin with %q", publicToolManifestMagic)
	}
	m := &publicToolManifest{entries: map[string][]string{}, keyFP: keyFP}
	pins := 0
	for i, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "sha256" {
			return nil, fmt.Errorf("line %d is not `sha256 <64-hex> <url>`: %q", i+2, line)
		}
		if len(fields[1]) != sha256.Size*2 {
			return nil, fmt.Errorf("line %d has a %d-character digest, want %d", i+2, len(fields[1]), sha256.Size*2)
		}
		if _, err := hex.DecodeString(fields[1]); err != nil {
			return nil, fmt.Errorf("line %d has a digest that is not hex: %q", i+2, fields[1])
		}
		u, err := url.Parse(fields[2])
		if err != nil {
			return nil, fmt.Errorf("line %d has an unparseable URL %q: %v", i+2, fields[2], err)
		}
		if err := requirePublicToolURL(u); err != nil {
			return nil, fmt.Errorf("line %d pins a URL the public-tool policy would refuse anyway: %v", i+2, err)
		}
		m.entries[fields[2]] = append(m.entries[fields[2]], strings.ToLower(fields[1]))
		pins++
	}
	if pins == 0 {
		return nil, fmt.Errorf("it pins no artifact at all, so every lookup would miss and a miss " +
			"must not be read as approval")
	}
	return m, nil
}

// --- Red Hat (dnf/yum) scanner provisioning ------------------------------
//
// Trivy is not packaged for every Red Hat-family host, so the fallback adds
// the upstream repository and installs the package. Those are TWO operations
// with two different failure modes, and they used to be written as ONE command
// string joined by `&&`, handed to a helper that calls exec.Command directly
// (it splits on whitespace and never starts a shell).
//
// What that actually did, precisely: `&&` reached dnf as a LITERAL ARGUMENT, so
// the whole thing was ONE `dnf config-manager --add-repo <url> && dnf install
// -y trivy` invocation. dnf rejects the unknown positional arguments, exits
// non-zero, and neither the repository nor the package was ever applied. The
// fallback was therefore inert on every Red Hat-family host that had no server
// mirror - the host kept reporting "trivy=false" with no diagnosis, and the
// only visible symptom was a log line truncated to 200 characters.
//
// A second, latent defect sat behind it: `trivyFound` was set from that exit
// code ALONE, with nothing checking that a scanner existed. Any variant that
// exited 0 - a repository that was already present, a manager that accepted the
// junk arguments quietly - would have reported a provisioned scanner that did
// not exist.
//
// Two rules follow, and both are load-bearing:
//   - each step is its own argv array, validated before it runs, and the
//     install step only runs after the repository step succeeded;
//   - "scanner provisioned" is an ARTIFACT claim, not an exit-code claim.
//
// linuxArgvRunner is the ONE executor for every install step on a Linux host.
// It applies the privilege prefix and the timeout and never assembles a
// command string.
func linuxArgvRunner(isRoot, hasSudo bool) func(name string, args []string, timeout time.Duration) error {
	return func(name string, args []string, timeout time.Duration) error {
		argv := make([]string, 0, len(args)+3)
		argv = append(argv, name)
		argv = append(argv, args...)
		if !isRoot {
			if !hasSudo {
				return fmt.Errorf("not root and no sudo on PATH - cannot run %s", name)
			}
			argv = append([]string{"sudo", "-n"}, argv...)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		// AG-014: same containment as runCmdFullEnv, and the same reason. A
		// timed-out `dnf install` here used to kill only dnf itself and leave
		// the rpm child running against the rpm database lock.
		configureProcessTree(cmd)
		// AG-028: the same stop-scope handshake as runCmdFullEnv. Every Linux
		// provisioning step goes through this runner, so without it a
		// `systemctl stop` during a cold `dnf install` abandoned the whole
		// provisioning sequence with its rpm children still running.
		scopeID := hostStopScope.attach(cmd)
		if err := cmd.Start(); err != nil {
			hostStopScope.release(scopeID)
			return err
		}
		defer hostStopScope.release(scopeID)
		if hostStopScope.started(scopeID, cmd) {
			terminateProcessTree(cmd)
			return fmt.Errorf("%s cancelled: the agent is stopping for maintenance (outcome unknown)", name)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		finished := func(err error) error {
			if err != nil {
				return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, truncate(out.String(), 200))
			}
			return nil
		}
		select {
		case err := <-done:
			return finished(err)
		case <-hostStopScope.stoppedCh():
			// The executor owns its child's death, for the reason in
			// runCmdFullEnv's stop branch: one owner per outcome. A step that
			// finished microseconds before the stop arrived did finish, and
			// reporting a cancellation there would send an operator to re-run a
			// provisioning step that already succeeded.
			select {
			case err := <-done:
				return finished(err)
			default:
			}
			found := terminateProcessTree(cmd)
			select {
			case err := <-done:
				if !found {
					return finished(err)
				}
			case <-time.After(processTreeKillWait):
			}
			return fmt.Errorf("%s cancelled: the agent is stopping for maintenance (outcome unknown)", name)
		case <-time.After(timeout):
			terminateProcessTree(cmd)
			return fmt.Errorf("%s timed out after %s", name, timeout)
		}
	}
}

// redHatStepTimeout is the budget for one Red Hat provisioning step. A cold
// `dnf install trivy` on a first-touch metadata cache is minutes, not seconds.
const redHatStepTimeout = 600 * time.Second

// trivyRepoURL is the repository definition published by the upstream project.
// It is a constant, and redHatRepoStep validates it anyway: dnf/yum writes
// whatever this points at into /etc/yum.repos.d and trusts it afterwards.
const trivyRepoURL = "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/trivy.repo"

// RedHatStage names WHICH provisioning step failed. "the provisioning failed"
// is not a diagnosis: a repository step that never added the repo and an
// install step that found no candidate are different operator problems.
type RedHatStage string

const (
	// RedHatStageManager: no usable Red Hat manager, or the step would have
	// been built from something that is not a manager.
	RedHatStageManager RedHatStage = "manager"
	// RedHatStageRepository: the repository definition could not be added.
	RedHatStageRepository RedHatStage = "repository"
	// RedHatStageInstall: the package could not be installed.
	RedHatStageInstall RedHatStage = "install"
	// RedHatStageVerify: both steps reported success but there is no scanner.
	RedHatStageVerify RedHatStage = "verify"
)

// RedHatProvisioningError is the TYPED provisioning failure. Typed because the
// caller has to be able to tell "retry later" (repository unreachable) from
// "this host will never get a scanner this way" (no manager), and an
// untyped fmt.Errorf string is a field report, not a state machine.
type RedHatProvisioningError struct {
	Stage   RedHatStage
	Manager string
	Err     error
}

func (e *RedHatProvisioningError) Error() string {
	return fmt.Sprintf("scanner provisioning: %s step failed (%s): %v", e.Stage, e.Manager, e.Err)
}

func (e *RedHatProvisioningError) Unwrap() error { return e.Err }

// redHatStep is one argv call, recorded so a caller can report what ran.
type redHatStep struct {
	Name string
	Args []string
}

// redHatProvisioning is the CAPABILITY result. Healthy is true only after both
// argv steps succeeded AND the binary resolved; Healthy: false with an empty
// Binary is the correct answer for a host with no scanner, and it is what the
// old exit-code claim got wrong.
type redHatProvisioning struct {
	Manager string
	Steps   []redHatStep
	Binary  string
	Healthy bool
}

// redHatProvisionEnv is everything the Red Hat fallback needs, injected so the
// argv steps and the health verdict are testable without a package manager, a
// network, or an installed scanner. Run must execute one argv call directly
// and must NOT start a shell; Verify must resolve the scanner the way runTrivy
// does and report whether it is really there.
type redHatProvisionEnv struct {
	Manager string
	Run     func(name string, args ...string) error
	Verify  func() (string, bool)
}

// redHatManager picks the Red Hat manager from probe results: dnf, then yum,
// "" when neither exists. Pure helper so it is unit-testable.
func redHatManager(hasDnf, hasYum bool) string {
	if hasDnf {
		return "dnf"
	}
	if hasYum {
		return "yum"
	}
	return ""
}

// redHatArgvToken reports why one argv element cannot be guaranteed to arrive
// as exactly ONE argument, or nil when it can.
//
// The rule is a character WHITELIST rather than a search for `&&`. There is no
// shell anywhere on this path, so the tokens worth catching are precisely the
// ones a command STRING could smuggle in: whitespace (a `strings.Fields` split
// could not have carried a quoted one), quoting, `$`, a backtick, `;`, `|`,
// `&`, `<`, `>`, a newline or NUL. Searching for a fixed operator list would
// pass every operator that is not on it.
//
// It is deliberately stricter than safeShellToken, which exists for values
// interpolated INTO a command string and so must reject `/` and `:`; here those
// are ordinary in a URL, and a token that survives this is handed to
// exec.Command with no shell in the picture. The cost is that a future
// repository URL needing a query string has to widen the whitelist deliberately
// - fail-closed, and visible, beats a guard that quietly stops guarding.
func redHatArgvToken(s string) error {
	if s == "" {
		return fmt.Errorf("empty argument")
	}
	for i, c := range s {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == '+' || c == '/' || c == ':' ||
			c == '@' || c == '=' || c == '%' || c == ','
		if !ok {
			return fmt.Errorf("argument %d holds %q, which a command string could have read as syntax", i, string(c))
		}
	}
	return nil
}

// validateRedHatArgv is the boundary check every step passes immediately
// before it runs, so the invariant "no shell operator reaches argv" is
// enforced where the process is created rather than only by construction.
func validateRedHatArgv(name string, args []string) error {
	if err := redHatArgvToken(name); err != nil {
		return fmt.Errorf("executable rejected: %v", err)
	}
	if len(args) == 0 {
		return fmt.Errorf("no arguments")
	}
	for i, a := range args {
		if err := redHatArgvToken(a); err != nil {
			return fmt.Errorf("argument %d rejected: %v", i, err)
		}
	}
	return nil
}

// redHatRepoStep builds the repository-configuration argv for one manager.
func redHatRepoStep(mgr, repoURL string) (string, []string, error) {
	if mgr != "dnf" && mgr != "yum" {
		return "", nil, fmt.Errorf("not a Red Hat package manager: %q", mgr)
	}
	if !strings.HasPrefix(repoURL, "https://") {
		return "", nil, fmt.Errorf("repository URL must be https")
	}
	name, args := mgr, []string{"config-manager", "--add-repo", repoURL}
	if err := validateRedHatArgv(name, args); err != nil {
		return "", nil, err
	}
	return name, args, nil
}

// redHatInstallStep builds the package-install argv for one manager.
func redHatInstallStep(mgr, pkg string) (string, []string, error) {
	if mgr != "dnf" && mgr != "yum" {
		return "", nil, fmt.Errorf("not a Red Hat package manager: %q", mgr)
	}
	name, args := mgr, []string{"install", "-y", pkg}
	if err := validateRedHatArgv(name, args); err != nil {
		return "", nil, err
	}
	return name, args, nil
}

// provisionTrivyRedHatWithExec provisions the scanner as two validated argv
// steps and reports the CAPABILITY result. It is the test seam: the injected
// Run records (name, args) instead of starting a package manager, and the
// injected Verify stands in for the real binary lookup, so the argv shape, the
// stop-on-first-failure ordering and the health verdict are all observable
// without a Red Hat host.
//
// The steps are ordered, not short-circuited by luck: the install step is only
// reached when the repository step returned nil, so a repository that never
// got added cannot produce an install attempt against a stale repo list.
func provisionTrivyRedHatWithExec(env redHatProvisionEnv) (redHatProvisioning, error) {
	res := redHatProvisioning{Manager: env.Manager}
	step := func(name string, args []string) error {
		if err := validateRedHatArgv(name, args); err != nil {
			return err
		}
		res.Steps = append(res.Steps, redHatStep{Name: name, Args: append([]string(nil), args...)})
		if env.Run == nil {
			return fmt.Errorf("no executor configured")
		}
		return env.Run(name, args...)
	}

	repoName, repoArgs, err := redHatRepoStep(env.Manager, trivyRepoURL)
	if err != nil {
		return res, &RedHatProvisioningError{Stage: RedHatStageManager, Manager: env.Manager, Err: err}
	}
	if err := step(repoName, repoArgs); err != nil {
		return res, &RedHatProvisioningError{Stage: RedHatStageRepository, Manager: env.Manager, Err: err}
	}
	instName, instArgs, err := redHatInstallStep(env.Manager, "trivy")
	if err != nil {
		return res, &RedHatProvisioningError{Stage: RedHatStageInstall, Manager: env.Manager, Err: err}
	}
	if err := step(instName, instArgs); err != nil {
		return res, &RedHatProvisioningError{Stage: RedHatStageInstall, Manager: env.Manager, Err: err}
	}
	// Artifact verification is what makes Healthy true. A package manager that
	// exits 0 has not been shown to have installed a scanner, and treating that
	// exit code as proof is how a broken repository read as a provisioned
	// scanner on every Red Hat host.
	if env.Verify == nil {
		return res, &RedHatProvisioningError{Stage: RedHatStageVerify, Manager: env.Manager, Err: fmt.Errorf("no artifact verification configured")}
	}
	bin, ok := env.Verify()
	if !ok || bin == "" {
		return res, &RedHatProvisioningError{Stage: RedHatStageVerify, Manager: env.Manager, Err: fmt.Errorf("trivy is still unresolvable after a successful %s install", env.Manager)}
	}
	res.Binary = bin
	res.Healthy = true
	return res, nil
}

// provisionTrivyRedHat is the production entry point: the real manager probe,
// the real sudo-aware direct-argv runner, and the same binary resolution
// runTrivy performs. No shell is involved in any of it.
func provisionTrivyRedHat(cfg Config, isRoot, hasSudo bool) (redHatProvisioning, error) {
	_, dnfErr := exec.LookPath("dnf")
	_, yumErr := exec.LookPath("yum")
	execStep := linuxArgvRunner(isRoot, hasSudo)
	return provisionTrivyRedHatWithExec(redHatProvisionEnv{
		Manager: redHatManager(dnfErr == nil, yumErr == nil),
		Run:     func(name string, args ...string) error { return execStep(name, args, redHatStepTimeout) },
		Verify:  func() (string, bool) { b := findTrivyBin(cfg); return b, b != "" },
	})
}

// mustStagePath is the staged artifact's path inside a private directory that
// was just created for this attempt. It re-derives the path with the SAME helper
// the step builder used rather than restating the join, because the two are
// required to be the same path: the consumer is going to read it, and a mismatch
// would mean accounting for one file while executing another.
func mustStagePath(dir, name string) string {
	p, err := privateStagedPath(dir, name)
	if err != nil {
		// privateStagingDir already created dir with 0700, so this cannot fail in
		// the sequence above. If it ever does, returning the plain join makes the
		// accounting read the file that is actually there - the safe direction,
		// and strictly better than skipping the accounting.
		log.Printf("AG-009: staged path for %s could not be re-derived (%v); accounting against the plain join", name, err)
		return filepath.Join(dir, name)
	}
	return p
}

// httpDownloadFile fetches url to dst (atomic via .tmp). Pure Go: pre-1803
// Windows builds ship neither curl.exe nor tar.exe, so shelling out fails there.
// PUBLIC-fallback transport only (GitHub releases, osquery.io): plain client
// with system roots — never the VMR pin (it fails closed on public chains).
// publicToolMaxDownloadBytes caps a PUBLIC-FALLBACK tool download. The real
// artifacts are tens of megabytes (a Windows Trivy ZIP is ~40MB, the osquery
// MSI ~100MB), so half a gigabyte is generous; a body past it is a rogue or
// misconfigured endpoint, and the previous contract had no cap at all.
const publicToolMaxDownloadBytes int64 = 512 << 20

// publicToolOrigins is the allow-list a PUBLIC-FALLBACK download may be
// redirected to. AG-009: the call sites build literal https URLs on
// github.com / pkg.osquery.io, but the client followed redirects anywhere, so
// the artifact actually fetched was whatever host the 302 chain named.
//
// The release-asset hosts are here because GitHub serves release downloads from
// them; excluding them would break provisioning on every host that needs the
// fallback, so the list is the honest set rather than "github.com alone".
// Loopback is allowed for the same reason it is allowed for the scheme: a
// redirect to 127.0.0.1 gains an attacker nothing they do not already have.
var publicToolOrigins = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
	"pkg.osquery.io":                       true,
}

// publicToolClient is the client for a public-fallback artifact fetch. It is
// NOT the pinned mirror client: the VMR CA pin fails closed on public chains
// and the device fingerprint header must not leak to a third party.
func publicToolClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: publicToolRedirectPolicy,
	}
}

// publicToolRedirectPolicy refuses a redirect that leaves the allow-list or
// leaves https. It is fail-CLOSED and LOUD: a refused redirect names the host,
// because a silent skip on a provisioning path reads as "the internet is down"
// and gets worked around.
func publicToolRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("public tool download refused: more than 10 redirects (%s -> %s)", via[0].URL.Host, req.URL.Host)
	}
	if err := requirePublicToolURL(req.URL); err != nil {
		return err
	}
	if !publicToolOrigins[strings.ToLower(req.URL.Hostname())] {
		return fmt.Errorf("public tool download refused: redirect to %s is not an allowed artifact origin (allowed: %s)", req.URL.Host, publicToolOriginList())
	}
	return nil
}

func publicToolOriginList() string {
	var names []string
	for h := range publicToolOrigins {
		names = append(names, h)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// requirePublicToolURL is the transport-shape half of the policy: https, except
// on loopback. Plain http to a third party would hand the download to whoever
// answers the port, and this path ends in tar -C /usr/local/bin.
func requirePublicToolURL(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if (u.Scheme == "http" || u.Scheme == "") && (host == "127.0.0.1" || host == "::1" || host == "localhost") {
		return nil
	}
	return fmt.Errorf("public tool download refused: %s uses %q; only https is accepted (loopback excepted)", u.Redacted(), u.Scheme)
}

// httpDownloadFile stages a public-fallback artifact.
//
// AG-009: the previous body of this function checked StatusCode and then
// io.Copy'd an UNBOUNDED response straight to disk, while handling 0600
// perms, fsync and atomic rename with real care - a well-built FILE contract
// that never once said what was in the file. It now routes through the same
// capped, atomic, digest-computing core the pinned mirror path uses, so the
// transport contract has ONE derivation instead of two, and it refuses a body
// over publicToolMaxDownloadBytes instead of filling the volume.
func httpDownloadFile(dst, url string, timeout time.Duration) error {
	return httpDownloadFileCapped(dst, url, timeout, publicToolMaxDownloadBytes)
}

// httpDownloadFileCapped is httpDownloadFile with the byte cap as a parameter,
// so the cap can be driven small in a test instead of generating half a
// gigabyte of body. Production always passes publicToolMaxDownloadBytes.
func httpDownloadFileCapped(dst, url string, timeout time.Duration, maxBytes int64) error {
	if err := requirePublicToolURL(mustParseAbsoluteURL(url)); err != nil {
		return err
	}
	_, err := downloadFileHashedWithClient(publicToolClient(timeout), dst, url, maxBytes)
	return err
}

// mustParseAbsoluteURL parses a URL that is already an absolute string. A parse
// failure yields a URL whose Hostname() is "", which requirePublicToolURL
// refuses - so a malformed URL is a refusal, never a bypass.
func mustParseAbsoluteURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		return &url.URL{Scheme: "invalid", Host: "unparseable:" + err.Error()}
	}
	return u
}

// msuMaxDownloadBytes caps patch-install downloads at 2GB: an MSU is far
// smaller, so anything past this is a rogue/misconfigured server or a
// resource-exhaustion attempt - fail instead of filling the disk / RAM.
const msuMaxDownloadBytes int64 = 2 * 1024 * 1024 * 1024

// downloadFileHashed fetches url to dst (atomic via .tmp) while computing
// the SHA-256 of the transferred bytes on the fly (TeeReader into the hasher
// - never buffers the whole body in RAM). Returns the lowercase hex digest.
// The copy is capped at maxBytes: exceeding it aborts with an error, leaving
// the temp file removed and nothing staged.
//
// PUBLIC-fallback transport only (task-carried msuUrl/msiUrl values can point
// at arbitrary signed hosts including vendor CDNs, plus loopback httptest
// servers in unit tests): plain client with system roots. Server-mirror
// downloads MUST use downloadFileHashedPinned (VMR pin + mTLS + fingerprint).
func downloadFileHashed(dst, url string, maxBytes int64) (string, error) {
	return downloadFileHashedWithClient(&http.Client{Timeout: 10 * time.Minute}, dst, url, maxBytes)
}

// downloadFileHashedPinned is downloadFileHashed over the pinned mirror
// client: every server-mirror download (manager/trivy/posture/package
// binaries, self-update) rides buildTransport(cfg). See pinnedMirrorClient.
func downloadFileHashedPinned(cfg Config, dst, url string, maxBytes int64) (string, error) {
	return downloadFileHashedWithClient(pinnedMirrorClient(cfg, 10*time.Minute), dst, url, maxBytes)
}

// downloadFileHashedWithClient is the shared atomic staged-download core.
func downloadFileHashedWithClient(client *http.Client, dst, url string, maxBytes int64) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return "", fmt.Errorf("GET %s: body %d bytes exceeds %d byte cap", url, resp.ContentLength, maxBytes)
	}
	tmp := dst + ".tmp"
	// 0600 + Sync before rename (same staging contract as httpDownloadFile):
	// MSU/scanner/agent binaries must never be world-readable mid-download
	// and a crash must never stage a torn prefix.
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	// Cap bytes actually read from the body; +1 lets us distinguish a body of
	// exactly maxBytes (allowed) from one that overruns the cap (rejected).
	_, copyErr := io.Copy(out, io.TeeReader(io.LimitReader(resp.Body, maxBytes+1), hasher))
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(tmp)
		return "", copyErr
	}
	if syncErr != nil {
		os.Remove(tmp)
		return "", syncErr
	}
	if closeErr != nil {
		os.Remove(tmp)
		return "", closeErr
	}
	if st, serr := os.Stat(tmp); serr == nil && st.Size() > maxBytes {
		os.Remove(tmp)
		return "", fmt.Errorf("GET %s: body exceeded %d byte cap", url, maxBytes)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return digest, nil
}

// unzipFile extracts a zip archive into dir (pure Go: tar.exe is missing on
// pre-1803 Windows). Skips directory traversal attempts. Returns entry names.
// AG-012: bounded expansion, via the same accounting the tar path uses.
func unzipFile(zipPath, dir string) ([]string, error) {
	return unzipFileBounded(zipPath, dir, defaultArchiveBudget)
}

func unzipFileBounded(zipPath, dir string, budget archiveBudget) ([]string, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var names []string
	expansion := &archiveExpansion{budget: budget}
	for _, f := range r.File {
		dest := filepath.Join(dir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(filepath.Clean(dest)+string(os.PathSeparator), filepath.Clean(dir)+string(os.PathSeparator)) {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0755); err != nil {
				return nil, err
			}
			continue
		}
		// The central directory's size is attacker-controlled, so it may only
		// REJECT early (a cheap, honest refusal before any bytes are written) -
		// copyEntry is what actually enforces the bound.
		if f.UncompressedSize64 > uint64(budget.MaxFileBytes) {
			return nil, refuse("one entry", int64(f.UncompressedSize64), budget.MaxFileBytes)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
		if err != nil {
			rc.Close()
			return nil, err
		}
		_, copyErr := expansion.copyEntry(out, rc)
		out.Close()
		rc.Close()
		if copyErr != nil {
			// A rejected entry is truncated: do not leave it looking complete.
			os.Remove(dest)
			return nil, copyErr
		}
		names = append(names, dest)
	}
	return names, nil
}

func ensureToolsWindows(trivyFound, osqueryFound bool) { // winget is the primary package manager on modern Windows
	_, wgErr := exec.LookPath("winget")
	hasWinget := wgErr == nil
	_, chErr := exec.LookPath("choco")
	hasChoco := chErr == nil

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
		// No winget/choco - download Trivy + osquery directly from GitHub Releases / osquery.io
		log.Printf("ensureTools: no winget/choco - direct download from GitHub Releases")
		dataDir := os.Getenv("ProgramData") + "\\VMR"
		_ = os.MkdirAll(dataDir, 0700)

		if !trivyFound {
			archStr := "64bit"
			if runtime.GOARCH == "arm64" {
				archStr = "arm64"
			}
			// This pin CANNOT be bumped on its own. publicFallbackPermit below
			// refuses before the first byte moves unless the operator's signed
			// manifest (VMR_AGENT_PUBLIC_FALLBACK_MANIFEST) approves THIS EXACT
			// URL, and publicFallbackAcceptVerified then refuses unless the bytes
			// hash to a digest approved for that same URL. Changing the literal
			// changes the URL, so an operator who has not re-signed gets a
			// REFUSAL - not a stale download and not a fallback, a refusal.
			//
			// The repository ships no manifest: the pin list and its ed25519 key
			// are operator local state and the private half is never shipped to
			// enrolled hosts, so there is nothing here to update in lockstep.
			//
			// Bumping this means: pick the version, fetch the asset, compute its
			// sha256, add that exact URL + digest to the operator's manifest, and
			// RE-SIGN it with their key. Until an operator does that, 0.74.0 is
			// the version that can actually be verified - which is why it reads
			// as stale beside a mirror running 0.75.0. The two are independent on
			// purpose: the mirror serves whatever the operator staged, and this is
			// the internet path used only when that mirror has nothing.
			trivyVer := "0.74.0"
			dlURL := fmt.Sprintf("https://github.com/aquasecurity/trivy/releases/download/v%s/trivy_%s_Windows-%s.zip", trivyVer, trivyVer, archStr)
			// AG-009: the switch, the signed manifest, and the accounting, on the
			// Windows site too. A refused site downloads nothing; a downloaded
			// site whose bytes are not the pinned bytes is removed and not
			// unpacked.
			if perr := publicFallbackPermit("trivy", dlURL); perr != nil {
			} else {
				log.Printf("Downloading trivy from the public source (server mirror had none)...")
				// Pure-Go download + unzip: pre-1803 Windows builds (e.g. 10240)
				// ship neither curl.exe nor tar.exe, so shelling out fails there.
				zipPath := dataDir + "\\trivy.zip"
				if derr := httpDownloadFile(zipPath, dlURL, 300*time.Second); derr != nil {
					log.Printf("Trivy download failed: %s", truncate(derr.Error(), 200))
				} else if aerr := publicFallbackAcceptVerified("trivy", dlURL, zipPath); aerr != nil {
					os.Remove(zipPath)
				} else if _, uerr := unzipFile(zipPath, dataDir); uerr != nil {
					log.Printf("Trivy package could not be unpacked: %s", truncate(uerr.Error(), 200))
				} else {
					os.Remove(zipPath)
					// Add to PATH for this session
					os.Setenv("PATH", os.Getenv("PATH")+";"+dataDir)
					if _, err := exec.LookPath(dataDir + "\\trivy.exe"); err == nil {
						log.Printf("Trivy installed and ready for vulnerability scanning.")
						trivyFound = true
					}
				}
			}
		}
		if !osqueryFound {
			dlURL := "https://pkg.osquery.io/windows/osquery-5.12.1.msi"
			// AG-009: same switch, same signed manifest, same accounting, same reason.
			if perr := publicFallbackPermit("osquery", dlURL); perr != nil {
			} else {
				log.Printf("Downloading osquery (device inventory tool)...")
				msiPath := dataDir + "\\osquery.msi"
				if derr := httpDownloadFile(msiPath, dlURL, 300*time.Second); derr != nil {
					log.Printf("ensureTools: osquery download failed: %s", truncate(derr.Error(), 200))
				} else if aerr := publicFallbackAcceptVerified("osquery", dlURL, msiPath); aerr != nil {
					os.Remove(msiPath)
				} else {
					_, c2 := runCmd(300*time.Second, "msiexec", "/i", msiPath, "/quiet", "/norestart")
					if c2 == 0 {
						if _, err := exec.LookPath("osqueryi"); err == nil {
							log.Printf("osquery installed - detailed device inventory enabled.")
							osqueryFound = true
						}
					}
				}
			}
		}
	}

	// AG-009: the public-fallback count rides on the line an operator already
	// reads at the end of provisioning, so "did this host take the
	// execute-what-you-fetched path" is answered without reading a log. The
	// summary is omitted entirely when nothing happened - a zero printed on
	// every healthy host is noise that trains people to skip the line.
	log.Printf("Tool check complete: trivy=%v, osquery=%v.%s", trivyFound, osqueryFound, publicFallbackSummary())
}

// runAgent is the main agent loop - used by both console and Windows-service modes
func runAgent(cfg Config, deviceID string) {
	log.Printf("==============================================================")
	log.Printf("  VMR Agent starting up")
	hostID := strings.TrimSpace(cfg.HostID)
	if hostID == "" {
		hostname, _ := os.Hostname()
		if strings.TrimSpace(hostname) == "" {
			hostname = shortHostname()
		}
		hostID = deriveHostID(hostname, deviceID)
	}
	log.Printf("  Host ID : %s", hostID)
	if hostID != deviceID {
		log.Printf("  Device key: %s", deviceID)
	}
	log.Printf("  Server  : %s%s", cfg.ServerURL, func() string {
		if n := len(effectiveServers(cfg)); n > 1 {
			return fmt.Sprintf(" (+%d backup server(s))", n-1)
		}
		return ""
	}())
	log.Printf("  Data    : %s", cfg.DataDir)
	log.Printf("  System  : %s", runtime.GOOS)
	log.Printf("  Log file: %s (tail it live: Get-Content <file> -Wait)", logFilePath(cfg.DataDir))
	log.Printf("==============================================================")

	// AG-022: reconcile the durable attempt journal BEFORE anything else runs.
	//
	// It has to be first, and it has to be here rather than inside the
	// heartbeat loop, because the only thing that can report an unresolved
	// attempt is a device that is about to start doing work: a boot that skips
	// the pass leaves a half-applied reboot indistinguishable from a device that
	// was simply never asked, and the platform has no other source for it.
	//
	// It is also the only boot-time action that touches the network, so it runs
	// before the inventory/posture goroutines to keep the startup order
	// deterministic and the pass attributable in the log.
	if n := reconcileAttemptJournal(cfg, deviceID); n > 0 {
		log.Printf("AG-022: reconciled %d unresolved command attempt(s) from this device's journal - "+
			"see the per-task lines above and the agent.self_update_verified-equivalent records on the platform", n)
	}

	// Silently install trivy/osquery before first inventory (runs in background, agent doesn't block)
	go ensureTools(cfg)

	doInventory := func() {
		inv := collectInventory(cfg)
		invPath := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
		resp, b, err := pushInventory(cfg, invPath, inv)
		setLastInventoryHash(hashInventoryBytes(b)) // heartbeats advertise this hash until the next push
		if err != nil || resp.StatusCode >= 300 {
			log.Printf("inventory push failed, queued: %v", err)
			_ = enqueueTo(cfg, invPath, b)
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
		log.Printf("Device inventory sent to the VMR platform (%.1f KB).", float64(len(b))/1024)
	}
	// Initial inventory runs CONCURRENTLY with the heartbeat loop: on Linux
	// collectInventory includes a full trivy rootfs scan over / (10-20 min),
	// and blocking the startup path on it meant the agent sent ZERO
	// heartbeats for that whole window — the platform's liveness tracker
	// (90s offline window) marked the host offline right after enrollment,
	// and it stayed offline until the scan finished. Heartbeats must start
	// immediately; the inventory lands whenever the scan completes.
	// ensureTrivyDBFresh runs first so the scan uses the freshest mirrored
	// DB (no-op when already current; skips entirely pre-provisioning).
	go func() {
		ensureTrivyDBFresh(cfg)
		doInventory()
	}()
	// First posture audit runs concurrently with startup (Lynis takes
	// minutes; heartbeats must never wait on it). The summary line logs on
	// SUCCESS AND FAILURE - a silently swallowed audit failure once left
	// the boot path with zero diagnostics (live).
	go func() {
		if s, _ := runPostureAuditAndPush(cfg, deviceID); s != "" {
			log.Printf("%s", s)
		}
	}()

	scanTicker := time.NewTicker(6 * time.Hour)
	defer scanTicker.Stop()
	postureTicker := time.NewTicker(24 * time.Hour)
	defer postureTicker.Stop()

	// AG-028: a POSIX service stop is a SIGNAL. Until this arm existed the
	// agent never observed one: `runAgent` was an unconditional
	// `for { heartbeat; sleep; select tickers }` with no signal handling, so
	// `systemctl stop vmr-agent` killed the process where it stood with
	// whatever it was running still running, and told the platform nothing.
	// The arm runs the IDENTICAL protocol the Windows SCM path runs; it is
	// inert under the SCM, which owns the lifecycle there. Arm it AFTER the
	// first inventory and posture goroutines are launched so a stop during
	// startup still has work in the registry to report rather than exiting
	// with nothing said.
	armStopSignals(cfg, deviceID)

	// Long-poll loop: each heartbeat blocks up to 25s server-side for pushed commands,
	// so effective cycle is ~30s with sub-second command delivery; also acts as liveness.
	// NOTE: self-updates are push-driven (self_update command) — no ticker here.
	hbFails := 0
	for {
		var ok bool
		cfg, ok = heartbeat(cfg, deviceID)      // returns cfg with any self-healed serverPubKey
		_ = maybeRenewDeviceCert(cfg, deviceID) // advisory: renewal must never break the loop
		jitter := time.Duration(time.Now().UnixNano()%5) * time.Second
		if !ok {
			// Reconnect backoff: exponential 30s..480s (plus the usual jitter) so a
			// fleet-wide backend restart doesn't have every agent hammering every ~5s.
			hbFails++
			backoff := heartbeatBackoff(hbFails)
			log.Printf("heartbeat failed (%d consecutive) - backing off %v", hbFails, backoff+jitter)
			time.Sleep(backoff + jitter)
		} else {
			hbFails = 0
			time.Sleep(5*time.Second + jitter)
		}
		select {
		case <-scanTicker.C:
			log.Printf("Starting the scheduled security scan (every 6 hours).")
			// Scheduled full scan runs CONCURRENTLY with the heartbeat loop: a trivy pass
			// takes minutes, and blocking on it delayed command delivery (an operator
			// Remove click sat unhandled until the scan finished). DB refresh precedes
			// the scan in the same goroutine so the scan always sees the newest
			// server-mirrored database.
			go func() {
				ensureTrivyDBFresh(cfg)
				doInventory()
			}()
		// Daily posture audit: concurrent with the heartbeat loop (an audit
		// takes minutes of CPU and must never delay command delivery).
		case <-postureTicker.C:
			log.Printf("Starting the scheduled posture audit (every 24 hours).")
			go func() {
				if s, _ := runPostureAuditAndPush(cfg, deviceID); s != "" {
					log.Printf("%s", s)
				}
			}()
		default:
		}
	}
}

func main() {
	cfgPath := flag.String("config", "config.json", "config path")
	svcFlag := flag.String("svc", "", "service control: install|remove|start|stop|run (Windows)")
	serverFlag := flag.String("server", "", "VMR server URL (auto-enrolls if no config)")
	tokenFlag := flag.String("token", "", "enrollment token (used with -server for auto-enroll)")
	tokenEnvFlag := flag.String("tokenEnv", "", "name of env var holding the enrollment token (used with -server for auto-enroll; -token takes precedence)")
	flag.Parse()

	cfg := loadConfig(*cfgPath)
	saveAgentConfigPath(*cfgPath)
	// CLI flags override config file - allows one-liner install: vmr-agent -server URL -token TOKEN
	if *serverFlag != "" {
		cfg.ServerURL = *serverFlag
	}
	if tok, err := resolveEnrollToken(*tokenFlag, *tokenEnvFlag); err != nil {
		log.Printf("ERROR: %v", err)
		os.Exit(1)
	} else if tok != "" {
		cfg.EnrollToken = tok
	}
	_ = os.MkdirAll(cfg.DataDir, 0700)
	_ = os.MkdirAll(queueDir(cfg), 0700)
	// Persistent rolling log: <dataDir>/vmr-agent.log - stderr alone is
	// invisible under the Windows SCM, so this is the only durable record.
	// Console mode mirrors to stderr; realtime: Get-Content -Wait -Tail 50.
	_ = openLogFile(cfg.DataDir, true)
	go startLogRotationTicker(10 * time.Minute)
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
			// Auto-enroll: no device_id file but we have a token - enroll now (plug & play)
			log.Printf("auto-enrolling with token...")
			var enrollErr error
			deviceID, serverPub, _, enrollErr = enroll(cfg)
			if enrollErr != nil {
				log.Printf("ERROR: enroll persist failures: %v", enrollErr)
			}
			if isStubIdentity(deviceID) {
				// Never persist a stub identity and never run deaf: exit so the
				// supervisor restarts us with backoff and retries enrollment.
				// (Expired token? Reinstall with a fresh one from the console.)
				log.Printf("ERROR: enrollment failed (server unreachable or token expired?) - exiting to retry; reinstall with a fresh token if this persists")
				if d := enrollRetryDelay(enrollErr); d > 0 {
					log.Printf("Waiting %v before the restart so the server's enrollment rate limiter can clear.", d)
					time.Sleep(d)
				}
				os.Exit(1)
			}
			if err := os.WriteFile(filepath.Join(cfg.DataDir, "device_id"), []byte(deviceID), 0600); err != nil {
				log.Printf("ERROR: cannot persist device_id: %v", err)
			}
			// enroll(cfg) took Config BY VALUE and wrote the server-issued Host ID
			// into <dataDir>/config.json. Adopt it BEFORE the server-key write
			// below, otherwise that write serializes a cfg with an empty HostID
			// and `omitempty` silently deletes the stored value.
			if cfg.HostID == "" {
				cfg.HostID = loadConfig(filepath.Join(cfg.DataDir, "config.json")).HostID
			}
			if serverPub != "" {
				cfg.ServerPubKey = serverPub
				persistConfig(cfg)
			}
		} else {
			log.Printf("ERROR: no device_id and no enroll token - use -server URL -token TOKEN for auto-enroll")
			os.Exit(1)
		}
	}
	// Adopt the resolved device id into config when it is missing there
	// (configs written before the field existed, or an env/file-sourced id):
	// declaredDeviceIDForEnroll reads it on the NEXT identity wipe, which is
	// the only path that enrolls again. Persisting here migrates old
	// configs in place, once.
	if cfg.DeviceID == "" {
		if loaded := loadConfig(filepath.Join(cfg.DataDir, "config.json")); loaded.DeviceID != "" {
			cfg.DeviceID = loaded.DeviceID
		}
	}
	if cfg.DeviceID == "" && deviceID != "" && !isStubIdentity(deviceID) {
		cfg.DeviceID = deviceID
		persistConfig(cfg)
	}
	if cfg.ServerPubKey == "" && serverPub != "" {
		cfg.ServerPubKey = serverPub
	}
	if cfg.HostID == "" {
		// A config written before the Host ID field existed has no value; the
		// enrollment path wrote it to <dataDir>/config.json, which is not
		// necessarily the -config path.
		if loaded := loadConfig(filepath.Join(cfg.DataDir, "config.json")); loaded.HostID != "" {
			cfg.HostID = loaded.HostID
		}
	}
	runAgent(cfg, deviceID)
}
