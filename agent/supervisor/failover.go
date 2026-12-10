package main

// Server failover: the agent keeps an ORDERED list of server base URLs and
// rotates on network-level failures, so a DHCP renumber or a dead NIC on the
// server side does not orphan the fleet. Design notes:
//
// - `serverUrl` (config) stays the canonical primary for backward compat;
//   `serverUrls` (config) is the full ordered list the installer bakes in.
// - Only TRANSPORT errors trigger rotation (connection refused/timeout/DNS).
//   HTTP responses — even 4xx/5xx — mean the server was reached: no rotation.
// - First attempt uses the long-timeout client (heartbeat long-poll needs it);
//   rotation attempts use a short client so a blackhole IP fails fast.
// - On success via a non-first URL, the list is promoted (winner first) and
//   persisted to the config file, so restarts start at the known-good URL.
// - AG-007: the pool is built ONLY from operator/enrollment configuration
//   (installer config.json, plus the operator-declared EST endpoint). The
//   heartbeat response may ADVERTISE addresses, but an advertised entry can
//   never add an origin - see serverPool.merge and isAllowedServerOrigin.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	failoverShortTimeout = 15 * time.Second
	failoverLogPrefix    = "failover"
	// maxServerURLs caps the failover list: a bad or hostile config must not be
	// able to grow it unboundedly (config.json bloat, endless rotation).
	maxServerURLs = 8
)

// validateServerURL admits only http/https URLs that parse cleanly — the
// config file can be stale, hand-edited or replaced, so file://, gopher://,
// data:, ftp: etc. must never enter the rotation pool (a non-http scheme here
// redirects the whole report stream). Embedded credentials are refused for
// the same reason: a base URL carrying userinfo puts a secret on the wire.
func validateServerURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// isAllowedServerOrigin is the ONE origin gate (AG-007). A candidate server
// base URL is admitted only when ALL of these hold:
//
//   - it is a clean http(s) URL with no embedded credentials;
//   - its EXACT origin (scheme + host + effective port) is present in
//     configuredSet, the operator/enrollment allow-list; and
//   - an https primary never admits an http candidate, so a TLS deployment can
//     never be steered onto a plaintext LAN fallback.
//
// Origin comparison is never a string prefix: `https://vmr:8443.evil.com` and
// `https://vmr:8443` are different origins, and default ports are normalized
// so an explicit :443/:80 cannot dodge the comparison. The backend carries
// the twin of this rule in backend/src/lib/net.ts; the two must never drift.
func isAllowedServerOrigin(candidate string, configuredSet []string, primaryScheme string) bool {
	cu, err := url.Parse(normBase(candidate))
	if err != nil || cu.Host == "" || cu.User != nil {
		return false
	}
	if !strings.EqualFold(cu.Scheme, "http") && !strings.EqualFold(cu.Scheme, "https") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(primaryScheme), "https") && !strings.EqualFold(cu.Scheme, "https") {
		return false
	}
	for _, configured := range configuredSet {
		su, serr := url.Parse(normBase(configured))
		if serr != nil || su.Host == "" || su.User != nil {
			continue
		}
		if strings.EqualFold(cu.Scheme, su.Scheme) &&
			strings.EqualFold(cu.Hostname(), su.Hostname()) &&
			serverURLPort(cu) == serverURLPort(su) {
			return true
		}
	}
	return false
}

// operatorServerURLs is the origin allow-list the OPERATOR configured: the
// installer-baked serverUrls (ordered, primary first), the legacy serverUrl
// primary, and the operator-declared EST endpoint. Nothing else — not a
// heartbeat advertisement, not a redirect target — may become an origin.
func operatorServerURLs(cfg Config) []string {
	out := make([]string, 0, len(cfg.ServerURLs)+2)
	for _, s := range cfg.ServerURLs {
		if s = normBase(s); s != "" {
			out = append(out, s)
		}
	}
	if s := normBase(cfg.ServerURL); s != "" {
		out = append(out, s)
	}
	if isEstEnabled() {
		if s := normBase(estEnrollURL()); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// primarySchemeOf is the scheme of the canonical primary (serverUrl), or of the
// first usable configured entry when serverUrl is missing/garbage. Every pool
// derivation reads this one value, so the TLS-primary rule cannot be restated.
func primarySchemeOf(cfg Config) string {
	if s := schemeOf(normBase(cfg.ServerURL)); s != "" {
		return s
	}
	for _, s := range cfg.ServerURLs {
		if sch := schemeOf(normBase(s)); sch != "" {
			return sch
		}
	}
	return ""
}

func schemeOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// configFilePath is set once by main() from the -config flag; persistence
// helpers write the merged/promoted server list back to it (best-effort).
var configFilePath string

type serverPool struct {
	mu sync.Mutex
	// list is the ordered rotation pool. authorized is the operator/enrollment
	// origin allow-list it was built from; an advertised list is checked against
	// authorized, never against list, so a server response can never widen the
	// pool. primary is the primary's scheme (the TLS-primary rule).
	list       []string
	authorized []string
	primary    string
	active     int
	init       bool
	// refusedAnnounced is the sorted-set key of the refused advertised URLs
	// last logged by merge. An identical refusal set on later heartbeats is
	// not re-logged: the dev-mode server advertises its pinned loopback
	// origin to LAN agents on EVERY heartbeat, and per-cycle logging flooded
	// the journal with a permanent, expected refusal (2 lines / ~30s for the
	// life of the host). A changed set — new URL refused, or set cleared and
	// later reappearing — announces once again.
	refusedAnnounced string
}

var defaultPool = &serverPool{}

// normBase trims spaces/trailing slashes; empty stays empty (filtered later).
func normBase(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "/")
}

// effectiveServers returns the ordered, deduped, ALLOWED candidate list:
// explicit serverUrls first (installer-baked order), then serverUrl. Every
// entry must pass validateServerURL (a rogue config line or an old file://
// leftover must never enter the pool) AND isAllowedServerOrigin (an https
// primary never produces an http candidate, and the port/scheme of the primary
// is preserved rather than inferred). The list is capped at maxServerURLs so a
// corrupt config.json cannot turn rotation into an unbounded dial loop.
func effectiveServers(cfg Config) []string {
	authorized := operatorServerURLs(cfg)
	primary := primarySchemeOf(cfg)
	seen := map[string]bool{}
	out := []string{}
	for _, s := range authorized {
		s = normBase(s)
		if s == "" || seen[s] || !validateServerURL(s) || !isAllowedServerOrigin(s, authorized, primary) {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxServerURLs {
			break
		}
	}
	return out
}

func (p *serverPool) ensure(cfg Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.init {
		return
	}
	p.authorized = operatorServerURLs(cfg)
	p.primary = primarySchemeOf(cfg)
	p.list = effectiveServers(cfg)
	if len(p.list) == 0 {
		p.list = []string{loopbackFallback(p.primary)}
	}
	p.active = 0
	p.init = true
}

// loopbackFallback keeps an agent with an unusable config talking to loopback
// instead of dialing nothing, but it NEVER downgrades: a TLS primary gets an
// https loopback, never a plaintext one.
func loopbackFallback(primaryScheme string) string {
	if strings.EqualFold(strings.TrimSpace(primaryScheme), "https") {
		return "https://localhost:3001"
	}
	return "http://localhost:3001"
}

// order returns an active-first snapshot for attempt ordering.
func (p *serverPool) order() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.list) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.list))
	out = append(out, p.list[p.active%len(p.list)])
	for i, s := range p.list {
		if i != p.active%len(p.list) {
			out = append(out, s)
		}
	}
	return out
}

// noteSuccess promotes base to the front (persisted); returns true if the
// stored order changed.
func (p *serverPool) noteSuccess(base string) bool {
	p.mu.Lock()
	changed := false
	if len(p.list) > 0 && p.list[0] != base {
		rest := make([]string, 0, len(p.list))
		rest = append(rest, base)
		for _, s := range p.list {
			if s != base {
				rest = append(rest, s)
			}
		}
		p.list = rest
		changed = true
	}
	for i, s := range p.list {
		if s == base {
			p.active = i // == 0 after promotion, but keep exact
			break
		}
	}
	p.mu.Unlock()
	if changed {
		persistServerList()
	}
	return changed
}

// merge reconciles the pool with the heartbeat-ADVERTISED serverUrls list.
// AG-007: an advertised entry may be honored only when its exact origin is
// ALREADY in the operator/enrollment allow-list (p.authorized) and passes the
// TLS-primary rule. A server response therefore can never add an origin: a
// rogue or MITM'd server cannot point the agent's report stream (or the
// X-VMR-Cert-Fingerprint identity header) at a host the operator did not
// configure. Adding an origin now requires the operator — config.json /
// installer — or an authorized signed configuration transition. Refusals are
// logged so a steering attempt is visible in the field.
// Returns true only when the stored order actually changed.
func (p *serverPool) merge(fresh []string) bool {
	p.mu.Lock()
	changed := false
	dropped := 0
	refused := 0
	var refusedURLs []string
	seenRefused := map[string]bool{}
	for _, s := range fresh {
		s = normBase(s)
		if s == "" {
			continue
		}
		if !validateServerURL(s) || !isAllowedServerOrigin(s, p.authorized, p.primary) {
			refused++
			if !seenRefused[s] {
				seenRefused[s] = true
				refusedURLs = append(refusedURLs, s)
			}
			continue
		}
		found := false
		for _, e := range p.list {
			if e == s {
				found = true
				break
			}
		}
		if found {
			continue
		}
		if len(p.list) >= maxServerURLs {
			dropped++
			continue
		}
		p.list = append(p.list, s)
		changed = true
	}
	// Announce refusals only when the refused SET changes (see the field
	// comment): the refusal itself is unchanged every cycle, the log line
	// is the waste. Key is a hash of the sorted distinct set (length-
	// prefixed entries, so separator bytes inside a crafted advertisement
	// cannot collide two different sets into one silent key, and the
	// retained state is a fixed-size digest, not the set itself).
	sortedRefused := append([]string(nil), refusedURLs...)
	sort.Strings(sortedRefused)
	keyHash := sha256.New()
	for _, s := range sortedRefused {
		fmt.Fprintf(keyHash, "%d:%s;", len(s), s)
	}
	refusedKey := hex.EncodeToString(keyHash.Sum(nil))
	announceRefusals := refusedKey != p.refusedAnnounced
	p.refusedAnnounced = refusedKey
	p.mu.Unlock()
	if announceRefusals {
		for _, s := range refusedURLs {
			log.Printf("%s: refusing server-advertised URL that is not operator-configured: %q", failoverLogPrefix, s)
		}
		if refused > 0 {
			log.Printf("%s: %d advertised address(es) refused (pool is operator-pinned)", failoverLogPrefix, refused)
		}
	}
	if dropped > 0 {
		log.Printf("%s: list full (%d) — dropped %d advertised URL(s)", failoverLogPrefix, maxServerURLs, dropped)
	}
	if changed {
		persistServerList()
	}
	return changed
}

func (p *serverPool) snapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.list))
	copy(out, p.list)
	return out
}

// serverURLsKeyRe matches the "serverUrls" array in place. The string
// pattern is escape-aware so IPv6 literals like http://[::1]:3001 (which
// contain ']') never truncate the match.
var serverURLsKeyRe = regexp.MustCompile(`"serverUrls"\s*:\s*\[(?:\s*"([^"\\]|\\.)*"\s*,?)*\s*\]`)

// patchServerURLsJSON rewrites ONLY the serverUrls key of a config file,
// preserving every other byte (key order, indentation, unknown keys) —
// unlike a full unmarshal+re-marshal, which reorders and reformats the whole
// file. Inserts the key when missing; errors (leaving the caller's bytes
// untouched) when the input is not a JSON object or the key exists in an
// unrecognized shape. Pure helper so it is unit-testable.
func patchServerURLsJSON(raw []byte, urls []string) ([]byte, error) {
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("config is not a JSON object")
	}
	frag, err := json.Marshal(urls)
	if err != nil {
		return nil, err
	}
	repl := `"serverUrls": ` + string(frag)
	if loc := serverURLsKeyRe.FindIndex(raw); loc != nil {
		out := make([]byte, 0, len(raw)+len(repl))
		out = append(out, raw[:loc[0]]...)
		out = append(out, repl...)
		out = append(out, raw[loc[1]:]...)
		return out, nil
	}
	if _, present := obj["serverUrls"]; present {
		return nil, fmt.Errorf("serverUrls key present in unrecognized shape - refusing to rewrite")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, fmt.Errorf("config is not a JSON object")
	}
	var out bytes.Buffer
	if len(bytes.TrimSpace(trimmed[1:len(trimmed)-1])) == 0 {
		out.WriteString("{")
		out.WriteString(repl)
		out.WriteString("}")
	} else {
		out.Write(trimmed[:len(trimmed)-1])
		sep := ",\n  "
		if bytes.HasSuffix(bytes.TrimSpace(trimmed[:len(trimmed)-1]), []byte(",")) {
			sep = "\n  "
		}
		out.WriteString(sep)
		out.WriteString(repl)
		out.WriteString("\n}")
	}
	var check map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &check); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// persistServerList rewrites ONLY the serverUrls key of the config file,
// preserving every other key byte-for-byte in structure (best-effort).
func persistServerList() {
	if configFilePath == "" {
		return
	}
	raw, err := os.ReadFile(configFilePath)
	if err != nil {
		return
	}
	// Validate before persisting: only clean http(s) entries are stored.
	urls := []string{}
	for _, s := range defaultPool.snapshot() {
		if s = normBase(s); s != "" && validateServerURL(s) {
			urls = append(urls, s)
		}
	}
	nb, err := patchServerURLsJSON(raw, urls)
	if err != nil {
		log.Printf("%s: not persisting server list (config unreadable: %v)", failoverLogPrefix, err)
		return
	}
	if err := writeFileAtomic(configFilePath, nb, 0600); err != nil {
		log.Printf("%s: not persisting server list (write failed: %v)", failoverLogPrefix, err)
	}
}

// tryDo performs one HTTP request against the pool: first URL with the
// firstTimeout client, then the rest with the short client. Returns the first
// TRANSPORT-SUCCESSFUL response (any HTTP status) after promoting it.
// Heartbeats keep 120s on the first attempt (the long-poll needs room); bulk
// inventory posts use 600s; all rotation attempts use the 15s client so a
// blackhole IP fails fast instead of hanging a full cycle.
// BOTH clients come from newAgentHTTPClient (the production factory), so a
// privileged call is confined to its origin here exactly as it is on the
// single-URL paths — including the redirect gate.
func tryDoTimeout(cfg Config, method, path string, body []byte, firstTimeout time.Duration) (*http.Response, error) {
	defaultPool.ensure(cfg)
	order := defaultPool.order()
	var lastErr error
	for i, base := range order {
		client := httpClientShort(cfg)
		if i == 0 {
			client = newAgentHTTPClientTimeout(cfg, firstTimeout)
		}
		var resp *http.Response
		var err error
		url := base + path
		if method == "GET" {
			resp, err = client.Get(url)
		} else {
			resp, err = client.Post(url, "application/json", bytes.NewReader(body))
		}
		if err != nil {
			lastErr = err
			log.Printf("%s: %s unreachable (%v), trying next", failoverLogPrefix, base, shortErr(err))
			continue
		}
		if i > 0 {
			log.Printf("%s: rotated active server to %s", failoverLogPrefix, base)
		}
		defaultPool.noteSuccess(base)
		return resp, nil
	}
	return nil, lastErr
}

func tryPost(cfg Config, path string, body []byte) (*http.Response, error) {
	return tryDoTimeout(cfg, "POST", path, body, 120*time.Second)
}

// tryPostPoll is the heartbeat long-poll client: 45s covers the server's 25s
// hold plus TLS/handler headroom, while still bounding the request so a
// half-open socket (backend restarted underneath us) fails in seconds-minutes
// instead of hanging until the OS gives up on the dead TCP connection — the
// exact failure mode that left devices "offline" on the dashboard for hours.
func tryPostPoll(cfg Config, path string, body []byte) (*http.Response, error) {
	return tryDoTimeout(cfg, "POST", path, body, 45*time.Second)
}

// tryPostBulk is tryPost with a 10-minute first attempt for full-inventory
// uploads (5MB+, server correlates thousands of rows — routinely >2min on a
// fresh device). Rotation attempts stay short.
func tryPostBulk(cfg Config, path string, body []byte) (*http.Response, error) {
	return tryDoTimeout(cfg, "POST", path, body, 10*time.Minute)
}

func tryGet(cfg Config, path string) (*http.Response, error) {
	return tryDoTimeout(cfg, "GET", path, nil, 15*time.Second)
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

// saveAgentConfigPath records the config file location for persistence.
func saveAgentConfigPath(p string) {
	if p != "" {
		configFilePath = filepath.Clean(p)
	}
}

// Unknown-device tracking: after a fleet reset (Settings → Danger zone) the
// server no longer knows this agent. Heartbeat/inventory 404s are device-
// scoped (unlike remediation results, which are task-scoped), so 3 consecutive
// 404s mean "re-enroll": wipe the stale identity so the supervisor restart
// triggers a fresh auto-enroll with the stored token. Returns true when the
// caller should exit (systemd restarts us; console runs surface the log).
// NOTE: only works while the baked enroll token is still valid (15 min).
// After that the operator must reinstall with a fresh token — the log says so.
func noteDeviceStatus(cfg Config, path string, status int) bool {
	base := path
	if i := strings.Index(base, "?"); i >= 0 {
		base = base[:i]
	}
	isDeviceEndpoint := strings.HasPrefix(base, "/api/v1/agents/") &&
		(strings.HasSuffix(base, "/heartbeat") || strings.HasSuffix(base, "/inventory"))
	if !isDeviceEndpoint {
		return false
	}
	unknownMu.Lock()
	defer unknownMu.Unlock()
	if status == 404 {
		unknown404s++
		if unknown404s >= 3 {
			log.Printf("device unknown to server %d heartbeats/inventories in a row (database was reset?) — wiping stale identity to re-enroll", unknown404s)
			for _, f := range []string{"device_id", "device.crt", "device.key", "device_fingerprint"} {
				_ = os.Remove(filepath.Join(cfg.DataDir, f))
			}
			unknown404s = 0
			return true
		}
		return false
	}
	unknown404s = 0
	return false
}

var (
	unknownMu  sync.Mutex
	unknown404s int
)
