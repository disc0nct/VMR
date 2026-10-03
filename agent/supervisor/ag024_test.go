package main

// AG-024 (agent half): task params are UNTRUSTED INPUT that reaches a rolling
// log, and one line in the agent wrote them with `%v` and no redaction.
//
// The row is P2 and its root cause "spans" backend and frontend too - the server
// persists stdout, evidence.ts hashes it, the remediations page renders it. NONE
// of those files are this lane's, so this closes the AGENT share only and the row
// stays `open`. What is fixed here is the copy the row calls out specifically:
// "The rolling log preserves a second copy."
//
// THE UNIT UNDER TEST IS THE RENDERER, BUT THE CLAIM IS ABOUT THE CALLER, and
// that distinction is why this file is careful about what it asserts. The
// renderer being safe proves nothing if the log line still formats `env.Params`
// directly - which is exactly the shape of defect this campaign has hit twice
// already (a correct predicate with a log-and-continue caller). So
// TestAG024TheHeartbeatLogLineDoesNotFormatRawParams exists specifically to fail
// when the CALL SITE regresses to `%v`, and it does that by driving the real
// heartbeat loop against a loopback server and reading what reached the log -
// not by grepping the source.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The server identity this test pins, so the heartbeat accepts the command it
// is served. The key is the same deterministic fixture the envelope tests use,
// which keeps this test from generating a key per run.
var (
	ag024ServerPriv           ed25519.PrivateKey
	ag024ServerPub            ed25519.PublicKey
	ag024ServerPubKey         = ""
	ag024ServerKeyFingerprint = ""
)

func init() {
	seed, err := base64.RawURLEncoding.DecodeString("auxpTW1kpnWTDgBAw0HWjMj3vxef8iHuWmjfrlB4RUY")
	if err != nil {
		panic(err)
	}
	ag024ServerPriv = ed25519.NewKeyFromSeed(seed)
	ag024ServerPub = ag024ServerPriv.Public().(ed25519.PublicKey)
	ag024ServerPubKey = base64.RawURLEncoding.EncodeToString(ag024ServerPub)
	// The fingerprint is the sha256 of the raw public key, which is exactly
	// what serverKeyFingerprintMatches computes. Leaving it empty would take
	// the historical TOFU path and the test would not be exercising a PINNED
	// key - which is the configuration that matters.
	sum := sha256.Sum256(ag024ServerPub)
	ag024ServerKeyFingerprint = hex.EncodeToString(sum[:])
}

// ag024TaskID returns a task id UNIQUE to this invocation.
//
// It has to be unique, and that is not tidiness. The command dedup set
// (`seenSet`) is a process global, so a fixed id is "already executed" on the
// second `-count=2` iteration, the heartbeat SKIPS the command as a duplicate,
// nothing is logged, and this test fails with "the heartbeat never logged a
// received command" - a false alarm that looks like the gate broke. The first
// version used a constant and did exactly that.
var ag024TaskCounter struct {
	sync.Mutex
	n int
}

func ag024TaskID() string {
	ag024TaskCounter.Lock()
	ag024TaskCounter.n++
	n := ag024TaskCounter.n
	ag024TaskCounter.Unlock()
	return "task-ag024-" + strconv.Itoa(n) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// writeAG024SignedCommand answers the heartbeat with ONE verified, signed
// command whose params carry the credential sentinels.
//
// Signing matters: the heartbeat verifies the envelope BEFORE it logs, so an
// unsigned command would be refused at the signature and never reach the log
// line - and the test would pass for the wrong reason.
func writeAG024SignedCommand(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	now := time.Now().UTC()
	env := CommandEnvelopeV1{
		Version:   1,
		TaskID:    "task-ag024",
		DeviceID:  "dev-024",
		TenantID:  "tenant-ag024",
		Action:    "patch_install",
		DryRun:    false,
		Nonce:     "nonce-ag024",
		IssuedAt:  now.Add(-time.Minute).Format("2006-01-02T15:04:05.000Z"),
		ExpiresAt: now.Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z"),
		// An empty SLICE, not nil: the strict decoder requires `artifacts` to
		// be an array, and `json.Marshal` renders nil as `null`, which the
		// decoder refuses - so a nil here would make the command be rejected
		// before the log line and the whole test would pass for the wrong
		// reason.
		Artifacts: []CommandArtifactV1{},
		Params: map[string]interface{}{
			"kb":        "5034123",
			"pkg":       "openssl",
			"apiToken":  ag024Token,
			"password":  ag024Password,
			"binaryUrl": "https://mirror.example.internal/agent/download?token=" + ag024QueryKey,
		},
	}
	env.TaskID = ag024TaskID()
	env = signCommandEnvelopeForTest(t, env, ag024ServerPriv)
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal signed command: %v", err)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":     true,
		"device": map[string]interface{}{"id": "dev-024"},
		"commands": []json.RawMessage{
			raw,
		},
	})
}

// The sentinel values. Every one of these is a shape the row names: a token, a
// URL with credentials and a query secret, a password, an operator script body.
const (
	ag024Token    = "AKIA-SENTINEL-TOKEN-9f3c1d"
	ag024Password = "SENTINEL-PASSWORD-4b7e2a"
	ag024URLCred  = "SENTINEL-USER:SENTINEL-PW@mirror.example.internal"
	ag024QueryKey = "SENTINEL-QUERY-KEY-1a2b3c"
	ag024Script   = "SENTINEL-SCRIPT-BODY-do-not-log-me"
)

// TestAG024CommandParamsAreRedactedBoundedAndStructured drives the renderer
// with the untrusted values the row names.
//
// The POSITIVE CONTROL is in the same test and it is not optional: "no sentinel
// survived" is satisfied by a renderer that returns an empty string for
// everything. So an ordinary diagnostic - a package name, a version, a KB id -
// must SURVIVE intact, because those are exactly the values the server parses
// and the redaction is deliberately conservative about them.
func TestAG024CommandParamsAreRedactedBoundedAndStructured(t *testing.T) {
	params := map[string]interface{}{
		"apiToken":      ag024Token,
		"password":      ag024Password,
		"binaryUrl":     "https://" + ag024URLCred + "/agent/download?token=" + ag024QueryKey,
		"script":        ag024Script,
		"pkg":           "openssl",
		"targetVersion": "3.0.13-1.el9",
		"kb":            "5034123",
		"nested":        map[string]interface{}{"alsoSecret": ag024Token},
	}
	got := summarizeCommandParams(params)

	for _, sentinel := range []string{ag024Token, ag024Password, ag024URLCred, ag024QueryKey} {
		if strings.Contains(got, sentinel) {
			t.Fatalf("a credential sentinel survived into the log rendering: %q\n  rendering: %s",
				sentinel, got)
		}
	}
	// The script body is NOT credential-shaped, so neither the shared redactor
	// nor a blocklist would catch it. The allow-list is what stops it, which is
	// why the assertion is separate and why the fix is an allow-list.
	if strings.Contains(got, ag024Script) {
		t.Fatalf("an operator script body reached the log rendering:\n  %s", got)
	}
	if !strings.Contains(got, "script=[redacted") {
		t.Fatalf("the script param was not logged by name:\n  %s", got)
	}

	// POSITIVE CONTROL: ordinary diagnostics survive.
	for _, want := range []string{"openssl", "3.0.13-1.el9", "5034123"} {
		if !strings.Contains(got, want) {
			t.Fatalf("the rendering dropped the ordinary diagnostic %q, so this redaction "+
				"is destroying the evidence the server parses:\n  %s", want, got)
		}
	}
	// A nested structure is OMITTED, not flattened: `%v` on a nested map is the
	// unbounded shape the whole function exists to remove.
	if !strings.Contains(got, "nested=[redacted") && !strings.Contains(got, "[structured value omitted]") {
		t.Fatalf("a nested map value was neither allow-listed nor replaced by a "+
			"placeholder:\n  %s", got)
	}
	// And the number of hidden fields must be REPORTED, so an operator can tell
	// "the log hides it" from "the task did not send it".
	if !strings.Contains(got, "AG-024:") {
		t.Fatalf("the rendering does not say how many fields were hidden by name:\n  %s", got)
	}
}

// An allow-list is a POLICY, and a policy with no negative test is decoration:
// this asserts the DEFAULT is closed, so a key nobody thought about is hidden
// rather than logged. It is the assertion that would fail if someone widened the
// list to "everything except the obvious".
func TestAG024TheAllowListIsClosedByDefault(t *testing.T) {
	for _, key := range []string{
		"apiToken", "authToken", "sessionKey", "bearerToken", "dsn", "connectionString",
		"env", "environment", "vaultToken", "notes", "comment", "operatorNote",
	} {
		if loggedParamValueKeys[key] {
			t.Fatalf("%q is on the logged-value allow-list, so its value would be written "+
				"verbatim to the agent's rolling log - which is the copy AG-024 exists to "+
				"prevent", key)
		}
		got := summarizeCommandParams(map[string]interface{}{key: "SENTINEL-VALUE"})
		if strings.Contains(got, "SENTINEL-VALUE") {
			t.Fatalf("a value under the unlisted key %q reached the log rendering:\n  %s", key, got)
		}
		if !strings.Contains(got, key+"=[redacted") {
			t.Fatalf("the key %q was not logged BY NAME, so the diagnostic of which field "+
				"arrived is lost:\n  %s", key, got)
		}
	}
}

func TestAG024CommandParamsAreBoundedPerFieldInTotalAndInCount(t *testing.T) {
	t.Run("per field", func(t *testing.T) {
		// `value` is on the logged-value allow-list, so this measures the
		// per-field cap and not the allow-list.
		got := summarizeCommandParams(map[string]interface{}{
			"value": strings.Repeat("A", 5000),
		})
		if !strings.Contains(got, "…") {
			t.Fatalf("a 5000-char field was not truncated at the %d-char per-field cap:\n%s",
				maxLoggedParamValue, got)
		}
		if len(got) > maxLoggedParamValue+200 {
			t.Fatalf("rendering is %d bytes, far beyond the per-field cap of %d:\n%s",
				len(got), maxLoggedParamValue, got)
		}
	})

	t.Run("a value that is not on the allow-list is hidden, whatever it contains", func(t *testing.T) {
		got := summarizeCommandParams(map[string]interface{}{
			"script": strings.Repeat("A", 5000),
		})
		if !strings.Contains(got, "script=[redacted") {
			t.Fatalf("an operator script body was not hidden from the log by name:\n%s", got)
		}
		if strings.Contains(got, "AAAA") {
			t.Fatalf("the script body's CONTENT reached the log:\n%s", got)
		}
	})

	t.Run("in total", func(t *testing.T) {
		// `value` is allow-listed, so these fat fields are the ones that
		// actually reach the rendering and can drive the total past its cap.
		params := map[string]interface{}{}
		for i := 0; i < 40; i++ {
			params["value"+itoaTest(i)] = strings.Repeat("B", 400)
		}
		got := summarizeCommandParams(params)
		if len(got) > maxLoggedParamsTotal+200 {
			t.Fatalf("rendering is %d bytes, beyond the %d total cap with 40 fat fields "+
				"- a task with many keys is a disk-exhaustion vector on a rolling log:\n%s",
				len(got), maxLoggedParamsTotal, got)
		}
		// And the notice that it truncated must SURVIVE the cap. The first
		// version truncated the finished line, so the sentence saying it had
		// been truncated was cut off by the same cap - the signal vanished
		// exactly when it mattered.
		if !strings.Contains(got, "truncated at the total cap") {
			t.Fatalf("the rendering hit the total cap but does not say so:\n%s", got)
		}
	})

	t.Run("in field count, and it SAYS it truncated", func(t *testing.T) {
		params := map[string]interface{}{}
		for i := 0; i < maxLoggedParamFields+10; i++ {
			params["value"+itoaTest(i)] = "v"
		}
		got := summarizeCommandParams(params)
		if !strings.Contains(got, "more field(s) not shown") {
			t.Fatalf("the rendering silently dropped fields; a shortened diagnostic is "+
				"indistinguishable from a task with few params:\n%s", got)
		}
		if !strings.Contains(got, "field cap was reached") {
			t.Fatalf("the truncation note does not say WHICH cap was reached:\n%s", got)
		}
	})
}

// The rendering must be DETERMINISTIC. A log line that reorders itself between
// runs cannot be grepped, and an ungreppable diagnostic is an undiagnosable
// failure - which is a defect in its own right, introduced by the fix.
func TestAG024CommandParamRenderingIsDeterministic(t *testing.T) {
	params := map[string]interface{}{
		"zebra": "z", "alpha": "a", "mike": "m", "bravo": "b",
		"pkg": "openssl", "kb": "5034123", "port": "445",
	}
	first := summarizeCommandParams(params)
	for i := 0; i < 25; i++ {
		if got := summarizeCommandParams(params); got != first {
			t.Fatalf("rendering %d differs between runs:\n  first: %s\n  now:   %s",
				i, first, got)
		}
	}
	if !strings.Contains(first, "alpha=") || strings.Index(first, "alpha=") > strings.Index(first, "bravo=") {
		t.Fatalf("fields are not in sorted order, so the log line cannot be grepped: %s", first)
	}
}

// THE CALLER. This is the assertion that matters, and it is behavioural: a real
// heartbeat is served by a loopback server that returns a SIGNED command
// carrying credential-shaped params, the real log output is captured, and the
// sentinels must not be in it.
//
// It is here because the renderer being safe proves nothing about the line that
// uses it - and the pre-fix line formatted `%v` of the raw map.
func TestAG024TheHeartbeatLogLineDoesNotFormatRawParams(t *testing.T) {
	// Capture the agent log sink for the duration of this test.
	var captured bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&captured)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "device_id"), []byte("dev-024"), 0o600)

	// `defaultPool` is a PROCESS-GLOBAL that latches the first Config it ever
	// sees (`ensure()` returns early once `init` is set), so whichever test
	// touches the network first decides the server URL for every test after it.
	// That is a pre-existing hazard in this package, not something this test
	// introduced - and it BIT here: without the reset, TestAG024 latched the pool
	// to its own short-lived loopback server, and
	// TestForgedEnvelopeCannotPoisonDedupSet then posted to that dead port and
	// failed with "the genuine signed command was dropped as a duplicate", which
	// reads exactly like a security regression and is nothing of the kind.
	//
	// The reset is the convention the other network tests in this package
	// already follow (failover_test.go, hardening_fixes_test.go,
	// supervisor_fixes_test.go, action_refusal_report_test.go), restored in
	// cleanup so this test does not become the latcher for the next one.
	prevPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = prevPool })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The heartbeat response must be a VERIFIED signed envelope or the
		// command is refused before it is logged, which would make this test
		// pass for the wrong reason. So the envelope is signed with a real key
		// the test publishes, exactly as the production path expects.
		writeAG024SignedCommand(t, w)
	}))
	defer srv.Close()

	cfg := Config{
		ServerURL:            srv.URL,
		DataDir:              dir,
		ServerPubKey:         ag024ServerPubKey,
		ServerKeyFingerprint: ag024ServerKeyFingerprint,
	}
	_, _ = heartbeat(cfg, "dev-024")

	out := captured.String()
	// POSITIVE CONTROL for this test: the line must actually have been written,
	// or "no sentinel in the log" is satisfied by a command that was never
	// accepted and therefore never logged.
	if !strings.Contains(out, "Received task from the platform") {
		t.Fatalf("the heartbeat never logged a received command, so this test proves "+
			"nothing. Captured log:\n%s", out)
	}
	for _, sentinel := range []string{ag024Token, ag024Password, ag024QueryKey} {
		if strings.Contains(out, sentinel) {
			t.Fatalf("a credential sentinel reached the agent's ROLLING LOG: %q\n\n"+
				"  This is AG-024's agent half: the row names the rolling log as the "+
				"second copy, and a rolling log is not deleted when the task is.\n"+
				"  Log line: %s", sentinel, grepLine(out, "Received task"))
		}
	}
	// And the params must still be there, redacted - not deleted. A diagnostic
	// that removes everything is not a redaction.
	if !strings.Contains(out, "[redacted") {
		t.Fatalf("the log line contains no redaction marker, so the params were dropped "+
			"rather than redacted - the operator loses the diagnostic entirely:\n%s",
			grepLine(out, "Received task"))
	}
	// The KEY NAMES must survive: they are the part of the diagnostic that is
	// safe and useful, and a fix that deleted them would be indistinguishable
	// from losing the task.
	for _, key := range []string{"apiToken", "binaryUrl", "kb", "pkg"} {
		if !strings.Contains(grepLine(out, "Received task"), key+"=") {
			t.Fatalf("the log line lost the param NAME %q, so an operator cannot tell which "+
				"field arrived:\n%s", key, grepLine(out, "Received task"))
		}
	}
	if !strings.Contains(out, "openssl") {
		t.Fatalf("the ordinary package name was lost from the log line:\n%s",
			grepLine(out, "Received task"))
	}
}

// grepLine returns the first log line containing needle, for a readable failure.
func grepLine(haystack, needle string) string {
	for _, line := range strings.Split(haystack, "\n") {
		if strings.Contains(line, needle) {
			return line
		}
	}
	return "(no such line)"
}
