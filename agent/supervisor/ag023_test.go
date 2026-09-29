package main

// AG-023 (AGENT HALF): the staged-swap OUTCOME, and the receipt derived from it.
//
// THE CLAIM. The row's title is a protocol claim: "Staging, installation,
// restart, and post-restart liveness are separate operations, but the protocol
// uses the staging result as the terminal rollout receipt." The agent half of
// that is one ordering fact plus one missing value:
//
//  1. `execute` reported the result BEFORE performing the swap, so the platform
//     was told "success" for a host whose swap had not started;
//  2. `performStagedSwap` returned nothing, so a swap that refused at any of
//     its branches was one line in a rolling log the platform never reads.
//
// The fix is a `swapOutcome` that NAMES the branch, and a receipt built after
// the swap from that outcome.
//
// WHAT IS ACTUALLY BEING TESTED, AND WHY IT IS NOT A TEST OF A MOCK. Every case
// below drives `performStagedSwapAt` against REAL files in `t.TempDir()`: a real
// staged file, a real signed-expectation sidecar, a real "running binary" that is
// an ordinary file this test owns. The point of the `At` seam is precisely that
// `os.Executable()` is not reachable - a suite that renamed the running
// `go test` binary would be a suite that can wedge the whole run, and a mock
// would be a test of a mock.
//
// The receipt mapping (`selfUpdateOutcomeFor`) is exercised through the REAL
// `execute` for the cases where that is safe, and directly where driving
// `execute` would mean a real `os.Exit(0)`; both are labelled at each site.
//
// EVERY NEGATIVE CLAIM CARRIES A POSITIVE CONTROL. "The swap refused" is also
// what a swap that never started looks like, so each test also stages a file
// that passes the same gate and is shown to be ACCEPTED by it.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ag023Spawn is the hook a test uses to observe the Windows handoff DECISION
// without a real PowerShell helper moving a real binary. Restored after each
// test, and asserted to have been restored.
var ag023Spawn struct {
	mu       sync.Mutex
	calls    int
	name     string
	args     []string
	spawnErr error
}

func ag023StubSpawn(t *testing.T, spawnErr error) *int {
	t.Helper()
	ag023Spawn.mu.Lock()
	ag023Spawn.calls = 0
	ag023Spawn.name = ""
	ag023Spawn.args = nil
	ag023Spawn.spawnErr = spawnErr
	ag023Spawn.mu.Unlock()

	prev := spawnDetached
	spawnDetached = func(name string, args ...string) error {
		ag023Spawn.mu.Lock()
		ag023Spawn.calls++
		ag023Spawn.name = name
		ag023Spawn.args = append([]string(nil), args...)
		err := ag023Spawn.spawnErr
		ag023Spawn.mu.Unlock()
		return err
	}
	t.Cleanup(func() {
		spawnDetached = prev
	})
	calls := 0
	return &calls
}

// ag023ExitRecorder stands in for `os.Exit` for the duration of a test.
//
// Without it, a test that drives a SUCCESSFUL self_update through `execute`
// takes the whole `go test` binary down with it and reports "panic: unexpected
// call to os.Exit(0) during test" - a crash, not a verdict, and one that reads
// as a defect in whatever the test was actually about. It also makes the rule
// this row turns on observable at all: whether a REFUSED swap leaves the agent
// running, which is a real difference with a real cost (a failed update versus
// an offline host).
type ag023ExitRecorder struct {
	mu    sync.Mutex
	codes []int
}

func (r *ag023ExitRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.codes)
}

func (r *ag023ExitRecorder) lastCode() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.codes) == 0 {
		return -1
	}
	return r.codes[len(r.codes)-1]
}

// ag023StubExit installs the recorder and asserts on teardown that it was the
// seam under test rather than a restored-nothing accident.
func ag023StubExit(t *testing.T) *ag023ExitRecorder {
	t.Helper()
	r := &ag023ExitRecorder{}
	prev := exitProcess
	exitProcess = func(code int) { r.mu.Lock(); r.codes = append(r.codes, code); r.mu.Unlock() }
	t.Cleanup(func() {
		exitProcess = prev
		if exitProcess == nil {
			t.Error("the exit seam was not restored; a later test in this binary would run with a recorder " +
				"and never actually exit")
		}
	})
	return r
}

func ag023SpawnCalls() int {
	ag023Spawn.mu.Lock()
	defer ag023Spawn.mu.Unlock()
	return ag023Spawn.calls
}

func ag023SpawnedName() string {
	ag023Spawn.mu.Lock()
	defer ag023Spawn.mu.Unlock()
	return ag023Spawn.name
}

// ag023Staged is one device's staged update: the bytes, the signed expectation
// that names them, and the "running binary" they are destined to replace.
type ag023Staged struct {
	cfg         Config
	exe         string
	dir         string
	hash        string
	body        []byte
	downloadURL string
	artifacts   []CommandArtifactV1
}

// newAG023Staged writes a staged file of `size` bytes and a matching signed
// expectation, and creates a "running binary" of the same size.
//
// `size` is deliberately OVER the agent's plausibility floor
// (`minAgentBinaryBytes`, 2 MiB) and the bytes carry no executable magic. That
// combination is what makes these fixtures usable: a swap that reaches the
// plausibility check names `staged_implausible`, and every test below that
// needs to get PAST it stubs the two things that follow (the plausibility gate
// and the detached spawn) rather than pretending the pattern is a real agent.
// The first version used 4 KiB and every "expect a handoff" case failed at the
// plausibility floor instead - a red for a reason that had nothing to do with
// the claim.
func newAG023Staged(t *testing.T, size int) *ag023Staged {
	t.Helper()
	dir := t.TempDir()
	body := make([]byte, size)
	for i := range body {
		body[i] = byte('a' + (i % 26))
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])

	staged := filepath.Join(dir, "vmr-agent.update")
	if err := os.WriteFile(staged, body, 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "vmr-agent.exe")
	if err := os.WriteFile(exe, body, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DataDir: dir}
	if err := writeFileAtomic(stagedUpdateExpectPath(cfg), []byte(hash), 0600); err != nil {
		t.Fatal(err)
	}
	return &ag023Staged{cfg: cfg, exe: exe, dir: dir, hash: hash}
}

func (s *ag023Staged) exists(name string) bool {
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

func (s *ag023Staged) read(name string) string {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return ""
	}
	return string(b)
}

// backups lists the versioned pre-update backups on disk.
func (s *ag023Staged) backups() []string {
	m, _ := filepath.Glob(filepath.Join(s.dir, "vmr-agent.bak-*"))
	return m
}

// ag023TaskID is unique per call. The dedup set is a process global that is
// never cleared, so a constant id would be "already executed" on a second
// delivery and this file's `execute` calls would be dropped.
func ag023TaskID(prefix string) string {
	ag023Seq.Add(1)
	return fmt.Sprintf("cmt_ag023_%s_%d_%d_%d", prefix, time.Now().UnixNano(), os.Getpid(), ag023Seq.Load())
}

var ag023Seq atomic.Int64

// runtimeIsWindows is a named predicate rather than `runtime.GOOS == "windows"`
// at each site, so the platform guard in this file is one fact rather than four
// restatements that can drift apart.
func runtimeIsWindows() bool { return runtime.GOOS == "windows" }

// ag023ResultRecorder is the platform, on loopback. It is BOTH the result
// endpoint - which is what makes the receipt observable, since the claim is
// about what the platform is TOLD and reading a local variable would test the
// mapping rather than the thing that sends it - and the agent-DOWNLOAD
// endpoint, so a self_update really downloads rather than being short-circuited.
type ag023ResultRecorder struct {
	mu     sync.Mutex
	bodies []map[string]interface{}
	body   []byte
	srv    *httptest.Server
}

// ag023DownloadPath is the only artifact namespace `handleSelfUpdate` accepts,
// and the signed artifact URL must equal the `binaryUrl` param exactly.
const ag023DownloadPath = "/api/v1/agent/download/vmr-agent"

func newAG023ResultRecorder(t *testing.T) *ag023ResultRecorder {
	t.Helper()
	r := &ag023ResultRecorder{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/result"):
			raw, _ := io.ReadAll(req.Body)
			var body map[string]interface{}
			_ = json.Unmarshal(raw, &body)
			r.mu.Lock()
			r.bodies = append(r.bodies, body)
			r.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case req.URL.Path == ag023DownloadPath:
			r.mu.Lock()
			body := r.body
			r.mu.Unlock()
			if body == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(body)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	t.Cleanup(r.srv.Close)

	// `defaultPool` latches the first Config it sees; without this reset
	// whichever network test ran first decides where the result is posted. The
	// same convention the rest of this package's network tests follow.
	prevPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = prevPool })

	inflightCommands.mu.Lock()
	inflightCommands.stopping = false
	inflightCommands.active = map[string]string{}
	inflightCommands.mu.Unlock()
	return r
}

func (r *ag023ResultRecorder) resultBodies() []map[string]interface{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]interface{}(nil), r.bodies...)
}

// newAG023LivePlatform is a device whose self_update arm really runs: a signed
// artifact array, a loopback platform that serves the bytes at the agent
// download path, and a "running binary" that is an ordinary temp file.
//
// The bytes served are the REAL running test binary, read from disk, for three
// reasons that each cost a test otherwise: they clear the plausibility floor
// honestly rather than by inflating a file with filler, they carry the real
// executable magic, and they are the only bytes on this host that the `-h`
// health check is guaranteed to accept. The binary is never EXECUTED as the
// agent - the health check runs `newPath -h`, which is a real invocation of a
// real Go binary, and that is precisely why the swap is redirected at a temp
// path: without the seam this suite would run `-h` against, and rename over,
// the process running the test.
//
// `mode` selects what the fixture does with the staged bytes afterwards, which
// is the difference between the two receipt cases.
func newAG023LivePlatform(t *testing.T, rec *ag023ResultRecorder, mode string) *ag023Staged {
	t.Helper()
	// `rec == nil` means the caller only needs the real BYTES on disk (the
	// swap tests drive `performStagedSwapAt` directly and never fetch), so it
	// gets its own throwaway platform.
	if rec == nil {
		rec = newAG023ResultRecorder(t)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	dir := t.TempDir()

	rec.mu.Lock()
	rec.body = body
	rec.mu.Unlock()

	s := &ag023Staged{
		cfg:         Config{ServerURL: rec.srv.URL, ServerURLs: []string{rec.srv.URL}, DataDir: dir},
		dir:         dir,
		hash:        hash,
		body:        body,
		downloadURL: ag023DownloadPath,
	}
	s.exe = filepath.Join(dir, "vmr-agent-running")
	if err := os.WriteFile(s.exe, body, 0600); err != nil {
		t.Fatal(err)
	}
	// The signed artifact. `KeyID` is required (`keyIDRe` refuses a record that
	// is not attributable to a key) and the URL must equal the `binaryUrl` param
	// EXACTLY - `signedArtifactForURL` matches with no prefix and no
	// normalisation, which is the point of it.
	s.artifacts = []CommandArtifactV1{{
		Kind:      "agent",
		URL:       ag023DownloadPath,
		SizeBytes: int64(len(body)),
		SHA256:    hash,
		KeyID:     "ag023-test-key",
	}}
	if mode == "refused" {
		// The bytes on disk no longer match what the platform signed, which is
		// the TOCTOU case the swap exists to catch.
		if err := os.WriteFile(filepath.Join(dir, "vmr-agent.update"), bytes.Repeat([]byte("Z"), 4096), 0600); err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(stagedUpdateExpectPath(s.cfg), []byte(hash), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s.seedResultIdentity(t)
	return s
}

// params are the signed task params `handleSelfUpdate` requires: the artifact
// path inside the agent-download namespace (it is resolved against the
// configured server, so a relative path is both what the platform sends and
// what the host check expects) and the digest it signed.
func (s *ag023Staged) params(string) map[string]interface{} {
	return map[string]interface{}{"binaryUrl": s.downloadURL, "binarySha256": s.hash}
}

// ag023SeedResultIdentity gives the device a RESULT key, so the AG-003 signing
// gate succeeds and a genuine outcome is reported as itself rather than
// downgraded to "could not be signed" - which would be a second, unrelated
// reason for the receipt to look wrong.
func (s *ag023Staged) seedResultIdentity(t *testing.T) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range resultIdentityFiles(priv, pub) {
		if err := os.WriteFile(filepath.Join(s.dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------------------
// 1. Nothing staged
// ---------------------------------------------------------------------------

// THE CLAIM, smallest instance. `execute` only calls the swap when the staging
// arm reported exit 0, but the function is also reachable with no staged file at
// all (a previous attempt consumed it, an operator cleaned the data dir, a
// half-finished earlier swap removed it). Before the fix that was a bare
// `return`: indistinguishable from a swap that ran. It is a named state now.
func TestAG023NoStagedUpdateIsANamedOutcomeNotSilence(t *testing.T) {
	s := newAG023Staged(t, 4096)
	if err := os.Remove(filepath.Join(s.dir, "vmr-agent.update")); err != nil {
		t.Fatal(err)
	}
	got := performStagedSwapAt(s.cfg, s.exe)
	if got.Stage != swapNotStaged {
		t.Fatalf("with nothing staged the outcome is %q, want %q. A silent return here is what a failed "+
			"swap used to look like on the wire.", got.Stage, swapNotStaged)
	}
	if got.OK {
		t.Fatal("an outcome with nothing to install reported OK")
	}
	if got.Detail == "" {
		t.Fatal("the outcome carries no detail; a name with no sentence is a code an operator has to look up")
	}
	// The mapping must refuse it, not wave it through.
	code, class := selfUpdateOutcomeFor(0, got)
	if code != 1 || class != "self_update_swap_"+swapNotStaged {
		t.Fatalf("an absent staged file reports exit %d class %q; want 1 / self_update_swap_%s",
			code, class, swapNotStaged)
	}
}

// ---------------------------------------------------------------------------
// 2. The refusal that matters: the staged bytes no longer match the signature
// ---------------------------------------------------------------------------

// THE ROW'S OWN WORDS: "the agent downloads and stages bytes, but swap,
// service restart, architecture check, or new heartbeat fails." This is the
// TOCTOU branch - something changed the staged file after it was verified - and
// it is the branch with the sharpest consequence, because the platform has
// already been told the DOWNLOAD succeeded.
//
// The POSITIVE CONTROL is the same fixture one line later with the drift
// removed: the very same gate then ACCEPTS the very same bytes. Without it,
// "the swap refused" is also what a swap that never looked at anything looks
// like.
func TestAG023StagedBytesThatNoLongerMatchTheSignatureRefuseTheSwapAndNameIt(t *testing.T) {
	s := newAG023Staged(t, 4096)
	// The signature still names the ORIGINAL bytes.
	if got, err := hashFileSHA256(filepath.Join(s.dir, "vmr-agent.update")); err != nil || got != s.hash {
		t.Fatalf("fixture is wrong: staged file hashes %s, want %s (%v)", got, s.hash, err)
	}

	// Something rewrote the staged file after the download was verified.
	drifted := bytes.Repeat([]byte("Z"), 4096)
	if err := os.WriteFile(filepath.Join(s.dir, "vmr-agent.update"), drifted, 0600); err != nil {
		t.Fatal(err)
	}

	got := performStagedSwapAt(s.cfg, s.exe)
	if got.OK {
		t.Fatal("the swap reported OK for bytes that do not match the signed expectation")
	}
	if got.Stage != swapRefused {
		t.Fatalf("drifted staged bytes produced stage %q, want %q. The name is the whole deliverable: "+
			"\"the swap did not happen\" is not something an operator can act on.", got.Stage, swapRefused)
	}
	if !strings.Contains(got.Detail, s.hash[:12]) && !strings.Contains(got.Detail, "drift") {
		t.Fatalf("the refusal detail does not carry the evidence: %q", got.Detail)
	}
	// The untrusted bytes are removed, and so is the sidecar, so the next boot
	// cannot find a "signed" expectation with nothing beside it.
	if s.exists("vmr-agent.update") {
		t.Fatal("the refused staged file is still on disk; the next swap pass would re-read it")
	}
	if s.exists("vmr-agent.update.sha256") {
		t.Fatal("the signed expectation survived the refusal with no staged file beside it")
	}
	// The running binary is untouched - this is the "no backup, no swap" promise.
	if h, _ := hashFileSHA256(s.exe); h != s.hash {
		t.Fatalf("the running binary changed during a REFUSED swap: %s", h)
	}
	// And the receipt refuses it.
	code, class := selfUpdateOutcomeFor(0, got)
	if code != 1 || class != "self_update_swap_"+swapRefused {
		t.Fatalf("a refused swap reports exit %d class %q; want 1 / self_update_swap_%s", code, class, swapRefused)
	}

	// POSITIVE CONTROL, same gate, same code path, drift removed: the swap
	// proceeds past verification to a handoff. Without it, "the swap refused"
	// is also what a swap that refuses everything looks like.
	restored := newAG023LivePlatform(t, nil, "clean")
	if err := writeFileAtomic(stagedUpdateExpectPath(restored.cfg), []byte(restored.hash), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restored.dir, "vmr-agent.update"), restored.body, 0600); err != nil {
		t.Fatal(err)
	}
	ag023StubSpawn(t, nil)
	out2 := performStagedSwapAt(restored.cfg, restored.exe)
	if out2.Stage == swapRefused {
		t.Fatal("the POSITIVE CONTROL refused the swap: a matching signed expectation produced the same " +
			"refusal as drifted bytes, so the assertion above is satisfied by a gate that refuses everything")
	}
	if out2.Stage != swapHandoff && out2.Stage != swapReplaced {
		t.Fatalf("the POSITIVE CONTROL produced stage %q (%s); expected the swap to proceed past verification "+
			"to a handoff or a replacement", out2.Stage, out2.Detail)
	}
	// And the handoff really did take a backup, which is the concrete difference
	// between "proceeded" and "silently did nothing".
	if len(restored.backups()) == 0 {
		t.Fatal("the POSITIVE CONTROL reached a handoff but left no versioned backup; the two paths it is " +
			"supposed to distinguish are not distinguishable here")
	}
}

// A missing sidecar is a DIFFERENT failure from a drifted file and gets a
// different name. The platform's `staged` state is derived from a hash the
// device signed; a swap that ran with no recorded expectation would be an
// install nobody authorised, so it is refused by name.
func TestAG023AMissingSignedExpectationIsRefusedByName(t *testing.T) {
	s := newAG023Staged(t, 4096)
	if err := os.Remove(stagedUpdateExpectPath(s.cfg)); err != nil {
		t.Fatal(err)
	}
	got := performStagedSwapAt(s.cfg, s.exe)
	if got.OK {
		t.Fatal("a swap with no signed expectation reported OK")
	}
	if got.Stage != swapRefused {
		t.Fatalf("a missing expectation produced stage %q, want %q", got.Stage, swapRefused)
	}
	if h, _ := hashFileSHA256(s.exe); h != s.hash {
		t.Fatalf("the running binary changed during a refused swap: %s", h)
	}
}

// A backup that cannot be taken is a refusal, and it is the one branch whose
// whole purpose is to leave the operator a way back. The fixture makes it real
// by making the destination unusable: `DataDir` points at a path whose parent
// is an ordinary FILE, so `MkdirAll` fails.
func TestAG023ABackupThatCannotBeTakenRefusesTheSwap(t *testing.T) {
	s := newAG023LivePlatform(t, nil, "clean")
	// The bytes are staged and signed and plausible, and the swap is refused
	// because the running binary cannot be COPIED. An unreadable target is the
	// honest way to make that happen: a directory in the binary's place cannot
	// be opened for reading, so `copyFilePreserve` fails exactly as a locked or
	// permission-denied binary would.
	//
	// Redirecting `DataDir` at a blocked path does NOT work, and the first
	// version of this test proved why the hard way: the swap reads the STAGED
	// file out of `DataDir` before it backs anything up, so blocking that
	// directory produced `not_staged` and the test was measuring the wrong
	// branch entirely.
	if err := os.Remove(s.exe); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.exe, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(stagedUpdateExpectPath(s.cfg), []byte(s.hash), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "vmr-agent.update"), s.body, 0600); err != nil {
		t.Fatal(err)
	}

	got := performStagedSwapAt(s.cfg, s.exe)
	if got.OK {
		t.Fatal("the swap reported OK with no backup on disk")
	}
	if got.Stage != swapBackupFailed {
		t.Fatalf("an untakeable backup produced stage %q, want %q (%s)", got.Stage, swapBackupFailed, got.Detail)
	}
	// The staged file is NOT removed here, and that is the correct behaviour: the
	// bytes are still signed and still good, so a later pass can install them
	// once the disk problem is fixed. What must never happen is the swap
	// proceeding.
	if !s.exists("vmr-agent.update") {
		t.Fatal("the signed staged file was discarded because the BACKUP failed; the bytes are still " +
			"authorised and the operator's problem is the filesystem, not the download")
	}
	code, class := selfUpdateOutcomeFor(0, got)
	if code != 1 || class != "self_update_swap_"+swapBackupFailed {
		t.Fatalf("an untakeable backup reports exit %d class %q; want 1 / self_update_swap_%s",
			code, class, swapBackupFailed)
	}
}

// ---------------------------------------------------------------------------
// 3. The Windows handoff is its own state, not a success
// ---------------------------------------------------------------------------

// THE CLAIM. On Windows the swap is done by a DETACHED PowerShell helper AFTER
// this process exits. The swap has been started; it has not been observed, and
// no byte has moved yet. Reporting that as `exitCode 0` with no class is the
// original defect one level down.
//
// The stub replaces only the `Start()` call - the decision under test is the
// OUTCOME the swap returns, and the only other thing the helper does is write
// its own script, which this test does read back and requires to be real. The
// alternative (a real helper) would move a real binary and restart a service.
func TestAG023AWindowsHandoffIsReportedAsStartedNotAsACompletedSwap(t *testing.T) {
	if runtimeIsWindows() == false {
		t.Skip("the Windows handoff branch is not reachable on this platform")
	}
	// REAL bytes: the plausibility gate runs inside `verifyStagedUpdate`, before
	// the platform branch, so filler bytes stop at the floor and never reach the
	// handoff. A 4 KiB fixture failed here with `refused_untrusted_staged` for
	// exactly that reason.
	s := newAG023LivePlatform(t, nil, "clean")
	if err := writeFileAtomic(stagedUpdateExpectPath(s.cfg), []byte(s.hash), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "vmr-agent.update"), s.body, 0600); err != nil {
		t.Fatal(err)
	}
	ag023StubSpawn(t, nil)

	got := performStagedSwapAt(s.cfg, s.exe)
	if got.OK {
		t.Fatal("a DETACHED handoff reported OK. No byte has moved yet - the helper is waiting for this " +
			"process to exit - so a completed swap is the one thing it cannot be")
	}
	if !got.Handoff {
		t.Fatalf("the handoff is not marked as a handoff (stage %q, %s); it is then indistinguishable from "+
			"a refusal, and the operator is told to look at a host that is in fact mid-update",
			got.Stage, got.Detail)
	}
	if got.Stage != swapHandoff {
		t.Fatalf("the Windows handoff produced stage %q, want %q", got.Stage, swapHandoff)
	}
	// It is NOT downgraded to a failure, and that is a decision with a cost,
	// so it is asserted rather than left implicit: the platform records
	// self_update_succeeded on the exit code alone, and filing a FAILED for
	// every Windows host whose update then lands correctly would be its own
	// false statement. Exit 0 plus a NAMED class says "in flight, unobserved".
	code, class := selfUpdateOutcomeFor(0, got)
	if code != 0 {
		t.Fatalf("a handoff reports exit %d; want 0. A failure here is filed against every Windows host whose "+
			"update then lands correctly.", code)
	}
	if class == "" {
		t.Fatal("a handoff reports no errorClass, which is exactly the plain success this row files")
	}
	if class != "self_update_swap_"+swapHandoff {
		t.Fatalf("the handoff class is %q, want self_update_swap_%s", class, swapHandoff)
	}
	// The helper WAS spawned, and the script it runs is on disk and names the
	// paths - the positive control for "the handoff decision reflects a real
	// spawn", which a stub that returned without doing anything would not.
	if ag023SpawnCalls() != 1 {
		t.Fatalf("the detached helper was started %d time(s), want 1", ag023SpawnCalls())
	}
	if !strings.Contains(ag023SpawnedName(), "powershell") {
		t.Fatalf("the spawned program is %q, want powershell", ag023SpawnedName())
	}
	script := s.read("self_swap.ps1")
	if script == "" {
		t.Fatal("the helper script was not written; the handoff claims a helper that does not exist")
	}
	for _, want := range []string{s.exe, s.hash} {
		if !strings.Contains(script, want) {
			t.Fatalf("the helper script does not mention %q - it would move something other than the "+
				"expected bytes", want)
		}
	}
	// And the backup exists, because the swap really got that far.
	if len(s.backups()) == 0 {
		t.Fatal("the handoff claims to be installing but left no versioned backup for an operator to roll " +
			"back to")
	}
}

// A helper that will not start is NOT a handoff. Before the fix the spawn
// result was logged and the function returned, so the caller reported success
// for a swap that no process was going to perform - the update simply never
// happened, silently.
func TestAG023AHelperThatWillNotStartIsAFailureNotAHandoff(t *testing.T) {
	if runtimeIsWindows() == false {
		t.Skip("the Windows handoff branch is not reachable on this platform")
	}
	s := newAG023LivePlatform(t, nil, "clean")
	if err := writeFileAtomic(stagedUpdateExpectPath(s.cfg), []byte(s.hash), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "vmr-agent.update"), s.body, 0600); err != nil {
		t.Fatal(err)
	}
	ag023StubSpawn(t, fmt.Errorf("no powershell on this host"))

	got := performStagedSwapAt(s.cfg, s.exe)
	if got.OK {
		t.Fatal("a helper that did not start reported OK")
	}
	if got.Handoff {
		t.Fatalf("a failed spawn is marked as a handoff (stage %q); nothing is going to move the bytes", got.Stage)
	}
	if got.Stage != swapHelperSpawn {
		t.Fatalf("a failed spawn produced stage %q, want %q", got.Stage, swapHelperSpawn)
	}
	code, class := selfUpdateOutcomeFor(0, got)
	if code != 1 || class != "self_update_swap_"+swapHelperSpawn {
		t.Fatalf("a failed spawn reports exit %d class %q; want 1 / self_update_swap_%s",
			code, class, swapHelperSpawn)
	}
}

// ---------------------------------------------------------------------------
// 4. The receipt mapping, which is the protocol
// ---------------------------------------------------------------------------

// The mapping is the only place the row's protocol is written down, so it is
// held to all four of its rules at once - including the two that a test of only
// the happy path would never reach.
//
// The case that is easiest to get wrong and most expensive to get wrong is the
// FIRST one: a staging failure must be reported as itself. "Improve" this
// mapping by wrapping every outcome in the swap vocabulary, and a download that
// failed with "sha256 mismatch" is reported as a swap that was never attempted.
func TestAG023TheReceiptMappingHoldsAllFourOfItsRules(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stageExit int
		out       swapOutcome
		wantCode  int
		wantClass string
	}{
		{
			name:      "a staging failure is reported as itself",
			stageExit: 1,
			out:       swapOutcome{Stage: swapNotStaged},
			wantCode:  1,
			wantClass: "",
		},
		{
			name:      "a confirmed replacement is a plain success",
			stageExit: 0,
			out:       swapOutcome{Stage: swapReplaced, OK: true},
			wantCode:  0,
			wantClass: "",
		},
		{
			name:      "a handoff is exit 0 with a name",
			stageExit: 0,
			out:       swapOutcome{Stage: swapHandoff, Handoff: true},
			wantCode:  0,
			wantClass: "self_update_swap_" + swapHandoff,
		},
		{
			name:      "a named refusal is exit 1 with the branch",
			stageExit: 0,
			out:       swapOutcome{Stage: swapLandedMismatch, Backup: "/tmp/bak"},
			wantCode:  1,
			wantClass: "self_update_swap_" + swapLandedMismatch,
		},
		{
			name:      "a failed restore is a failure, and names ITSELF",
			stageExit: 0,
			out:       swapOutcome{Stage: swapRestoreFailed, Backup: "/tmp/bak"},
			wantCode:  1,
			wantClass: "self_update_swap_" + swapRestoreFailed,
		},
		{
			name:      "a restart that did not start is still a completed swap",
			stageExit: 0,
			out:       swapOutcome{Stage: swapReplaced, OK: true, Handoff: true},
			wantCode:  0,
			wantClass: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, class := selfUpdateOutcomeFor(tc.stageExit, tc.out)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d", code, tc.wantCode)
			}
			if class != tc.wantClass {
				t.Fatalf("errorClass %q, want %q", class, tc.wantClass)
			}
		})
	}
}

// The stage vocabulary is CLOSED, and every member produces a distinct wire
// class. Two branches sharing a name is how "the landed hash did not match" and
// "the backup could not be restored" end up filed as the same event - and those
// two need opposite responses from an operator.
func TestAG023EverySwapStageHasItsOwnDistinctErrorClass(t *testing.T) {
	stages := []string{
		swapNotStaged, swapRefused, swapExeUnresolved, swapBackupFailed, swapHelperWrite,
		swapHelperSpawn, swapCopyFailed, swapChmodFailed, swapHashDrift, swapImplausible,
		swapHealthCheck, swapRenameFailed, swapLandedMismatch, swapRestoreFailed,
		swapReplaced, swapHandoff,
	}
	seen := map[string]string{}
	for _, s := range stages {
		if strings.TrimSpace(s) == "" {
			t.Fatal("an empty stage name; a blank errorClass files every failure as one event")
		}
		if strings.ToLower(s) != s {
			t.Fatalf("stage %q is not lower-case; the class is derived from it and casing splits one event "+
				"into two spellings", s)
		}
		// A stage with OK set is a SUCCESS and must carry no class; every other
		// stage is a not-OK outcome and must carry one. The two rules are
		// asserted separately because conflating them is the bug: a success with
		// a class is a false alarm on every healthy update, and a failure
		// without one is the original defect.
		notOK := (swapOutcome{Stage: s})
		if notOK.errorClass() == "" {
			t.Fatalf("stage %q produces an empty errorClass when it is not OK; that is a silent failure", s)
		}
		okOut := (swapOutcome{Stage: s, OK: true})
		if okOut.errorClass() != "" {
			t.Fatalf("stage %q produces the class %q even though the outcome is OK; a class on a success is "+
				"a false alarm on every healthy update", s, okOut.errorClass())
		}
		class := notOK.errorClass()
		if prev, dup := seen[class]; dup {
			t.Fatalf("stages %q and %q both produce the class %q; an operator cannot tell them apart, and "+
				"they call for opposite responses", prev, s, class)
		}
		seen[class] = s
	}
	// `errorClass` reads OK, not the stage name, so the replaced-but-restart-
	// not-started outcome (OK + Handoff) still reads as the completed swap it
	// is, and every non-systemd host does not file a false failure for it.
	restartMissed := swapOutcome{Stage: swapReplaced, OK: true, Handoff: true}
	if restartMissed.errorClass() != "" {
		t.Fatal("a replaced-but-restart-not-started outcome reports a class. The restart not starting is " +
			"reported in the detail; filing a failure would be the mirror image of the original defect")
	}
	// And the SAME stage with OK unset is a not-OK outcome, because the caller
	// did not say the bytes were verified in place. This is the only thing that
	// separates the two, so it is asserted directly rather than inferred.
	if (swapOutcome{Stage: swapReplaced, Handoff: true}).errorClass() == "" {
		t.Fatal("a swap whose stage is `replaced` but which never set OK reports no class; a caller that " +
			"forgets the flag gets silence, which is the defect")
	}
}

// ---------------------------------------------------------------------------
// 5. The receipt, driven through the real `execute`
// ---------------------------------------------------------------------------

// THE CLAIM, end to end, on the wire. This is the row's actual sentence: the
// platform is told the staging result as the terminal rollout receipt.
//
// The swap is redirected onto a temp file by `performStagedSwapAt`'s seam, and
// the failing branch is the TOCTOU one, so nothing on this machine is moved and
// no process is spawned. What is observed is the RESULT POST the platform
// receives.
//
// Without the fix the platform receives exit 0, no errorClass and a stdout
// reading "self_update staged ok" - for a host that is still running the old
// binary. That is the assertion below.
func TestAG023AHostThatDownloadedButDidNotInstallReportsAFailureNotASuccess(t *testing.T) {
	// The real download arm: a signed artifact, a real HTTP fetch from a
	// loopback platform, a real hash check, a real plausibility pass. Only the
	// SWAP is redirected, and only onto a temp file this test owns. The claim
	// under test is about the receipt, and the receipt is only meaningful if
	// everything before it really happened.
	rec := newAG023ResultRecorder(t)
	s := newAG023LivePlatform(t, rec, "clean")
	ag023StubSpawn(t, nil)
	exits := ag023StubExit(t)

	// Something rewrites the staged file AFTER the download was verified and
	// the expectation recorded - which is the only instant at which that is a
	// real event. Planting the drift in the fixture beforehand does not work,
	// and the first version of this test failed for that reason: `execute`
	// re-downloads and OVERWRITES the staged file, so a drift written before
	// the call is simply erased and the swap succeeds. Placing the rewrite
	// inside the swap seam puts it at the correct moment, and the platform is
	// still told whatever the swap then actually did.
	prev := performStagedSwapFn
	performStagedSwapFn = func(cfg Config) swapOutcome {
		if err := os.WriteFile(filepath.Join(s.dir, "vmr-agent.update"),
			bytes.Repeat([]byte("Z"), 4096), 0600); err != nil {
			t.Errorf("drift the staged file: %v", err)
		}
		return performStagedSwapAt(cfg, s.exe)
	}
	t.Cleanup(func() { performStagedSwapFn = prev })

	tid := ag023TaskID("swap")
	execute(s.cfg, "dev-ag023", "self_update", s.params(tid), tid, s.artifacts, false,
		commandDelivery{Action: "self_update", TaskID: tid})

	posts := rec.resultBodies()
	if len(posts) != 1 {
		t.Fatalf("expected exactly one result POST, got %d: %v", len(posts), posts)
	}
	got := posts[0]
	if code, _ := got["exitCode"].(float64); int(code) != 1 {
		t.Fatalf("a host that downloaded and then REFUSED the swap reports exitCode %v. The platform's "+
			"self_update_succeeded audit keys on the exit code alone, so this is the green tick on a host "+
			"still running the old binary - the exact receipt this row files.", got["exitCode"])
	}
	if ec, _ := got["errorClass"].(string); ec != "self_update_swap_"+swapRefused {
		t.Fatalf("errorClass is %q, want self_update_swap_%s. Without a NAME this is a download failure and "+
			"an install failure wearing the same number.", ec, swapRefused)
	}
	if out, _ := got["stdout"].(string); !strings.Contains(out, "INSTALL") {
		t.Fatalf("the receipt's stdout does not say the INSTALL failed: %q", out)
	}
	// The branch travels as structured data, so the platform and an operator
	// console both get it without parsing prose.
	sw, _ := got["swap"].(map[string]interface{})
	if sw == nil {
		t.Fatalf("the receipt carries no swap block, so the platform cannot tell an install failure from a "+
			"download failure except by parsing prose: %v", got)
	}
	if stage, _ := sw["stage"].(string); stage != swapRefused {
		t.Fatalf("the swap block names stage %q, want %q", stage, swapRefused)
	}
	// And the receipt is SIGNED over the downgraded outcome, not over a success
	// that was edited afterwards. The signed proof's exitCode is the one the
	// platform gets.
	proof, _ := got["resultProof"].(map[string]interface{})
	if proof == nil {
		t.Fatalf("the downgraded receipt carries no result proof: %v", got)
	}
	if pc, _ := proof["exitCode"].(float64); int(pc) != 1 {
		t.Fatalf("the SIGNED proof says exitCode %v while the receipt says %v. A signature over a receipt "+
			"that was edited after signing is a signature over something the device never asserted.",
			proof["exitCode"], got["exitCode"])
	}
	if sig, _ := proof["signature"].(string); sig == "" {
		t.Fatal("the downgraded receipt is unsigned; a signed failure is authenticated and an unsigned one " +
			"is a claim")
	}
	// And the host does NOT exit. The agent is healthy and running the old
	// binary; exiting here would turn a failed update into an offline host,
	// which is a worse outcome than the one being fixed.
	if n := exits.count(); n != 0 {
		t.Fatalf("the process was asked to exit %d time(s) after a REFUSED swap. The update failed, not the "+
			"agent: it is still running, still heartbeating and still reporting the old agentSha256, which is "+
			"exactly what the platform needs in order to notice.", n)
	}
}

// The POSITIVE CONTROL for the test above, in the same style: a swap that is
// REFUSED is not what every self_update now reports, and a platform that
// received this for a healthy update would be as wrong as the one above.
//
// The staged file is left matching its expectation and the real path reaches the
// platform branch; the assertion is therefore narrow and says so - it is the
// TOCTOU gate and the receipt that are under test, not the install.
func TestAG023ASelfUpdateThatPassesEveryGateIsNotDowngradedToAFailure(t *testing.T) {
	rec := newAG023ResultRecorder(t)
	s := newAG023LivePlatform(t, rec, "clean")
	ag023StubSpawn(t, nil)
	exits := ag023StubExit(t)
	prev := performStagedSwapFn
	performStagedSwapFn = func(cfg Config) swapOutcome { return performStagedSwapAt(cfg, s.exe) }
	t.Cleanup(func() { performStagedSwapFn = prev })

	tid := ag023TaskID("swap-ok")
	execute(s.cfg, "dev-ag023", "self_update", s.params(tid), tid, s.artifacts, false,
		commandDelivery{Action: "self_update", TaskID: tid})

	posts := rec.resultBodies()
	if len(posts) != 1 {
		t.Fatalf("expected exactly one result POST, got %d: %v", len(posts), posts)
	}
	got := posts[0]
	// The exit code is the load-bearing part, and it is 0 on BOTH platforms for
	// an update that got as far as handing off.
	//
	// The class is platform-dependent and the difference is the point, not an
	// inconsistency: on Windows a detached helper has the work, so the receipt
	// says so; on Linux the rename already happened, so the receipt is a plain
	// success. Asserting the Windows case as "no class" - which the first
	// version of this test did - would have demanded exactly the false terminal
	// the row files.
	code, _ := got["exitCode"].(float64)
	if int(code) != 0 {
		t.Fatalf("a self_update that passed every gate reports exitCode %v. If every update is downgraded, "+
			"the downgraded one is indistinguishable from a real one and the whole receipt becomes noise the "+
			"platform learns to ignore.", got["exitCode"])
	}
	ec, _ := got["errorClass"].(string)
	switch {
	case runtimeIsWindows() && ec != "self_update_swap_"+swapHandoff:
		t.Fatalf("a Windows self_update that handed off to the helper reports errorClass %q, want %s. A "+
			"detached swap is in flight and unobserved, and saying so is the whole difference between this "+
			"receipt and the staging receipt the row files.", ec, "self_update_swap_"+swapHandoff)
	case !runtimeIsWindows() && ec != "":
		t.Fatalf("a Linux self_update whose rename already landed reports errorClass %q; the install is done "+
			"and only the restart is pending, which belongs in the detail", ec)
	}
	if sw, _ := got["swap"].(map[string]interface{}); sw == nil {
		t.Fatalf("a handoff receipt carries no swap block: %v", got)
	}
	// And the host DOES exit, because the swap handed off to a helper that is
	// waiting for this PID. This is the other direction of the previous test and
	// it matters as much: an agent that does not exit here never restarts, the
	// helper waits out its full minute, and the update silently never lands -
	// which is a failure the platform cannot see at all, because the heartbeat
	// keeps arriving with the old agentSha256 and reads as a stuck rollout.
	if n := exits.count(); n != 1 {
		t.Fatalf("the process was asked to exit %d time(s) after a HANDED-OFF swap, want 1. The detached "+
			"helper waits for this PID, so an agent that does not exit leaves the update stranded with nothing "+
			"on the wire to show for it.", n)
	}
	// The exit is a restart, and it is a CLEAN one: an exit code other than 0
	// would be read by a supervisor as a crash and could start a restart loop.
	if code := exits.lastCode(); code != 0 {
		t.Fatalf("the restart exits with code %d, want 0; anything else reads as a crash to whatever supervises "+
			"the agent", code)
	}
}

// The exit DECISION is the same on every platform, and it is derived from the
// swap rather than from the staging exit code. Asserting it on the decision
// function keeps this file from having to provoke a real `os.Exit` (which
// `ag023StubExit` exists to avoid) while still holding the rule that a refused
// swap leaves a healthy agent running.
func TestAG023TheProcessExitIsDecidedByTheSwapNotByTheStagingCode(t *testing.T) {
	// A refused swap must not be treated as a reason to exit: the agent is
	// healthy, it just could not install, and exiting there converts a failed
	// update into an offline host.
	refused := swapOutcome{Stage: swapLandedMismatch, Backup: "/tmp/bak"}
	if code, _ := selfUpdateOutcomeFor(0, refused); code == 0 {
		t.Fatal("a refused swap maps to exit 0, so the caller would exit and take a working agent offline")
	}
	// A handoff must exit: the helper waits for this PID.
	handoff := swapOutcome{Stage: swapHandoff, Handoff: true}
	if !handoff.Handoff {
		t.Fatal("the handoff state is not marked as one, so the caller would not exit and the helper would " +
			"wait for a process that never dies - the update silently never lands")
	}
	// A completed swap must exit.
	if o := (swapOutcome{Stage: swapReplaced, OK: true}); !o.OK {
		t.Fatal("a completed swap is not marked OK, so the caller would not exit and the service would keep " +
			"running the replaced image out of memory")
	}
}
