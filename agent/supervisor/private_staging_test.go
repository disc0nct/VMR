package main

// AG-011's fourth corner: the four PRIVILEGED STAGING sites that were left
// behind when the signed-script path was hardened.
//
// AG-011's evidence block names the script paths only. The rule - a fresh
// unpredictable 0700 directory per operation, never a predictable name in a
// shared temp directory - was written once, applied to config_hardening and
// script_run_sandboxed, and NOT repeated at the four places where a root or
// SYSTEM agent downloads a file and then executes or installs it:
//
//	site 1  main.go  installTrivyFromReleaseWith  wget -qO <tarball> ; tar -xzf <tarball> trivy
//	site 2  main.go  installOsqueryFromDirectDebWith  wget -qO <deb> ; dpkg -i <deb>
//	site 3  packages.go  installMsiFromURLWithEnv  downloadFileHashed ; msiexec /i
//	site 4  main.go  handleOfflinePkgInstallWithEnv  downloadFileHashedPinned ; dpkg/rpm/pacman/apk
//
// WHAT IS AND IS NOT CLAIMED, because the distinction is the whole point:
//
//   - The MSI and offline sites staged at a path that was a PURE FUNCTION of a
//     server-supplied digest, in a shared directory. That is a predictable name
//     with no race to win. Whether it is exploitable depends on whether the
//     attacker can learn the digest, and - for the MSI - on Windows symlink and
//     junction semantics for the write, which this campaign never tested. So
//     this file does NOT claim a working local privilege escalation, and no
//     exploit is demonstrated here.
//   - The two wget sites staged at FIXED names, and wget truncates and rewrites
//     whatever it is pointed at, so a local attacker has to win the window
//     between the fetch step and the extract/install step. Again: a race, not a
//     demonstrated escalation.
//   - What IS certain, and what these tests prove, is the code-design defect: a
//     privileged consumer is pointed at a file in a shared, world-known
//     directory. The tests assert the directory's real mode and that the file
//     really lands inside it.
//
// WHAT CANNOT RUN HERE, stated plainly rather than papered over with a test
// that cannot fail:
//
//   - No test starts tar, dpkg, apt-get, wget or msiexec. The executor is
//     replaced (the same injected-Run seam provisionTrivyRedHatWithExec already
//     uses), but the ARGV and the PATHS are production's, and the fake fetcher
//     writes REAL bytes to the REAL path production chose. So "the file lands
//     inside the private directory" is a filesystem assertion, not a mock
//     assertion.
//   - On Windows a POSIX mode assertion is meaningless, so the mode check is
//     guarded by runtime.GOOS. The Windows-observable half is: the staged
//     directory is a fresh unpredictable child of the INJECTED base, so it is
//     not the shared temp directory, and the bytes are in it.
//   - The pre-creation tests (TestMSIDoesNotConsumeAPreCreatedSharedTempName
//     and its offline twin) DO run on Windows, because they only need a file
//     written in %TEMP% and compared afterwards. Those are the tests that
//     actually fail on a revert, because the old path was deterministic.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// stagedArtifact is what an injected privileged consumer observed: the path it
// was pointed at, and the bytes that were really on disk there.
type stagedArtifact struct {
	path  string
	bytes []byte
	// parentMode is the permission bits of the staging directory, read at the
	// moment the consumer was invoked - i.e. while the directory still existed.
	parentMode os.FileMode
	// parentExisted is recorded so a test cannot pass on a missing directory
	// (os.Stat on a nonexistent path reports mode 0, which is not 0700 but is
	// also not an error, and "no group/world bits set" is trivially true of
	// it).
	parentExisted bool
}

// assertPrivatelyStaged is the one place the four sites' shared claim is
// checked, so a site cannot satisfy the tests by a different route than the
// others. base is the injected TempBase; wantName is the file name the site is
// expected to stage.
//
// It asserts, in order:
//
//  1. the file really exists and really holds the bytes that were written
//     (the POSITIVE CONTROL - without it, every later assertion about a
//     directory could pass for the wrong reason);
//  2. its parent is a DIRECT child of the injected base, so the site used the
//     private directory it was given rather than the shared temp directory;
//  3. the parent exists and is not group- or world-accessible (POSIX only -
//     Windows has no such mode, and the audit said so);
//  4. the parent carries the private-directory prefix, so a reader can tell
//     which mechanism produced it.
func assertPrivatelyStaged(t *testing.T, base string, art stagedArtifact, wantName string) string {
	t.Helper()
	if !art.parentExisted {
		t.Fatalf("staging directory did not exist while the privileged consumer ran: %s", art.path)
	}
	if len(art.bytes) == 0 {
		t.Fatalf("no bytes were on disk at %s - the positive control failed, so the mode assertion below would be vacuous", art.path)
	}
	if got := filepath.Base(art.path); got != wantName {
		t.Fatalf("staged file name = %q, want %q", got, wantName)
	}
	dir := filepath.Dir(art.path)
	if filepath.Dir(dir) != filepath.Clean(base) {
		t.Fatalf("staged file %s is not inside a private directory under the injected base %s (its parent is %s)", art.path, base, dir)
	}
	if !strings.HasPrefix(filepath.Base(dir), privDirPrefix) {
		t.Fatalf("staging directory %s does not carry the %q prefix", dir, privDirPrefix)
	}
	if runtime.GOOS != "windows" {
		if art.parentMode.Perm()&0077 != 0 {
			t.Fatalf("staging directory %s must not be group/world accessible, mode %s", dir, art.parentMode)
		}
		if art.parentMode.Perm()&0700 != 0700 {
			t.Fatalf("staging directory %s must be owner-only, mode %s", dir, art.parentMode)
		}
	}
	return dir
}

// readStaged snapshots a path the way a privileged consumer would see it, while
// the consumer is still running so the directory has not been removed yet.
func readStaged(path string) stagedArtifact {
	art := stagedArtifact{path: path}
	if fi, err := os.Stat(filepath.Dir(path)); err == nil {
		art.parentMode = fi.Mode()
		art.parentExisted = true
	}
	if b, err := os.ReadFile(path); err == nil {
		art.bytes = b
	}
	return art
}

// --- the boundary itself, established before any site is judged against it --

// Positive control for every test below: the staging directory is fresh,
// unpredictable, inside the requested base, and not group/world accessible. A
// site test that did not have this would be asserting against a mechanism
// nobody has shown works.
func TestPrivateStagingDirIsFreshPrivateAndUnpredictable(t *testing.T) {
	base := t.TempDir()
	a, err := privateStagingDir(base)
	if err != nil {
		t.Fatalf("privateStagingDir: %v", err)
	}
	b, err := privateStagingDir(base)
	if err != nil {
		t.Fatalf("privateStagingDir: %v", err)
	}
	if a == b {
		t.Fatalf("two staging attempts must not share a directory (both %q)", a)
	}
	if filepath.Base(a) == filepath.Base(b) {
		t.Fatalf("two staging directory names collided: %q", a)
	}
	for _, d := range []string{a, b} {
		if filepath.Dir(d) != filepath.Clean(base) {
			t.Fatalf("%s must be a direct child of the requested base %s", d, base)
		}
		if !strings.HasPrefix(filepath.Base(d), privDirPrefix) {
			t.Fatalf("%s must carry the %q prefix", d, privDirPrefix)
		}
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatalf("stat %s: %v", d, err)
		}
		if runtime.GOOS != "windows" {
			if fi.Mode().Perm() != 0700 {
				t.Fatalf("staging directory must be 0700, got %s", fi.Mode())
			}
		}
	}
}

// A staged path can never be built without a private directory, and a
// path-like name can never escape one. Both are refusals, not repairs: the old
// os.TempDir() fallback is exactly how this defect came back.
func TestPrivateStagedPathRefusesASharedTempFallback(t *testing.T) {
	if _, err := privateStagedPath("", "trivy.tar.gz"); err == nil {
		t.Fatal("an empty staging directory must be refused, never replaced with os.TempDir()")
	}
	dir := t.TempDir()
	for _, name := range []string{"", ".", "..", "sub/file", `..\..\evil`, "/etc/passwd"} {
		if _, err := privateStagedPath(dir, name); err == nil {
			t.Fatalf("staged name %q must be refused", name)
		}
	}
	got, err := privateStagedPath(dir, "ok.tar.gz")
	if err != nil {
		t.Fatalf("a plain name must be accepted: %v", err)
	}
	if got != filepath.Join(dir, "ok.tar.gz") {
		t.Fatalf("staged path = %q, want %q", got, filepath.Join(dir, "ok.tar.gz"))
	}
}

// --- SITE 1: trivy tarball -> tar -> /usr/local/bin/trivy ------------------

// The fake executor stands in for wget, tar and chmod. It is the ONLY thing
// replaced: the argv, the order, the paths and the staging directory are all
// production's. The wget leg writes REAL bytes to the REAL destination
// production computed, which is what makes "the file lands inside the private
// directory" a filesystem claim rather than a mock claim.
//
// The consumer leg snapshots the staged file WHILE IT IS RUNNING, because
// production removes the staging directory the moment the sequence returns -
// reading it afterwards would observe a directory that no longer exists, and a
// missing directory reports no mode bits, which would make the mode assertion
// pass for the wrong reason.
func fakeDebExecutor(t *testing.T, payload []byte) (func(name string, args []string, timeout time.Duration) error, *[]debToolStep, *stagedArtifact) {
	t.Helper()
	var seen []debToolStep
	var observed stagedArtifact
	run := func(name string, args []string, timeout time.Duration) error {
		seen = append(seen, debToolStep{Name: name, Args: append([]string(nil), args...), Timeout: timeout})
		if name == "wget" {
			i := -1
			for n, a := range args {
				if a == "-qO" {
					i = n + 1
					break
				}
			}
			if i < 0 || i >= len(args) {
				return fmt.Errorf("wget argv has no -qO destination: %v", args)
			}
			return os.WriteFile(args[i], payload, 0600)
		}
		// The first non-fetch step is the privileged consumer. Snapshot the
		// staged file now, while the directory still exists.
		if len(seen) == 2 {
			observed = readStaged(seen[0].Args[1])
		}
		return nil
	}
	return run, &seen, &observed
}

func TestTrivyStagingKeepsTheTarballInsideAPrivateDirectory(t *testing.T) {
	base := t.TempDir()
	payload := []byte("vmr-trivy-tarball-marker-4f2a\n")
	run, seen, art := fakeDebExecutor(t, payload)

	// AG-009 wave 6: reaching the staging machinery at all now requires a
	// signed pin for this URL and these bytes, so the test says so instead of
	// relying on there being no trust material configured. The claim under test
	// - private staging - is unchanged.
	ag009PinForPayload(t, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz", payload)

	if !installTrivyFromReleaseWith(aptToolEnv{TempBase: base, Run: run},
		"https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz") {
		t.Fatal("a fully successful three-step sequence must report success")
	}

	if len(*seen) != 3 {
		t.Fatalf("expected exactly fetch/extract/chmod, got %d steps: %+v", len(*seen), *seen)
	}
	// The fetch writes to X and the extract reads X: the same private path. If
	// these were two different paths, the extract would be reading something
	// the fetch did not write.
	fetched := (*seen)[0].Args[1]
	extracted := (*seen)[1].Args[3]
	if fetched != extracted {
		t.Fatalf("tar extracts %q but wget wrote %q - the privileged consumer reads a file the fetch did not produce", extracted, fetched)
	}
	if (*seen)[1].Args[0] != "-C" || (*seen)[1].Args[1] != "/usr/local/bin" {
		t.Fatalf("tar must still install into /usr/local/bin, got %v", (*seen)[1].Args)
	}
	dir := assertPrivatelyStaged(t, base, *art, trivyStagedFileName)
	if !bytes.Equal(art.bytes, payload) {
		t.Fatalf("the bytes the privileged extract would have read = %q, want %q", art.bytes, payload)
	}
	// Nothing left behind: the staging directory is removed on the success path
	// too, because this agent re-provisions on every boot.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the staging directory must be removed after the attempt, stat err = %v", err)
	}
}

// A failed fetch must NOT be followed by an extract of whatever is at the
// path. The order is the contract, and this is what stops a failed download
// from turning into a privileged install of a stranger's file.
func TestTrivyStagingDoesNotExtractAfterAFailedFetch(t *testing.T) {
	base := t.TempDir()
	run := func(name string, args []string, timeout time.Duration) error {
		if name == "wget" {
			return fmt.Errorf("injected fetch failure")
		}
		t.Errorf("step %q ran after the fetch failed - the sequence is not ordered", name)
		return nil
	}
	if installTrivyFromReleaseWith(aptToolEnv{TempBase: base, Run: run}, "https://example.invalid/t.tar.gz") {
		t.Fatal("a failed fetch must not report success")
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read base: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("a failed attempt must leave nothing behind, found %v", entries)
	}
}

// --- SITE 2: osquery .deb -> dpkg -i ---------------------------------------

func TestOsqueryStagingKeepsTheDebInsideAPrivateDirectory(t *testing.T) {
	base := t.TempDir()
	payload := []byte("vmr-osquery-deb-marker-8c31\n")
	run, seen, art := fakeDebExecutor(t, payload)

	// AG-009 wave 6: same reason as the trivy site above - a verified fetch is a
	// configured host, so the precondition is stated rather than implied.
	ag009PinForPayload(t, "https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_amd64.deb", payload)

	if !installOsqueryFromDirectDebWith(aptToolEnv{TempBase: base, Run: run},
		"https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_amd64.deb") {
		t.Fatal("a fully successful three-step sequence must report success")
	}
	if len(*seen) != 3 {
		t.Fatalf("expected exactly fetch/dpkg/fix, got %d steps: %+v", len(*seen), *seen)
	}
	fetched := (*seen)[0].Args[1]
	installed := (*seen)[1].Args[1]
	if fetched != installed {
		t.Fatalf("dpkg installs %q but wget wrote %q - the privileged consumer reads a file the fetch did not produce", installed, fetched)
	}
	if (*seen)[1].Args[0] != "-i" {
		t.Fatalf("dpkg must still be given -i, got %v", (*seen)[1].Args)
	}
	dir := assertPrivatelyStaged(t, base, *art, osqueryStagedFileName)
	if !bytes.Equal(art.bytes, payload) {
		t.Fatalf("the bytes the privileged dpkg would have installed = %q, want %q", art.bytes, payload)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the staging directory must be removed after the attempt, stat err = %v", err)
	}
}

// A missing executor must be a visible refusal, not a silent success. The AG-031
// shape is exactly a provisioning path that reports what it did not do, and this
// is the seam that could reintroduce it: aptToolEnv.Run is injectable, so nothing
// in the type stops a future caller leaving it nil.
func TestAptProvisioningRefusesWithoutAnExecutor(t *testing.T) {
	base := t.TempDir()
	// Positive control: the same call WITH an executor reaches the staging
	// machinery, so "nothing happened" below is attributable to the nil and not
	// to a path that never worked. AG-009 wave 6: the control also needs the
	// signed pin, since that is now a precondition for reaching the machinery
	// at all - otherwise this control proves the executor argument is irrelevant.
	controlPayload := []byte("x")
	ag009PinForPayload(t, "https://example.invalid/t.tar.gz", controlPayload)
	run, seen, _ := fakeDebExecutor(t, controlPayload)
	if !installTrivyFromReleaseWith(aptToolEnv{TempBase: base, Run: run}, "https://example.invalid/t.tar.gz") {
		t.Fatal("an executor was supplied and every step succeeded - the positive control is broken")
	}
	if len(*seen) != 3 {
		t.Fatalf("positive control ran %d steps, want 3", len(*seen))
	}

	for _, tc := range []struct {
		name string
		call func(aptToolEnv) bool
	}{
		{"trivy", func(e aptToolEnv) bool { return installTrivyFromReleaseWith(e, "https://example.invalid/t.tar.gz") }},
		{"osquery", func(e aptToolEnv) bool { return installOsqueryFromDirectDebWith(e, "https://example.invalid/o.deb") }},
	} {
		if tc.call(aptToolEnv{TempBase: t.TempDir()}) {
			t.Fatalf("%s: a nil executor must refuse, never report success", tc.name)
		}
	}
	// And the whole-branch entry point, which used to be reachable with a nil
	// Run and would have printed the same "apt detected" line while doing
	// nothing.
	trivyOK, osqOK := ensureAptToolsWith(false, false, aptToolEnv{TempBase: t.TempDir()})
	if trivyOK || osqOK {
		t.Fatalf("a nil executor must provision nothing, got trivy=%v osquery=%v", trivyOK, osqOK)
	}
}

func TestOsqueryStagingDoesNotInstallAfterAFailedFetch(t *testing.T) {
	base := t.TempDir()
	run := func(name string, args []string, timeout time.Duration) error {
		if name == "wget" {
			return fmt.Errorf("injected fetch failure")
		}
		t.Errorf("step %q ran after the fetch failed - the sequence is not ordered", name)
		return nil
	}
	if installOsqueryFromDirectDebWith(aptToolEnv{TempBase: base, Run: run}, "https://example.invalid/o.deb") {
		t.Fatal("a failed fetch must not report success")
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("a failed attempt must leave nothing behind, found %v (err %v)", entries, err)
	}
}

// --- SITE 3: mirrored MSI -> msiexec /i ------------------------------------

// The old staging path was os.TempDir()/vmr-pkg-<sha[:16]>.msi - a pure
// function of the server-supplied digest. This test plants a decoy at EXACTLY
// that path and proves the agent neither reads it nor writes through it.
//
// The decoy is the positive control: it is asserted to exist before the call
// and to hold its own bytes after, so "the agent did not touch the shared temp
// file" cannot pass merely because the file was never created or because the
// path was never a real threat. It runs on Windows, which is the platform the
// site actually runs on.
func TestMSIDoesNotConsumeAPreCreatedSharedTempName(t *testing.T) {
	payload := []byte("msi-bytes-marker-1a2b")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	base := t.TempDir()
	// The pre-fix path, reconstructed here so the test fails on a revert rather
	// than passing because the name happens to have moved.
	legacy := filepath.Join(os.TempDir(), "vmr-pkg-"+digest[:16]+".msi")
	if err := os.WriteFile(legacy, []byte("decoy-not-an-installer"), 0600); err != nil {
		t.Skipf("cannot plant a decoy in the shared temp dir: %v", err)
	}
	defer os.Remove(legacy)

	artifacts := []CommandArtifactV1{{Kind: "msi", URL: srv.URL + "/pkg.msi", SizeBytes: int64(len(payload)), SHA256: digest, KeyID: "p0-command-key"}}
	params := map[string]interface{}{"msiSha256": digest}

	var observed stagedArtifact
	env := msiStageEnv{
		TempBase: base,
		Download: func(dst, url string) (string, error) {
			return downloadFileHashed(dst, url, 150*1024*1024)
		},
		Install: func(staged string) (string, int) {
			observed = readStaged(staged)
			return "installed", 0
		},
	}
	out, code := installMsiFromURLWithEnv(srv.URL+"/pkg.msi", params, env, artifacts)
	if code != 0 {
		t.Fatalf("a correct digest must install, got %d: %q", code, out)
	}

	// POSITIVE CONTROL, before the negative claim: the real downloader really
	// ran and really put the served bytes on disk where the consumer was told
	// to look.
	assertPrivatelyStaged(t, base, observed, "vmr-pkg-"+digest[:16]+".msi")
	if !bytes.Equal(observed.bytes, payload) {
		t.Fatalf("the bytes msiexec would have installed = %q, want %q", observed.bytes, payload)
	}
	// NEGATIVE CLAIM, with its own positive control: the decoy is untouched, and
	// the consumer was pointed somewhere else entirely.
	if got, err := os.ReadFile(legacy); err != nil {
		t.Fatalf("the planted decoy must still be readable: %v", err)
	} else if string(got) != "decoy-not-an-installer" {
		t.Fatalf("the agent wrote THROUGH the pre-created shared-temp name: %q", got)
	}
	if observed.path == legacy {
		t.Fatalf("the installer was pointed at the shared-temp name %q", legacy)
	}
	if filepath.Dir(filepath.Dir(observed.path)) != filepath.Clean(base) {
		t.Fatalf("the installer was not pointed inside a private directory under %s: %s", base, observed.path)
	}
}

// Same for the MSI digest-mismatch refusal: the staging directory must be
// removed, and a file pre-created at the old deterministic name must not be
// consumed on the way out.
func TestMSIRefusesAMismatchedDigestAndLeavesNothingStaged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-the-signed-bytes"))
	}))
	defer srv.Close()

	base := t.TempDir()
	wanted := strings.Repeat("b", 64)
	artifacts := []CommandArtifactV1{{Kind: "msi", URL: srv.URL + "/pkg.msi", SizeBytes: 5, SHA256: wanted, KeyID: "p0-command-key"}}
	var installRan bool
	env := msiStageEnv{
		TempBase: base,
		Download: func(dst, url string) (string, error) {
			return downloadFileHashed(dst, url, 150*1024*1024)
		},
		Install: func(staged string) (string, int) {
			installRan = true
			return "", 1
		},
	}
	out, code := installMsiFromURLWithEnv(srv.URL+"/pkg.msi", map[string]interface{}{"msiSha256": wanted}, env, artifacts)
	if code == 0 {
		t.Fatalf("a mismatched digest must fail, got %q", out)
	}
	if !strings.Contains(out, "sha256 mismatch") {
		t.Fatalf("the mismatch must be explicit, got %q", out)
	}
	// NEGATIVE CLAIM, with its positive control in the SAME test: this exact
	// env, with the artifact's digest corrected so the gate passes, DID reach
	// the installer (the MSI test above asserts that). So "it did not run here"
	// is attributable to the digest, not to an installer that never works.
	if installRan {
		t.Fatal("the installer ran despite a mismatched digest")
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("a refused MSI install must leave nothing behind, found %v (err %v)", entries, err)
	}
}

// --- SITE 4: offline bundle -> dpkg/rpm/pacman/apk -------------------------

// The offline site is the same defect with the same deterministic name:
// os.TempDir()/vmr-offline-<sha[:16]><ext>, a pure function of a server-supplied
// digest, staged as root. The real pinned downloader and a loopback server are
// used here, so the bytes on disk are the bytes a real fetch produced.
func TestOfflineStagingKeepsTheBundleInsideAPrivateDirectory(t *testing.T) {
	payload := []byte("offline-deb-marker-77aa\n")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	base := t.TempDir()
	legacy := filepath.Join(os.TempDir(), "vmr-offline-"+digest[:16]+".deb")
	if err := os.WriteFile(legacy, []byte("decoy-not-a-package"), 0600); err != nil {
		t.Skipf("cannot plant a decoy in the shared temp dir: %v", err)
	}
	defer os.Remove(legacy)

	var observed stagedArtifact
	env := offlineStageEnv{
		TempBase: base,
		Install: func(cfg Config, kind, staged string) (string, int) {
			observed = readStaged(staged)
			// Exit 0, not 1: with 0 the handler goes on to ask the real package
			// manager for the installed version, so this test covers the same
			// path a real successful install takes. The exit code is not
			// asserted - installedVersion answers nothing on a Windows test box
			// and the staging claim is what is under test, not the version
			// probe.
			//
			// COST, measured: 5.1s / 5.8s / 5.8s over three runs. Almost all of
			// it is the version probe, which on Windows shells `reg query /s`
			// over both Uninstall hives. That is real I/O against the operator's
			// registry, not a sleep, and Go's suite-wide budget is 10 minutes,
			// so this is comfortably inside it. The number is recorded here
			// because a test that quietly grew to 40s would be worth knowing
			// about.
			return "installed", 0
		},
	}
	params := map[string]interface{}{
		"pkg": "nginx", "kind": "deb", "sha256": digest, "url": srv.URL + "/nginx.deb",
	}
	// POSITIVE CONTROL, in the same test: the handler's staging machinery is
	// reachable and does produce a staged file, so the decoy check below is a
	// real claim about a real attempt rather than a claim about a code path
	// that never ran.
	_, _ = handleOfflinePkgInstallWithEnv(Config{ServerURL: srv.URL, DataDir: base}, params, env)

	assertPrivatelyStaged(t, base, observed, "vmr-offline-"+digest[:16]+".deb")
	if !bytes.Equal(observed.bytes, payload) {
		t.Fatalf("the bytes the privileged package manager would have installed = %q, want %q", observed.bytes, payload)
	}
	if got, err := os.ReadFile(legacy); err != nil {
		t.Fatalf("the planted decoy must still be readable: %v", err)
	} else if string(got) != "decoy-not-a-package" {
		t.Fatalf("the agent wrote THROUGH the pre-created shared-temp name: %q", got)
	}
	if observed.path == legacy {
		t.Fatalf("the package manager was pointed at the shared-temp name %q", legacy)
	}
	// Cleanup is part of the contract: the directory is gone once the handler
	// returns, on every path.
	if _, err := os.Stat(filepath.Dir(observed.path)); !os.IsNotExist(err) {
		t.Fatalf("the private staging directory must not outlive the handler, stat err = %v", err)
	}
}

// Every offline kind lands in the private directory, and the extension the
// package manager needs is preserved (a .deb handed to rpm is a different bug,
// and one this refactor could have introduced).
func TestOfflineStagingPreservesTheKindExtension(t *testing.T) {
	base := t.TempDir()
	dir, err := privateStagingDir(base)
	if err != nil {
		t.Fatalf("privateStagingDir: %v", err)
	}
	defer os.RemoveAll(dir)
	for kind, want := range map[string]string{
		"deb":  ".deb",
		"rpm":  ".rpm",
		"apk":  ".apk",
		"arch": ".pkg.tar.zst",
	} {
		p, perr := offlineStagedPath(dir, strings.Repeat("c", 64), kind)
		if perr != nil {
			t.Fatalf("offlineStagedPath(%s): %v", kind, perr)
		}
		if filepath.Dir(p) != dir {
			t.Fatalf("kind %s staged outside the private dir: %s", kind, p)
		}
		if !strings.HasSuffix(p, want) {
			t.Fatalf("kind %s staged as %q, must keep the %q extension", kind, p, want)
		}
	}
}

// The step planners themselves: a directory is required, and the consumer step
// reads the same path the fetch wrote. This is a shape check on production
// output, not a source-text grep.
func TestDebToolStepPlannersRequireAPrivateDirectory(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(dir, url string) ([]debToolStep, error)
		steps int
		fetch string
		read  func(debToolStep) string
	}{
		{
			name:  "trivy",
			build: trivyReleaseSteps,
			steps: 3,
			fetch: "wget",
			read:  func(s debToolStep) string { return s.Args[3] },
		},
		{
			name:  "osquery",
			build: osqueryDirectDebSteps,
			steps: 3,
			fetch: "wget",
			read:  func(s debToolStep) string { return s.Args[1] },
		},
	} {
		if _, err := tc.build("", "https://example.invalid/x"); err == nil {
			t.Fatalf("%s: an empty staging directory must be refused", tc.name)
		}
		dir := filepath.Join(t.TempDir(), "vmr-priv-fixed")
		steps, err := tc.build(dir, "https://example.invalid/x")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(steps) != tc.steps {
			t.Fatalf("%s: %d steps, want %d", tc.name, len(steps), tc.steps)
		}
		if steps[0].Name != tc.fetch {
			t.Fatalf("%s: first step must be the fetch, got %q", tc.name, steps[0].Name)
		}
		wrote := steps[0].Args[1]
		if filepath.Dir(wrote) != dir {
			t.Fatalf("%s: fetch writes to %q, which is not inside %q", tc.name, wrote, dir)
		}
		if got := tc.read(steps[1]); got != wrote {
			t.Fatalf("%s: consumer reads %q but the fetch wrote %q", tc.name, got, wrote)
		}
		// And the fetch URL is the last argv element, so a URL can never be
		// mistaken for the destination.
		if steps[0].Args[len(steps[0].Args)-1] != "https://example.invalid/x" {
			t.Fatalf("%s: fetch argv must end with the URL, got %v", tc.name, steps[0].Args)
		}
	}
}
