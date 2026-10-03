package main

// AG-009 (the part closable without a signing key): the public download-and-
// execute fallback must be OBSERVABLE and CONDITIONAL.
//
// WHAT IS DELIBERATELY NOT TESTED HERE, and why. The row's own regression-test
// strategy says "serve altered bytes, a second-origin redirect, an oversized
// body, and a wrong architecture and assert no execution or persistent tool
// state". Two of those four already exist elsewhere in this package (ag009_test.go
// covers the redirect policy and the cap on the Go transport). The first one
// cannot be written honestly: there is no signature over these bytes anywhere in
// this repository and no artifact repository, so altered bytes DO execute - that
// is the specified behaviour of the fallback. A test asserting otherwise would
// have to assert the defect, and keeping it green is the outcome this campaign
// exists to prevent. It is not written. What is tested is what this change
// actually claims: that a fallback taken is named, counted, hash-identified,
// and switchable off.
//
// THE UNIT UNDER TEST IS THE CALLER. `publicFallbackPolicy` and
// `publicFallbackFetched` are helpers; the claim is that the four provisioning
// sites consult them. A test of the helpers alone stays green with every call
// site deleted, which is this campaign's most repeated lesson, so
// `TestAG009TheProvisioningSitesActuallyAccount` drives the real site.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// captureAgentLog redirects the standard logger into a buffer for the duration
// of fn and returns what was written.
//
// The agent's log is the ONLY place the accounting surfaces: an operator asks
// "which bytes did this host execute" and the answer is a line in
// vmr-agent.log. Asserting on a returned string that nothing prints is
// therefore a test of a return value, not of the observable.
func captureAgentLog(t *testing.T, fn func()) string {
	t.Helper()
	var mu sync.Mutex
	var sb strings.Builder
	flags, prefix := log.Flags(), log.Prefix()
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(&lockedWriter{mu: &mu, w: &sb})
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	fn()
	mu.Lock()
	defer mu.Unlock()
	return sb.String()
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *strings.Builder
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// resetPublicFallbackCounters puts the per-process tallies back to zero. The
// counters are process-global by design (they are a host-level fact), so a test
// that does not reset them makes every later assertion order-dependent - the
// same construction that made TestForgedEnvelopeCannotPoisonDedupSet fail with
// a message that read like the security regression it guards.
func resetPublicFallbackCounters(t *testing.T) {
	t.Helper()
	prevTaken, prevRefused := atomic.LoadInt64(&publicFallbackTaken), atomic.LoadInt64(&publicFallbackRefusals)
	publicFallbackCountsMu.Lock()
	prevCounts := publicFallbackCounts
	publicFallbackCounts = map[string]int{}
	publicFallbackCountsMu.Unlock()
	t.Cleanup(func() {
		atomic.StoreInt64(&publicFallbackTaken, prevTaken)
		atomic.StoreInt64(&publicFallbackRefusals, prevRefused)
		publicFallbackCountsMu.Lock()
		publicFallbackCounts = prevCounts
		publicFallbackCountsMu.Unlock()
	})
}

// The switch. The default must ALLOW - a fleet that has never been provisioned
// has trivy and osquery only if this path works, and a "safe" default here is an
// outage on every host nobody has configured. What must hold is that the
// refusal is a refusal, and that a typo fails toward refusing.
func TestAG009PublicFallbackSwitchIsConditionalAndFailsTowardRefusing(t *testing.T) {
	t.Setenv(publicFallbackEnvVar, "")
	if err := publicFallbackPolicy(); err != nil {
		t.Fatalf("the DEFAULT must permit the fallback, got %v - refusing by default would "+
			"leave every un-provisioned host without a scanner, which is an outage, not a "+
			"hardening win", err)
	}
	t.Setenv(publicFallbackEnvVar, "allow")
	if err := publicFallbackPolicy(); err != nil {
		t.Fatalf("an explicit allow must permit the fallback: %v", err)
	}
	// The negative claims.
	for _, v := range []string{"refuse", "REFUSE", "deny", "false", "no"} {
		t.Setenv(publicFallbackEnvVar, v)
		err := publicFallbackPolicy()
		if err == nil {
			t.Fatalf("%s=%s permitted the public download-and-execute fallback", publicFallbackEnvVar, v)
		}
		if !strings.Contains(err.Error(), publicFallbackEnvVar) {
			t.Fatalf("the refusal does not name %s, so an operator cannot tell WHICH switch "+
				"to change: %v", publicFallbackEnvVar, err)
		}
	}
	// A typo must refuse. This is the assertion that would have caught a
	// switch whose zero value was "allow".
	for _, v := range []string{"", "0", "1", "off", "on", "maybe", "alow"} {
		if v == "" {
			continue
		}
		t.Setenv(publicFallbackEnvVar, v)
		if err := publicFallbackPolicy(); err == nil {
			t.Fatalf("%s=%q was accepted. An unrecognised value on a gate that decides "+
				"whether the agent executes bytes from the internet must fail toward refusing",
				publicFallbackEnvVar, v)
		}
	}
}

// The accounting. Every fallback fetch must name the tool, the URL and the
// SHA-256 of the bytes that actually landed, and must be counted - because
// "is the public fallback reachable on this fleet" is the question the row says
// is unanswerable, and a refusal nobody can observe is not a safety property.
func TestAG009AFallbackFetchIsNamedHashedAndCounted(t *testing.T) {
	resetPublicFallbackCounters(t)
	dir := t.TempDir()
	payload := []byte("a public artifact this host is about to execute")
	path := filepath.Join(dir, "trivy.tar.gz")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(want[:])
	const url = "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz"

	out := captureAgentLog(t, func() {
		if err := publicFallbackFetched("trivy", url, path); err != nil {
			t.Errorf("a fetched artifact was refused: %v", err)
		}
	})

	// The hash of the bytes ON DISK, not of what a caller claimed: a test that
	// passed a digest in would be testing its own argument.
	if !strings.Contains(out, wantHex) {
		t.Fatalf("the AG-009 episode does not carry the sha256 of the staged bytes (%s):\n%s", wantHex, out)
	}
	if !strings.Contains(out, url) {
		t.Fatalf("the AG-009 episode does not name the URL actually fetched:\n%s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("bytes=%d", len(payload))) {
		t.Fatalf("the AG-009 episode does not report the byte count, so a truncated transfer "+
			"and a complete one look the same:\n%s", out)
	}
	if !strings.Contains(out, "AG-009:") {
		t.Fatalf("the episode is not greppable by the row's tag - an operator cannot search "+
			"for it:\n%s", out)
	}
	// It must also say the bytes are unverified. A line that reads like a
	// successful verified install is how an operator concludes the opposite of
	// the truth.
	if !strings.Contains(strings.ToUpper(out), "UNVERIFIED") {
		t.Fatalf("the episode does not say the bytes are unverified against any signature, so "+
			"it reads like a verified install:\n%s", out)
	}
	if got := atomic.LoadInt64(&publicFallbackTaken); got != 1 {
		t.Fatalf("public-fallback-taken is %d after one fetch, want 1: a bound reached silently "+
			"is the same defect one level down", got)
	}
	sum := publicFallbackSummary()
	if !strings.Contains(sum, "public-fallback-taken=1") || !strings.Contains(sum, "trivy=1") {
		t.Fatalf("the tool-check summary does not carry the count: %q", sum)
	}
}

// The cap, enforced on the bytes, BEFORE the privileged consumer reads them.
//
// This is a real gap the wave-1 fix did not cover and it is worth stating
// precisely: `httpDownloadFile` bounds the two WINDOWS sites, but the two Linux
// sites fetch with `wget`, which has no size limit of its own and follows
// redirects with no origin policy. So the cap had to be enforced here, on the
// staged file, or `wget` remains the unbounded path the fix was supposed to
// close.
func TestAG009AnOversizedStagedArtifactIsRefusedBeforeExecution(t *testing.T) {
	resetPublicFallbackCounters(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "trivy.tar.gz")
	// A sparse file: the size is what the cap is about, and writing half a
	// gigabyte of zeros to a temp dir to prove it would be a slow test for the
	// same assertion.
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(publicToolMaxDownloadBytes + 1); err != nil {
		f.Close()
		t.Skipf("this filesystem cannot produce a sparse file (%v)", err)
	}
	f.Close()

	out := captureAgentLog(t, func() {
		if err := publicFallbackFetched("trivy", "https://github.com/x", path); err == nil {
			t.Error("an artifact over the public-tool cap was accepted")
		}
	})
	if !strings.Contains(out, "AG-009: public fallback REFUSED") {
		t.Fatalf("the oversized artifact was refused but nothing said so, which is a "+
			"refusal nobody can observe:\n%s", out)
	}
	if got := atomic.LoadInt64(&publicFallbackTaken); got != 0 {
		t.Fatalf("public-fallback-taken is %d after a refused oversized fetch; a refused "+
			"fetch was counted as a taken one", got)
	}
	if got := atomic.LoadInt64(&publicFallbackRefusals); got != 1 {
		t.Fatalf("public-fallback-refused is %d after one refusal, want 1: a fleet quietly "+
			"refusing is indistinguishable from a fleet that never needed to fall back", got)
	}
}

// The CALLER. The helpers above prove the accounting works; this proves the
// provisioning site actually performs it, which is the only claim that matters
// and the one a test of the predicate cannot reach.
func TestAG009TheProvisioningSitesActuallyAccount(t *testing.T) {
	resetPublicFallbackCounters(t)
	base := t.TempDir()

	// The same shape the AG-011 staging tests use: a fake executor that stands
	// in for wget/tar/chmod, so the REAL site function runs, on a host with no
	// Debian, no root and no network.
	var fetched, extracted string
	var steps []string
	run := func(name string, args []string, _ time.Duration) error {
		steps = append(steps, name)
		switch name {
		case "wget":
			if len(args) < 3 || args[0] != "-qO" {
				return fmt.Errorf("wget argv has no -qO destination: %v", args)
			}
			fetched = args[1]
			return os.WriteFile(args[1], []byte("fake tarball bytes"), 0o600)
		case "tar":
			// The privileged consumer reads the path the fetch produced.
			if len(args) < 4 {
				return fmt.Errorf("unexpected tar argv: %v", args)
			}
			extracted = args[3]
			if _, err := os.Stat(extracted); err != nil {
				return fmt.Errorf("tar would read a path the fetch did not produce: %w", err)
			}
		case "chmod":
		default:
			return fmt.Errorf("unexpected step %s", name)
		}
		return nil
	}
	env := aptToolEnv{Run: run, TempBase: base}

	// AG-009 wave 6: "the fallback is permitted" is no longer the absence of a
	// setting - it is a key plus a signed pin for THIS url and THESE bytes. The
	// claim of this test is unchanged (the site fetches, accounts, and honours
	// the switch); the precondition it runs under now says so explicitly rather
	// than relying on the absence of trust material.
	ag009PinForPayload(t, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz", []byte("fake tarball bytes"))

	// POSITIVE CONTROL, FIRST: with the fallback permitted, the site fetches
	// AND accounts. Without this, the refusal assertions below would be
	// satisfied by a site that never fetches at all.
	out := captureAgentLog(t, func() {
		if !installTrivyFromReleaseWith(env, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz") {
			t.Errorf("the trivy fallback site did not complete with the fallback permitted")
		}
	})
	if fetched == "" {
		t.Fatalf("the trivy fallback site ran no fetch step; the assertions below would be "+
			"vacuous. steps seen: %v", steps)
	}
	if !strings.Contains(out, "AG-009: public fallback TAKEN") {
		t.Fatalf("the trivy fallback site fetched and executed without recording the fact, "+
			"which is the whole row:\n%s", out)
	}
	if !strings.Contains(out, "trivy") {
		t.Fatalf("the episode does not name the tool:\n%s", out)
	}

	// Now the switch, on the SAME real site, and the load-bearing assertion is
	// the SECOND one: no fetch must happen at all.
	t.Setenv(publicFallbackEnvVar, "refuse")
	fetched = ""
	out = captureAgentLog(t, func() {
		if installTrivyFromReleaseWith(env, "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz") {
			t.Error("the trivy fallback site reported success with the fallback disabled")
		}
		if installOsqueryFromDirectDebWith(env, "https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_amd64.deb") {
			t.Error("the osquery fallback site reported success with the fallback disabled")
		}
	})
	if fetched != "" {
		t.Fatalf("the site fetched %s with the fallback disabled: the refusal happens "+
			"after the download, so a disabled fallback still reaches the internet", fetched)
	}
	if !strings.Contains(out, "AG-009: public fallback REFUSED for trivy") {
		t.Fatalf("the trivy refusal was not announced:\n%s", out)
	}
	if !strings.Contains(out, "AG-009: public fallback REFUSED for osquery") {
		t.Fatalf("the osquery refusal was not announced:\n%s", out)
	}
	if got := atomic.LoadInt64(&publicFallbackRefusals); got != 2 {
		t.Fatalf("public-fallback-refused is %d after two disabled sites, want 2", got)
	}
	_ = extracted
	_ = runtime.GOOS
}
