package main

// QA review of the AG-009 public-fallback announce.
//
// WHAT IS WRONG, AND IT IS THE ROW'S OWN WORDING. publicfallback.go's header
// says the pre-fix trace was
//
//	"Downloading trivy from the public source", which names neither the version
//	nor the bytes and is emitted BEFORE the download succeeds - a success
//	message derived from something that did not happen.
//
// That line is still emitted before the download - and, on the two LINUX
// sites, it is emitted on a host where the fallback is REFUSED and no fetch is
// attempted at all. `installTrivyFromReleaseWith` logs it at main.go:8982 and
// only reads the policy fourteen lines later at :8996, so an operator who set
// VMR_AGENT_PUBLIC_FALLBACK=refuse to stop this host reaching the internet sees
// a log that says it is doing exactly that.
//
// THE ASYMMETRY IS THE LANE'S OWN. The wave-3 diff moved this identical log
// line INSIDE the policy gate on both Windows sites (main.go:9700/9726) and
// left it above the gate on the Debian sites. So the same sentence is true on
// two platforms and false on the other two, which is precisely the "two answers
// to one question" shape the file's own header is written against.
//
// UNIT UNDER TEST IS THE CALLER. `installTrivyFromReleaseWith` is the real
// provisioning site, driven through the real `aptToolEnv` seam, on a host with
// no Debian and no network. A test of the log-string predicate would stay green
// with the line moved back above the gate.

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// downloadAnnounced is the claim the site makes by logging it. Named as a
// constant so the assertion cannot drift from the sentence under review.
const downloadAnnounced = "Downloading trivy from the public source"

func TestQAARefusedPublicFallbackNeverAnnouncesADownload(t *testing.T) {
	base := t.TempDir()

	// The same shape ag009_observability_test.go uses: a fake executor that
	// stands in for wget/tar/chmod. `wget` is what CREATES the staged bytes, so
	// the accounting hash has something real to read.
	var steps []string
	run := func(name string, args []string, _ time.Duration) error {
		steps = append(steps, name)
		if name == "wget" {
			if len(args) < 3 || args[0] != "-qO" {
				return fmt.Errorf("wget argv has no -qO destination: %v", args)
			}
			return os.WriteFile(args[1], []byte("fake tarball bytes"), 0o600)
		}
		return nil
	}
	env := aptToolEnv{Run: run, TempBase: base}
	const dlURL = "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz"

	// AG-009 wave 6: "with the fallback permitted" now means a signed pin for
	// this URL and these bytes, not merely the absence of a refusal. The claim
	// this file reviews - a refused site never announces a download - is
	// unchanged; the POSITIVE CONTROL below needs a host that is actually
	// configured to fetch, or it would be measuring a site that does nothing.
	ag009PinForPayload(t, dlURL, []byte("fake tarball bytes"))

	// --- POSITIVE CONTROL, FIRST AND IN THE SAME TEST -----------------------
	// With the fallback permitted the site MUST say it is downloading. Without
	// this, "the refused site did not say it was downloading" would be
	// satisfied by a build whose log line had been deleted outright.
	resetPublicFallbackCounters(t)
	steps = nil
	allowed := captureAgentLog(t, func() {
		if !installTrivyFromReleaseWith(env, dlURL) {
			t.Fatalf("POSITIVE CONTROL FAILED: the trivy fallback site did not complete with the " +
				"fallback permitted, so the absence asserted below is measuring a site that does " +
				"nothing at all")
		}
	})
	if !strings.Contains(allowed, downloadAnnounced) {
		t.Fatalf("POSITIVE CONTROL FAILED: a permitted fallback fetched the artifact but never "+
			"announced it (%q), so the assertion below cannot distinguish 'did not announce' from "+
			"'never fetched'", allowed)
	}
	if len(steps) == 0 || steps[0] != "wget" {
		t.Fatalf("POSITIVE CONTROL FAILED: the permitted site ran %v, so no bytes were fetched and "+
			"the control proves nothing", steps)
	}

	// --- THE CLAIM -----------------------------------------------------------
	t.Setenv(publicFallbackEnvVar, "refuse")
	steps = nil
	refused := captureAgentLog(t, func() {
		if installTrivyFromReleaseWith(env, dlURL) {
			t.Fatal("the trivy fallback site reported success with the fallback disabled")
		}
	})
	if strings.Contains(refused, downloadAnnounced) {
		t.Fatalf("a REFUSED public fallback announced a download it never performed. "+
			"%q sits above the policy gate at main.go:8982 and names a fetch the same function "+
			"declines fourteen lines later, so the log tells an operator who disabled this "+
			"precisely to stop the host reaching the internet that it did:\n%s",
			downloadAnnounced, refused)
	}
	if len(steps) != 0 {
		t.Fatalf("the refused site ran %v; the refusal happens before the fetch, so a disabled "+
			"fallback must not reach the network at all", steps)
	}
	// The refusal itself must still be loud, or the fix trades a false line for
	// a missing one.
	if !strings.Contains(refused, "AG-009: public fallback REFUSED for trivy") {
		t.Fatalf("the refusal was not announced, so removing the false download line would have "+
			"left the host silent about why trivy is missing:\n%s", refused)
	}
}
