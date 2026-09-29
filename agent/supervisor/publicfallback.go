package main

// AG-009 (the part that can be closed without a signing key): make the PUBLIC
// download-and-execute fallback OBSERVABLE and CONDITIONAL.
//
// WHAT THE ROW SAYS AND WHAT THE CODE SAYS. The claim "nothing verifies WHAT was
// downloaded" is half true, and the half that is true is specific. Every path
// that goes through the SERVER MIRROR is pinned: downloadFileHashedPinned
// compares a sha256 the server computed over the mirrored bytes,
// checkBinaryPlausible enforces a size floor and the MZ/ELF magic before any
// rename or exec, verifySignedArtifactForCommand refuses a URL the server did
// not sign, and handleSelfUpdate re-verifies the staged hash at swap time. What
// has no independent check is the PUBLIC fallback, which is a download followed
// by an execute with no signature over the bytes anywhere - and there is no
// signature to check against, because this repository has no artifact signing
// key and no artifact repository. Inventing a key here would be worse than the
// gap: it would be a key the fleet has no reason to trust.
//
// SO THE ROW'S OWN RECOMMENDED REGRESSION TEST CANNOT BE WRITTEN HONESTLY, AND
// THIS FILE SAYS SO INSTEAD OF PRETENDING. "Serve altered bytes ... and assert
// no execution" would have to assert that altered bytes DO execute, because that
// is the specified behaviour of the fallback; a test written that way is a test
// that certifies the defect, and keeping it green is the outcome this campaign
// exists to prevent. It is not written here.
//
// WHAT THIS DOES INSTEAD, WHICH IS SMALLER THAN THE ROW ASKS FOR AND IS NOT A
// SUBSTITUTE FOR IT: it makes the fallback ANSWERABLE.
//
//   - CONDITIONAL. `VMR_AGENT_PUBLIC_FALLBACK=refuse` turns every public
//     fallback fetch into a refusal, named in the log and in the provisioning
//     verdict. That is the "disable public executable fallback" half of the
//     recommendation, and it is a deployment decision, so the agent ships the
//     switch rather than making the decision for an operator.
//
//   - OBSERVABLE. Every fallback fetch emits ONE `AG-009:` episode naming the
//     tool, the URL actually resolved, the SHA-256 of the bytes that landed on
//     disk, and the byte count. A host that can answer "did any of my endpoints
//     execute a public artifact, and exactly which bytes" is a host where the
//     answer is a log line instead of a question for support. Before this, the
//     only trace was "Downloading trivy from the public source", which names
//     neither the version nor the bytes and is emitted BEFORE the download
//     succeeds - a success message derived from something that did not happen.
//
//   - COUNTED. `publicFallbackTaken` is a per-process counter reported in the
//     tool-check summary line. A fallback that is taken is a bound reached, and
//     the rule this campaign has learned repeatedly is that a bound reached
//     silently is the same defect one level down.
//
// WHAT THIS DOES NOT DO, STATED PLAINLY. It does not make the fallback safe. It
// makes it visible, and it gives an operator one environment variable with
// which to turn it off. Closing the row properly needs a signed manifest and an
// artifact repository, and neither exists here.

import (
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// publicFallbackEnvVar is the operator switch.
//
// `allow` (the default) and `refuse` are the two values, and they are spelled
// rather than booleanised on purpose: `VMR_AGENT_PUBLIC_FALLBACK=0` is a
// question every operator asks, and "off" has been read both ways in this
// repository's own history. An unrecognised value is REFUSED, not allowed -
// this is a gate on executing bytes from the internet, and a typo in it must
// fail toward the safe side.
const publicFallbackEnvVar = "VMR_AGENT_PUBLIC_FALLBACK"

// publicFallbackPolicy returns nil when the fallback may run, and an error
// naming the reason when it may not.
//
// The default is ALLOW, deliberately, and the reason is worth stating because it
// is the opposite of what a security reviewer expects: a fleet that has never
// been provisioned has trivy and osquery only if this path works, and silently
// defaulting to refuse would turn a hardening switch into an outage on every
// host that has not been configured for it. The fix is not a safer default
// smuggled in as a policy; it is a switch that is documented, greppable and
// loud.
func publicFallbackPolicy() error {
	v := strings.TrimSpace(os.Getenv(publicFallbackEnvVar))
	if v == "" {
		return nil
	}
	switch strings.ToLower(v) {
	case "allow", "allowed", "true", "yes":
		return nil
	case "refuse", "deny", "false", "no":
		return fmt.Errorf("%s=%s: public download-and-execute fallback is disabled by policy, so "+
			"no artifact was fetched; provision the tool from the VMR server mirror or clear %s",
			publicFallbackEnvVar, v, publicFallbackEnvVar)
	default:
		return fmt.Errorf("%s=%q is not a recognised value (use %q or %q): refusing by default, because "+
			"this gate decides whether the agent executes bytes from the internet and a typo in it "+
			"must fail toward the safe side", publicFallbackEnvVar, v, "allow", "refuse")
	}
}

// publicFallbackTaken counts the fallback fetches this process performed.
var publicFallbackTaken int64

// publicFallbackRefusals counts the fetches the policy turned away. A refusal
// that is not counted is an absence; a fleet that is quietly refusing is
// indistinguishable from a fleet that never needed to fall back.
var publicFallbackRefusals int64

// publicFallbackCountsMu guards the per-tool tally, which is reported in the
// tool-check summary line.
var publicFallbackCountsMu sync.Mutex
var publicFallbackCounts = map[string]int{}

// publicFallbackRefuse records and announces a refusal. It returns an error so
// the caller can use it as a return value, which is what makes the refusal a
// verdict rather than a log line: the tool simply does not get provisioned and
// the caller reports that.
func publicFallbackRefuse(tool string, cause error) error {
	atomic.AddInt64(&publicFallbackRefusals, 1)
	log.Printf("AG-009: public fallback REFUSED for %s - %v. No bytes were fetched and nothing was executed. "+
		"(refusals on this host so far: %d)", tool, cause, atomic.LoadInt64(&publicFallbackRefusals))
	return cause
}

// publicFallbackFetched is the observable. It is called AFTER the bytes are on
// disk, with the digest of what actually landed - not of what the server
// claimed to be sending, and not of a URL.
//
// The digest is computed from the STAGED FILE, deliberately, rather than
// returned by the downloader. The two Linux sites fetch with `wget` (it runs
// under the same privilege as the privileged consumer, which a Go download
// would not), so the downloader there computes no digest at all; hashing the
// file the privileged consumer is about to read is the one measurement that is
// true of every site, and it is the one that answers "which bytes did this host
// execute".
func publicFallbackFetched(tool, url, path string) error {
	sum, err := hashFileSHA256(path)
	if err != nil {
		// A fetch we cannot even hash is a fetch we cannot account for, and an
		// unaccounted fetch must not be executed: the privileged consumer reads
		// this exact path next.
		return publicFallbackRefuse(tool, fmt.Errorf("the staged artifact could not be hashed, so nothing about it can be accounted for: %w", err))
	}
	n := fileSizeOrZero(path)
	if n > publicToolMaxDownloadBytes {
		// The Linux `wget` sites are NOT covered by httpDownloadFile's cap -
		// wget has no size limit of its own and follows redirects with no origin
		// policy - so the cap is enforced here, on the bytes, before the
		// privileged consumer reads them. Measured gap, not a hypothetical: the
		// wave-1 fix bounded the two Windows sites only.
		return publicFallbackRefuse(tool, fmt.Errorf("the staged artifact is %d bytes, over the %d-byte public-tool cap; refusing before the privileged consumer reads it", n, publicToolMaxDownloadBytes))
	}
	atomic.AddInt64(&publicFallbackTaken, 1)
	publicFallbackCountsMu.Lock()
	publicFallbackCounts[tool]++
	total := publicFallbackCounts[tool]
	publicFallbackCountsMu.Unlock()
	log.Printf("AG-009: public fallback TAKEN for %s - url=%s sha256:%s bytes=%d (this tool %d time(s) on this host, "+
		"%d fallback fetch(es) total). The bytes are UNVERIFIED against any signature: this is the execute-what-you-"+
		"fetched path, and this line is the only record of which bytes it was.", tool, url, sum, n, total,
		atomic.LoadInt64(&publicFallbackTaken))
	return nil
}

// fileSizeOrZero is the staged artifact's size, or 0 when it cannot be stat'ed.
//
// Zero rather than a refusal, and the reason is that the hash above already
// succeeded: the file was readable end to end a moment ago, so a stat failure
// here is a reporting gap, not a missing artifact. Turning that into a refusal
// would make the accounting stricter than the thing being accounted for.
func fileSizeOrZero(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// publicFallbackSummary is appended to the tool-check line so the count is on
// the same line an operator already reads, rather than only in the per-fetch
// episodes.
func publicFallbackSummary() string {
	taken := atomic.LoadInt64(&publicFallbackTaken)
	refused := atomic.LoadInt64(&publicFallbackRefusals)
	if taken == 0 && refused == 0 {
		return ""
	}
	publicFallbackCountsMu.Lock()
	defer publicFallbackCountsMu.Unlock()
	parts := make([]string, 0, len(publicFallbackCounts))
	for tool, n := range publicFallbackCounts {
		parts = append(parts, tool+"="+strconv.Itoa(n))
	}
	sort.Strings(parts)
	return fmt.Sprintf(" public-fallback-taken=%d public-fallback-refused=%d by-tool{%s}",
		taken, refused, strings.Join(parts, " "))
}
