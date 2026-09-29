package main

// AG-009, wave 6: the public download-and-execute fallback is gated on an
// OPERATOR-SIGNED PIN LIST, so enabling it is no longer a single boolean.
//
// WHAT WAS ALREADY TRUE AND IS NOT RE-TESTED HERE. wave 3 made the fallback
// CONDITIONAL (VMR_AGENT_PUBLIC_FALLBACK) and OBSERVABLE (one AG-009 episode
// per fetch, naming the URL, the sha256 of the bytes that landed, the byte
// count, plus counters on the tool-check line). wave 1 bounded and
// origin-restricted the transport. None of that verifies WHAT is in the file:
// the fallback still executed whatever an unauthenticated network returned, and
// the trivy VERSION - so which build is fetched - came from an api.github.com
// response the agent never authenticates. That is what this file closes.
//
// EVERY NEGATIVE CLAIM BELOW HAS A POSITIVE CONTROL IN THE SAME TEST, because
// the failure mode this row is about is a verifier that returns true when it
// found nothing to verify: an assertion like "no key means no fetch" is
// satisfied forever by a gate that never fetches at all. So each test first
// drives the SAME site to a verified, executed fetch and only then removes one
// ingredient.
//
// NOTHING HERE TOUCHES THE NETWORK OR EXECUTES A FETCHED BINARY. The sites are
// driven through the real `aptToolEnv` seam with a fake executor that writes
// fixture bytes into the private staging directory, so `wget`/`tar`/`chmod` are
// recorded rather than run. The Windows sites are reached the same way - their
// gate is called directly - because a test that fetched from github.com would
// be a test that can execute arbitrary code on the build machine.
//
// STANDING IN FOR A COMMAND HANDLER: this file installs none, so it cannot
// reboot or otherwise act on the operator's machine. (The AG-020 hazard was a
// helper that installed a command handler and then deleted it in its own
// teardown, leaving a real system_reboot handler live.)

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- fixtures --------------------------------------------------------------

// ag009ManifestKey returns a throwaway operator signing key. It is DERIVED, not
// random, so a failing test reproduces - and it exists only inside this test
// binary: the agent never generates one, which is the point of the row.
func ag009ManifestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0xA0 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// ag009SignManifest builds the exact bytes an operator would ship, signing the
// body the agent must verify.
//
// The signature is over the BODY ONLY - every byte before the signature line -
// because that is what splitPublicToolManifest hands to ed25519.Verify. A
// signature computed over the whole document, or over a re-serialisation of
// the parsed pins, would verify against something the agent never reads.
func ag009SignManifest(t *testing.T, priv ed25519.PrivateKey, body string) []byte {
	t.Helper()
	if body != "" && !strings.HasSuffix(body, "\n") {
		t.Fatalf("fixture body must be newline-terminated so the signature line is on its own line: %q", body)
	}
	sig := ed25519.Sign(priv, []byte(body))
	return []byte(body + publicToolManifestSigPrefix + " " +
		base64.RawURLEncoding.EncodeToString(sig) + "\n")
}

// ag009WriteKeyFile writes the operator's PUBLIC key in raw form.
func ag009WriteKeyFile(t *testing.T, dir string, pub ed25519.PublicKey) string {
	t.Helper()
	path := filepath.Join(dir, "artifact-signing.pub")
	if err := os.WriteFile(path, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ag009WriteManifest writes a signed manifest over the given (url, payload)
// pairs, in the order given, with the real digests of the payloads.
func ag009WriteManifest(t *testing.T, dir string, priv ed25519.PrivateKey, pins ...ag009Pin) string {
	t.Helper()
	body := publicToolManifestMagic + "\n# approved public tools for this fleet\n"
	for _, p := range pins {
		sum := sha256.Sum256(p.payload)
		body += fmt.Sprintf("sha256 %s %s\n", hex.EncodeToString(sum[:]), p.url)
	}
	path := filepath.Join(dir, "public-tools.manifest")
	if err := os.WriteFile(path, ag009SignManifest(t, priv, body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type ag009Pin struct {
	url     string
	payload []byte
}

// ag009FakeDebExecutor stands in for wget/tar/chmod (or wget/dpkg/apt-get). It
// RECORDS the steps and CREATES the staged bytes, so the real site functions
// run end to end on a host with no Debian, no root and no network.
func ag009FakeDebExecutor(t *testing.T, payload []byte) (func(string, []string, time.Duration) error, *[]string) {
	t.Helper()
	var steps []string
	return func(name string, args []string, _ time.Duration) error {
		steps = append(steps, name)
		switch name {
		case "wget":
			if len(args) < 3 || args[0] != "-qO" {
				return fmt.Errorf("wget argv has no -qO destination: %v", args)
			}
			return os.WriteFile(args[1], payload, 0o600)
		default:
			return nil
		}
	}, &steps
}

// ag009TrivyURL is the exact URL the Linux trivy site builds for the pinned
// default version, so the fixture manifest pins the URL production would use.
const ag009TrivyURL = "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Linux-64bit.tar.gz"

// ag009OsqueryURL is the Linux osquery .deb URL.
const ag009OsqueryURL = "https://pkg.osquery.io/deb/osquery_5.12.1-1.linux_amd64.deb"

// ag009PinForPayload installs a working operator key + signed manifest that
// approves rawURL carrying exactly payload, for the duration of the test.
//
// It exists because the tests in this file and the tests that predate it now
// share ONE precondition: a verified fetch is a configured host, not a default.
// A test that wants the fallback to succeed has to say so by supplying trust
// material, which is what makes "the fallback succeeded" a statement about the
// operator's configuration rather than about the absence of one.
func ag009PinForPayload(t *testing.T, rawURL string, payload []byte) {
	t.Helper()
	dir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{rawURL, payload}))
}

// --- the gate itself -------------------------------------------------------

// THE HEADLINE. An ENABLED fallback with no operator key must REFUSE, and it
// must refuse BEFORE the fetch: the whole point of the row's decision is that
// one boolean must no longer be enough to turn an endpoint into an executor.
//
// POSITIVE CONTROL FIRST, IN THE SAME TEST: the same site, the same fake
// executor, the same URL, with a key and a matching signed manifest, fetches,
// verifies and executes. Without it, "no key means no fetch" would be
// satisfied by a site that never fetches anything.
func TestAG009AnEnabledFallbackWithNoSigningKeyIsRefusedBeforeAnyFetch(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-trivy-tarball-bytes")

	// POSITIVE CONTROL.
	func() {
		dir := t.TempDir()
		pub, priv := ag009ManifestKey(t)
		t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
		t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009TrivyURL, payload}))
		run, steps := ag009FakeDebExecutor(t, payload)
		out := captureAgentLog(t, func() {
			if !installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: run}, ag009TrivyURL) {
				t.Fatalf("POSITIVE CONTROL FAILED: a key plus a matching signed manifest must let " +
					"the site fetch, verify and execute, or the refusals below prove nothing")
			}
		})
		if len(*steps) != 3 {
			t.Fatalf("POSITIVE CONTROL FAILED: the permitted site ran %v, not fetch/extract/chmod", *steps)
		}
		if !strings.Contains(out, "AG-009: public fallback TAKEN for trivy") {
			t.Fatalf("POSITIVE CONTROL FAILED: the verified fetch was not announced:\n%s", out)
		}
		if !strings.Contains(out, "VERIFIED against the operator's signed manifest") {
			t.Fatalf("POSITIVE CONTROL FAILED: the episode does not say the bytes were signature-"+
				"verified, which is the entire difference between a verified and an unverified fetch:\n%s", out)
		}
		// The counters are the observable an operator reads at the end of
		// provisioning, so a verified fetch must have moved them.
		if got := atomic.LoadInt64(&publicFallbackTaken); got != 1 {
			t.Fatalf("POSITIVE CONTROL FAILED: public-fallback-taken=%d after one verified fetch, want 1", got)
		}
	}()

	// THE CLAIM, in four shapes of "no usable key". Each is a refusal, each
	// names WHICH setting is missing, and none of them may fetch.
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey)
		mustSay string
	}{
		{
			name: "no key configured at all",
			setup: func(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey) {
				t.Setenv(publicFallbackKeyEnvVar, "")
				return ag009ManifestKey(t)
			},
			mustSay: publicFallbackKeyEnvVar,
		},
		{
			name: "key path does not exist",
			setup: func(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey) {
				t.Setenv(publicFallbackKeyEnvVar, filepath.Join(dir, "no-such-key.pub"))
				return ag009ManifestKey(t)
			},
			mustSay: "could not be read",
		},
		{
			name: "key file is not a public key",
			setup: func(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey) {
				path := filepath.Join(dir, "not-a-key")
				if err := os.WriteFile(path, []byte("this is not key material"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(publicFallbackKeyEnvVar, path)
				return ag009ManifestKey(t)
			},
			mustSay: "refusing rather than skipping verification",
		},
		{
			name: "key is the PRIVATE half, which this agent must never hold",
			setup: func(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey) {
				_, priv := ag009ManifestKey(t)
				path := filepath.Join(dir, "private.key")
				if err := os.WriteFile(path, priv, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(publicFallbackKeyEnvVar, path)
				return ag009ManifestKey(t)
			},
			mustSay: "refusing rather than skipping verification",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := atomic.LoadInt64(&publicFallbackRefusals)
			dir := t.TempDir()
			pub, priv := tc.setup(t, dir)
			_ = pub
			t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009TrivyURL, payload}))
			run, steps := ag009FakeDebExecutor(t, payload)

			out := captureAgentLog(t, func() {
				if installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: run}, ag009TrivyURL) {
					t.Fatalf("the trivy fallback site reported success with no usable signing key")
				}
			})
			if len(*steps) != 0 {
				t.Fatalf("the site ran %v with no usable signing key: the refusal has to happen BEFORE "+
					"the fetch, or a host that cannot verify anything still reaches the internet", *steps)
			}
			if !strings.Contains(out, "AG-009: public fallback REFUSED for trivy") {
				t.Fatalf("the refusal was not announced, so an operator sees a host with no scanner and "+
					"no reason why:\n%s", out)
			}
			if !strings.Contains(out, tc.mustSay) {
				t.Fatalf("the refusal does not say %q, so the operator cannot tell which setting to fix:\n%s",
					tc.mustSay, out)
			}
			// Visibly distinct from a taken fetch, in the operator's own log.
			if strings.Contains(out, "TAKEN") {
				t.Fatalf("a refused fallback also reported a fetch:\n%s", out)
			}
			if got := atomic.LoadInt64(&publicFallbackRefusals); got != before+1 {
				t.Fatalf("public-fallback-refused went %d -> %d for one refusal; a refusal nobody can "+
					"count is a refusal nobody can see", before, got)
			}
		})
	}
}

// A signed manifest that does not name THIS URL must refuse. This is the half
// the row sharpened the claim to: the trivy version is scraped from an
// unauthenticated api.github.com response, so an attacker chooses which build
// is fetched. Pinning the URL is what takes that choice away.
func TestAG009AnUnpinnedURLIsRefusedAndThePinnedOneIsNot(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-trivy-tarball-bytes")
	// The operator approved the pinned default build and NOT the version an
	// attacker could talk the agent into asking for.
	attackerURL := "https://github.com/aquasecurity/trivy/releases/download/v9.99.9/trivy_9.99.9_Linux-64bit.tar.gz"

	dir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009TrivyURL, payload}))

	// THE NEGATIVE: the unpinned URL. Nothing may be requested.
	runA, stepsA := ag009FakeDebExecutor(t, payload)
	outA := captureAgentLog(t, func() {
		if installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: runA}, attackerURL) {
			t.Fatalf("the site fetched and executed %s, which no operator ever signed", attackerURL)
		}
	})
	if len(*stepsA) != 0 {
		t.Fatalf("an unpinned URL was fetched anyway: steps %v", *stepsA)
	}
	if !strings.Contains(outA, "approves NO artifact for") {
		t.Fatalf("the refusal does not say the URL was unpinned, which is the attack being refused:\n%s", outA)
	}

	// THE POSITIVE, same key, same manifest, same test: the pinned URL works.
	// Without it, the assertion above would also be satisfied by a manifest
	// that approves nothing at all - which is the shape the trap warns about.
	runB, stepsB := ag009FakeDebExecutor(t, payload)
	outB := captureAgentLog(t, func() {
		if !installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: runB}, ag009TrivyURL) {
			t.Error("POSITIVE CONTROL FAILED: the URL the operator DID sign was refused, so the " +
				"refusal above is a manifest that approves nothing rather than a gate that works")
		}
	})
	if len(*stepsB) != 3 {
		t.Fatalf("POSITIVE CONTROL FAILED: the signed URL ran %v, not fetch/extract/chmod", *stepsB)
	}
	if !strings.Contains(outB, "TAKEN for trivy") {
		t.Fatalf("POSITIVE CONTROL FAILED: the signed fetch was not announced:\n%s", outB)
	}
}

// The bytes must be the pinned bytes. This is the row's own regression-test
// strategy - "serve altered bytes ... and assert no execution" - which
// publicfallback.go's header recorded as impossible to write honestly because
// there was no signature over these bytes anywhere. There is now, so the test
// is writable: altered bytes do NOT execute.
//
// The redirect, the cap and the wrong-architecture cases are already covered by
// ag009_test.go against the real transport client and are not repeated here.
func TestAG009AlteredBytesAreRefusedAndThePinnedBytesAreNot(t *testing.T) {
	resetPublicFallbackCounters(t)
	pinned := []byte("ag009-trivy-tarball-bytes")
	altered := []byte("ag009-trivy-tarball-bytes-with-one-extra-byte")

	dir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009TrivyURL, pinned}))

	// THE NEGATIVE: the transport returned something other than the pin. The
	// site must not reach the extract/chmod legs.
	runA, stepsA := ag009FakeDebExecutor(t, altered)
	outA := captureAgentLog(t, func() {
		if installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: runA}, ag009TrivyURL) {
			t.Fatalf("bytes that are not the pinned digest were extracted and made executable")
		}
	})
	if len(*stepsA) != 1 || (*stepsA)[0] != "wget" {
		t.Fatalf("the altered artifact reached a privileged consumer: steps %v. Only the fetch is "+
			"allowed to happen; tar and chmod must not run", *stepsA)
	}
	if !strings.Contains(outA, "AG-009: public fallback REFUSED for trivy") {
		t.Fatalf("the digest mismatch was not announced:\n%s", outA)
	}
	// The post-fetch refusal has to SAY the bytes were fetched. It is not the
	// same event as the pre-fetch refusal, and an operator deciding whether
	// their host reached the internet needs to be able to tell them apart.
	if !strings.Contains(outA, "WERE fetched") {
		t.Fatalf("the post-fetch refusal does not say the bytes were already downloaded, so it is "+
			"indistinguishable from a pre-fetch refusal:\n%s", outA)
	}
	alteredSum := sha256.Sum256(altered)
	if !strings.Contains(outA, hex.EncodeToString(alteredSum[:])) {
		t.Fatalf("the refusal does not name the digest that actually landed, so an operator cannot "+
			"tell what their host downloaded:\n%s", outA)
	}

	// THE POSITIVE, same key and same manifest: the pinned bytes execute.
	runB, stepsB := ag009FakeDebExecutor(t, pinned)
	outB := captureAgentLog(t, func() {
		if !installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: runB}, ag009TrivyURL) {
			t.Error("POSITIVE CONTROL FAILED: the exact pinned bytes were refused, so the refusal " +
				"above is a gate that refuses everything")
		}
	})
	if len(*stepsB) != 3 {
		t.Fatalf("POSITIVE CONTROL FAILED: the pinned artifact ran %v, not fetch/extract/chmod", *stepsB)
	}
	pinnedSum := sha256.Sum256(pinned)
	if !strings.Contains(outB, hex.EncodeToString(pinnedSum[:])) {
		t.Fatalf("POSITIVE CONTROL FAILED: the episode does not carry the pinned digest:\n%s", outB)
	}
	if got := atomic.LoadInt64(&publicFallbackTaken); got != 1 {
		t.Fatalf("public-fallback-taken=%d after one verified fetch and one refused one, want 1", got)
	}
}

// A manifest is only as good as the signature on it. Tampering with the body,
// signing with a different key, and pointing at a file with no signature line
// are three different ways to get "no verification happened" past the gate, and
// all three must refuse.
//
// The positive control is the same signed manifest unmodified, so an assertion
// that "tampering is refused" cannot be satisfied by a gate that refuses every
// manifest including good ones.
func TestAG009AManifestThatDoesNotVerifyIsRefused(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-trivy-tarball-bytes")

	for _, tc := range []struct {
		name     string
		manifest func(t *testing.T, dir string, priv ed25519.PrivateKey) string
		mustSay  string
	}{
		{
			name: "body tampered after signing",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				sum := sha256.Sum256(payload)
				// Sign the magic header ALONE, then ship the header plus a pin
				// line: an operator's manifest edited in place after signing is
				// exactly this shape, and it is the one a "did you verify
				// anything?" check is tempted to pass.
				signed := string(ag009SignManifest(t, priv, publicToolManifestMagic+"\n"))
				bodyEnd := strings.Index(signed, publicToolManifestSigPrefix)
				shipped := signed[:bodyEnd] +
					"sha256 " + hex.EncodeToString(sum[:]) + " " + ag009TrivyURL + "\n" +
					signed[bodyEnd:]
				path := filepath.Join(dir, "tampered.manifest")
				if err := os.WriteFile(path, []byte(shipped), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "is NOT signed by the key at",
		},
		{
			name: "signed by a key the host was not given",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				otherSeed := make([]byte, ed25519.SeedSize)
				for i := range otherSeed {
					otherSeed[i] = byte(0x50 + i)
				}
				other := ed25519.NewKeyFromSeed(otherSeed)
				sum := sha256.Sum256(payload)
				body := fmt.Sprintf("%s\nsha256 %s %s\n", publicToolManifestMagic, hex.EncodeToString(sum[:]), ag009TrivyURL)
				path := filepath.Join(dir, "wrongkey.manifest")
				if err := os.WriteFile(path, ag009SignManifest(t, other, body), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "is NOT signed by the key at",
		},
		{
			name: "no signature line at all",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				sum := sha256.Sum256(payload)
				body := fmt.Sprintf("%s\nsha256 %s %s\n", publicToolManifestMagic, hex.EncodeToString(sum[:]), ag009TrivyURL)
				path := filepath.Join(dir, "unsigned.manifest")
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "an unsigned pin list is not a pin list",
		},
		{
			name: "empty file",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				path := filepath.Join(dir, "empty.manifest")
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "is EMPTY",
		},
		{
			name: "signed, valid, and pins nothing",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				path := filepath.Join(dir, "nopins.manifest")
				if err := os.WriteFile(path, ag009SignManifest(t, priv, publicToolManifestMagic+"\n# none yet\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "pins no artifact at all",
		},
		{
			name: "signed, valid, and not a pin list at all",
			manifest: func(t *testing.T, dir string, priv ed25519.PrivateKey) string {
				path := filepath.Join(dir, "other.manifest")
				if err := os.WriteFile(path, ag009SignManifest(t, priv, "root:x:0:0:root:/root:/bin/sh\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			mustSay: "it does not begin with",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv := ag009ManifestKey(t)

			// THE NEGATIVE. Set up in its own directory so the good fixture
			// below is untouched.
			badDir := t.TempDir()
			t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, badDir, pub))
			t.Setenv(publicFallbackManifestEnvVar, tc.manifest(t, badDir, priv))
			runA, stepsA := ag009FakeDebExecutor(t, payload)
			outA := captureAgentLog(t, func() {
				if installTrivyFromReleaseWith(aptToolEnv{TempBase: badDir, Run: runA}, ag009TrivyURL) {
					t.Fatal("an artifact was executed on the strength of a manifest that does not verify")
				}
			})
			if len(*stepsA) != 0 {
				t.Fatalf("the site fetched %v from a manifest that does not verify", *stepsA)
			}
			if !strings.Contains(outA, tc.mustSay) {
				t.Fatalf("the refusal does not say %q:\n%s", tc.mustSay, outA)
			}

			// THE POSITIVE, same key, an unmodified manifest.
			goodDir := t.TempDir()
			t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, goodDir, pub))
			t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, goodDir, priv, ag009Pin{ag009TrivyURL, payload}))
			runB, stepsB := ag009FakeDebExecutor(t, payload)
			outB := captureAgentLog(t, func() {
				if !installTrivyFromReleaseWith(aptToolEnv{TempBase: goodDir, Run: runB}, ag009TrivyURL) {
					t.Error("POSITIVE CONTROL FAILED: the unmodified manifest was refused too, so " +
						"the case above proves nothing about tampering")
				}
			})
			if len(*stepsB) != 3 {
				t.Fatalf("POSITIVE CONTROL FAILED: the good manifest ran %v, not fetch/extract/chmod", *stepsB)
			}
			if !strings.Contains(outB, "AG-009: public fallback TAKEN for trivy") {
				t.Fatalf("POSITIVE CONTROL FAILED: the good manifest produced no TAKEN episode, so the "+
					"case above is not being compared against a verified fetch:\n%s", outB)
			}
		})
	}
}

// The SECOND site must be gated identically. A gate wired into one of two
// identical sites is the "two answers to one question" shape, and the second
// site is the one that installs a package as root.
func TestAG009BothDebianFallbackSitesAreGatedTheSameWay(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-osquery-deb-bytes")

	// POSITIVE CONTROL: with key + manifest, the osquery site completes.
	goodDir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, goodDir, pub))
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, goodDir, priv, ag009Pin{ag009OsqueryURL, payload}))
	runGood, stepsGood := ag009FakeDebExecutor(t, payload)
	outGood := captureAgentLog(t, func() {
		if !installOsqueryFromDirectDebWith(aptToolEnv{TempBase: goodDir, Run: runGood}, ag009OsqueryURL) {
			t.Fatalf("POSITIVE CONTROL FAILED: the osquery site did not complete with a signed pin, " +
				"so the refusals below would be satisfied by a site that never works at all")
		}
	})
	if len(*stepsGood) != 3 {
		t.Fatalf("POSITIVE CONTROL FAILED: the permitted osquery site ran %v, not fetch/dpkg/fix", *stepsGood)
	}
	if !strings.Contains(outGood, "TAKEN for osquery") {
		t.Fatalf("POSITIVE CONTROL FAILED: the verified osquery fetch was not announced:\n%s", outGood)
	}

	// THE CLAIM: no key at all.
	badDir := t.TempDir()
	t.Setenv(publicFallbackKeyEnvVar, "")
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, badDir, priv, ag009Pin{ag009OsqueryURL, payload}))
	runBad, stepsBad := ag009FakeDebExecutor(t, payload)
	outBad := captureAgentLog(t, func() {
		if installOsqueryFromDirectDebWith(aptToolEnv{TempBase: badDir, Run: runBad}, ag009OsqueryURL) {
			t.Fatal("the osquery fallback site installed a downloaded package with no signing key")
		}
	})
	if len(*stepsBad) != 0 {
		t.Fatalf("the osquery site fetched %v with no signing key", *stepsBad)
	}
	if !strings.Contains(outBad, "AG-009: public fallback REFUSED for osquery") {
		t.Fatalf("the osquery refusal was not announced:\n%s", outBad)
	}
	if !strings.Contains(outBad, publicFallbackKeyEnvVar) {
		t.Fatalf("the osquery refusal does not name %s:\n%s", publicFallbackKeyEnvVar, outBad)
	}
}

// The two WINDOWS sites go through `httpDownloadFile` and then straight into
// `unzipFile` / `msiexec /i`. They are not reachable from a Linux test box as
// production code, so they are driven through the two gate functions they call
// - which is the part this row changed, and the part that would still be
// ungated if only the Debian sites had been wired.
//
// The positive control is the same pair with a matching signed manifest: a
// per-URL pin for the real Windows artifact URLs, which is what an operator
// running a Windows fleet would ship.
func TestAG009BothWindowsFallbackSitesAreGatedTheSameWay(t *testing.T) {
	const (
		zipURL = "https://github.com/aquasecurity/trivy/releases/download/v0.74.0/trivy_0.74.0_Windows-64bit.zip"
		msiURL = "https://pkg.osquery.io/windows/osquery-5.12.1.msi"
	)
	for _, tc := range []struct {
		tool string
		url  string
	}{
		{"trivy", zipURL},
		{"osquery", msiURL},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			resetPublicFallbackCounters(t)
			payload := []byte("ag009-windows-artifact-bytes")

			// POSITIVE CONTROL: signed and matching.
			goodDir := t.TempDir()
			pub, priv := ag009ManifestKey(t)
			t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, goodDir, pub))
			t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, goodDir, priv, ag009Pin{tc.url, payload}))
			staged := filepath.Join(goodDir, "artifact.bin")
			if err := os.WriteFile(staged, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			outGood := captureAgentLog(t, func() {
				if err := publicFallbackPermit(tc.tool, tc.url); err != nil {
					t.Fatalf("POSITIVE CONTROL FAILED: the signed URL was refused before the fetch: %v", err)
				}
				if err := publicFallbackAcceptVerified(tc.tool, tc.url, staged); err != nil {
					t.Fatalf("POSITIVE CONTROL FAILED: the pinned bytes were refused after the fetch: %v", err)
				}
			})
			if !strings.Contains(outGood, "TAKEN for "+tc.tool) {
				t.Fatalf("POSITIVE CONTROL FAILED: the verified Windows fetch was not announced:\n%s", outGood)
			}
			if !strings.Contains(outGood, "VERIFIED against the operator's signed manifest") {
				t.Fatalf("POSITIVE CONTROL FAILED: the episode does not report the verification:\n%s", outGood)
			}

			// THE CLAIM 1: no key, so the site never starts a download.
			noKeyDir := t.TempDir()
			t.Setenv(publicFallbackKeyEnvVar, "")
			t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, noKeyDir, priv, ag009Pin{tc.url, payload}))
			outNoKey := captureAgentLog(t, func() {
				if err := publicFallbackPermit(tc.tool, tc.url); err == nil {
					t.Fatal("the pre-fetch gate permitted a download with no signing key")
				}
			})
			if !strings.Contains(outNoKey, "AG-009: public fallback REFUSED for "+tc.tool) {
				t.Fatalf("the pre-fetch refusal was not announced:\n%s", outNoKey)
			}
			if strings.Contains(outNoKey, "TAKEN") {
				t.Fatalf("a refused pre-fetch gate also reported a fetch:\n%s", outNoKey)
			}

			// THE CLAIM 2: key present, bytes altered after the fetch.
			altDir := t.TempDir()
			t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, altDir, pub))
			t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, altDir, priv, ag009Pin{tc.url, payload}))
			altered := filepath.Join(altDir, "altered.bin")
			if err := os.WriteFile(altered, append(payload, '!'), 0o600); err != nil {
				t.Fatal(err)
			}
			outAltered := captureAgentLog(t, func() {
				if err := publicFallbackAcceptVerified(tc.tool, tc.url, altered); err == nil {
					t.Fatal("bytes that are not the pinned digest were accepted by the Windows site")
				}
			})
			if !strings.Contains(outAltered, "WERE fetched") {
				t.Fatalf("the post-fetch refusal does not say the bytes were downloaded:\n%s", outAltered)
			}
			if !strings.Contains(outAltered, "does NOT approve for that URL") {
				t.Fatalf("the digest-mismatch refusal does not say what tripped it:\n%s", outAltered)
			}
		})
	}
}

// The env switch still owns its own refusal, with the same sentence and the
// same counter as wave 3 gave it, and it is checked BEFORE the manifest so an
// operator who disabled the fallback is never told to go and configure a key.
//
// POSITIVE CONTROL: with the switch set to allow and a valid key + manifest,
// the gate permits - so "the switch refuses" is not a gate that refuses
// everything.
func TestAG009TheEnvSwitchStillRefusesBeforeTheManifestIsConsulted(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-trivy-tarball-bytes")
	dir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009TrivyURL, payload}))

	// POSITIVE CONTROL.
	out := captureAgentLog(t, func() {
		t.Setenv(publicFallbackEnvVar, "allow")
		if err := publicFallbackPermit("trivy", ag009TrivyURL); err != nil {
			t.Fatalf("POSITIVE CONTROL FAILED: allow + a signed pin must permit: %v", err)
		}
	})
	// A permit is SILENT: the pre-fetch gate has nothing to report until bytes
	// land. Asserting the absence of a refusal here is what makes the loop
	// below meaningful - without this, "refuse" and "allow" both print a
	// refusal and the switch would look like it works.
	if strings.Contains(out, "REFUSED") {
		t.Fatalf("POSITIVE CONTROL FAILED: allow + a signed pin announced a refusal:\n%s", out)
	}

	// THE CLAIM.
	for _, v := range []string{"refuse", "deny", "false", "no", "off", "typo"} {
		out := captureAgentLog(t, func() {
			t.Setenv(publicFallbackEnvVar, v)
			if err := publicFallbackPermit("trivy", ag009TrivyURL); err == nil {
				t.Fatalf("%s=%q permitted the public download-and-execute fallback", publicFallbackEnvVar, v)
			}
		})
		if !strings.Contains(out, publicFallbackEnvVar) {
			t.Fatalf("%s=%q refused without naming the switch, so an operator cannot tell which "+
				"setting to change:\n%s", publicFallbackEnvVar, v, out)
		}
		// The switch refusal must NOT be reported as a missing key: the
		// operator disabled this deliberately and must not be walked through
		// configuring trust material for a path they turned off.
		if strings.Contains(out, "is not set") {
			t.Fatalf("%s=%q produced a missing-key refusal; the switch owns this decision and is "+
				"checked first:\n%s", publicFallbackEnvVar, v, out)
		}
	}
}

// A manifest entry for a DIFFERENT tool must not authorise this one. The
// gate's whole claim is an exact URL match, so the table test below is the
// proof of that rather than a restatement of it.
func TestAG009APinForAnotherArtifactDoesNotAuthoriseThisOne(t *testing.T) {
	resetPublicFallbackCounters(t)
	payload := []byte("ag009-trivy-tarball-bytes")
	dir := t.TempDir()
	pub, priv := ag009ManifestKey(t)
	t.Setenv(publicFallbackKeyEnvVar, ag009WriteKeyFile(t, dir, pub))
	// The operator pinned the osquery .deb and NOT the trivy tarball. Same
	// host, same key, same manifest - the only difference is the URL.
	t.Setenv(publicFallbackManifestEnvVar, ag009WriteManifest(t, dir, priv, ag009Pin{ag009OsqueryURL, payload}))

	run, steps := ag009FakeDebExecutor(t, payload)
	out := captureAgentLog(t, func() {
		if installTrivyFromReleaseWith(aptToolEnv{TempBase: dir, Run: run}, ag009TrivyURL) {
			t.Fatal("a pin for the osquery .deb authorised the trivy tarball")
		}
	})
	if len(*steps) != 0 {
		t.Fatalf("the trivy tarball was fetched against a manifest that pins only osquery: %v", *steps)
	}
	if !strings.Contains(out, "approves NO artifact for "+ag009TrivyURL) {
		t.Fatalf("the refusal does not name the unpinned URL:\n%s", out)
	}
}
