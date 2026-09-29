# Release-asset provenance is an opt-in gate, and every way of not proving it is a named refusal

```json
{
  "decision": "trivy-asset-signature-verification",
  "date": "2026-09-29",
  "supersedes": null,
  "ledger": "WK-025",
  "gate": {
    "readIn": "backend/src/worker/trivy-release.ts :: resolveSignatureTrust",
    "environmentVariable": "VMR_TRIVY_VERIFY_SIGNATURES",
    "onSpellings": ["1", "true", "yes", "on"],
    "default": "off",
    "offMeans": "the shipped checksum-manifest path, byte for byte, with no bundle requested and no staged file re-read",
    "offIsNot": "a pass, and not a verification"
  },
  "trustConfiguration": {
    "roots": {
      "variable": "VMR_TRIVY_SIGSTORE_ROOTS",
      "is": "a PEM file holding one or more CA certificates",
      "readWhen": "the gate is on and not before",
      "nonCaCertificatesInTheFile": "ignored, and named as a problem when the file yields no CA at all"
    },
    "identity": {
      "variable": "VMR_TRIVY_SIGSTORE_IDENTITY",
      "is": "a substring the signing certificate's URI SAN must contain",
      "minimumLength": 8,
      "belowMinimum": "a named `no-identity` refusal, not a permissive default"
    }
  },
  "decisionFunction": "backend/src/worker/trivy-release.ts :: decideSignature",
  "isPure": "no clock, no filesystem, no network, no process.env",
  "vocabulary": {
    "exported": "backend/src/worker/trivy-release.ts :: TRIVY_SIGNATURE_STATES",
    "frozen": true,
    "permittedInstall": ["verified", "disabled"],
    "note": "`disabled` permits installation and asserts nothing; it is a different answer to a different question, not a weaker `verified`",
    "refusals": [
      "no-root",
      "no-identity",
      "bundle-unavailable",
      "no-bundle",
      "bundle-unparseable",
      "bundle-incomplete",
      "unsupported-digest",
      "untrusted-chain",
      "identity-mismatch",
      "unsupported-key",
      "bad-signature",
      "subject-name-mismatch",
      "digest-mismatch",
      "not-reached"
    ],
    "noStateMayCoverTwoFailureModes": true
  },
  "bundleShapesVerified": ["messageSignature (hashedrekord)", "dsseEnvelope"],
  "NOTVerified": [
    "the Rekor inclusion proof",
    "the integrated time",
    "the transparency log",
    "the signed timestamp"
  ],
  "signatureCheckUses": "the staged asset BYTES, not the hex digest, because node's crypto.verify always applies its algorithm argument",
  "replacementIsNeverInferredFromAbsence": {
    "gateOnNoRoot": "no-root (refusal)",
    "gateOnNoBundleUpstream": "no-bundle (refusal)",
    "gateOnUnverifiableBundle": "the named reason (refusal)",
    "gateOff": "disabled (permits, claims nothing, counted and logged)"
  },
  "observability": {
    "counter": "backend/src/worker/trivy-release.ts :: trivySignatureCounts, seeded with every state at zero",
    "logLine": "console.warn on every refusal, naming the state",
    "returnedStats": "TrivyMirrorResult.signature, on success and on every failure, including not-reached",
    "auditRow": "trivy.engine_auto_updated and trivy.engine_auto_update_failed both carry signature and signatureGate"
  },
  "rotation": {
    "rootRotation": "replace or extend VMR_TRIVY_SIGSTORE_ROOTS; both roots may be present during an overlap, and a bundle signed under either verifies",
    "identityRotation": "change VMR_TRIVY_SIGSTORE_IDENTITY; a certificate outside the new pin is refused as identity-mismatch, never as untrusted-chain",
    "noSilentFallback": "there is no second trust store and no shipped default root; removing the configuration produces no-root, which refuses"
  },
  "thisRepositoryPublishesNothing": true,
  "pinnedBy": "backend/src/worker/wk-025-signature.test.ts",
  "preExistingTestsStillPassUnchanged": "backend/src/worker/wk-025.test.ts (10), trivy-child-exit.test.ts, trivy-mirror-ownership.test.ts, trivy-release.test.ts"
}
```

Implemented by: `backend/src/worker/trivy-release.ts`
(`resolveSignatureTrust`, `decideSignature`, `verifyReleaseAssetSignature`,
`signatureStatePermitsInstall`, `trivySignatureCounts`)

Pinned by: `backend/src/worker/wk-025-signature.test.ts`

## Scope

`WK-025`, the "trusted digest source" half. The transfer-integrity half (the release's own checksum
manifest, the redirect allow-list, the byte caps) shipped in waves 3 and 4 and is unchanged by this.

## The question

The wave-3 partial verifies every downloaded asset against the release's own
`trivy_<version>_checksums.txt`, and wave 4 bounded that manifest. Both are real. Neither is
provenance, because **the manifest and the assets come from the same origin**: an upstream that is
compromised, or a GitHub account that is phished, serves a manifest that agrees with assets it also
controls. The worker's blast radius is arbitrary code execution as the backend service account,
distributed to every agent, so this is the row where "good enough" has a body count.

Two shapes were available.

- **(1) Ship the verifier and require an explicit opt-in before it refuses anything.** The capability
  and the root-of-trust plumbing land now; trust behaviour changes only when an operator asks.
- **(2) Ship the verifier and turn it on.** Every deployment that upgrades the worker starts
  refusing releases it used to install, on the same day, with no configuration step.

**Shape (2) was refused**, and the reason is the one that decided this record: a control that changes
behaviour on upgrade is a control nobody chose, and a deployment that has not provisioned a root of
trust would begin refusing every trivy update with a state (`no-root`) that reads like an upstream
outage. Rolling that back under incident pressure is the predictable outcome, and it would leave the
checksum-only path in place with a signature gate that looks configured.

Shape (1) shipped. The gate is off by default, and the operator decision is recorded here so that
"off" is a decision rather than an omission.

## What is true, and how you would know it stopped being true

**1. The gate being off changes nothing about what a deployment installs.** With the gate off no
bundle is requested, no staged file is re-read, and the reported state is `disabled`.

*How you would know:* drive `syncTrivyMirror` against a release that serves correct digests and
correctly-signed bundles, with the gate off, and assert the mirror reaches publication **and** that
the stub origin was never asked for a `.sigstore.json`. The positive control matters: a suite that
only ever served a broken release would pass against a worker that refuses everything. Pinned by
`WK-025 wave 6: the gate is OFF by default…` / `POSITIVE CONTROL for the whole file`, and the
gate-defaults-on revert below.

**2. `disabled` is not `verified`, and neither is a refusal.** They are three different answers.
`verified` says a signature was checked and matched. `disabled` says the operator never asked, and
permits installation while claiming nothing. Everything else refuses.

*How you would know:* `signatureStatePermitsInstall` is exactly two states, and the injectivity case
asserts that across thirteen distinct inputs the only two permitting outcomes are `disabled` and
`verified`. Pinned by `only \`verified\` and \`disabled\` permit installation` and
`ONE INPUT PER FAILURE MODE, and no two modes share a state`.

**3. No way of failing to prove provenance results in installing the asset.** Thirteen refusal
states, and each is reachable by a different input. The one that matters most is the configuration
case: **the gate on with no root of trust provisioned refuses**, it does not accept. "Verification
unavailable, therefore accept" is the exact collapse this row is filed under, in the direction that
silently restores the defect.

*How you would know:* `a no-root release was installed` is a failure message in this suite. Reverting
`signatureStatePermitsInstall` to `return true` — the absence-collapse in its purest form — fails
**16 of 29** with `expected true to be false`, and the failures name the security regression they
describe (`a untrusted-chain release was installed`, `a bad-signature release was installed`).

**4. A refusal is observable in four independent places.** A counter seeded with every state at zero,
a `console.warn` naming the state, a `signature` field on the worker's returned stats, and both audit
rows (`trivy.engine_auto_updated`, `trivy.engine_auto_update_failed`). A refusal nobody can observe is
not a safety property, and a counter that only grows when something happens cannot distinguish "never
disabled" from "not tracked".

*How you would know:* the gate-off positive control asserts `counts.disabled === 3` and
`counts.verified === 0`; the gate-on positive control asserts `counts.verified === 3`.

**5. The chain check is load-bearing, and an identity match alone is not enough.** The fixture rogue
signer carries the **same identity URI** and signs correctly with its own key. It is refused as
`untrusted-chain`, which only the chain check can produce. Fulcio issues certificates to *any* OIDC
identity, so a verifier that checks the identity string without checking the chain accepts a
signature from anyone holding any certificate.

*How you would know:* `signed by a DIFFERENT CA: refuses with untrusted-chain even though the
identity matches`.

**6. A digest the verifier will not check is a refusal, not a default.** A bundle naming `SHA2_512`
is `unsupported-digest`. Assuming SHA-256 for an unrecognised algorithm is the "assume the
replacement when the real one is absent" shape wearing a different hat.

**7. A run that dies before any asset reports `not-reached`**, which permits nothing. It is a member
of the vocabulary rather than a missing field, because "this run made no signature decision" and
"this run decided the gate is off" are different facts.

## Two measurements that decided the design

**The bundle shape is not the DSSE envelope.** aquasecurity/trivy documents
`cosign verify-blob <asset> --bundle <asset>.sigstore.json` for its release assets, and a
`verify-blob` bundle is a `messageSignature` (hashedrekord) bundle: a `messageDigest` plus a raw
`signature`, not a `dsseEnvelope`. A verifier written for the DSSE shape alone would have refused
every real upstream bundle, and would have reported that refusal as `bundle-unparseable` — a
confident, wrong diagnosis of a working upstream. Both shapes are now supported, and a bundle
carrying neither is `bundle-incomplete`.

**Node cannot verify a hashedrekord signature from a hex digest.** Sigstore's
`messageSignature.signature` is an ECDSA signature over the *pre-computed* digest, and node's
`crypto.verify(algorithm, data, key, sig)` always applies `algorithm` to `data` — there is no
"verify this pre-hashed value" entry point. Measured against a real Go-produced hashedrekord
signature (Go's `ecdsa.SignASN1` takes the hash bytes, so only Go can produce one at all):

```
verify(null,    DIGEST,   key, sig) ->  false   <- the call this file first wrote
verify('sha256', DIGEST,   key, sig) ->  false   <- re-hashes, also wrong
verify('sha256', ARTIFACT, key, sig) ->  true    <- the bytes, hashed once
```

This is why `decideSignature` takes `assetBytes` and not merely the hex digest the worker already
has. The tempting shortcut — hand the verifier the digest, and skip the signature check when it
cannot be recomputed — is the absence class this row exists for, arrived at from a different
direction. The staged file is re-read through the byte cap the download already enforced, and only
when the gate is on, because a 50 MB read for a bundle nobody asked to verify is a cost no operator
agreed to. A caller that reaches a hashedrekord bundle without the bytes gets `bundle-unavailable`,
never a pass.

## What this deliberately does NOT do

- **It does not verify the Rekor inclusion proof, the integrated time, or the log.** A deployment
  that needs transparency-log verification must run `cosign verify-blob` offline; this is a
  provenance check, not a transparency-log client, and saying otherwise would be a claim about a
  capability nobody measured.
- **It does not ship a root of trust.** There is no default root, no bundled Fulcio material, and no
  second store to fall back to. This repository publishes nothing and signs nothing; the bundles it
  verifies are published by an upstream release process.
- **It does not shell out to `cosign`.** Neither `cosign` nor `@sigstore/verify` is a dependency of
  `backend`, and a worker that shells out to a binary the operator may not have installed is a
  capability that is absent exactly when it is needed.
- **It does not change the checksum path.** The manifest comparison runs first and unconditionally,
  before the signature gate, and the signature gate never skips it.

## Rotation

There are two axes, and both are operator-owned.

**Root rotation.** `VMR_TRIVY_SIGSTORE_ROOTS` names a PEM file holding one or more CA certificates.
During an overlap the file holds both the old and the new root, and a bundle signed under either
verifies; the old root is removed once nothing is signed under it. Because the file is re-read on
every run, a rotation needs no restart and no redeploy.

**Identity rotation.** `VMR_TRIVY_SIGSTORE_IDENTITY` is the substring the signing certificate's URI
SAN must contain. When upstream changes the workflow that signs releases, the pin is changed to
match. A certificate outside the new pin is refused as `identity-mismatch` — a *different* state from
`untrusted-chain`, which is what makes "we changed the identity pin" and "someone else signed this"
distinguishable in the log rather than both reading as "untrusted".

**There is no silent fallback in either direction.** Removing the configuration does not degrade to
"verify nothing and accept"; it produces `no-root`, which refuses. That is deliberate, and it is the
one behaviour that makes the gate safe to leave on: an operator who removes a trust store gets a
loud, named, counted refusal instead of a quiet return to the state the gate was meant to leave.

## Check a change against this

A proposed change to the gate, the trust configuration, the vocabulary, or the call site in
`runMirrorSync` conforms if and only if all of the following are answerable **yes** from this record
alone:

1. With `VMR_TRIVY_VERIFY_SIGNATURES` unset, is the set of HTTP requests the worker makes for a
   release identical to the set before this change? (Today: no bundle request at all.)
2. Is there a reachable input for which the outcome is `verified` but no signature was checked?
3. Is there a reachable input for which a refusal state permits installation?
4. Do any two failure modes return the same state?
5. Is the state on the returned `TrivyMirrorResult.signature` for a run that failed before any
   asset, and does it permit installation?
6. Does removing the trust configuration produce a refusal rather than a permissive default?
7. Is every state in `TRIVY_SIGNATURE_STATES` produced by at least one test, and is every state
   `decideSignature` can return present in it?

If (2), (3) or (4) is yes, the change is wrong regardless of what it does elsewhere.

## The test that pins it

`backend/src/worker/wk-025-signature.test.ts`, 29 cases, driving `syncTrivyMirror` (the caller) for
every refusal — a test of `decideSignature` alone would say nothing about whether the caller
enforces its verdict, which is the wave-1 lesson about inactive callers.

The certificates are real ECDSA P-256 X.509 certificates, generated by
`backend/src/worker/fixtures/wk-025-sigstore/pki-gen/main.go`, because node cannot mint a
certificate and the vendored `node-forge` build is RSA-only. The fixture keys are committed on
purpose: they are a throwaway PKI whose private keys are public, which is exactly what makes the
rogue-CA case meaningful. They are not a trust anchor and no deployment should configure them.

**Revert proof, `tsc` = 0 on both reverted trees.** Two probes, both surgical rather than a whole-file
revert, because a revert that breaks the build proves nothing:

| probe | reverted | result |
|---|---|---|
| absence-collapse | `signatureStatePermitsInstall` → `return true` | **16 of 29 fail**, `expected true to be false`, messages read `a no-root release was installed`, `a untrusted-chain release was installed`, `a bad-signature release was installed` |
| gate defaults on | `const enabled = true \|\| …` | **4 of 5 trivy suites fail**, including the pre-existing wave-3/4 `wk-025.test.ts` cases: `the gate being off broke the shipped behaviour`, `VMR_TRIVY_VERIFY_SIGNATURES=undefined turned the gate on`, `a matching digest was still refused` |

Restored byte-exact both times: `sha256 CAA2C7AB8C1E836E2B4F043F5C6E3BD942C7B59927D79442DEE26C19B60CE091`
before and after, with no `REVERT PROBE` residue. The 61 pre-existing trivy tests (10 in
`wk-025.test.ts`) pass unchanged, which is the measurement behind "off means today's shipped
behaviour exactly".

## Known gaps in the enforcement

**Nothing in CI or a deployment provisions the root of trust, so the gate has never been exercised
against a real upstream bundle.** The test fixtures are synthetic. An operator enabling this against
the real `aquasecurity/trivy` release has not been done by this lane, and the first attempt should be
expected to need the identity pin adjusted to the workflow upstream actually signs with.

**`resolveSignatureTrust` is the only reader, and nothing pins its call count.** A second reader
added later would not be caught by any test here; the property is that `resolveEnv` calls it once,
and the test that would catch a second caller does not exist.
