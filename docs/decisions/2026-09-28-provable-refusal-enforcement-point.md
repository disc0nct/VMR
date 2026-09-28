# Where a refused command is proven, and where it is reported

```json
{
  "decision": "provable-refusal-enforcement-point",
  "date": "2026-09-28",
  "supersedes": null,
  "refusalIsProducedAt": "agent/supervisor/command_envelope.go :: decodeCommandEnvelope",
  "refusalIsIdentifiedBy": "agent/supervisor/command_envelope.go :: ErrCommandActionNotAllowed",
  "reportableOnlyIf": "agent/supervisor/command_envelope.go :: proveServerSignedCommand succeeds",
  "proofDeliberatelyOmits": "the action gate, because the gate is what produced the refusal",
  "gateIsEnforcedAt": [
    "agent/supervisor/command_envelope.go :: decodeCommandEnvelope",
    "agent/supervisor/command_envelope.go :: validateCommandEnvelopeAction, via validateCommandEnvelopeShape inside verifyCommandEnvelopeAt"
  ],
  "reportableConjunction": [
    "the refusal is the action gate (errors.Is on the sentinel)",
    "the envelope carries a non-empty taskId",
    "proveServerSignedCommand succeeds against the pinned server key"
  ],
  "neverReported": [
    "malformed input, even when the signature verifies",
    "any refusal whose envelope does not verify",
    "a gate refusal carrying no taskId"
  ],
  "reportUsesExistingSigningPath": "agent/supervisor/main.go :: deliveryFor + mergeSignedResult, so a refusal cannot be pointed at another task",
  "reportedExitCode": 1,
  "reportedErrorClass": "action_not_allowed",
  "markedExecutedOnlyAfterProof": true,
  "heartbeatEndpointIsUnauthenticated": true,
  "ledger": "AG-015"
}
```

Implemented by: `agent/supervisor/command_envelope.go`, `agent/supervisor/main.go`

Pinned by: `agent/supervisor/action_refusal_report_test.go`

## Scope

`AG-015` (the claim/ack-cursor half is closed by this; the row stays `open` for the
generated-vocabulary half)

## The question

The agent refuses a command when its action is not in `commandAllowedActions`. That refusal used
to be a log line and nothing else, so a task whose action this build will never execute sat in
`dispatched` until the timeout sweeper failed it, re-queued it as a clone, and delivered it again
— for as many retries as the cap allows, consuming one of the five dispatch window slots each
cycle. On the platform, that is indistinguishable from a slow host, and the only record is a local
log the platform never sees.

Reporting it is not a free change, though, and the reason is worth stating before the change.

## What is true, and how you would know if it stopped being true

**1. The refusal is only reportable when the envelope is provably the server's.**
The gate that rejects an ungated action runs inside `decodeCommandEnvelope`, which is reached
*before* any signature check. The heartbeat endpoint is unauthenticated on the LAN. So if "action
not allowed" implied "fail that task" with no second condition, anyone who could reach that
endpoint could name a real `taskId` plus an action the agent refuses and have the platform mark
that task failed — remote denial of remediation built out of a read-only endpoint. A refusal that
cannot prove its envelope is a log line, and must stay one.

*How you would know it stopped being true:* forge an envelope naming a real task and an ungated
action, and the platform fails the task. Pinned by
`TestAProvableRefusalReachesThePlatformOverARealHeartbeat/a_forged_refusal_is_not_reported`,
which drives a real `heartbeat` against a loopback server and asserts **zero** result POSTs.

**2. A refusal that is not the action gate is never reported, even when the signature verifies.**
A malformed envelope, a duplicate key, an unknown artifact field: that is an attacker's noise, not
the platform's mistake, and turning it into a server-side state change would give a caller on the
LAN a way to cause writes. An envelope with no `taskId` likewise has nothing to report against.

*How you would know:* the same test's non-gate subtest, plus the `no taskId` case.

**3. A reported refusal cannot be pointed at another task.**
`reportActionNotAllowed` derives every signed field from `deliveryFor(env, deviceID)` and never
from a string it builds, exactly as `reportDryRunResult` does. This is not a new bespoke signing
path.

**4. A refusal never reads as success.**
`exitCode` is 1 and `errorClass` is `action_not_allowed`. A zero exit code would let the platform
mark a task done that never ran, which is the specific confusion a refusal exists to prevent.

## The shape chosen, and the shape refused

Two shapes were available.

- **(1) Lenient-decode-then-verify on the decode-failure branch.** Keep the gate where it is, and
  on failure verify the signature before reporting.
- **(2) Move the allow-list check after verification.**

Shape (2) was refused: it widens the window in which an unauthenticated caller's bytes are parsed
and dispatched, and the gate's current position — before any allow-list lookup, package download,
posture-tool provisioning, or executor dispatch — is a property worth keeping for its own sake.

Shape (1) is what shipped, and it required one genuine addition rather than a reordering: a
signature-only proof, `proveServerSignedCommand`, which is `verifyCommandEnvelopeAt` minus the
action gate. It was needed because the two callers disagree about what they need — the normal path
wants shape *and* gate *and* crypto, while the refusal path wants everything *except* the gate,
since the gate is the thing that produced the refusal. Without the split, the proof could never
succeed on the very envelopes it exists to authorise, and the reporting path would have been dead
code that still looked correct. The rules are not restated: `validateCommandEnvelopeFields` and
`validateCommandEnvelopeAction` are the two halves of the original `validateCommandEnvelopeShape`
body.

## Two measurements worth keeping

**The gate was never premature.** A first pass concluded the gate fired before `payloadHash` and
`signature` were read, which would have made a provable refusal structurally impossible, and
proposed deleting a working early gate. That was a bad instrument: the probe fed
`canonicalEnvelopeBytes` — the *signed body*, which by construction omits both metadata fields,
because they are metadata *about* the bytes — to the decoder. The empty fields were the probe's
omission. The wire form is `canonicalWireEnvelopeBytes`. Reading the two renderers apart is what
separates "the gate ran too early" from "the probe left the field out".

**A predicate test cannot catch an inactive caller.** The first version of this test exercised
`classifyRefusal` alone and was measured *green with the caller reverted* to
`log.Printf` + `continue` — green with the entire defect present — because the defect lived in the
caller's inaction. The test now drives a real heartbeat and asserts on what the platform received.
Adding that test then exposed that `defaultPool` is a package-level global that `heartbeat` merges
`serverUrls` into, so a heartbeat test leaks its loopback URL into later tests; four existing tests
in that package already isolated it, and this one now joins them.

## What the test pins

`agent/supervisor/action_refusal_report_test.go` covers the conjunction clause by clause, the
forged-envelope negative, the non-gate negative, the `no taskId` negative, the gate pinned where
it lives (a direct call, because two independent gates refuse the same envelope and killing one is
invisible from the reporting side), and the end-to-end assertion that a real heartbeat makes the
platform receive the report.
