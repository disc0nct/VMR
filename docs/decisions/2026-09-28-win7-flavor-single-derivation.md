# One Win7 build, and a decline is a reported outcome, not a gray sentence

Date: 2026-09-28
Status: Accepted
Finding: `WK-0xx` (P1) - the Win7 agent flavor had two implementations and
neither verified what it produced. `scripts/build-agents.ps1` built the flavor
in an isolated module with a literal `go 1.20` / `x/sys v0.17.0` go.mod and a
toolchain-drift guard; `run-windows.ps1` built it in a second isolated module
whose go.mod was derived by two regex replacements over the modern one. The two
disagreed about the recipe and neither checked the artifact.
Decision shape: see `docs/decisions/README.md`
Implemented by: `scripts/build-agents.ps1`, `run-windows.ps1`
Pinned by: `scripts/build-agents.contract.test.ps1`

```json
{
  "id": "win7-flavor-single-derivation",
  "date": "2026-09-28",
  "resource": "the Win7 agent flavor (vmr-agent-windows-amd64-win7.exe) and the pin that defines it",
  "owner": "scripts/build-agents.ps1",
  "operations": ["write-win7-go.mod", "build-win7", "verify-artifact", "stage-to-mirror", "quarantine-stale"],
  "sharedPaths": [
    "agent/dist/vmr-agent-windows-amd64-win7.exe",
    "agent/dist/vmr-agent-windows-amd64-win7.exe.stale"
  ],
  "pin": {
    "goDirective": "go 1.20",
    "xSys": "golang.org/x/sys v0.17.0",
    "writtenBy": "New-Win7Module",
    "expressionCount": 1
  },
  "expectedToolchainMarker": "DERIVED from the installed compiler by Get-GoToolchainMarker, never typed in",
  "declinedOutcome": {
    "answer": "a named outcome with its own words, its own colour, and a nonzero status",
    "outcome": "Declined",
    "exit": 3,
    "means": "the legacy toolchain is ABSENT, so nothing was attempted",
    "printed": ["Win7 agent DECLINED", "NOT a build failure", "N of 4 flavors staged"]
  },
  "failedOutcome": {
    "answer": "a different named outcome, with the compiler output retained",
    "outcome": "Failed",
    "exit": 1,
    "means": "the build WAS attempted and did not produce a verified artifact",
    "retainsOutput": true
  },
  "builtOutcome": { "outcome": "Built", "exit": 0, "means": "built AND verified" },
  "verification": {
    "before": "the launcher asserted nothing; a zero exit code was reported as 'Win7 agent OK (..., Go 1.20 build)'",
    "after": "Test-AgentBinary checks magic bytes, >= 1MB, the embedded toolchain marker, and a forbidden-marker list, before staging"
  },
  "channel": {
    "statusLine": "VMR_AGENT_BUILD_STATUS: outcome=<ok|declined|failed> staged=<n> exit=<n>",
    "why": "a script invoked with `&` from inside another script does not update the caller's $LASTEXITCODE, so an exit-status-only contract cannot be read by the launcher"
  },
  "quarantine": {
    "rule": "a non-Built win7 outcome renames any agent/dist win7 binary to *.stale",
    "why": "agentBinaryFile() routes every Windows host below build 10240 to that exact filename and the download route serves that name, so a leftover keeps reaching the fleet that most needs a correct binary"
  },
  "startContinues": true,
  "startContinuesRationale": "the launcher cannot know whether this operator has a Win7 fleet; denying the console over an optional legacy flavor would break every operator without the legacy toolchain. The enforced half is that no stale or unverified artifact is ever staged or served."
}
```

## Why the launcher delegates instead of keeping its own copy

There were four expressions of the Win7 pin at the start of this work, not
two: `scripts/build-agents.ps1` (a literal go.mod), `run-windows.ps1` (two
regex replacements over the modern go.mod), `agent/README.md` (hand-typed
prose), and `agent/supervisor/LEGACY-BUILD.md` (prose describing the launcher as
canonical). `run-windows.ps1` also inherited the modern go.sum, whose
`x/sys v0.47.0` hashes contradict the v0.17.0 it had just written into go.mod,
and leaned on `GOFLAGS=-mod=mod` to paper over that.

Delegation was chosen over extracting a shared helper because a shared helper
still leaves two call sites, two places to wire the arguments, and two places
to forget a check. Delegation leaves one implementation and one place to be
wrong. The launcher's block is now a caller, and its only job is to turn a
reported outcome into an operator-readable verdict.

## The refusal rule, and the tension it resolves

Two cases used to print the same gray sentence:

- the legacy toolchain is **absent** (a legitimate operator choice), and
- the build was **attempted and failed** (a broken toolchain or pin).

A silent skip is indistinguishable from a capability that never ran, and a
Win7 host that silently stops receiving patches is a security posture loss, not
a cosmetic warning. So the two are now different named outcomes with different
words, and the absence is no longer reported as success:

- `Declined` (exit 3) - nothing was attempted. The launcher says so, and says
  that no Win7 agent was produced.
- `Failed` (exit 1) - something was attempted and broke. The compiler output is
  retained and printed, because the old code piped it to `Out-Null` and left no
  evidence of why.

The start continues in both cases, and that is a deliberate product judgement
rather than a convenience: the launcher cannot know whether the operator has a
Windows 7 / Server 2008 R2 fleet, so failing the boot over an optional legacy
flavor would deny the console to every operator who has not installed Go 1.20.
What is enforced in code, rather than in prose, is the half that actually
protects such a fleet - an artifact is staged only after verification, and a
non-Built outcome quarantines any stale binary so the mirror cannot keep serving
one. **If the product ever decides a missing Win7 flavor should block a
production boot, that is a one-line change to the launcher's mapping and it is a
decision this record deliberately does not make on its own.**

## How we would know this stopped being true

`scripts/build-agents.contract.test.ps1`, in the `e2e-contract` CI job:

- a `go1.27`-marked artifact presented as the Win7 build is REJECTED - this is
  the exact defect, which was demonstrated by running the shipped launcher block
  with only the toolchain path swapped (it printed `Win7 agent OK (..., Go 1.20
  build)` in green for an 8.4 MB go1.27 binary);
- the same verifier ACCEPTS a correct artifact in the same run, so the rejections
  above cannot pass because the check is vacuous;
- `Declined` and `Failed` are asserted as different values with different
  reasons, and a decline is asserted never to read as a success;
- the launcher is driven against a stub build script for each outcome, and a
  MISSING status line is asserted to be read as failure rather than optimistically
  defaulted;
- a stale binary is asserted to be renamed out of the served name, with a
  nothing-to-quarantine case alongside it.

Revert proofs: reverting only `scripts/build-agents.ps1` fails 12 of the 14
tests; reverting only `run-windows.ps1` fails 2. Neither revert leaves the
suite green.

## Not covered here

`agent/README.md` and `agent/supervisor/LEGACY-BUILD.md` still describe the Win7
recipe in prose, and `LEGACY-BUILD.md` still says the Win7 build is
"rewritten at build time by `run-windows.ps1`" and that absence of the legacy
toolchain "skips the Win7 artifact silently". Both are now inaccurate. They are
documentation and are left for a docs pass so this commit stays reviewable; the
build behaviour they misdescribe is what this record and its test pin.
