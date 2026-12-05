# Exposure-aware risk scoring is opt-in, tri-state and deadline-monotonic

Date: 2026-11-29
Status: Accepted — v2 is opt-in and operator-reviewed
Finding: F-01 — KEV urgency and exposure were disconnected from stored risk
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/risk.ts`, `backend/src/lib/finding-risk.ts`,
`backend/src/lib/asset-exposure.ts`, `backend/src/lib/device-context.ts`,
`backend/src/lib/risk-recompute.ts`, `backend/src/modules/inventory/device-management.ts`,
`backend/scripts/risk-model-diff.ts`
Pinned by: `backend/src/lib/asset-exposure.test.ts`,
`backend/src/lib/finding-risk-v2.test.ts`, `backend/src/lib/risk-recompute.test.ts`,
`backend/src/modules/inventory/device-context.test.ts`,
`backend/src/modules/inventory/risk-deadline.test.ts`,
`backend/scripts/risk-model-diff.test.ts`, `frontend/components/device-context-panel.test.tsx`

```json
{
  "decision": "Keep risk model v1 unless RISK_MODEL_V2 is explicitly enabled; then use operator context plus fresh observed TCP listeners without inferring internet reachability or pushing an existing SLA deadline later.",
  "flag": {
    "name": "RISK_MODEL_V2",
    "default": "off",
    "enabledValues": ["1", "true"],
    "caseInsensitive": true,
    "whitespaceTrimmed": false,
    "readDynamically": true,
    "databaseSetting": false
  },
  "deviceContext": {
    "owner": "trimmed string of 1..120 characters or null",
    "environment": "lowercase slug matching ^[a-z0-9][a-z0-9._-]{0,31}$ or null",
    "internetFacing": { "null": "unknown", "true": "operator asserts internet-facing", "false": "operator asserts not internet-facing", "default": null },
    "portsAt": "nullable timestamp stamped only when a ports snapshot is persisted"
  },
  "exposure": {
    "operatorInternetFacing": { "value": 8, "internetFacing": true, "source": "operator", "wins": true, "additionalAnchor": 5 },
    "freshness": { "field": "portsAt", "maximumAgeMs": 604800000, "futureAccepted": false },
    "eligibleListeners": "valid 1..65535 TCP port; absent, LISTEN or listening state; wildcard or specific non-loopback bind",
    "ignored": ["UDP", "UNCONN", "ESTABLISHED", "TIME_WAIT", "loopback-only", "missing bind", "malformed rows"],
    "noEligibleListeners": 2,
    "oneOrTwoListeners": 3,
    "threeToFiveListeners": 4,
    "sixOrMoreListeners": 5,
    "commonListeningPorts": [80, 443, 22, 3389],
    "commonPortBonus": 1,
    "maximumObservedExposure": 6,
    "servicesScored": false,
    "observedNeverSetsInternetFacing": true
  },
  "sla": {
    "reviewBoundaries": [70, 90],
    "diffRequiredBeforeEnable": true,
    "diffCommand": "cd backend && npx tsx scripts/risk-model-diff.ts --text",
    "writesDatabase": false,
    "eligibility": "RISK_RECOMPUTABLE_STATUSES minus pinned EOL/lifecycle detectors",
    "ignoredReported": ["ignoredProtected", "ignoredDetectors", "ignoredOther"],
    "existingDeadlineRule": "min(existing, computed)",
    "contextRecomputeCap": 5000,
    "contextRecomputeAfterCommit": true,
    "contextSaveSurvivesRecomputeFailure": true
  },
  "protected": {
    "statuses": ["verified_fixed", "verified", "dismissed", "false_positive", "risk_accepted"],
    "eolUplift": 15,
    "eolSlaCapDays": 15,
    "detectorFindingsPinned": true
  }
}
```

## What was chosen

`findingRiskFor()` remains the single scoring/SLA derivation. With the flag off it
passes the same inputs as v1, so existing scores and due dates do not move. With
the flag on it passes `deriveAssetExposure()` into `computeRiskScore()`.

`Device.internetFacing` is nullable tri-state. Null means unknown and is never
coerced to false. Only explicit true adds the operator exposure-8 assertion and
the existing +5 internet-facing anchor; this is a raw +6.2-point change from the
internal exposure-2 baseline before rounding/clamping. Explicit false suppresses
that anchor but still permits fresh observed listener evidence to raise the
numeric tier.

Observed exposure reads only a snapshot whose `portsAt` is valid, not in the
future, and no more than seven days old. A listener must have a valid 1–65535 TCP
port, absent/`LISTEN`/`listening` state, and a wildcard or specific non-loopback
bind address. UDP, `UNCONN`, `ESTABLISHED`, `TIME_WAIT`, loopback-only, missing
bind, malformed rows, and missing/stale snapshots contribute no uplift. One or
two eligible listeners produce 3, three to five produce 4, and six or more
produce 5. Any of 80/443/22/3389 adds one point total, capped at 6. Running
services are counted for explanation but never scored. No observed path sets
`internetFacing` or claims public reachability.

Owner is trimmed to 1–120 characters or null. Environment is trimmed, lowercased
and validated as a 1–32 character slug. Unknown update fields remain rejected.
The audited before/after payload carries all context fields.

Every recompute writer uses `nextSlaDue(existing, computed)`: a new row gets the
computed date, an existing row gets the earlier date, and an invalid existing
value is treated as absent. This holds for inventory rediscovery/promotion/KEV
flips, intel ingestion, EPSS refresh, lifecycle sync and round-5 reconciliation.
A model or context change can therefore tighten urgency but never postpone a
deadline.

A PUT that actually changes criticality or nullable internet-facing while v2 is
enabled runs a post-commit keyset recompute for that device, bounded at 5,000
rows (ten pages of 500). It returns `riskRecompute`; a read/write failure is
reported but does not roll back the saved context. Protected statuses are
excluded and detector findings remain pinned.

The read-only diff forces v1 and v2 with one injected clock, sorts by finding id,
and evaluates only the same mutable, non-detector population as real recompute
writers. Protected statuses, pinned EOL/lifecycle detectors and other
non-recomputable statuses are reported as `ignoredProtected`, `ignoredDetectors`
and `ignoredOther`; they cannot inflate `eligibleTotal`, changed counts,
SLA-bucket transitions, deadline `tightened`/`preserved`/`new` counts or samples.
Samples are capped at 25. Enabling the flag can move findings across the
**70 and 90 SLA boundaries**. Before enabling it, an operator must run the diff,
review every transition and sample, and retain that output with the change
record.

## Rejected alternatives

- **Always-on exposure scoring:** rejected because it silently changes stored
  risk and SLA urgency for existing fleets.
- **Defaulting internet-facing to false:** rejected because unknown is not an
  operator assertion and must remain visible as Unknown in the API and console.
- **Inferring internet-facing from 80/443/22/3389:** rejected because a listener
  is not evidence of public reachability; firewalls, NAT and bind addresses do
  not prove exposure to the internet.
- **Scoring services or UDP/UNCONN rows:** rejected because they do not establish
  a listening TCP attack surface and would inflate stale or partial snapshots.
- **Using stale snapshots:** rejected because old listener state is not current
  evidence. Missing `portsAt` therefore means no observed uplift.
- **Failing scoring on malformed snapshots:** rejected because stale or partial
  telemetry must not take the API or workers down.
- **Re-anchoring existing deadlines to now:** rejected because repeated
  recomputation would silently grant more time.
- **Automatic fleet backfill on enable:** rejected because SLA movement is an
  operational decision and protected findings must stay pinned.

## Boundaries and out of scope

- The flag defaults off. Only `1` and case-insensitive `true` enable it; every
  other value, including surrounding whitespace, is off. There is no DB setting.
- The model changes future derivations at existing call sites. It does not run a
  migration, rewrite historical findings by itself, change a finding status, or
  create remediation work by itself.
- Public reachability, firewall policy, NAT, cloud tags and vulnerability
  exploitability are not inferred.
- The context-triggered recompute is bounded at 5,000; larger fleets rely on the
  normal workers/reconciliation path. The PUT response reports the cap.
- The diff is an operator preview, not authorization to enable the flag and not
  a replacement for normal status/tenant gates.

## Check a change against this

A proposed change is acceptable only if every applicable answer is yes:

1. With `RISK_MODEL_V2` unset, `0`, `false`, `yes`, empty or whitespace-padded,
   does `findingRiskFor()` still produce the v1 score and SLA due date?
2. Do only `1` and case-insensitive `true` enable v2, and is the environment read
   at call time rather than frozen at import?
3. Does the API preserve null/true/false as three distinct internet-facing
   values, and does the console render null as Unknown rather than No?
4. Does explicit true produce exposure 8 and preserve fresh observed counts for
   explanation?
5. Does observed exposure require fresh non-loopback TCP listeners, stay within
   2–6, ignore services/UDP/non-listening states and leave `internetFacing`
   false?
6. Do malformed, missing, future and stale snapshots produce no observed uplift?
7. Does every existing-row recompute use `nextSlaDue`, including inventory,
   intel, EPSS, lifecycle and round-5 reconciliation?
8. Does a v2 context PUT recompute at most 5,000 mutable rows after commit and
   remain successful when recompute fails?
9. Does the diff force both models with one clock, evaluate only real recompute
   eligibility, report protected/detector/other exclusions, avoid writes, order
   output deterministically, count deadline actions and show no more than 25
   samples?
10. Does the enablement runbook require review of 70/90 boundary movement first?

## Code and tests

- `backend/src/lib/asset-exposure.ts` — pure fresh-snapshot derivation.
- `backend/src/lib/risk.ts` — dynamic flag and shared SLA-window derivation.
- `backend/src/lib/finding-risk.ts` — v1/v2 selection and `nextSlaDue`.
- `backend/src/lib/risk-recompute.ts` — bounded post-commit keyset recompute.
- `backend/src/lib/device-context.ts` — additive device context/model projection.
- `backend/scripts/risk-model-diff.ts` — read-only query, pure report builder and
  deterministic JSON/text output.
- `backend/scripts/round5-reconcile.ts` — monotonic deadlines and id-keyset paging.
- `backend/src/modules/inventory/ingest.ts`, `modules/intel/ingestor.ts`,
  `worker/epss-refresh.ts`, `lib/lifecycle-sync.ts` — recompute writers.
- `backend/src/lib/asset-exposure.test.ts` — freshness, binds, protocols, states,
  thresholds, common-port cap and operator precedence.
- `backend/src/lib/finding-risk-v2.test.ts` — exact flag values, v1 parity,
  explicit +6.2 raw-point behavior, injected clock and monotonic deadlines.
- `backend/src/lib/risk-recompute.test.ts` — protected detectors, failure counts
  and measured 5,000-row keyset cap.
- `backend/scripts/risk-model-diff.test.ts` — hand-derived score/SLA/deadline
  transitions, deterministic ordering and 25-row cap.
- `backend/src/modules/inventory/device-context.test.ts` — validation, audit,
  tri-state payloads, `portsAt`, detail model and recompute failure isolation.
- `backend/src/modules/inventory/risk-deadline.test.ts`,
  `modules/intel/risk-deadline.test.ts`, `worker/epss-refresh.test.ts`,
  `lib/lifecycle-sync.test.ts` — writer-level deadline preservation.
- `frontend/components/device-context-panel.tsx` and its test — accessible edit
  fields, Unknown/Yes/No, PUT payload, success/error and exposure explanation.
- `frontend/app/devices/[id]/page.tsx` and `device-actions.test.tsx` — summary
  rows remain in page output; modal open/payload props and device-only merge.
