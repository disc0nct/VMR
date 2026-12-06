# Severity bands are riskScore bands, and the UI says so

Date: 2026-12-06
Status: Accepted — operator decision in the 2026-11-19 live-campaign close-out (finding E2E-06)
Decision shape: see `docs/decisions/README.md`
Implemented by: `frontend/components/findings/filter-bar.tsx`,
`frontend/app/devices/[id]/page.tsx`, `frontend/app/reports/page.tsx`,
`frontend/app/page.tsx`, `frontend/components/widgets.tsx`
Pinned by: `frontend/app/findings/filter-state.test.ts` (drives the filter
through its visible "Risk band" label; header scoped line reads
"highest-risk"), `frontend/lib/findings-query.test.tsx`,
`frontend/app/reports/period-contract.test.tsx`
("Open highest-risk" tile), `frontend/components/widgets.test.tsx` ("RISK MIX"
title and axis labels, band values unchanged)

```json
{
  "decision": "Keep the existing bands and rename every user-facing label that called them severity. The bands are thresholds on riskScore, which blends CVSS with KEV, EPSS and asset criticality; they are not CVSS severity bands and must not be presented as vendor severity.",
  "bands": [
    { "apiValue": "Critical", "display": "Risk ≥90", "riskScore": ">= 90" },
    { "apiValue": "High", "display": "Risk 70–89", "riskScore": "70..89" },
    { "apiValue": "Medium", "display": "Risk 40–69", "riskScore": "40..69" },
    { "apiValue": "Low", "display": "Risk <40", "riskScore": "< 40" }
  ],
  "unchanged": [
    "the ?severity= query parameter and its values (Critical/High/Medium/Low)",
    "the severity counts in API payloads (findings.critical, fleet.severity, osSeverityMatrix.*)",
    "the threshold derivation (one place: normalizeSeverityBand / report summary, riskScore >= 90/70/40)",
    "CVSS itself, shown per finding from the vulnerability record"
  ],
  "rejected": [
    { "option": "Derive the bands from CVSS (>=9.0 Critical, 7.0-8.9 High, 4.0-6.9 Medium)", "why": "Changes OPEN CRITICAL counts, the OS matrix and saved ?severity= links all at once, and discards the KEV/EPSS/criticality signal the risk model exists to add." },
    { "option": "Show CVSS severity as a second, separate band", "why": "Legitimate later addition, but it is a new surface, not a correction; the defect was the misleading label on the existing one." }
  ]
}
```

## Why

In the 2026-11-19 live campaign a finding with CVSS 9.1 carried
`riskScore=49` and read as "Medium" under a Severity filter, while the
fleet reported 0 critical. Nothing was miscounted — the band derivation
was consistent everywhere — but the word "Severity" promised vendor
severity semantics that `riskScore` does not have. The table column was
already honestly labeled "Risk"; only the filter, the report tiles
("Open critical") and the dashboard widget said otherwise.

## Boundaries

- This decision covers DISPLAY labels only. Internal names
  (`severityFilter`, `sevBands`, `SeverityMix`, API fields) keep their
  current values so saved links (`?severity=Critical`), the contract
  tests and the click-through from the dashboard widget do not change
  meaning.
- The dashboard findings table chip column is now headed "Risk band";
  its chips (KEV flag, HIGH/MED/LOW at riskScore 80/50) are a coarser
  shorthand noted here so a future cleanup aligns them with the
  90/70/40 bands deliberately rather than by drift.
- Adding a true CVSS-severity surface later does not contradict this
  record, provided it is labeled as CVSS severity and does not reuse
  the risk-band labels.

## Check a change against this

- Does the change rename the API values, the thresholds, or the counts?
  Then it is not this decision — it needs its own record.
- Does any user-facing text call these bands "severity" or call the
  ≥90 band "Critical" without the word Risk? Then it violates this
  decision.
- Does a click-through from a risk band still land on the same filtered
  queue as before? It must: `?severity=<apiValue>` is unchanged.

## Automation gap

The label pin is behavioral for the surfaces the suites mount (Findings
filter via its label, Reports tile, dashboard widget title/data). The
device-page filter and the reports matrix headers are the same strings
in the same components but are not all label-asserted; a rename there
would fail typecheck/lint only if a test mounts them. Named here rather
than implied.
