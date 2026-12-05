BLOCKS = [
    ("h1", "Chapter 3: Implementation"),

    ("h2", "3.1 Introduction"),
    ("p", "This chapter follows a single finding: produced by the agent, ingested, correlated, scored, "
          "queued, approved, executed, verified and archived. Sections 3.2 to 3.5 cover the skeleton, 3.6 "
          "to 3.8 the detection and remediation pipeline that is the core of the contribution, 3.9 to 3.11 "
          "policy, evidence and audit, and 3.12 to 3.15 the console, integrations, security and operations."),

    ("h2", "3.2 Architecture and deployment"),
    ("p", "The architecture is best understood as answers to constraints. The table records each "
          "constraint, the decision it forced and the price paid."),
    ("tab", "Constraints and the decisions they forced.",
     ["Constraint", "Decision", "Price paid"],
     [
         ["Some hosts cannot run a modern runtime", "Single static Go binary, compiled per platform", "Two toolchains for the Windows 7 flavour"],
         ["Some networks have no egress", "Local mirrors and signed offline bundles", "Mirror lifecycle becomes an operational duty"],
         ["Windows-only sites must not need Docker", "Second Prisma schema targeting SQLite", "JSON columns are text; every writer needs a dialect guard"],
         ["Audit must be verifiable independently", "Hash chain plus a standalone verifier", "Every mutation must go through one funnel"],
         ["Automation must never exceed its mandate", "Server-side gates evaluated at dispatch", "A task can be scheduled and still refused"],
         ["One team must operate it", "One process, one database, no broker", "No horizontal scaling of the API"],
     ], [26, 40, 34]),

    ("h3", "3.2.1 One process, one database"),
    ("p", "A conventional design separates the API, a scheduler and a worker pool behind a broker. It "
          "scales more easily and is harder to make correct, because the audit chain then crosses a "
          "consistency boundary: two services appending concurrently turn the previous-hash pointer into a "
          "distributed-systems problem. VMR keeps its workers inside the API process and uses the database "
          "as the queue. Claims are leases with an expiry and timeouts are explicit sweeps, so a crashed "
          "worker's task is claimable again."),
    ("h3", "3.2.2 Deployment shapes and the production preflight"),
    ("p", "The same application runs in three shapes: Windows-native with SQLite, Compose with PostgreSQL "
          "16, and air-gapped. The default Windows launcher is explicitly a development launcher: it uses "
          "production builds but does not set `NODE_ENV=production`, and it prints a warning on every start, "
          "so a loopback HTTP deployment is never mistaken for a security boundary. The `-Production` flag "
          "refuses to start, before any install, unless the public URL is an absolute HTTPS bare origin, the "
          "secrets are non-default and the TLS and trust material exist."),

    ("h2", "3.3 Backend and data model"),
    ("h3", "3.3.1 Boot, middleware and the durable write"),
    ("p", "Startup is deterministic and fails closed: environment loading that never overwrites a pre-set "
          "variable, the production preflight, Prisma initialisation, trust material load, the "
          "denormalisation self-heal, route mounting, workers, then the listen. Trust material is loaded at "
          "import rather than at first use, because a server that boots without a command key would accept "
          "remediation requests it can never sign."),
    ("p", "Middleware order is part of the security model: an inventory pre-parser runs before the global "
          "body limit, CORS refuses an undeclared origin with a clean 403, authentication accepts a JWT for "
          "people or a pinned certificate for devices, and one error funnel returns a flat "
          "`{ error, code }`."),
    ("p", "Every mutation then passes through `withDbWrite()` or its audited sibling `withDurableWrite()`. "
          "With no database configured the memory arm runs and the platform is in demo mode; with one "
          "configured and throwing, the answer is `503 DB_UNAVAILABLE` and the fallback is never consulted. "
          "The audited variant puts the audit append in the same transaction, so either both commit or both "
          "roll back."),

    ("h3", "3.3.2 Entities and two dialects"),
    ("p", "The schema holds forty-two models. Eight carry the domain (tenant, device, software, "
          "vulnerability, finding, remediation task, policy and audit event); the rest are the supporting "
          "records that make each guarantee enforceable: nonces, receipts, idempotency keys, checkpoints "
          "and settings. The endpoint reference is in Appendix A."),
    ("fig", "erd", "Core entities and their relationships: tenant, user, device, software, vulnerability, finding, remediation task, policy and audit event.", 4.0),
    ("p", "Two Prisma schemas describe the same domain. PostgreSQL uses native `Json`; SQLite stores the "
          "same fields as `String`, because it has no JSON type Prisma can query. Every writer goes through "
          "a dialect guard: serialise on a `file:` URL, pass the object otherwise. The guard is centralised "
          "because a missed one produces a `[object Object]` string that Prisma accepts, the API returns "
          "200, and the corruption appears only when a later reader parses the field."),
    ("p", "Version comparison is the second dialect-sensitive area: Debian, RPM and npm order versions "
          "differently, and a string comparison reports `1.10` as older than `1.9`, so comparison is routed "
          "through a comparator chosen by the package's ecosystem."),

    ("h2", "3.4 Identity and access"),
    ("h3", "3.4.1 People and sessions"),
    ("p", "There are two kinds of principal: people, who authenticate with a password and a time-based "
          "one-time password, and devices, which authenticate with a certificate whose fingerprint was "
          "pinned at enrolment. A session is a signed JWT valid for eight hours; its session version is the "
          "revocation mechanism, so incrementing it invalidates every token issued before the change "
          "without a server-side session store."),

    ("h3", "3.4.2 Roles and separation of duties"),
    ("p", "Six roles are defined. The console hides what a role cannot do and the API enforces it "
          "independently; both read the same predicate, so a page cannot appear in the menu and then refuse "
          "to load. The predicate is not a hierarchy: four roles pass the global write gate and individual "
          "routes narrow it."),
    ("tab", "Role capability matrix.",
     ["Capability", "SuperAdmin", "TenantAdmin", "Analyst", "Operator", "Auditor", "Viewer"],
     [
         ["Read findings and dashboards", "yes", "yes", "yes", "yes", "yes", "yes"],
         ["Triage or mark a false positive", "yes", "yes", "yes", "yes", "no", "no"],
         ["Dismiss a finding or accept the risk", "yes", "yes", "no", "yes", "no", "no"],
         ["Approve, dispatch, verify or roll back", "yes", "yes", "yes", "yes", "no", "no"],
         ["Create or edit a policy", "yes", "yes", "no", "yes", "no", "no"],
         ["Manage users", "yes", "no", "no", "no", "no", "no"],
         ["Read the audit trail", "yes", "yes", "yes", "yes", "yes", "no"],
         ["Destructive reset", "yes", "no", "no", "no", "no", "no"],
     ], [30, 14, 14, 12, 12, 11, 11]),
    ("p", "The most consequential boundary is not between Analyst and Operator, because both may approve "
          "and dispatch. It is the decisions that remove work from the queue: dismissal, risk acceptance, "
          "cancellation and bulk operations require Operator or above. What prevents one person from "
          "approving and dispatching the same risky change is the two-person rule of section 3.8.2."),

    ("h3", "3.4.3 Devices, enrolment and command integrity"),
    ("p", "Enrolment is a three-step exchange. An operator mints a single-use token valid for fifteen "
          "minutes and bound to the tenant. The agent generates a key pair and a certificate signing request "
          "and posts both with the token; the server signs the certificate, records the fingerprint on the "
          "device row and returns the certificate plus the CA. From then on, agent requests carry "
          "`X-VMR-Cert-Fingerprint`, which must match, so a stolen database does not yield device "
          "credentials."),
    ("p", "Agent routes accept a write-role JWT as a documented fallback where client certificates are not "
          "yet deployed; read-only tokens are refused with 403. A remediation command is an envelope: task "
          "identifier, action, typed parameters, nonce, payload hash and an Ed25519 signature over the "
          "canonical payload. The agent recomputes the hash before executing and refuses on mismatch, and "
          "the server records the nonce, so a replayed envelope is rejected."),

    ("h2", "3.5 The agent"),
    ("h3", "3.5.1 Lifecycle and collectors"),
    ("p", "The agent is the only code that runs on a managed host, so its constraints are the hardest in "
          "the project: no runtime dependency, Windows 7 support, a small footprint, and no ability to "
          "execute an arbitrary command even if the server is compromised. One Go binary runs as a service. "
          "On start it loads its state file, verifies its certificate and loops: heartbeat every minute, "
          "inventory every six hours, poll, execute, report. If the server is unreachable it backs off and "
          "queues results locally, so a partition produces delayed evidence rather than lost evidence."),
    ("p", "Five collectors feed the platform: inventory (OS, build, packages and services, with the "
          "ecosystem attached to each package); Trivy against a local database; osquery as an optional "
          "source of host facts; posture, which normalises a Lynis or Apotropaic report; and the Windows "
          "patch collector, which reports installed KBs and the OS build, because the update-build revision "
          "rather than the version string is what distinguishes a patched host."),

    ("h3", "3.5.2 Execution and distribution"),
    ("p", "The executor validates the envelope, checks the nonce, recomputes the hash, maps the action to a "
          "typed implementation, runs the pre-check, executes, runs the post-check and returns an explicit "
          "exit status. Refusal is a first-class outcome: an unmappable action, a bad signature or "
          "parameters that fail the schema produce a refusal uploaded as evidence, and the distinction "
          "between refused and failed is preserved end to end."),
    ("p", "Agents are distributed from the server, never from the internet: the install endpoints serve "
          "platform-specific scripts that download the binary, verify its hash against a signed manifest, "
          "install the service and enrol. The manifest is signed with the same Ed25519 key as the command "
          "envelopes. Output is bounded and redacted before it leaves the host, by a deny-list the Go agent "
          "and the backend implement separately and a contract test compares in both directions."),

    ("h2", "3.6 The detection pipeline"),
    ("fig", "pipeline", "The detection and remediation pipeline. Stages 1 to 4 produce findings; stages 5 to 8 turn a finding into a verified, auditable remediation; a rescan closes the loop.", 4.4),

    ("h3", "3.6.1 Ingestion and package identity"),
    ("p", "An inventory is posted to `/agents/:id/inventory`. The endpoint authenticates the device, "
          "validates the payload and writes a job rather than processing inline: a large payload can take "
          "longer than a request should live, and a timeout mid-correlation leaves a half-updated fleet. The "
          "ingest queue claims jobs with a lease and processes them in order per device, which preserves "
          "the ordering correlation depends on."),
    ("p", "The same package has many names: `openssl`, `libssl3`, `openssl-libs`, `OpenSSL 3.0.2`. "
          "Correlation needs one identity, so the platform derives a normalised triple (name, version, "
          "ecosystem) with ecosystem-specific rules for Debian, RPM and Windows. The derivation lives in "
          "one module and every consumer imports it, because four `||`-chains doing the same job produced "
          "disagreements indistinguishable from data corruption."),

    ("h3", "3.6.2 Correlation, Windows and absence"),
    ("p", "Correlation is idempotent per device and vulnerability: a second inventory updates the existing "
          "finding rather than duplicating it, and preserves its lifecycle status. Windows findings are "
          "resolved through KB identifiers and OS builds, because the installed package version does not "
          "describe the patch level of the operating system. The path consults the MSRC claim table and a KB "
          "oracle that reads the installed patch inventory, and a finding marked not applicable to the "
          "installed build is closed as a false positive with the reason recorded."),
    ("p", "The hardest bug in this class of system is the finding that remains open after the package was "
          "fixed. Correlation only sees what is installed, so a package that disappears must be resolved by "
          "absence, and this resolver runs for every inventory rather than only when Trivy produced "
          "results. That condition is not a detail: an earlier version ran it only when a scanner result was "
          "present, and a nesting bug left more than four thousand findings for purged packages open in an "
          "internal deployment."),
    ("p", "A rescan may reopen a finding, but only from `verified_fixed` or `failed`. It may never reopen an "
          "operator-closed finding, because those are human decisions and a scanner that overturns them "
          "destroys trust in the queue. The status vocabulary lives in one module with the reopenable and "
          "terminal sets as exported constants."),
    ("p", "A finding may also be `mitigated` without being fixed. A compensating control (a WAF rule, a "
          "disabled service, a network restriction, a configuration change) is recorded with a reference "
          "and an optional expiry. The state is deliberately not settled: the finding still counts as open "
          "in SLA and overdue arithmetic, automation may not overwrite the operator's decision, and expiry "
          "reopens it and clears the evidence in one audited transition."),

    ("h2", "3.7 Risk-based prioritisation"),
    ("lead", "A vulnerability queue is only useful if its first row is the right row. The score must be "
             "explainable: a score that cannot be explained is a score an operator will eventually ignore."),
    ("p", "Every finding carries a stored risk score between 0 and 100, computed by one function, "
          "`computeRiskScore()`, from six scored terms and one optional modifier:"),
    ("code", "risk = min(100,\n"
             "           cvss        * 4.0            # defect severity, 0-10\n"
             "         + (kev ? 20.0 : 0.0)          # CISA KEV membership\n"
             "         + exploit     * 0.3            # exploit maturity, 0-10\n"
             "         + tier[criticality] * 0.3 * 10 # 1,2,3,4 -> 3,12,21,30\n"
             "         + exposure    * 0.2\n"
             "         + (internetFacing ? 5.0 : 0.0)\n"
             "         + businessModifier)            # optional, default 0"),
    ("p", "The weights encode a position about what matters. CVSS contributes up to 40 points, so severity "
          "alone can never produce a top-priority finding on a low-value host. KEV contributes a flat 20, "
          "enough to lift a medium-severity finding above a high-severity one nobody is exploiting. Asset "
          "criticality is deliberately not linear, because the distance between a kiosk and a domain "
          "controller is not a factor of four, and it is the only input that describes the organisation "
          "rather than the defect."),
    ("p", "The canonical writer is `findingRiskFor()`, and it is the only writer. Until recently it passed "
          "CVSS, KEV membership, criticality and exploit maturity, and left exposure at the internal "
          "default, so the exposure term was a constant 0.4. The exposure-aware model is now implemented "
          "as an opt-in second version, described in section 3.7.2."),

    ("h3", "3.7.1 Worked example and SLA"),
    ("p", "The T03 fixture is the case where a CVSS-only queue and a risk-based queue disagree most "
          "visibly: CVSS 9.8, in KEV, a weaponised exploit, on an asset of criticality 4."),
    ("tab", "Risk computation for the T03 fixture.",
     ["Input", "Value", "Weight", "Contribution"],
     [
         ["CVSS base score", "9.8", "x 4.0", "39.2"],
         ["CISA KEV", "yes", "+ 20.0", "20.0"],
         ["Exploit maturity", "9 / 10 (KEV fallback)", "x 0.3", "2.7"],
         ["Asset criticality", "4 / 4", "tier map", "30.0"],
         ["Exposure", "internal default", "x 0.2", "0.4"],
         ["Total before clamp", "", "", "92.3"],
         ["Stored risk score", "", "", "92"],
     ], [30, 26, 18, 26], (1, 3)),
    ("p", "Ninety-two is the value the end-to-end test asserts is at least 90, and the consequence is "
          "visible in the SLA: because the CVE is in KEV and the score clears 90, the due date is one day "
          "from detection. A finding is due at the earlier of that SLA and its CISA KEV deadline, so a "
          "generous local policy cannot outrun the mandate. The SLA is derived, not entered, and its bands "
          "are on the risk score rather than on CVSS severity. An end-of-life operating system caps the "
          "derived window at 15 days and adds 15 points, because an unpatched EOL host will not receive the "
          "fix the SLA is counting on."),
    ("tab", "SLA policy.",
     ["Condition", "Window", "Escalation"],
     [
         ["KEV or CVSS 9.0+, risk 90 or more", "1 day", "Breach flagged, appears in the overdue queue"],
         ["KEV or CVSS 9.0+, risk below 90", "7 days", "Breach flagged, risk recalculated on refresh"],
         ["Risk 70 to 89", "14 days", "Breach flagged"],
         ["Risk below 70", "30 or 60 days", "Queue ordering only"],
         ["End-of-life OS", "capped at 15 days", "15-point risk uplift on the derived window"],
     ], [40, 20, 40]),
    ("p", "The `slaChecker` worker marks breaches and emits an audit event the first time a finding crosses "
          "its due date. It is idempotent, because a trail that repeats the same fact is a trail nobody "
          "reads. The queue sorts on risk, then SLA due, then KEV, then CVSS, with the finding identifier as "
          "a final tiebreaker."),

    ("h3", "3.7.2 Recompute, and what the model does not claim"),
    ("p", "Risk and SLA are stored because they are queried and exported at volume, which introduces the "
          "denormalisation problem: when CVSS is revised, when a CVE joins KEV, or when an asset is "
          "reclassified, the stored score goes stale. Intelligence refreshes recompute affected findings, a "
          "reconciliation script re-derives every row and reports differences rather than overwriting them, "
          "and the risk module is the only writer. The model is a weighted sum, not a prediction."),
    ("p", "The second version, enabled by `RISK_MODEL_V2`, reads operator context and fresh observed "
          "listeners. `internetFacing` is nullable and tri-state: null means unknown and is never coerced "
          "to false; only an explicit true adds the exposure-8 assertion and the +5 anchor. Observed "
          "exposure comes from a ports snapshot no more than seven days old: a valid TCP listener bound to "
          "a non-loopback address counts, UDP, established and loopback-only rows do not, and one or two "
          "listeners score 3, three to five score 4, six or more score 5, with one bonus point for "
          "80/443/22/3389 and a cap of 6. A listener is not evidence of public reachability, so no observed "
          "path ever sets `internetFacing`."),
    ("p", "Two rules keep the change safe to enable. Every existing-row recompute uses `nextSlaDue`, the "
          "earlier of the stored deadline and the computed one, so a model or context change can tighten "
          "urgency but never postpone it. And a read-only diff (`scripts/risk-model-diff.ts`) forces both "
          "models with one clock and reports every movement across the 70 and 90 boundaries before an "
          "operator enables the flag."),

    ("h2", "3.8 The remediation engine"),
    ("lead", "Remediation is where the platform stops describing the estate and starts changing it. The "
             "principle is that the platform must be able to refuse, and must be able to prove that it "
             "refused rather than failed."),
    ("p", "A task names one bounded change on one device: the action, typed parameters, the originating "
          "finding, the approvals collected, the window it was dispatched under and the result. The "
          "vocabulary is closed at twenty actions, each a command the agent implements, which a contract "
          "test enforces in both directions because the two lists have drifted apart before."),
    ("tab", "Remediation action families.",
     ["Action", "Effect", "Typical target", "Rollback"],
     [
         ["pkg_update", "Upgrade a package to its fixed version", "Linux deb, rpm or apk", "Downgrade to the observed previous version"],
         ["patch_install", "Install a specific Windows KB", "Build missing a patch", "`wusa /uninstall` for the recorded KB"],
         ["software_remove", "Remove a package entirely", "Kernel-pinned or unsupported software", "`snap revert` for a snap; no typed inverse for a native removal"],
         ["service_disable", "Stop a service and set its start type", "An exposed service", "The same action with `rollback: true`"],
         ["config_hardening", "Apply a bounded configuration change", "Posture remediation", "No automatic inverse; parameters recorded"],
         ["firewall_rule", "Add a rule that blocks a port", "Network exposure", "The same action with `delete: true`"],
         ["system_reboot", "Reboot, immediately or after a delay", "Patch requiring a restart", "Not reversible; approval and window required"],
     ], [18, 30, 22, 30]),

    ("h3", "3.8.1 The task and the state machine"),
    ("p", "The lifecycle has eleven states and a small number of legal transitions. The diagram is the "
          "specification; the code implements it with a guarded update that includes the expected current "
          "status in the `WHERE` clause, so two concurrent actors cannot both move a task out of "
          "`scheduled`. Three transitions matter because their absence is the point. A task cannot reach "
          "`dispatched` without passing every gate, and the gates are evaluated at dispatch rather than at "
          "approval. A task cannot reach `verified` without a post-check that reads the target. And a "
          "dispatched task cannot be deleted: stopping it means rolling it back."),
    ("fig", "state", "Remediation task state machine. Every terminal state is explicit; a task cannot remain executing indefinitely, and verification is a separate state from success.", 4.4),

    ("h3", "3.8.2 Approval and separation of duties"),
    ("p", "Approval is a policy-driven gate whose two triggers have deliberately different defaults. A "
          "finding on a tier-4 asset requires two distinct approvers unless the policy opts out, because the "
          "cost of an unnecessary second approval is minutes and the cost of a missing one is a production "
          "outage. The KEV trigger fires only when the policy enables it, and compares the finding's risk "
          "against a threshold that defaults to 90. Asset criticality is a local fact; whether a KEV entry "
          "matters to this estate is a judgement the organisation makes for itself."),
    ("p", "Approval is idempotent per approver: the same person approving twice does not satisfy a "
          "two-person requirement. What separates duties is the two-person rule, which counts distinct user "
          "identifiers; the role model alone does not, because an Analyst may approve and dispatch."),

    ("h3", "3.8.3 Dispatch gates"),
    ("p", "Three gates stand between an approved task and a signed command. All are evaluated server-side, "
          "inside the one dispatch function that both the manual route and the auto-dispatch worker call. A "
          "maintenance window must contain the current time, in the policy's time zone, outside any blackout "
          "date; a refusal is 423 `WINDOW_BLOCKED` with the next opening, and enforcement is on by default "
          "even for a schedule that asks for `immediate`. A change freeze refuses with 423 `FROZEN`, and the "
          "task stays `scheduled`, because a freeze is a delay and not a defect. A blast-radius cap refuses "
          "with 429 `BLAST_RADIUS`."),
    ("p", "A fourth gate runs earlier, when an automatic task is created rather than dispatched. Rollout "
          "rings order the device groups: the first ring is always allowed, which is what makes it a "
          "canary, and each later group needs a verified success for the same CVE in its predecessor. The "
          "gate lives in the inventory pipeline because its job is to decide whether to create the task. A "
          "refusal is distinct from a failure: the console shows which gate refused and when it opens."),
    ("p", "Automatic remediation has a trust boundary of its own. A finding produced by correlation is a "
          "hypothesis: its package identity is an alias match, and the console labels it weak. "
          "Correlation-only findings are therefore never auto-remediated; an analyst must confirm them, "
          "and the suppression is audited with its window. A later scanner result that corroborates the "
          "row promotes it to scanner evidence and returns it to the automatic path, while a row an "
          "operator has closed is never touched."),

    ("h3", "3.8.4 Execution, verification and rollback"),
    ("p", "The dispatcher claims the task with a conditional update that acts as a lease: the row moves to "
          "`dispatched` only if it is still `scheduled` and the claiming worker's identifier is written in "
          "the same statement, so two workers racing produce one winner rather than two commands. The "
          "agent's executor then runs the command as a small state machine with a distinct outcome code at "
          "each stage."),
    ("p", "A pre-check is a cheap test that prevents an expensive failure: free disk against the estimated "
          "footprint, connectivity to the package source, the presence of the target at the expected "
          "version, and whether another package operation is running. Scenario T08 is exactly this: the "
          "inventory reports ten megabytes of free disk, the pre-check refuses, the API answers 423 and the "
          "trail contains `precheck.failed`. The refusal is the feature."),
    ("p", "For package work the pre-check is also a server decision. The agent reports the distribution's "
          "candidate version (`apt-cache policy`) as a structured fact, and the backend refuses dispatch "
          "with 409 `CANDIDATE_BELOW_TARGET` when the candidate is below the target while the installed "
          "version already equals the candidate, because such an upgrade is a no-op that looks like a fix. The fact is "
          "bound into result proof v2 by a SHA-256 hash, so an operator-typed or simulated claim cannot "
          "supply it."),
    ("p", "An exit code of zero means the command believed it succeeded. It does not mean the package "
          "version changed, the KB is present, or the service came back. Verification is therefore a "
          "separate step with its own reader: the agent re-inventories the target or reads the fact the "
          "action was supposed to change, and the server compares it with the expected postcondition. A task "
          "that reports success but fails its postcondition becomes `verify_failed`, and the finding is not "
          "closed."),
    ("p", "Rollback derives a typed inverse from the `preState` snapshot the task recorded when it was "
          "prepared, and the rollback is itself audited: the task moves to `rolled_back` and the finding back "
          "to `open`. Two refusals are part of the design: an action with no typed inverse (`registry_set`, "
          "`config_hardening`, `system_reboot`, `snapshot_create`) is refused with "
          "`ROLLBACK_UNSUPPORTED_ACTION`, and an action whose baseline was never observed is refused with "
          "`ROLLBACK_NO_BASELINE`."),

    ("h3", "3.8.5 Abandonment"),
    ("p", "The most common silent failure in an agent-based system is the task that stays `executing` "
          "forever because the host was rebuilt or the agent was uninstalled. The `task-timeouts` worker "
          "fails such a task explicitly, with the timeout as the reason and an audit entry, and it "
          "distinguishes a task that never left the server from one the agent accepted: the first can be "
          "retried, the second must be investigated, because the change may or may not have happened."),

    ("h2", "3.9 Policy and governance"),
    ("lead", "Every gate above is configured by a policy row. The policy engine is therefore part of the "
             "security boundary, and its most important property is not what it can express but who it "
             "applies to."),
    ("tab", "Policy types.",
     ["Type", "Configuration", "Effect"],
     [
         ["maintenance_window", "cron, timezone, durationHours, group, blackouts, maxAutoTasks", "When disruptive work may run; caps automatic dispatches"],
         ["freeze", "from, to, group, reason", "Refuses dispatch entirely for the group during the interval"],
         ["sla", "Per-severity windows, KEV override", "Drives slaDue and the overdue queue"],
         ["auto_remediate", "Enabled, threshold, allowed actions, rolloutGroups", "Which findings may become tasks without a human"],
         ["scan_freq", "scan_frequency_hours", "Drives the scan scheduler"],
         ["exclusion", "Package or CVE patterns", "Suppresses known-acceptable findings with a recorded reason"],
     ], [22, 46, 32]),
    ("p", "Policies belong to a tenant. The naive implementation, and the one this platform shipped first, "
          "reads every enabled policy of a given type without a tenant filter. That is a cross-tenant defect "
          "with a quiet signature: tenant A's threshold, window, freeze and exclusions silently govern "
          "tenant B's fleet, and nothing fails. The fix is an accessor, not a convention: `policyScoped()` "
          "and `policiesScoped()` are the only sanctioned reads, and they apply two rules by direction."),
    ("p", "Permissive policies (automation, AWX routing, scan cadence) come from the tenant's own rows "
          "only, so a tenant with no policy gets no privilege. Restrictive ones (freeze, window, "
          "exclusions) are the union of the tenant's rows and the default tenant's, so a tenant may add a "
          "restriction but never remove the global safety net."),
    ("p", "A window is a five-field cron fragment, a time zone, a duration in hours and optional blackout "
          "dates. The cron subset is deliberately narrow (minute, hour, day of week), and time zones are "
          "resolved through `Intl.DateTimeFormat` rather than offset arithmetic, so daylight-saving "
          "transitions do not shift a window twice a year. A freeze is an inclusive interval with a "
          "mandatory reason, written to the audit entry that records the refusal. Pre-check runs first, "
          "then the window, then the freeze, then the blast-radius cap; that order changes the message "
          "an operator sees, not the outcome. "
          "Three defaults are security-relevant: no window policy means no restriction, no freeze means no "
          "freeze, and no automation policy means no automation."),

    ("h2", "3.10 Evidence and reporting"),
    ("p", "Evidence is what turns a remediation into a fact that survives the platform. For every executed "
          "task it stores the state before, the state after and the difference between them: the agent's "
          "structured capture (package version, KB list, service state, configuration hash), not a "
          "screenshot and not a log excerpt. A manifest records the task, finding, device, actor, "
          "timestamps and a SHA-256 per file, and the set exports as a signed bundle. Content is redacted "
          "on write, not on read, because evidence directories are copied to backup media and exported to "
          "auditors."),
    ("p", "Reports are period-based and the period is server-authoritative: the server validates the "
          "bounds, resolves them in the reporting time zone and returns the period it actually used, so an "
          "exported PDF and its JSON cannot disagree about which days they cover. MTTR runs from detection "
          "to the `verified_fixed` transition, and SLA attainment is computed against `slaDue` at closure, "
          "not against the current policy."),
    ("p", "Delivery is scheduled per tenant and anchored in UTC. A schedule is one row per tenant, daily or "
          "weekly at a chosen hour, and the next occurrence is computed from `lastRunAt`, which is written "
          "on enable and after every attempt, so a restart can neither double-send nor skip a window. A "
          "report is marked delivered only when the relay accepted the message body; a failure records its "
          "classified code and advances the anchor to the next cadence instead of retrying every five "
          "minutes. The relay is an integration credential read through the vault."),
    ("fig", "reports-compliance.jpg", "The compliance report view: the server-resolved period, ten compliance KPIs and the four-week risk burndown. The flat burndown is the honest result of a window in which no finding was closed.", 5.2),

    ("h2", "3.11 The audit trail"),
    ("p", "The audit trail is the platform's memory of its own decisions, and it answers one question "
          "honestly: has anything been changed, removed or reordered since it was written? Every mutation "
          "that matters appends an event recording the action, the target, the actor, before and after "
          "payloads, the previous hash and the hash that seals it. There is no sequence column: chain order "
          "is the creation timestamp ascending with the row identifier as a tie-break, and the append "
          "happens in the same transaction as the mutation."),
    ("code", "payload = JSON.stringify({\n"
             "  id, tenantId, actorId, action,\n"
             "  targetType, targetId,\n"
             "  beforeJson, afterJson,        # absent optionals normalised to null\n"
             "  createdAt, prevHash           # the link is inside the hashed bytes\n"
             "})\n"
             "hashChain = sha256(payload)      # \"genesis\" as prevHash for the first row"),
    ("p", "The previous hash is a field inside the serialisation rather than a prefix glued to it, and "
          "every optional field is normalised to `null` before hashing. That normalisation was learned from "
          "a defect: an append that omitted the actor left the key `undefined`, `JSON.stringify` dropped "
          "it, the insert omitted the column and the row read back as `NULL`. The verifier rebuilt its "
          "payload with the key set to null, the hashes disagreed, and a ledger nobody had touched "
          "reported `chainValid: false`."),
    ("p", "The verifier is a dependency-free module (`node:crypto` only) imported by both the API route and "
          "a standalone operator script, because a script that verifies something subtly different from the "
          "server produces a green check that means nothing. It recomputes each row's hash from its content "
          "and compares the persisted `prevHash` with the hash of the preceding row; recomputing content "
          "alone would happily accept a rewritten link column."),
    ("p", "Verification reports a budget as well as a result: a fifty-thousand-event ledger verifies in "
          "about 150 ms, a benchmark ledger of a hundred and six thousand events in about 3.4 seconds, and "
          "the ceiling is 15 seconds. Because a duration moves with machine load, the suite also asserts a "
          "deterministic budget: one serialisation, one SHA-256 digest and one timestamp parse per event."),
    ("fig", "audit-chain-valid.jpg", "The audit trail, captured on 31 October 2026. The badge is scoped to the visible page of twenty events; the full-chain check beside it re-verified all 107,872 events in the ledger.", 5.2),
    ("p", "There are no database triggers on the audit table, and this report does not claim one. The "
          "application has no update or delete path on an audit row, and a guard on the Prisma client "
          "refuses `delete` and `deleteMany` on that model in a test process, so a suite cannot commit a "
          "mid-chain deletion as cleanup. A checkpoint worker now signs contiguous UTC windows of the "
          "global chain with a dedicated Ed25519 keyring: each statement names the window, the previous and "
          "new heads, the sealed sequence range and the cumulative total, and the verifier checks the "
          "signature, the canonical bytes, the sequence and window continuity and the unsealed tail. It is "
          "supplemental, not a replacement for the full-chain check: the sealed prefix is checked by count "
          "and boundary, not re-hashed, so an in-place edit that preserves those is outside its scope. A "
          "companion archive worker closes part of that gap: each sealed window is also copied, "
          "copy-on-write, into an immutable JSONL segment whose manifest — window, heads, sequence range "
          "and the segment's own SHA-256 — is signed with the same checkpoint keyring, and segment "
          "verification is incremental against its checkpoint rather than a walk of the whole chain. The "
          "database rows are never deleted or rewritten by the archiver, so an in-place edit to a live row "
          "diverges from its signed segment and is detectable by comparison. "
          "Three limits therefore remain: the chain proves the recorded sequence has not been altered "
          "since it was written, but not that the events describe everything that happened on the host; it "
          "does not resist an attacker who controls the server at write time; and the checkpoint key lives "
          "on the same host, so it is attestation, not an external timestamp authority."),

    ("h2", "3.12 The console"),
    ("p", "The console is where governance becomes visible. Its job is not to show every field; it is to "
          "make the next correct action obvious and an incorrect one difficult to take by accident. The "
          "shell derives its navigation from the signed-in user's role, and the API's write gate reads the "
          "same predicate, so a page cannot appear in the menu and then refuse to load. Controls are "
          "keyboard reachable and status is never conveyed by colour alone."),

    ("h3", "3.12.1 Dashboard and findings queue"),
    ("p", "The dashboard answers three questions in one screen: how exposed the estate is, what changed, "
          "and what needs a decision today. In the session captured on 31 October 2026 it reports a risk "
          "score of 64, 3,770 open findings of which 184 are in KEV, and three enrolled hosts, all offline "
          "— the honest state of a laboratory fleet after the field rounds. The figures in this section are "
          "that snapshot, not a live claim; the platform has been used since."),
    ("fig", "dashboard-overview.jpg", "The operations dashboard, captured on 31 October 2026: risk score 64, 3,770 open findings (184 KEV, 3 critical), three enrolled hosts and the highest-risk findings with their packages and hosts.", 5.2),
    ("p", "The findings queue is the primary workspace. It filters by severity, status, device group, KEV "
          "membership and SLA state, sorts deterministically, and keeps filter state in the URL so that a "
          "link to \"critical KEV findings on servers, overdue\" is a link a colleague can open. The row "
          "expands into evidence, the affected package, the fixed version, the risk breakdown and the "
          "actions the current role may take."),
    ("fig", "findings-queue.jpg", "The findings queue in flat view, captured on 31 October 2026: 3,770 findings, 184 KEV and 3,353 overdue, ordered by risk with the SLA due date on every row. The Windows 7 host contributes the highest-scoring entries. The overdue chip comes from the findings endpoint and the dashboard KPI from the posture summary, so the two figures differ.", 5.2),

    ("h3", "3.12.2 Board, fleet and device detail"),
    ("p", "The remediation board is organised by state rather than by device, because the operator's "
          "question is what is waiting, what is running and what needs attention. Each row carries the gate "
          "preview: whether the window is open, whether a freeze applies, whether the ring has been proven. "
          "In the session captured on 31 October 2026 the board holds 102 tasks, of which 73 are verified, "
          "17 failed, 7 verify-failed and 3 rejected, a distribution that is itself evidence that "
          "verification is not a formality."),
    ("fig", "remediations-queue.jpg", "The remediation board filtered to verified tasks, captured on 31 October 2026: 73 verified against 17 failed and 7 verify-failed in the state bar, with the action, target package, CVE and device for each row.", 5.2),
    ("p", "The fleet list shows every managed device with enrolment state, operating system, group, tier "
          "and last check-in. A device that has stopped reporting is visible as a stale last-seen time "
          "rather than as a device with no findings, which is the distinction that matters when a host has "
          "been switched off rather than fixed. The detail view starts from identity: a stable, "
          "human-readable host ID (`HOST-<slug>-<8 characters>`) that survives agent restarts, the "
          "hostname, the certificate fingerprint that pins the device to its enrolment, and the tier and "
          "group the policy engine reads. It also carries the operator-owned context the second risk model "
          "reads: owner, environment and a tri-state internet-facing assertion whose unknown value is "
          "rendered as unknown, never as no."),
    ("fig", "devices.jpg", "The fleet view, captured on 31 October 2026: enrolment state, host identity, operating system, group, tier and last check-in for the three managed devices.", 5.2),
    ("fig", "device-detail.jpg", "Device detail for the end-of-life Windows 7 host, captured on 31 October 2026: host identity, tier, group, stale check-in, vendor support status and the 2,303 findings detected on it.", 5.2),

    ("h3", "3.12.3 Ask AI: a read-only assistant over a record pointer"),
    ("p", "The console shell carries a floating Ask AI assistant, available to Analyst and above only: "
          "Viewer and Auditor receive `403 AI_FORBIDDEN` even when public reads are enabled, because a "
          "public-read deployment must not become a public question box. The browser never sends a record. "
          "It sends a bounded message, at most twenty history turns, an allowlisted page path and a "
          "pointer — `{type, id}` naming the selected finding or device — and the server re-resolves that "
          "pointer under the caller's tenant before anything else happens, so a foreign or unknown id is "
          "`404 AI_CONTEXT_NOT_FOUND` rather than a null context. The resolved record is then projected "
          "under a tenant policy: `off` sends zero record bytes; `metadata_only` (the default) sends CVE, "
          "package and versions, CVSS, KEV/EPSS and status; `full`, an explicit TenantAdmin/SuperAdmin "
          "opt-in, adds hostname and OS, a bounded description, curated evidence fields and linked-task "
          "summaries. Raw evidence JSON, command output, secrets and host IP addresses are excluded under "
          "every policy, and the envelope is capped at 8,000 or 24,000 serialized code units with the "
          "reduction reported on the per-turn manifest."),
    ("p", "The assistant is advisory and structurally write-free: no AI route or service path can create "
          "or change a finding, task, policy, scan or agent command. Answers stream as normalized SSE "
          "(`meta`, `delta`, `done`, `error`, with a fifteen-second heartbeat) from either an "
          "OpenAI-compatible profile or the Anthropic profile, and the `meta` frame carries that turn's "
          "context-preview manifest — the pointer, the effective policy, the included field names and up "
          "to five grounding links built by the server from the resolved row. Model text is never parsed "
          "for links, so a citation cannot point anywhere the server did not resolve; the pre-send "
          "preview route returns the same field names and links with no values, makes no provider call "
          "and writes no audit row. The action chips beside the panel are not model output either: the "
          "findings and device pages register deterministic handlers (triage, remediate, evidence, open "
          "device) behind the same capability gates as the buttons they mirror, and answers render as "
          "Markdown with raw HTML escaped and remote images refused."),
    ("p", "Providers are operator- or tenant-configured, never browser-configured. The catalog presets "
          "OpenAI and Anthropic, OpenAI-compatible cloud endpoints (Gemini, OpenRouter, the hosted "
          "NVIDIA NIM endpoint and the opencode presets), local runtimes (Ollama, vLLM, LM Studio) and a "
          "tenant-admin custom endpoint. Resolution is one unit — enabled personal credential, then "
          "enabled team credential, then the optional `VMR_AI_*` environment fallback — and an unreadable "
          "stored row fails closed instead of falling through to a weaker source. Keys are secret-box v2 "
          "envelopes bound by AAD to tenant, scope and provider, are never returned, logged or audited, "
          "and a personal row cannot carry an endpoint of its own: it inherits an enabled matching team "
          "endpoint. Every provider request goes through a pinned egress guard — HTTPS for public hosts, "
          "call-time DNS resolution with IP pinning and peer re-check, no redirects, timeout and byte "
          "caps — and a local endpoint additionally requires the exact operator opt-in "
          "(`VMR_AI_ALLOW_LOCAL_EGRESS=1` plus an exact-origin allowlist). The console's CSP never "
          "includes a provider origin."),
    ("p", "Five tenant flags are enforced by the backend — `assistantEnabled`, `contextEnabled`, "
          "`navigationHelpEnabled`, `remediationGuidanceEnabled` and `historyEnabled` — and "
          "`VMR_AI_DISABLED=1` is an operator kill switch that wins over all of them and takes a restart "
          "to change. Conversation history is off by default twice over: the tenant flag starts false, "
          "and even when enabled a conversation stays memory-only until the user opts in per "
          "conversation. Saved threads are encrypted owner-scoped rows (secret-box AAD per tenant, user "
          "and thread), capped at 500 messages with a leased placeholder reserved before the provider is "
          "called, and swept after thirty days by the `ai-thread-retention` worker, which also reaps "
          "expired reservations at startup and hourly. There is no admin-browsable transcript and no "
          "tenant-wide thread listing. Usage is aggregate-only and priced by the tenant administrator in "
          "micro-USD per million tokens (BigInt products, rounded once); a model with no rate reports "
          "a null cost and an unpriced count rather than a silent zero. Chat is limited to ten requests "
          "per user per minute and sixty per tenant, model discovery and preview share a ten-per-minute "
          "bucket, and the test transport is a guarded in-process fixture refused in production, so the "
          "suite never contacts a provider. Frontend and backend ship together: the stream validator "
          "requires the preview manifest on every `meta` frame, so a split rollout fails closed with "
          "`AI_INVALID_STREAM` instead of answering without provenance."),

    ("h2", "3.13 Integrations and air-gapped operation"),
    ("p", "The design rule for integrations is that they are adapters: they extend reach, never become a "
          "dependency, and are all optional. AWX delegates execution to a controller that can reach hosts "
          "the agent cannot; Greenbone imports network-scan results for agentless segments; OCS maps "
          "computer records into devices; GLPI creates tickets; Wazuh receives audit events in CEF; SMTP "
          "notifies. An inbound adapter can only add data. An outbound one can create a side effect, so "
          "every outbound call is bounded by a timeout, retried with backoff and recorded."),
    ("p", "Ticketing is the one integration that writes back. A finding can be linked to a Jira issue or a "
          "ServiceNow incident, and the link is created only after the provider returns a real ticket key; "
          "a retry returns the existing link, and a second key for the same finding and provider is a "
          "conflict rather than a silent replacement. Inbound webhooks are authenticated with HMAC-SHA256 "
          "over the exact raw body and are idempotent by delivery id. Their effect is deliberately "
          "limited: an external close updates the link, never the finding. A closed ticket is a statement "
          "about work elsewhere, not proof that the vulnerability was remediated and verified on the host."),
    ("p", "An air-gapped deployment cannot fetch a feed, so the platform accepts an offline intelligence "
          "bundle: a JSON document of advisory records, optionally gzipped, uploaded with a detached Ed25519 "
          "signature over its exact bytes. Import verifies the signature before writing, and is explicit "
          "about failure rather than returning a boolean: a deployment with no `INTEL_PUBLIC_KEY` answers "
          "`no-key`, a bundle with no signature `missing-signature`, a malformed one "
          "`bad-signature-length`, and the import is refused in every one of those states."),
    ("p", "The upload is capped at 100 MB and streamed to disk rather than buffered. Four mirrors make the "
          "air-gapped claim real: the Trivy database, the Microsoft patch catalogue, the posture tooling and "
          "the agent binaries, each with a synchronisation script and a checksum manifest. Redis is "
          "optional: it backs the realtime fan-out, the shared cache, the vault cache and the shared "
          "rate-limit and token-blacklist state, so without it a single instance degrades to in-process "
          "behaviour rather than failing. There is no message broker, because command delivery is the "
          "agent's long poll; Redis can only wake a waiter on another API instance."),

    ("h2", "3.14 Security model"),
    ("p", "Four adversaries are considered: a compromised managed host, a limited insider, a stolen backup, "
          "and a compromised integration endpoint."),
    ("tab", "Threats and controls.",
     ["Threat", "Control", "Residual risk"],
     [
         ["Stolen session token", "Eight-hour expiry, session version revocation, TLS-only in production", "A token used before revocation is valid until it expires"],
         ["Rogue device enrolment", "Single-use 15-minute token, CSR signed by the CA, pinned fingerprint", "A stolen token can enrol one device before it expires"],
         ["Command tampering in transit", "Ed25519 signature over the payload hash, nonce replay protection", "A compromised server can sign a malicious command"],
         ["Unauthorised remediation", "Role gate plus approval, window, freeze and ring", "Two colluding approvers can still cause harm"],
         ["Audit tampering", "Hash chain, signed checkpoints, no update or delete path, test guard, independent verifier", "Control of the server at write time can produce a valid alternate history; sealed bodies are attested by summary, not re-hashed"],
     ], [24, 46, 30]),
    ("p", "Every route validates its body against a schema before it reaches the domain layer, and database "
          "access goes through parameterised queries, so the classic injection surface does not exist by "
          "construction. Three residual risks are accepted: the platform trusts the server it runs on; the "
          "agent trusts the package manager, which is why the mirror is checksummed; and the approval model "
          "trusts people, since two colluding approvers can authorise a harmful change."),
    ("p", "Secrets at rest use a versioned key ring rather than one master key: every secret gets a fresh "
          "AES-256-GCM data key, wrapped under the active key-encryption key, with the vault row name and "
          "the key id authenticated as associated data. Rotation rewraps every row under a new active key "
          "with compare-and-set, so a concurrent write wins and the loser is counted as a conflict; a "
          "configured database or cache that is unavailable fails closed instead of returning an "
          "environment substitute. Integration credentials are read through the same vault, with the "
          "documented environment variable only as a fallback when no row exists."),
    ("p", "The build has its own supply-chain gates, because the platform's dependencies are part of its "
          "attack surface: a production `npm audit` that blocks on critical advisories, `govulncheck` "
          "against the Go floor declared in `go.mod`, separate CycloneDX and Trivy inventories that are "
          "reported rather than merged, and image scans that fail on a critical OS vulnerability with a known "
          "fix. The Trivy release assets themselves are signature-verified before installation — certificate "
          "chain and asset digest checked against the signed bundle — and only a verified outcome, or an "
          "explicit operator opt-out, permits an install. The application images pin `node:22.23.5-alpine`, above the `>=22.19.0` runtime floor that "
          "`undici` requires."),

    ("h2", "3.15 Reliability, operations and limitations"),
    ("p", "A platform that is correct when everything works is half a platform. When the database is "
          "unreachable, writes answer 503 and reads fail explicitly, with no memory fallback. When an audit "
          "append fails, the mutation rolls back and `/audit/verify` reports the degraded counter: an "
          "integrity incident, not a logging issue."),    ("p", "The SQLite deployment backs up the database before every migration and keeps the last seven "
          "copies. Restores go into a staging location, the chain is verified there, and only then is the "
          "live database replaced; a restore that cannot verify its chain aborts."),
    ("p", "The operations surface is deliberately boring: `/api/v1/status` reports cache kind, "
          "denormalisation state and deployment health to authorised roles, and `/metrics` serves "
          "Prometheus text only when `METRICS_TOKEN` is set — unset, it answers 503 rather than serving "
          "metrics unauthenticated, and it never accepts a query-string token."),

    ("h3", "3.15.1 Limitations of the implementation"),
    ("ul", [
        "**Detection is package-level.** Network services, misconfigurations and runtime behaviour are "
        "covered only through adapters.",
        "**One process, one database.** This fits thousands of hosts, not millions, and SQLite is "
        "single-writer, so the Windows-native deployment serialises writes.",
        "**Air-gapped intelligence is only as fresh as the last bundle.** A zero-day disclosed after the "
        "bundle was cut is invisible until the next import.",
        "**Audit checkpoints attest continuity; archives bind content.** The checkpoint verifier checks "
        "count and boundary, while the segment archive hashes the canonical bytes of each sealed window, "
        "so an in-place edit to a live row diverges from its signed segment. The key still lives on the "
        "same host, so this is attestation, not an external timestamp authority.",
        "**AI answers are advisory and leave the building.** A cloud provider receives the user's "
        "question and, under metadata_only or full, a bounded projection of one record; a local provider "
        "avoids that egress only behind an exact-origin allowlist. Quoted costs are estimates from "
        "administrator-entered rates, and the assistant cannot act: every mutation still goes through "
        "the governed pipeline.",
        "**Accepted debts**: Windows 7 depends on a legacy Go toolchain, the second risk model is opt-in, "
        "the checkpoint proof over live rows is still a count-and-boundary check rather than a Merkle "
        "inclusion proof, and the frontend unit suite has no DOM.",
    ]),

    ("h2", "3.16 Conclusion"),
    ("p", "The implementation is a chain of small, enforced decisions rather than one clever mechanism. "
          "Detection is offline because the database is a file. Prioritisation is consistent because there "
          "is one formula. Remediation is governable because the gates are evaluated at dispatch, not at "
          "approval. And the trail is verifiable because the verifier is a shared module."),
]
