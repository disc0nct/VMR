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
    ("p", "The schema holds thirty-one models, of which nine carry the domain and the rest are supporting "
          "records: nonces, receipts, idempotency keys and settings. The endpoint reference is in "
          "Appendix A."),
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

    ("h2", "3.7 Risk-based prioritisation"),
    ("lead", "A vulnerability queue is only useful if its first row is the right row. The score must be "
             "explainable: a score that cannot be explained is a score an operator will eventually ignore."),
    ("p", "Every finding carries a stored risk score between 0 and 100, computed by one function, "
          "`computeRiskScore()`, from five scored inputs and one optional modifier:"),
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
    ("p", "The canonical writer is `findingRiskFor()`. It passes CVSS, KEV membership, criticality and "
          "exploit maturity, and leaves exposure at the default for an internal host. Per-device exposure "
          "and the internet-facing bonus are implemented and tested, but not wired into the stored score: "
          "the device records an exposure value and the score does not read it, so the exposure term is a "
          "constant 0.4."),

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
          "from detection. The SLA is derived, not entered, and its bands are on the risk score rather than "
          "on CVSS severity. An end-of-life operating system caps the derived window at 15 days and adds 15 "
          "points, because an unpatched EOL host will not receive the fix the SLA is counting on."),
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
    ("fig", "audit-chain-valid.jpg", "The audit trail in the captured session. The badge is scoped to the visible page of twenty events; the full-chain check beside it re-verified all 107,872 events in the ledger.", 5.2),
    ("p", "There are no database triggers on the audit table, and this report does not claim one. The "
          "application has no update or delete path on an audit row, and a guard on the Prisma client "
          "refuses `delete` and `deleteMany` on that model in a test process, so a suite cannot commit a "
          "mid-chain deletion as cleanup. Three limits are stated plainly: the chain proves the recorded "
          "sequence has not been altered since it was written, but not that the events describe everything "
          "that happened on the host; it does not resist an attacker who controls the server at write "
          "time; and it is not anchored to an external timestamp authority."),

    ("h2", "3.12 The console"),
    ("p", "The console is where governance becomes visible. Its job is not to show every field; it is to "
          "make the next correct action obvious and an incorrect one difficult to take by accident. The "
          "shell derives its navigation from the signed-in user's role, and the API's write gate reads the "
          "same predicate, so a page cannot appear in the menu and then refuse to load. Controls are "
          "keyboard reachable and status is never conveyed by colour alone."),

    ("h3", "3.12.1 Dashboard and findings queue"),
    ("p", "The dashboard answers three questions in one screen: how exposed the estate is, what changed, "
          "and what needs a decision today. In the captured session it reports a risk score of 64, 3,770 "
          "open findings of which 184 are in KEV, and three enrolled hosts, all offline — the honest state "
          "of a laboratory fleet after the field rounds."),
    ("fig", "dashboard-overview.jpg", "The operations dashboard of the captured session: risk score 64, 3,770 open findings (184 KEV, 3 critical), three enrolled hosts and the highest-risk findings with their packages and hosts.", 5.2),
    ("p", "The findings queue is the primary workspace. It filters by severity, status, device group, KEV "
          "membership and SLA state, sorts deterministically, and keeps filter state in the URL so that a "
          "link to \"critical KEV findings on servers, overdue\" is a link a colleague can open. The row "
          "expands into evidence, the affected package, the fixed version, the risk breakdown and the "
          "actions the current role may take."),
    ("fig", "findings-queue.jpg", "The findings queue in flat view: 3,770 findings, 184 KEV and 3,353 overdue, ordered by risk with the SLA due date on every row. The Windows 7 host contributes the highest-scoring entries. The overdue chip comes from the findings endpoint and the dashboard KPI from the posture summary, so the two figures differ.", 5.2),

    ("h3", "3.12.2 Board, fleet and device detail"),
    ("p", "The remediation board is organised by state rather than by device, because the operator's "
          "question is what is waiting, what is running and what needs attention. Each row carries the gate "
          "preview: whether the window is open, whether a freeze applies, whether the ring has been proven. "
          "In the captured session the board holds 102 tasks, of which 73 are verified, 17 failed, 7 "
          "verify-failed and 3 rejected, a distribution that is itself evidence that verification is not "
          "a formality."),
    ("fig", "remediations-queue.jpg", "The remediation board filtered to verified tasks: 73 verified against 17 failed and 7 verify-failed in the state bar, with the action, target package, CVE and device for each row.", 5.2),
    ("p", "The fleet list shows every managed device with enrolment state, operating system, group, tier "
          "and last check-in. A device that has stopped reporting is visible as a stale last-seen time "
          "rather than as a device with no findings, which is the distinction that matters when a host has "
          "been switched off rather than fixed. The detail view starts from identity: the hostname, the "
          "certificate fingerprint that pins the device to its enrolment, and the tier and group the policy "
          "engine reads."),
    ("fig", "devices.jpg", "The fleet view: enrolment state, host identity, operating system, group, tier and last check-in for the three managed devices.", 5.2),
    ("fig", "device-detail.jpg", "Device detail for the end-of-life Windows 7 host: host identity, tier, group, stale check-in, vendor support status and the 2,303 findings detected on it.", 5.2),

    ("h2", "3.13 Integrations and air-gapped operation"),
    ("p", "The design rule for integrations is that they are adapters: they extend reach, never become a "
          "dependency, and are all optional. AWX delegates execution to a controller that can reach hosts "
          "the agent cannot; Greenbone imports network-scan results for agentless segments; OCS maps "
          "computer records into devices; GLPI creates tickets; Wazuh receives audit events in CEF; SMTP "
          "notifies. An inbound adapter can only add data. An outbound one can create a side effect, so "
          "every outbound call is bounded by a timeout, retried with backoff and recorded."),
    ("p", "An air-gapped deployment cannot fetch a feed, so the platform accepts an offline intelligence "
          "bundle: a JSON document of advisory records, optionally gzipped, uploaded with a detached Ed25519 "
          "signature over its exact bytes. Import verifies the signature before writing, and is explicit "
          "about failure rather than returning a boolean: a deployment with no `INTEL_PUBLIC_KEY` answers "
          "`no-key`, a bundle with no signature `missing-signature`, a malformed one "
          "`bad-signature-length`, and the import is refused in every one of those states."),
    ("p", "The upload is capped at 100 MB and streamed to disk rather than buffered. Four mirrors make the "
          "air-gapped claim real: the Trivy database, the Microsoft patch catalogue, the posture tooling and "
          "the agent binaries, each with a synchronisation script and a checksum manifest. Two omissions are "
          "stated rather than hidden: the Compose stack defines a NATS service the application does not use; "
          "and Redis is optional, backing a pub/sub fan-out, the token blacklist and the rate-limit "
          "counters, so without it those paths degrade rather than fail."),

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
         ["Audit tampering", "Hash chain, no update or delete path, test guard, independent verifier", "Control of the server at write time can produce a valid alternate history"],
     ], [24, 46, 30]),
    ("p", "Every route validates its body against a schema before it reaches the domain layer, and database "
          "access goes through parameterised queries, so the classic injection surface does not exist by "
          "construction. Three residual risks are accepted: the platform trusts the server it runs on; the "
          "agent trusts the package manager, which is why the mirror is checksummed; and the approval model "
          "trusts people, since two colluding approvers can authorise a harmful change."),

    ("h2", "3.15 Reliability, operations and limitations"),
    ("p", "A platform that is correct when everything works is half a platform. When the database is "
          "unreachable, writes answer 503 and reads fail explicitly, with no memory fallback. When an audit "
          "append fails, the mutation rolls back and `/audit/verify` reports the degraded counter: an "
          "integrity incident, not a logging issue."),    ("p", "The SQLite deployment backs up the database before every migration and keeps the last seven "
          "copies. Restores go into a staging location, the chain is verified there, and only then is the "
          "live database replaced; a restore that cannot verify its chain aborts."),

    ("h3", "3.15.1 Limitations of the implementation"),
    ("ul", [
        "**Detection is package-level.** Network services, misconfigurations and runtime behaviour are "
        "covered only through adapters.",
        "**One process, one database.** This fits thousands of hosts, not millions, and SQLite is "
        "single-writer, so the Windows-native deployment serialises writes.",
        "**Air-gapped intelligence is only as fresh as the last bundle.** A zero-day disclosed after the "
        "bundle was cut is invisible until the next import.",        "**The audit chain is not externally anchored**, so it proves a stored history is unaltered, not "
        "that it is the only one that ever existed.",
        "**Accepted debts**: Windows 7 depends on a legacy Go toolchain, the stored risk score ignores "
        "per-device exposure, and the frontend unit suite has no DOM.",
    ]),

    ("h2", "3.16 Conclusion"),
    ("p", "The implementation is a chain of small, enforced decisions rather than one clever mechanism. "
          "Detection is offline because the database is a file. Prioritisation is consistent because there "
          "is one formula. Remediation is governable because the gates are evaluated at dispatch, not at "
          "approval. And the trail is verifiable because the verifier is a shared module."),
]
