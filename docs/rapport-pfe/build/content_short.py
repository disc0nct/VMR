"""Condensed edition of the VMR report: five chapters, one figure set,
one screenshot per console view, sized for a 20-25 page brief.
"""

INTRO = [
    ("h1", "General Introduction"),

    ("lead", "A vulnerability programme fails in the gap between a finding and a provable "
             "remediation. Scanning is the cheap part; deciding which of several thousand findings "
             "deserves action today, changing it without breaking production, and proving months "
             "later that the change happened is where the cost sits."),

    ("p", "That distance is where most programmes fail. The tools exist, and they are good. What is "
          "missing is the chain between them: a prioritisation that an operator will trust, a "
          "governance layer that a change board will accept, and evidence that an auditor can check "
          "without trusting the application that produced it. Commercial suites sell that chain as a "
          "subscription, and they assume the estate can reach a cloud. A large part of the industrial, "
          "public-sector and defence estate cannot."),

    ("p", "This report presents VMR, a platform built during a six-month internship to close that gap "
          "on-premise. A single Go agent with no runtime to install discovers hosts, inventories "
          "software and detects vulnerabilities against a local Trivy database; the server prioritises "
          "findings with one explainable risk model and remediates them through a governed pipeline of "
          "approval, maintenance window, change freeze, rollout ring, signed command, pre-check, "
          "execution, post-check, verification and rollback. Every transition is written to an "
          "append-only, hash-chained audit trail, and the paths that can do so append the event in the "
          "same transaction as the change it describes."),

    ("p", "The report is organised in five chapters. Chapter 1 states the problem and derives the "
          "requirements from the constraints of the domain. Chapter 2 describes the architecture and "
          "the data model, including the dual SQLite/PostgreSQL persistence that lets one repository "
          "serve both a Windows host and a container platform. Chapter 3 covers detection and "
          "prioritisation. Chapter 4 covers the remediation engine and its governance gates. "
          "Chapter 5 describes how the platform is verified, and where that verification stops."),

    ("p", "Two conventions are used throughout. Measurements are given with the claim they support, "
          "and a behaviour that could not be exercised in this environment is described as untested "
          "rather than implied to work. The figures showing the console are screenshots of a live "
          "instance, not mockups; the numbers in them are the numbers of the captured session."),
]


CH1 = [
    ("h1", "Chapter 1: Context and Requirements"),

    ("h2", "1.1 The operational problem"),
    ("p", "The internship took place at **STB (Soci\u00e9t\u00e9 Tunisienne de Banque)**, within the team responsible for the "
          "security of the internal estate. The estate is mixed: Windows workstations and servers, "
          "several Debian and Red Hat family Linux servers, and network segments that are either "
          "isolated by design or cannot be given outbound internet access. Scanning already existed. "
          "What did not exist was a defensible answer to three questions that arrive every week: "
          "which finding do we fix first, who authorised the change, and what proves it worked."),

    ("p", "Each question fails for a different reason. Prioritisation fails because severity alone is "
          "a poor proxy for urgency: a critical CVSS score on an isolated laboratory host is a "
          "different problem from a medium score on an internet-facing server that is already being "
          "exploited. Authorisation fails because the tooling has no concept of a change freeze, a "
          "maintenance window or a second approver, so governance lives in a spreadsheet beside the "
          "scanner. Evidence fails because the proof of a remediation is a screenshot pasted into a "
          "ticket, which is neither machine-readable nor verifiable after the fact."),

    ("p", "That situation is not unusual, and it is why the problem is worth treating as an "
          "engineering problem rather than a procurement problem: the tools were present, the chain "
          "between them was not."),

    ("h2", "1.2 Five properties of the domain"),
    ("p", "Five properties of the domain shape every decision in this report, and they pull in "
          "different directions. The table records each one and the design pressure it creates."),
    ("tab", "Domain properties and the design pressure each creates.",
     ["Property", "Consequence for the design"],
     [
         ["The estate is heterogeneous and partly offline", "Detection must run on the host, against a local database, with no runtime dependency the host does not already have"],
         ["Severity is not urgency", "Prioritisation needs several inputs, and the combination must be explainable to the person acting on it"],
         ["Changes need authority", "Approval, freeze, window and rollout order are policy, evaluated by the server, not conventions the console hopes for"],
         ["Proof must outlive the platform", "Evidence is structured and exported, and the audit trail is verifiable by a module that does not depend on the application"],
         ["Failure must be loud", "A refusal is an outcome with a reason and an audit entry, never a silent skip"],
     ], [30, 70]),

    ("h2", "1.3 Requirements"),
    ("p", "The requirements were derived from those pressures rather than from a feature list. Eight "
          "functional requirements carry the product; five non-functional ones constrain how it may be "
          "built. The table gives each functional requirement and the section where it is satisfied; "
          "the non-functional ones follow it."),
    ("tab", "Functional requirements and where they are satisfied.",
     ["ID", "Requirement", "Satisfied in"],
     [
         ["FR-01", "Discover hosts and inventory installed software without a runtime on the host", "3.2"],
         ["FR-02", "Detect vulnerabilities offline, from a local advisory database", "3.3"],
         ["FR-03", "Score and order findings with one explainable model", "3.4"],
         ["FR-04", "Enforce approval, window, freeze and rollout order at dispatch", "4.2, 4.3"],
         ["FR-05", "Execute only a closed vocabulary of typed actions, signed by the server", "4.2"],
         ["FR-06", "Verify the result after execution and support rollback", "4.1"],
         ["FR-07", "Produce machine-readable evidence per task and a verifiable audit trail", "4.4"],
         ["FR-08", "Report compliance, SLA attainment and trend over a server-resolved period", "4.5, A.1"],
     ], [10, 62, 28]),
    ("p", "The non-functional requirements are equally load-bearing: least privilege across six roles; "
          "a tamper-evident audit trail; deterministic scores and ordering, so two operators see the "
          "same queue; a bounded blast radius, so automation cannot reach the whole fleet at once; and "
          "reproducible builds from a single lockfile. Each is expressed as a mechanism rather than an "
          "aspiration, which is why several are the properties Chapter 5 tests."),

    ("h2", "1.4 Positioning"),
    ("p", "The platform was not built in a vacuum, and it is not a replacement for a commercial suite. "
          "The comparison that matters is not feature count but where the governance lives."),
    ("tab", "Positioning against commercial and hand-assembled alternatives.",
     ["Capability", "Commercial suite", "Open-source stack by hand", "VMR"],
     [
         ["Detection breadth", "Very broad, proprietary feeds", "As broad as the components chosen", "Package and KB level, offline-first"],
         ["Prioritisation", "Vendor score, often opaque", "Whatever the team builds", "Explicit weighted model, one implementation"],
         ["Remediation", "Patch orchestration, often separate", "Playbooks, ungoverned", "Built in, gated, verified, reversible"],
         ["Evidence", "Reporting module", "Screenshots and tickets", "Machine-readable bundle per task"],
         ["Audit", "Vendor log", "Application log", "Hash chain with an independent verifier"],
         ["Air-gapped and cost", "Usually not; per asset, recurring", "Yes, with effort; engineering time", "Yes by design; engineering time, no licence"],
     ], [20, 26, 26, 28]),
    ("p", "Two prices are worth naming. Detection is package-level, because the engine that runs "
          "offline is a library matcher; network services and misconfigurations are covered only "
          "through adapters. And execution is a closed vocabulary of twenty actions rather than a "
          "general command channel, so a new remediation needs code on both sides of the wire and a "
          "contract test. That friction is the feature: the alternative is a remote shell nobody "
          "reviews."),
]


CH2 = [
    ("h1", "Chapter 2: Architecture and Data Model"),

    ("h2", "2.1 Logical architecture"),
    ("p", "The platform is a TypeScript monorepo with four workspaces: a server (Express 4, Prisma 5), "
          "a console (Next.js 16, React 19, HeroUI v3), a Go agent, and a shared type package. The "
          "figure shows the logical layers rather than a deployment diagram, because the same "
          "architecture is deployed in three physical shapes: a Windows host with SQLite, a Compose "
          "stack with PostgreSQL, and an air-gapped installation fed by mirrored artefacts."),
    ("fig", "arch", "Logical architecture of the platform: six layers, from the operator to the managed fleet, with the optional external systems on the right.", 4.6),
    ("p", "Two properties matter more than the boxes. The API process is the only service that talks "
          "to the database, with the console reaching it over HTTP, which is what makes the audit chain "
          "one sequence rather than a per-service log; the operator scripts under `backend/scripts/` "
          "open the same client directly, which is why they are run deliberately and never scheduled. "
          "And every external system on the right is optional: disabling all of them leaves a platform "
          "that still detects, prioritises, remediates and proves."),

    ("h2", "2.2 The request path"),
    ("p", "A request crosses five stages, and each one is a place where a class of defect is caught "
          "before it can reach the domain. The router resolves the tenant; the authentication "
          "middleware verifies the token and its session version, so a revoked session stops working "
          "before it expires; the authorisation gate checks the role against the route; the handler "
          "validates the body against a schema; and the domain layer performs the write."),

    ("p", "Two conventions are enforced across every module. Errors funnel through one handler that "
          "returns a flat `{error, code}` body, so a client can branch on the code instead of parsing "
          "prose. And every durable mutation goes through `withDbWrite()` or `withDurableWrite()`: the "
          "first answers 503 when the database is unreachable rather than falling back to an in-memory "
          "store, and the second appends the audit entry inside the same transaction, so either both "
          "commit or the mutation rolls back."),

    ("p", "Workers are not a separate service. Eighteen run inside the API process and share its "
          "database client: the SLA and exception sweeps, the ingest queue, the task timeout sweep, "
          "auto-dispatch, the abandoned-run sweep, the scan scheduler and its watchdog, the EPSS and "
          "MSRC refreshers, the posture sweep, the offline-bundle collector, the audit checkpoint, archive "
          "and report schedulers, the AI thread-retention sweep, and the Trivy release watcher. Sixteen register at import, the Trivy "
          "watcher is started explicitly, and the lifecycle feed registers from its router. That "
          "decision keeps the audit chain single-writer and makes the Windows deployment a single "
          "process, at the cost of horizontal scalability, which the platform does not claim."),

    ("h2", "2.3 Data model"),
    ("p", "The schema holds forty-two models. Eight carry the domain, and the rest are the supporting "
          "tables that make each guarantee enforceable: sessions, policies, evidence pointers, "
          "integration mappings, checkpoints. The core is small enough to hold in one diagram."),
    ("fig", "erd", "Core entities and their relationships: tenant, user, device, software, vulnerability, finding, remediation task, policy and audit event.", 4.2),
    ("p", "A **finding** is the intersection of one vulnerability and one device. It carries status, "
          "risk score, SLA due date and three denormalised index columns (evidence kind, package and "
          "KB) that exist because the queue filters on them constantly. A **remediation task** points "
          "at a finding, names one action from the closed vocabulary, and carries the parameters, the "
          "approval state and the evidence pointers. An **audit event** records the action, the actor, "
          "the target and the before/after payloads, plus the previous hash and the hash that seals it."),

    ("p", "The denormalised columns are a deliberate compromise. They are written by one module at "
          "every writer, healed at boot by a self-check, and backfilled by a script, because the "
          "alternative, filtering on JSON text, is both slow and dialect-dependent. A parity test "
          "fails the build if a query compares a JSON column as text."),

    ("h2", "2.4 Dual persistence"),
    ("p", "Two schemas exist for one product. The PostgreSQL schema is the deployment target for "
          "containers; the SQLite schema is what makes a Windows-native installation possible without "
          "a database server. They differ in one place that matters: SQLite has no native JSON type, "
          "so those columns are stored as strings and every accessor guards on the dialect."),

    ("p", "The cost of that duality is real, and it is the first thing this project underestimated. "
          "The two engines differ in ways a schema diff does not show: JSON handling, the resolution "
          "of relative file paths, migration behaviour and the semantics of text comparison. Each "
          "difference produced at least one defect whose symptom appeared far from its cause. The "
          "conclusion was not that the strategy was wrong, but that it needs a parity test per "
          "difference rather than a paragraph of documentation, and the repository now has one."),

    ("h2", "2.5 Security posture"),
    ("p", "Authentication is a JWT in an httpOnly cookie, with an eight-hour expiry and a session "
          "version that revocation increments. Authorisation is role-based across six roles: "
          "SuperAdmin, TenantAdmin, Analyst and Operator may write; Auditor and Viewer are read-only. "
          "Agents do not use user credentials. They present a client certificate whose fingerprint is "
          "pinned at enrolment, and the server signs every command with an Ed25519 key over the payload "
          "hash with a nonce, so a captured command cannot be replayed and a modified one cannot be "
          "executed."),

    ("p", "Production boot is fail-closed. The server refuses to start with a default JWT or enrolment "
          "secret, without TLS key and certificate files, or without valid CA and command-signing "
          "material. CORS is an allow-list, and a disallowed origin receives a clean 403. Every route "
          "validates its body before it reaches the domain layer, and database access is "
          "parameterised, so the classic injection surface does not exist by construction."),
    ("p", "Secrets at rest use a versioned key ring: each secret gets a fresh AES-256-GCM data key "
          "wrapped under the active key-encryption key, rotation rewraps every row with compare-and-set, "
          "and a configured database or cache that is unavailable fails closed rather than returning an "
          "environment substitute. Integration credentials are read through the same vault."),
]


CH3 = [
    ("h1", "Chapter 3: Detection and Prioritisation"),

    ("h2", "3.1 The pipeline"),
    ("p", "Detection is a pipeline rather than a scan, because the interesting work happens after the "
          "scanner returns. Stages one to four produce findings; stages five to eight turn a finding "
          "into a verified, auditable remediation; a rescan closes the loop."),
    ("fig", "pipeline", "The detection and remediation pipeline. Stages 1 to 4 produce findings; stages 5 to 8 turn a finding into a verified, auditable remediation; a rescan closes the loop.", 4.6),

    ("h2", "3.2 The agent"),
    ("p", "The agent is a single Go binary with no dependencies beyond the operating system. It is "
          "deliberately boring: it collects facts, reports them, and executes a typed action when "
          "asked. It does not decide what to remediate, it does not hold a policy, and it does not "
          "open a listening port. Communication is outbound over HTTPS, which is what allows it to "
          "work behind a firewall that permits nothing inbound."),

    ("p", "Two constraints shaped it more than any feature request. The first is Windows 7 support, "
          "which forces a legacy toolchain and a numeric build-family check rather than string "
          "comparison on the OS build number, because a dotted build number once bricked a host. The "
          "second is the absence of a runtime: no Python, no .NET, no shell dependency that might be "
          "missing or be a different version. Collectors are therefore written against the OS APIs and "
          "the package managers directly, and the binary cross-compiles for Linux and Windows from one "
          "source tree."),

    ("p", "The action vocabulary is closed and typed. Each action declares its parameters, its "
          "preconditions, its verification hint and its inverse where one exists. A `pkg_update` names "
          "a package and a target version; a `patch_install` names a KB; a `software_remove` may purge; "
          "a `config_hardening` names a file or registry key and an expected hash. The agent refuses "
          "anything outside the vocabulary, and the server refuses to send it."),

    ("h2", "3.3 Inventory and correlation"),
    ("p", "An inventory is a snapshot of installed packages, patches, services and configuration "
          "facts. Correlation turns it into findings by joining installed packages against the "
          "advisory database. The join is version-aware and dialect-aware: Debian, pip and npm "
          "versions do not order the same way, and a comparison that ignores the difference produces "
          "both false positives and, worse, false negatives."),

    ("p", "The subtle case is absence. A finding must close when the vulnerable package disappears, "
          "not only when a scanner reports it fixed, because a package removed by an operator is "
          "remediated just as surely as one upgraded. The resolver that handles this runs for every "
          "inventory rather than only when a scanner is present; a nesting defect in an earlier "
          "version left four thousand findings open on packages that had been purged, and the "
          "regression test now covers that shape explicitly."),

    ("p", "Windows adds a second mechanism. A patch finding is evaluated against the installed KB "
          "list, and the Microsoft catalogue is refreshed by a worker that also closes findings the "
          "catalogue proves inapplicable. That closure is recorded as a false positive with its "
          "reason, not silently dropped."),

    ("h2", "3.4 The risk model"),
    ("p", "A vulnerability queue is only useful if its first row is the right row, and a score that "
          "cannot be explained is a score an operator will eventually ignore. Every finding therefore "
          "carries a stored score between 0 and 100, computed by one function from six scored terms "
          "and one optional modifier."),
    ("code", "risk = min(100,\n"
             "           cvss         * 4.0           # defect severity, 0-10\n"
             "         + (kev ? 20.0 : 0.0)          # CISA KEV membership\n"
             "         + exploit      * 0.3           # exploit maturity, 0-10\n"
             "         + tierWeight   * 0.3 * 10      # weight 1,4,7,10 -> 3,12,21,30\n"
             "         + exposure     * 0.2           # network exposure, 0-10\n"
             "         + (internetFacing ? 5.0 : 0.0)\n"
             "         + businessModifier)            # optional, default 0"),
    ("p", "The weights encode a position about what matters. CVSS contributes up to forty points, "
          "because severity is the best available prior. KEV membership adds a flat twenty, because a "
          "vulnerability known to be exploited is a different problem from one that is merely severe. "
          "Asset criticality contributes up to thirty, and it is the term that lets an 8.8 on a "
          "payment server outrank a 9.8 on a laboratory host, which is the ordering an operator "
          "expects and severity alone does not produce."),
    ("p", "The tier term is not the tier number itself. Each tier maps to a weight, 1, 4, 7 or 10, and "
          "the term is that weight times 0.3 times 10, so it contributes 3, 12, 21 or 30 points. The "
          "block states the model exactly as the implementation computes it."),
    ("tab", "A worked score for a KEV finding on a tier-3 internet-facing server.",
     ["Input", "Value", "Weight", "Points"],
     [
         ["CVSS", "8.8", "x 4.0", "35.2"],
         ["CISA KEV", "yes", "+ 20.0", "20.0"],
         ["Exploit maturity", "9 / 10", "x 0.3", "2.7"],
         ["Asset criticality", "tier 3", "weight 7, x 3.0", "21.0"],
         ["Exposure", "6 / 10 (observed cap)", "x 0.2", "1.2"],
         ["Internet facing", "yes", "+ 5.0", "5.0"],
         ["Business modifier", "none", "+ 0.0", "0.0"],
     ], [34, 22, 22, 22], (3,)),
    ("p", "The total is 85.1, stored as 85. The number is deliberately recomputable by hand from the "
          "row, and recomputing it produces the same answer, which is what the console's breakdown "
          "panel shows. Two comparisons fix the scale: a 9.8 CVSS defect on an isolated tier-1 "
          "workstation scores 43, and 73 is the highest score a KEV finding can reach on a tier-1 "
          "server."),
    ("p", "SLA is derived from the same inputs rather than from severity alone: one day when the "
          "finding is in KEV or scores CVSS 9 or above and its risk is 90 or more; seven days for the "
          "same set below that risk; fourteen days at risk 70; thirty at risk 40; and sixty otherwise. "
          "A finding is due at the earlier of that SLA and its CISA KEV deadline, and the SLA is "
          "stamped when the finding is created rather than recomputed from the current policy, so an "
          "SLA breach cannot be made to disappear by editing a policy."),
    ("p", "An optional second model, enabled by `RISK_MODEL_V2`, replaces the internal exposure "
          "constant with operator context and fresh observed listeners. Internet-facing is tri-state, "
          "so unknown is never silently treated as no; only explicit yes adds the eight-point assertion "
          "and the five-point anchor. Observed exposure counts non-loopback TCP listeners from a "
          "snapshot no more than seven days old, ignores UDP and established rows, and never claims "
          "public reachability from a listener. Every recompute takes the earlier of the stored and the "
          "computed deadline, so enabling the model can tighten urgency but never postpone it."),

    ("h2", "3.5 The queue"),
    ("p", "The findings queue is the primary workspace. It filters by severity, status, device group, "
          "KEV membership and SLA state, sorts deterministically, and keeps its filter state in the "
          "URL, so a link to \"critical KEV findings on servers, overdue\" is a link a colleague can "
          "open. Each row expands into evidence, the affected package, the fixed version, the risk "
          "breakdown and the actions the current role may take."),
    ("fig", "findings-queue.jpg", "The findings queue in flat view, captured on 31 October 2026: 3,770 findings, 184 KEV and 3,353 overdue, ordered by risk with the SLA due date on every row. The dashboard reports 3,192 overdue because its fleet summary excludes findings already closed, while the queue header counts every finding past its due date.", 4.9),
    ("p", "The dashboard above it answers three questions in one screen: how exposed the estate is, "
          "what changed, and what needs a decision today. In the session captured on 31 October 2026 it "
          "reports a risk score of 64, 3,770 findings in the catalogue of which 184 are in KEV, and "
          "three enrolled hosts, all offline, which is the honest state of a laboratory fleet after the "
          "field rounds. The figures are that snapshot, not a live claim; the platform has been used "
          "since."),
    ("fig", "dashboard-overview.jpg", "The operations dashboard, captured on 31 October 2026: risk score 64, 3,770 findings (184 KEV, 3 at risk 90 or above), three enrolled hosts and the highest-risk findings.", 4.9),
]


CH4 = [
    ("h1", "Chapter 4: Governed Remediation"),

    ("h2", "4.1 The state machine"),
    ("p", "The lifecycle has eleven states and a small number of legal transitions. The diagram is the "
          "specification; the code implements it with a guarded update that includes the expected "
          "current status in the `WHERE` clause, so two concurrent actors cannot both move a task out "
          "of `scheduled`."),
    ("fig", "state", "Remediation task state machine. Every terminal state is explicit; a task cannot remain executing indefinitely, and verification is a separate state from success.", 4.6),
    ("p", "Three transitions matter because their absence is the point. A task cannot reach "
          "`dispatched` without passing every gate, and the gates are evaluated at dispatch rather "
          "than at approval, because the world changes between the two. A task cannot reach `verified` "
          "without a post-check that reads the target. And a dispatched task cannot be deleted: "
          "stopping it means rolling it back, which is an auditable operation with its own evidence."),

    ("h2", "4.2 The gates"),
    ("p", "Five gates stand between an approved task and an executed one. Each is evaluated by the "
          "server, in the order below, and each refusal carries a code, a human reason and an audit "
          "entry. The order changes the message an operator sees, not the outcome: any refusal "
          "blocks."),
    ("tab", "The dispatch gates in evaluation order, their codes and what each protects.",
     ["Gate", "Code", "What it protects"],
     [
         ["Package operation mutex", "PACKAGE_OP_BUSY", "One package operation per host at a time, because two package managers on one host corrupt each other"],
         ["Pre-check", "PRECHECK_FAILED", "Free disk, connectivity and target state, read from the device rather than assumed"],
         ["Maintenance window", "WINDOW_BLOCKED", "Business hours, resolved through the policy time zone so daylight saving cannot shift it"],
         ["Change freeze", "FROZEN", "A declared interval in which nothing changes, with the reason written to the audit entry"],
         ["Blast radius", "BLAST_RADIUS", "A cap on how many tasks may run in one window, so automation cannot reach the fleet at once"],
     ], [24, 26, 50]),
    ("p", "The pre-check deserves a note because it is the gate that most often saves a task. It reads "
          "the free space the agent reported, compares it with the minimum the action declares, and "
          "fails the task before any state change rather than after a half-applied update. A scenario "
          "in the acceptance suite exercises exactly that path with ten megabytes of free disk."),
    ("p", "Two newer refusals close gaps that the original five could not see. A package task whose "
          "distribution candidate is below the target, with the installed version already equal to the "
          "candidate, is refused with `CANDIDATE_BELOW_TARGET`, because upgrading would be a no-op that "
          "looks like a fix. And a finding whose evidence is correlation only, an alias match rather "
          "than a scanner result, is never auto-remediated: an analyst must confirm it, and a later "
          "scanner result that corroborates it returns it to the automatic path."),

    ("h2", "4.3 Approval and separation of duties"),
    ("p", "Approval is a policy-driven gate whose two triggers have deliberately different defaults. "
          "A finding on a critical asset, tier 4, requires two approvals from two different users, and "
          "that rule holds unless a policy explicitly disables it. KEV membership is the second "
          "trigger, but it is opt-in: it applies only when the policy enables it and the finding's "
          "risk reaches the policy threshold, which defaults to 90. Everything else requires one "
          "approval. The intermediate state is explicit: after the first approval the task remains "
          "`pending_approval` with a record of who approved and when, which is what makes the rule "
          "auditable rather than merely enforced."),

    ("p", "The rule is enforced server-side. The console hides the approve button when the current "
          "user has already approved, but the API refuses the second approval from the same identity "
          "regardless of what the client sends. Auto-remediation uses the same dispatch function as "
          "the manual route, so a policy that automates dispatch cannot bypass a gate the manual path "
          "respects."),

    ("h2", "4.4 Evidence and the audit trail"),
    ("p", "Evidence is what turns a remediation into a fact that survives the platform. For every "
          "executed task the agent captures the state before and the state after: package versions, "
          "KB lists, service state, configuration hashes. The server stores the difference as three "
          "documents, the before state, the after state and the diff, each under a content hash, "
          "together with the identifiers that tie the bundle to the task, the finding, the device and "
          "the action that produced it. Content is redacted on write, not on read, because evidence "
          "directories are copied to backup media and exported to auditors."),

    ("p", "The audit trail is the platform's memory of its own decisions, and it answers one question "
          "honestly: has anything been changed, removed or reordered since it was written? Every "
          "mutation that matters appends an event with the previous hash and the hash that seals it. "
          "The paths that go through `withDurableWrite()` append it in the same transaction as the "
          "mutation, so either both commit or the mutation rolls back. The inventory pipeline is the "
          "deliberate exception: it fans out to Trivy ingest, auto-verification and auto-remediation "
          "and holds no transaction open across that work, so its audit entries are written around the "
          "mutation rather than inside it. There is no separate sequence column: chain order is the "
          "creation timestamp ascending with the row identifier as a tie-break."),
    ("fig", "audit-chain-valid.jpg", "The audit trail, captured on 31 October 2026. The badge is scoped to the visible page of twenty events; the full-chain check beside it re-verified all 107,872 events in the ledger.", 4.9),
    ("p", "The verifier is a dependency-free module imported by both the API route and a standalone "
          "operator script, because a script that verifies something subtly different from the server "
          "produces a green check that means nothing. It recomputes each row's hash and compares the "
          "persisted `prevHash` with the hash of the preceding row; recomputing content alone would "
          "accept a rewritten link column. Verification reports a budget as well as a result: a "
          "fifty-thousand-event ledger verifies in about 150 ms against a ceiling of fifteen seconds."),

    ("p", "A checkpoint worker now signs contiguous UTC windows of the global chain with a dedicated "
          "Ed25519 keyring, so a prefix can be attested without re-hashing every sealed row. The "
          "verifier checks the signature, the canonical statement, the window and sequence continuity "
          "and the unsealed tail; it is supplemental to the full-chain check, and it does not re-hash "
          "sealed bodies. Each sealed window is also copied into an immutable segment archive whose "
          "manifest is signed with the same keyring, so the canonical bytes of sealed events are "
          "hash-checked against their segment even though the checkpoint itself checks only count and "
          "boundary. Three limits therefore remain. The chain proves the recorded sequence has "
          "not been altered since it was written, but not that the events describe everything that "
          "happened on the host. It does not resist an attacker who controls the server at write time. "
          "And the checkpoint key lives on the same host, so this is attestation, not an external "
          "timestamp authority."),

    ("h2", "4.5 The console"),
    ("p", "The console is where governance becomes visible: its job is to make the next correct action "
          "obvious and an incorrect one difficult to take by accident. The shell derives its navigation "
          "from the signed-in user's role, and the API's write gate reads the same predicate, so a page "
          "cannot appear in the menu and then refuse to load."),
    ("p", "Ask AI is a read-only assistant in the console shell. The browser sends only a pointer to "
          "the selected finding or device; the server re-resolves it under the caller's tenant and "
          "projects it under a tenant policy — off, metadata_only (the default: CVE, versions, CVSS, "
          "KEV, status) or full, an explicit administrator opt-in that still excludes raw evidence, "
          "command output and host addresses. The assistant can explain and cite, with links built by "
          "the server rather than parsed from model text; it cannot create or change anything, and the "
          "action chips it offers are the page's own handlers under the same role gates. Provider keys "
          "are encrypted per tenant and user, egress is IP-pinned with no redirects, and conversation "
          "history is off by default and encrypted per owner when a tenant enables it."),
    ("p", "The remediation board is organised by state rather than by device, because the operator's "
          "question is what is waiting, what is running and what needs attention. Each row carries the "
          "gate preview: whether the window is open, whether a freeze applies, whether the ring has "
          "been proven. In the session captured on 31 October 2026 the board holds 102 tasks: 73 "
          "verified, 17 failed, 7 verify-failed and 3 rejected, with the remaining two still in earlier "
          "states. That distribution is itself evidence that verification is not a formality."),
    ("fig", "remediations-queue.jpg", "The remediation board, captured on 31 October 2026: 73 verified against 17 failed and 7 verify-failed in the state bar, with the action, target package, CVE and device for each row.", 4.9),
    ("p", "The fleet view shows every managed device with enrolment state, operating system, group, "
          "tier and last check-in. A device that has stopped reporting is visible as a stale last-seen "
          "time rather than as a device with no findings, which is the distinction that matters when a "
          "host has been switched off rather than fixed. The reporting view resolves its period on the "
          "server, so two clients asking for the last quarter cannot disagree about which days that "
          "means. A report can be scheduled per tenant, daily or weekly, and is marked delivered only "
          "when the relay accepted the body; a failure advances the schedule to the next cadence rather "
          "than retrying every five minutes. A finding can also be linked to a Jira or ServiceNow "
          "ticket, but an inbound close updates the link, never the finding."),
]


CH5 = [
    ("h1", "Chapter 5: Verification"),

    ("h2", "5.1 Strategy"),
    ("p", "The strategy has four levels, each answering a different question. Unit tests ask whether "
          "the rule is correct. Integration tests ask whether the modules compose against a real "
          "database and a real HTTP surface. End-to-end scenarios ask whether the workflow completes. "
          "Contract suites ask whether the script an operator runs behaves the way the documentation "
          "says it does."),
    ("fig", "pyra", "The verification pyramid as implemented: unit and property tests at the base, integration and behavioural suites above, the PowerShell contract suites, and the ten end-to-end scenarios as the acceptance gate.", 4.5),
    ("p", "Three properties of the suite are deliberate. The base is not mocked: integration tests run "
          "against a provisioned database, because most of the defects this project produced were "
          "database-shaped. The frontend suite runs in Node against a hook host that executes the real "
          "component, so an assertion on rendered text is behavioural rather than a grep of the source "
          "file. And the contract suites execute the operational scripts against disposable fixtures "
          "instead of reading them, because a backup script that prints \"complete\" without writing a "
          "file passes every static check."),
    ("p", "A separate workflow covers the platform's own dependencies, because an advisory feed is not "
          "the application: production `npm audit` blocks only on critical advisories and uploads the "
          "full report, `govulncheck` runs against the Go floor in `go.mod`, and the SBOMs stay separate "
          "scoped inventories rather than one merged claim. The HTTP contract is likewise generated from "
          "the mounted routes and checked for drift, and a local PostgreSQL harness exercises the second "
          "database dialect end to end."),

    ("h2", "5.2 The acceptance gate"),
    ("p", "Ten end-to-end scenarios exercise the platform's promise from detection to rollback. They "
          "run against a provisioned database and the real API, and the gate is a required ten out of "
          "ten: a skipped scenario is a failure, not a pass."),
    ("tab", "The ten acceptance scenarios.",
     ["ID", "Scenario", "What it proves"],
     [
         ["T01", "Linux CVE detection", "A vulnerable OpenSSL inventory produces a finding retrievable by CVE"],
         ["T02", "Windows KB detection", "A Windows inventory resolves the missing patch to a KB identifier"],
         ["T03", "Prioritisation", "A KEV, high-CVSS finding scores at or above 90 and receives a 24-hour SLA"],
         ["T04", "Linux patch", "A package update through the AWX simulation bumps the version and succeeds"],
         ["T05", "Windows patch", "A KB install succeeds and records the reboot flag"],
         ["T06", "Pre-check evidence", "Disk and connectivity pre-checks appear in the audit evidence"],
         ["T07", "Rescan", "A re-inventory without the vulnerable package closes the finding"],
         ["T08", "Pre-check refusal", "Ten megabytes of free disk produces 423, status failed and an audit entry"],
         ["T09", "Two approvals", "A KEV task stays pending after one approval and schedules after the second"],
         ["T10", "Rollback", "A successful task can be rolled back and the package version reverts"],
     ], [8, 28, 64]),
    ("p", "Three scenarios encode design decisions rather than features. T07 proves the absence "
          "resolver: a finding must close when the package disappears, not only when a scanner reports "
          "it fixed. T08 proves that a refusal is an outcome with evidence, not a silent skip. T09 "
          "proves the two-approval rule end to end, including the intermediate state that a "
          "single-approval implementation would never produce."),

    ("h2", "5.3 Tests that cannot fail"),
    ("p", "The most expensive defect class in this project has not been a bug in the product. It has "
          "been a test that passes with the fix absent, which is worse than no test because it is "
          "reported as evidence. The rule is mechanical: revert the fix, run the suite, observe the "
          "failure, then restore, byte-exact, because a shell redirection once corrupted a file and "
          "silently invalidated the proof."),
    ("tab", "Ways a test passes without testing, and the countermeasure used.",
     ["Failure mode", "Why it passes", "Countermeasure"],
     [
         ["Negative claim with no positive control", "\"No poller ran\" is true if the poller never started", "Establish the thing exists, then assert its absence"],
         ["Assertion on source text", "The substring exists even if the behaviour does not", "Assert on rendered output or an executed effect"],
         ["Removed hook", "A teardown wired to a hook the runner no longer calls never runs", "Assert that declared work executed, by count"],
         ["Silent skip", "A guarded suite that skips is indistinguishable from a pass", "A ratchet on skip count; destructive suites refuse instead of skipping"],
     ], [28, 34, 38]),
    ("p", "The destructive suites follow the same principle. A test that wipes the fleet derives its "
          "target from the provisioner, throws on an unrecognised one including any development "
          "database, and asserts that every destructive case it declared actually executed. There is "
          "no skip flag and no environment variable that turns it off, because a silent skip is how a "
          "green run once lost the wipe."),

    ("h2", "5.4 Measurements and limits"),
    ("p", "The numbers below were measured on the reference machine, and each one is quoted with the "
          "condition that produced it."),
    ("tab", "Measured behaviour.",
     ["Measurement", "Result", "Note"],
     [
         ["Audit verification, 50,000 events", "about 150 ms", "Linear in events; one hash and one timestamp parse each"],
         ["Audit verification, 106,000 events", "about 3.4 s", "Loaded box; the reason a budget is reported rather than assumed"],
         ["Live smoke port release", "about 0.1 s", "Was 197.7 s when the cleanup probed every node process"],
         ["End-to-end acceptance", "10 of 10", "Required gate; a skip is a failure"],
     ], [34, 18, 48]),
    ("p", "Four threats to validity are stated rather than argued away. The tests assert the behaviour "
          "the design intended, so a misunderstood domain would be confirmed rather than exposed. The "
          "end-to-end scenarios use synthetic CVEs, and the primary environment is Windows with "
          "SQLite, so PostgreSQL is exercised by migration and parity tests rather than by a full run. "
          "Browser coverage is seven Playwright specifications, including axe accessibility checks and "
          "a guarded-fixture Ask AI panel smoke, but still not a visual-regression suite. And the field rounds cover tens of hosts, not thousands, with no adversary actively trying to "
          "evade the agent."),
]


END = [
    ("h1", "General Conclusion"),

    ("h2", "What the project demonstrates"),
    ("p", "The project delivered a working platform, not a specification of one: a monorepo with four "
          "workspaces, an agent that runs on hosts without a runtime, a console that makes governance "
          "visible, and a verification suite that has been made to fail on purpose. Three results are "
          "worth stating."),

    ("p", "The first is that offline detection is a solved problem if the database is a file. The "
          "constraint that looked most likely to force a compromise, no outbound internet access, "
          "turned out to be the easiest to satisfy: the scanner is a library and the advisory data is "
          "a signed artefact carried on a USB key."),

    ("p", "The second is that governance can be enforced by the server rather than documented for the "
          "operator. Approval, freeze, window, ring and blast radius are evaluated at dispatch, on "
          "every path, including the automated one. That removed an entire class of argument about "
          "whether a change was authorised: the platform either dispatched it with a record or refused "
          "it with a reason."),

    ("p", "The third is that evidence can be made verifiable without trusting the application that "
          "wrote it. The hash chain is not novel, but the discipline around it is: one verifier "
          "module shared by the API and the operator script, an append that participates in the same "
          "transaction as the mutation, and a test guard that makes a mid-chain deletion impossible to "
          "commit as cleanup."),

    ("h2", "What was difficult"),
    ("p", "The dual-database strategy cost more than expected, and the lesson is recorded rather than "
          "hidden: the engines differ in ways a schema diff does not show, and each difference needs a "
          "parity test rather than a paragraph of documentation. The second surprise was the test suite "
          "itself. Building a suite that can be trusted took longer than building the features it "
          "verifies, because every mechanism that makes a test convenient (mocks, parallel workers, "
          "relative paths, conditional skips) turned out to have a failure mode that produces green."),

    ("h2", "Personal assessment"),
    ("p", "The internship produced a platform I would be willing to operate on a small estate. It is "
          "not a commercial product: no deployment shape scales beyond a single server process, it has "
          "no high-availability story, and its detection scope is deliberately narrower than a "
          "commercial scanner's. What it does have is a governance model that is enforced rather than "
          "described, and an audit trail checkable by someone who does not trust the application that "
          "wrote it."),

    ("h2", "Future work"),
    ("p", "Four items would add the most value. Anchoring the chain head to an external timestamp "
          "authority, or a second system, would close the gap between tamper-evident and externally "
          "witnessed. Separating the workers from the API behind a durable claim protocol would allow "
          "horizontal scaling without breaking the single-writer audit sequence. First-class network "
          "and container scanning would bring appliances and containers under the same governance. And "
          "a real browser suite with visual regression would close the frontend verification gap that "
          "this report states rather than hides."),
]


REFS = [
    ("h1", "References"),

    ("ol", [
        "NIST, *SP 800-40 Rev. 4: Guide to Enterprise Patch Management Planning*, National Institute of Standards and Technology, 2023.",
        "FIRST, *Common Vulnerability Scoring System v3.1: Specification Document*, Forum of Incident Response and Security Teams, 2019.",
        "CISA, *Known Exploited Vulnerabilities Catalog*, Cybersecurity and Infrastructure Security Agency, continuously updated.",
        "FIRST, *Exploit Prediction Scoring System (EPSS) User Guide*, 2024.",
        "MITRE, *CVE Program: Common Vulnerabilities and Exposures*, https://cve.mitre.org.",
        "Aqua Security, *Trivy: A Simple and Comprehensive Vulnerability Scanner for Containers and Other Artifacts*, https://trivy.dev.",
        "Microsoft, *Security Update Guide and the Microsoft Security Response Center API*, https://api.msrc.microsoft.com.",
        "OWASP Foundation, *OWASP Top Ten*, 2021 edition.",
        "NIST, *SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations*, 2020.",
        "ISO/IEC, *ISO/IEC 27001:2022 — Information security, cybersecurity and privacy protection — Information security management systems — Requirements*, 2022.",
        "Prisma, *Prisma ORM Documentation: Schema, Migrations and Client*, https://www.prisma.io/docs.",
        "Vercel, *Next.js 16 Documentation: App Router, Server Components and Proxy*, https://nextjs.org/docs.",
        "HeroUI, *HeroUI v3 Component Library*, https://www.heroui.com/docs.",
        "Express, *Express 4.x API Reference*, https://expressjs.com.",
        "The Go Authors, *The Go Programming Language Specification*, https://go.dev/ref/spec.",
        "Ansible Project, *AWX: The Web UI and REST API for Ansible Automation Platform*, https://github.com/ansible/awx.",
        "Krebs, B., *Why it is so hard to patch*, Krebs on Security, 2019.",
        "RFC 7519, *JSON Web Token (JWT)*, Internet Engineering Task Force, 2015.",
        "RFC 6238, *TOTP: Time-Based One-Time Password Algorithm*, Internet Engineering Task Force, 2011.",
        "RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*, Internet Engineering Task Force, 2018.",
    ]),
]


APPENDIX = [
    ("h1", "Appendix A: API and Operational Commands"),

    ("h2", "A.1 Representative endpoints"),
    ("p", "The API is versioned under `/api/v1` and grouped by domain. Writes require a JWT with a "
          "write role; agent paths use device identity. The table lists the endpoints behind the "
          "workflows in this report."),
    ("tab", "Representative API endpoints.",
     ["Method and path", "Purpose"],
     [
         ["POST /auth/login", "Authenticate and receive the session cookie"],
         ["GET /devices", "List the fleet with enrolment state and last check-in"],
         ["POST /agents/:id/inventory", "Agent inventory ingest, 25 MB body limit"],
         ["GET /findings", "Filtered, deterministically sorted queue with global and scoped statistics"],
         ["POST /findings/:id/triage", "Change status with a reason, recorded in the audit trail"],
         ["POST /remediations", "Create a task for a finding, subject to duplicate and eligibility guards"],
         ["POST /remediations/:id/approve", "Approve a task; the second approval schedules it"],
         ["POST /remediations/:id/dispatch", "Evaluate the gates and sign the command"],
         ["POST /remediations/:id/result", "Agent result ingest, requiring a device-signed proof"],
         ["POST /remediations/:id/rollback", "Dispatch the inverse action with its own evidence"],
         ["GET /audit/verify", "Verify the chain and report whether the trail behind it is complete"],
         ["GET /reports/compliance", "Server-resolved period, KPIs and risk trend"],
     ], [42, 58]),
    ("p", "Error responses are a flat `{error, code}` object. The codes that matter operationally are "
          "`WINDOW_BLOCKED`, `FROZEN`, `BLAST_RADIUS`, `PRECHECK_FAILED`, `PACKAGE_OP_BUSY` and "
          "`DB_UNAVAILABLE`: the first five are refusals an operator can act on, and the last is an "
          "outage that must never be reported as a successful write."),

    ("h2", "A.2 Commands"),
    ("p", "The platform ships one launcher with two entry points, `run-windows.ps1` and a `.bat` shim, "
          "plus a CLI. The launcher refuses to start in production without its security preconditions, "
          "and the smoke script's exit code is the result: zero only when failures, errors and missing "
          "steps are all zero, one on a failed step, two when it aborted before judging."),
    ("tab", "Lifecycle and verification commands.",
     ["Command", "Effect"],
     [
         ["run-windows.ps1", "Build and start the stack on a Windows host, development mode"],
         ["run-windows.ps1 -Production", "Same, after refusing to start without TLS, secrets and trust material"],
         ["scripts/rebuild.ps1", "Rebuild one side and restart it only on success, then health-check"],
         ["stop-windows.ps1", "Stop both processes and free the ports"],
         ["npm run test:provision", "Provision an isolated test database with the required seed rows"],
         ["npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts", "The ten-scenario acceptance gate"],
         ["backend/e2e-test.ps1", "Live smoke against a booted server; exit code is the result"],
         ["node vmrctl.js login", "Authenticate the CLI and store a token with owner-only permissions"],
     ], [46, 54]),
]
