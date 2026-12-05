BLOCKS = [
    ("h1", "Chapter 1: Project Presentation"),

    ("h2", "1.1 Introduction"),
    ("p", "This chapter establishes why the platform exists. It starts from the operational reality of "
          "vulnerability management rather than from a product category, derives the requirements from that "
          "reality, and then examines which open-source building blocks were selected and which were "
          "rejected. Each comparison names the criterion that decided it, because a technology choice that "
          "cannot be explained by a criterion is a preference."),

    ("h2", "1.2 The host organisation and the problem"),
    ("p", "The internship took place at **STB (Soci\u00e9t\u00e9 Tunisienne de Banque)**, within the group responsible for the security "
          "of the internal estate. The organisation operates a mixed fleet of Windows workstations and "
          "servers, several Debian and Red Hat family Linux servers, and network segments that are either "
          "isolated by design or cannot be given outbound internet access. Vulnerability scanning already "
          "existed. What did not exist was a single place where a finding became an approved, executed, "
          "verified and auditable remediation; the workflow between the tools was held together by "
          "spreadsheets, tickets and institutional memory."),
    ("p", "That situation is not unusual, and it is why the problem is worth treating as an engineering "
          "problem rather than a procurement problem: the tools were present, the chain between them was "
          "not. Five properties of the domain shape every decision in this report, and they pull in "
          "different directions."),
    ("tab", "Domain properties and the design pressure each creates.",
     ["Property", "What it means operationally", "Design consequence"],
     [
         ["The exploitation clock", "Vulnerabilities in the CISA KEV catalogue are already being exploited; a process measured in weeks arrives after the incident", "KEV is a first-class scoring input and an SLA trigger, not a tag displayed in a table"],
         ["Volume", "One Linux host can produce hundreds of findings; a fleet produces a queue no team can read", "Ordering rather than filtering: one score, computed once, used by the queue, the dispatcher and the report"],
         ["Governance", "Automated remediation is a loaded gun pointed at production", "Approval, window, freeze, ring and pre-check are gates in code, not a policy document operators are trusted to remember"],
         ["Evidence", "Auditors ask what the state was before, what it is after, and who authorised the change", "Machine-readable evidence and a verifiable trail, written inside the execution path"],
         ["Connectivity", "An air-gapped segment makes a cloud-native product inoperable, not merely expensive", "Every artefact importable offline and verifiable: database, patch metadata, binaries, posture tooling"],
     ], [16, 46, 38]),

    ("h2", "1.3 Problem statement"),
    ("p", "The problem can be stated formally as follows."),
    ("quote", "Given a heterogeneous fleet of hosts that cannot be assumed to have internet access, "
              "build a system that determines which software vulnerabilities exist on each host, orders "
              "them by the risk they represent to this organisation, executes remediations only when "
              "governance permits, verifies that each remediation achieved its intended effect, and "
              "produces an audit trail that a third party can verify without trusting the application.",
     "Problem statement"),
    ("p", "Three consequences follow from the wording. Detection must work offline, which makes the "
          "vulnerability database a deployable artefact rather than a service. Ordering must be "
          "organisation-specific, which makes asset criticality and exposure as important as CVSS. And "
          "verification must be independent of the actor that performed the change."),

    ("h2", "1.4 The proposed solution"),
    ("p", "VMR is an on-premise platform composed of four runtime parts and one governance layer:"),
    ("ul", [
        "A **Go agent** on each managed host: a single static binary with no runtime dependency, because "
        "the fleet includes Windows 7 machines that cannot be given a modern Python or .NET runtime.",
        "An **Express API** that owns identity, policy, the remediation state machine, the audit chain and "
        "every write. It is the only component that talks to the database.",
        "A **Next.js console** that presents the queue, the remediation board, the fleet, the policies and "
        "the audit trail, with navigation and actions filtered by role.",
        "A set of **self-scheduled workers** inside the API process: SLA checking, ingestion, "
        "auto-dispatch, timeouts, scan scheduling, intelligence refresh, posture sweeps and mirror "
        "garbage collection.",
        "A **governance layer** that is not a module but a property of the whole: every mutation passes "
        "through the same durable-write boundary, and every transition appends to the same hash chain.",
    ]),
    ("p", "The dependencies are deliberately unglamorous: SQLite on Windows and PostgreSQL in Docker, "
          "Redis only for realtime fan-out, and no message broker for correctness, because the database is "
          "the queue (section 3.2.1). That is what allows one Windows host to run the whole platform with "
          "no external service."),

    ("h2", "1.5 Requirements"),
    ("p", "Fourteen functional requirements were derived from the five properties and used as the "
          "acceptance baseline. Each is traceable to an implementation section and to the verification "
          "that demonstrates it in Chapter 4."),
    ("tab", "Functional requirements and where they are satisfied.",
     ["ID", "Requirement", "Section", "Verified by"],
     [
         ["FR-01", "Enrol a host with a short-lived token and pin its identity to a certificate", "3.4.3", "T01, smoke"],
         ["FR-02", "Inventory software, OS build and services without a runtime dependency", "3.5.1", "T01, T02"],
         ["FR-03", "Detect CVEs offline against a local vulnerability database", "3.6", "T01, T02"],
         ["FR-04", "Detect Windows patch level through KB identifiers", "3.6.2", "T02"],
         ["FR-05", "Score and order findings by organisational risk", "3.7", "T03"],
         ["FR-06", "Assign an SLA deadline and flag breaches", "3.7.1", "T03, slaChecker"],
         ["FR-07", "Remediate a package, a KB, a service or a piece of software", "3.8.1", "T04, T05"],
         ["FR-08", "Require two approvals for tier-4 assets, and for KEV where enabled", "3.8.2", "T09"],
         ["FR-09", "Refuse dispatch outside a window or during a freeze", "3.8.3", "T08, contract"],
         ["FR-10", "Run pre-checks and refuse unsafe execution", "3.8.4", "T08"],
         ["FR-11", "Verify the result and support rollback", "3.8.4", "T10, verify suites"],
         ["FR-12", "Produce evidence and a verifiable audit trail", "3.10, 3.11", "T06, chain suites"],
         ["FR-13", "Export compliance reports for a defined period", "3.10", "report suites"],
         ["FR-14", "Operate without outbound connectivity", "3.13", "bundle tests"],
     ], [7, 55, 14, 24]),
    ("p", "Ten non-functional requirements were tracked alongside them: deployable on a single Windows "
          "host with no WSL or Docker (NFR-01); deployable as a container stack (NFR-02); no silent failure "
          "(NFR-03); least privilege across six roles (NFR-04); a tamper-evident audit trail (NFR-05); "
          "deterministic scores and ordering (NFR-06); a bounded blast radius (NFR-07); an accessible "
          "console (NFR-08); reproducible builds from one lockfile (NFR-09); and evidence that survives the "
          "platform (NFR-10). Each is expressed as a mechanism rather than an aspiration, which is why "
          "several are the properties that Chapter 4 tests."),

    ("h2", "1.6 Component study"),
    ("p", "Six component families had to be chosen. Each alternative was evaluated against the same "
          "criteria: coverage, footprint on the managed host, licence compatibility with an air-gapped "
          "deployment, integration surface, and fit with the governance model. The table records the "
          "criterion that decided the choice and the price paid for it."),
    ("tab", "Component decisions, their decisive criterion and their price.",
     ["Area", "Alternatives considered", "Decisive criterion", "Selection and price"],
     [
         ["Inventory and identity", "OCS Inventory NG, GLPI, native agent", "A finding attached to the wrong host is worse than no finding: the claim must be cryptographically pinned, and the same component must execute", "Go agent with enrolment token, CSR and pinned fingerprint. OCS and GLPI become optional adapters rather than the source of truth"],
         ["Detection", "OpenVAS/Greenbone, commercial cloud scanner, Trivy", "The database must be a file that can be shipped into a segment with no egress", "Trivy against a local database, with an MSRC/KB path for Windows. Greenbone retained for agentless segments; cloud rejected on residency and connectivity"],
         ["Prioritisation", "Vendor risk score, CVSS only, explicit weighted model", "It must be recomputable offline and explainable to an auditor", "Six visible inputs in one function. CVSS is an input, not the answer; the weights are a documented judgement, not a fitted model"],
         ["Execution", "Ansible/AWX, Tactical RMM, agent executor", "Blast radius must be bounded by the server, not by the quality of a playbook", "Closed action vocabulary inside the agent. AWX kept as an optional back end behind the same gates; unrestricted remote shell rejected"],
         ["Endpoint agent", "osquery, Wazuh agent, Python collector", "Windows 7 hosts cannot take a current runtime, and installing one is itself a risk", "Single static Go binary, with a legacy Go 1.20 build for Windows 7. osquery used as an optional collector, never required"],
         ["Audit", "SIEM only, append-only table, hash-chained table", "Tamper evidence must be verifiable without trusting the application", "SHA-256 chain with a standalone verifier and no update or delete path. SIEM forwarding kept on top as a convenience"],
     ], [14, 24, 29, 33]),
    ("p", "Two prices are worth naming. Detection is package-level, because the engine that runs offline "
          "is a library matcher. And execution is a closed vocabulary of twenty actions, so a new "
          "remediation needs code on both sides of the wire and a contract test: friction that is the "
          "feature, where the alternative is a remote shell nobody reviews."),

    ("h2", "1.7 Positioning"),
    ("p", "VMR is not a replacement for a commercial vulnerability management suite, and this report does "
          "not claim parity. The table states the difference, because the value of the project depends on "
          "being clear about what it is for."),
    ("tab", "Positioning against commercial and hand-assembled alternatives.",
     ["Capability", "Commercial suite", "Open-source stack by hand", "VMR"],
     [
         ["Detection breadth", "Very broad, proprietary feeds", "As broad as the components chosen", "Package and KB level, offline-first"],
         ["Prioritisation", "Vendor score, often opaque", "Whatever the team builds", "Explicit weighted model, one implementation"],
         ["Remediation", "Patch orchestration, often a separate product", "Playbooks, ungoverned", "Built in, gated, verified, reversible"],
         ["Evidence", "Reporting module", "Screenshots and tickets", "Machine-readable bundle per task"],
         ["Audit", "Vendor log", "Application log", "Hash chain with an independent verifier"],
         ["Air-gapped and cost", "Usually not; per asset, recurring", "Yes, with effort; engineering time", "Yes by design; engineering time, no licence"],
     ], [17, 26, 27, 30]),

    ("h2", "1.8 General infrastructure"),
    ("p", "The figure shows the logical infrastructure as layers rather than as a deployment diagram, "
          "because the same logical architecture is deployed in three physical shapes (section 3.2.2): a "
          "Windows host with SQLite, a Compose stack with PostgreSQL, and an air-gapped installation fed by "
          "mirrored artefacts. Each boundary between two layers is a place where a permission is checked "
          "and a record is written."),
    ("fig", "arch", "Logical architecture of the platform: six layers, from the operator to the managed fleet, with the optional external systems on the right.", 4.5),

    ("h2", "1.9 Conclusion"),
    ("p", "The problem is not detection but the distance between a finding and a provable remediation. "
          "The study chose open building blocks that work offline, and wrapped them in a governance layer "
          "the platform enforces."),
]
