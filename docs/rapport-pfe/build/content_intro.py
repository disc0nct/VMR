BLOCKS = [
    ("h1", "General Introduction"),

    ("lead", "Every organisation that runs computers owns a queue it did not ask for: the list of things "
             "that are wrong with its software, ordered by nothing in particular, growing faster than "
             "anyone can close it. This report is about building the machine that turns that queue into "
             "decisions, and turns those decisions into evidence."),

    ("h2", "Context"),
    ("p", "A modern enterprise runs thousands of package versions across hundreds or thousands of hosts. "
          "Each version is a small bet that the vendor has not shipped a defect an attacker can use. Most "
          "of the time the bet pays. Occasionally it does not, and the consequences are no longer "
          "theoretical: vulnerabilities in the CISA KEV catalogue are, by definition, being exploited in "
          "the wild, and a meaningful share of them are exploited within days of disclosure."),
    ("p", "The defensive response has matured into a discipline with its own vocabulary. Asset inventory "
          "establishes what exists. Vulnerability scanning establishes what is wrong with it. Threat "
          "intelligence establishes what matters right now. Patch management establishes what can be "
          "changed safely. Audit establishes what actually happened. In large organisations these are five "
          "teams, five tools and, frequently, five different truths."),
    ("p", "The gap this project addresses is not detection. Open-source scanners detect well. The gap is "
          "the distance between a finding and a closed, provable remediation, in an environment that "
          "cannot send its telemetry to a vendor cloud and cannot afford an automation that quietly does "
          "the wrong thing at three in the morning."),

    ("h2", "The problem in one paragraph"),
    ("p", "An on-premise security team receives hundreds of new findings a week, from several scanners, "
          "for hosts it does not fully know, running software it cannot always identify, with patches it "
          "cannot always deploy during business hours. It must decide which findings to fix first, obtain "
          "approval for the risky ones, execute inside a maintenance window, verify that the fix worked, "
          "roll it back if it did not, and then prove all of this to an auditor six months later. Most "
          "teams do the first step and improvise the rest. VMR is an attempt to make the whole chain a "
          "first-class, enforced workflow."),

    ("h2", "Objectives"),
    ("p", "The project set out to build a single platform that satisfies six objectives, each of which "
          "became a design constraint rather than a feature request:"),
    ("ol", [
        "**Discover and inventory** heterogeneous hosts (Windows 10/11/Server, legacy Windows 7, Debian "
        "and RPM family Linux) without installing a runtime, a Python interpreter or a cloud agent.",
        "**Detect** vulnerabilities offline against a local database, including Windows patch-level "
        "detection where the relevant signal is a KB identifier rather than a package version.",
        "**Prioritise** with a model that is explicit, deterministic and defensible in front of an "
        "auditor: CVSS is an input, not the answer.",
        "**Remediate** through a governed pipeline that cannot skip approval, a maintenance window, a "
        "change freeze or a rollout ring, and that can be reversed.",
        "**Prove** every action with machine-readable evidence and a hash-chained audit trail whose "
        "integrity can be verified independently of the application.",
        "**Operate** on a single Windows host with no Docker, or on a Compose stack with PostgreSQL, with "
        "identical behaviour and no outbound dependency in either case.",
    ]),

    ("h2", "Contributions"),
    ("p", "The contributions are architectural and operational rather than algorithmic: no new detection "
          "technique is proposed, but a way of composing existing open components so that the governance "
          "layer is not decorative."),
    ("ul", [
        "A **composite risk model** with a single implementation used by every writer, so the number a "
        "dashboard shows is the number the dispatcher used.",
        "A **remediation state machine** in which the illegal transitions are unrepresentable in practice: "
        "a task cannot be dispatched while frozen, cannot be verified by its own exit code, and cannot be "
        "silently abandoned.",
        "A **dual-database persistence strategy** that keeps the Windows-native SQLite deployment and the "
        "PostgreSQL deployment behaviourally identical, including JSON columns and version comparison.",
        "A **hash-chained audit trail** with an independent verifier, no update or delete path on audit "
        "rows, a test-only guard that fails the suite if one is added, and a degraded-state signal so a "
        "broken chain cannot be reported as healthy.",
        "A **verification strategy** built on the principle that a test which cannot fail is worse than no "
        "test, including ten end-to-end scenarios and five contract suites that execute the operational "
        "scripts rather than reading them.",
    ]),

    ("h2", "Scope and non-goals"),
    ("p", "The scope is a single-tenant, on-premise deployment managing Windows and Linux servers and "
          "workstations. Multi-tenancy exists in the data model and policy scoping, but the target "
          "deployment is one organisation. Every external artefact (vulnerability database, patch "
          "metadata, agent binary, posture tool) can be mirrored and served locally, and offline "
          "intelligence bundles are signature-verified before import. Explicitly out of scope: "
          "network-level scanning of devices that cannot run an agent, endpoint detection and response, "
          "container image scanning at scale, and cloud posture management. Where an integration covers "
          "part of these, it is an adapter, not a substitute for the core."),

    ("h2", "How this report is organised"),
    ("p", "**Chapter 1** presents the problem, the requirements and the component study behind each "
          "technology choice. **Chapter 2** covers the working environment, methodology, planning and "
          "installation. **Chapter 3** is the implementation, from architecture and the data model to "
          "detection, remediation, policy, evidence and security. **Chapter 4** gives the verification "
          "strategy, its results and the limits of what it proves. The conclusion summarises the outcomes. "
          "A reader in a hurry can read the abstract, then sections 3.2, 3.11 and Chapter 4; a reader "
          "reproducing the deployment can start at section 2.8 and Appendix B."),
]
