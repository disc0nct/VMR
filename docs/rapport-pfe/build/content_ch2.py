BLOCKS = [
    ("h1", "Chapter 2: Work Environment and Project Management"),

    ("h2", "2.1 Introduction"),
    ("p", "This chapter describes the conditions in which the platform was built: the method, the "
          "planning, the risks that materialised, the tools and the installation procedure. A reader who "
          "wants to reproduce the result needs the environment and the sequence, not only the source."),

    ("h2", "2.2 Project overview"),
    ("p", "The project delivered a working platform, not a specification of one: a monorepo with four "
          "workspaces (backend, frontend, agent, shared), a Windows-native launcher and a Docker Compose "
          "stack, a set of operational scripts (backup, restore, agent build, mirror synchronisation), and "
          "the documentation that describes how to run, verify and hand it over. The backend holds fifteen "
          "domain modules and fourteen self-scheduled workers; the console holds fifteen routes behind an "
          "authentication gate; the agent is one Go binary with five collectors and a closed vocabulary of "
          "twenty actions. Verification ships in the same repository as unit and integration suites, ten "
          "end-to-end scenarios and five PowerShell contract suites."),

    ("h2", "2.3 Methodology"),
    ("p", "The work followed an iterative, specification-driven method with a verification gate at the end "
          "of every iteration. Each iteration had the same five steps, and the gates mattered more than "
          "the steps:"),
    ("ol", [
        "**Specify**, including the cases that must be refused. A refusal that is not specified becomes "
        "an accident.",
        "**Design the boundary**: decide which module owns the rule. This repository learned that a rule "
        "implemented twice is a rule that will disagree with itself.",
        "**Implement with tests** written against the behaviour, proved by reverting the fix and watching "
        "the test fail.",
        "**Verify in the running system**: the end-to-end scenarios and the live smoke run against a real "
        "backend and a real database.",
        "**Record the decision** as a dated note when a choice has a shape, so the next reader can check "
        "it against the code.",
    ]),
    ("p", "Two repository rules shaped the whole project and are worth stating because they are unusual:"),
    ("quote", "A test that cannot fail is worse than no test, because it is reported as evidence. Every "
              "new assertion is proved by reverting the fix, running the suite, observing the failure and "
              "restoring the file byte-for-byte.", "Verification rule"),
    ("quote", "A green run that skipped its own work is indistinguishable from a pass. Destructive suites "
              "refuse rather than skip, and a suite that declares tests must assert that every one of "
              "them executed.", "Test isolation rule"),

    ("h2", "2.4 Work breakdown structure"),
    ("p", "The work decomposed into ten work packages. Their dependencies are mostly sequential in the "
          "first half (nothing can be remediated before something is detected) and parallel in the second "
          "(console, evidence and reporting progress together once the domain model is stable)."),
    ("tab", "Work packages.",
     ["WP", "Work package", "Main output", "Depends on"],
     [
         ["WP-1", "Specification and threat model", "Design spec, decision records, risk register", "—"],
         ["WP-2", "Platform skeleton", "Authentication, RBAC, Prisma schema, error model", "WP-1"],
         ["WP-3", "Inventory and detection", "Ingest, normalisation, correlation, Trivy integration", "WP-2"],
         ["WP-4", "Prioritisation and intelligence", "Risk model, SLA, EPSS/KEV/MSRC refresh", "WP-3"],
         ["WP-5", "Agent", "Go supervisor, collectors, enrolment, command bus", "WP-2"],
         ["WP-6", "Remediation engine", "State machine, approvals, gates, dispatch, rollback", "WP-4, WP-5"],
         ["WP-7", "Console", "Shell, queue, board, fleet, policies, audit, reports", "WP-2, WP-6"],
         ["WP-8", "Evidence, reporting, audit", "Evidence bundle, reports, hash chain, verifier", "WP-6"],
         ["WP-9", "Hardening and field validation", "Contract suites, field rounds, measurements", "WP-7, WP-8"],
         ["WP-10", "Documentation and hand-over", "Runbook, install guide, backup/restore, this report", "WP-9"],
     ], [8, 26, 48, 18]),

    ("h2", "2.5 Planning"),
    ("p", "The plan spanned six months with a deliberate overlap between work packages. The Gantt chart "
          "shows the intended schedule; the actual schedule slipped by roughly three weeks in total, "
          "concentrated in WP-6 and WP-9, where field defects surfaced later than the plan assumed."),
    ("fig", "gantt", "Planning of the six-month project. Work packages overlap deliberately: the agent and the console both need a stable domain model before they can be finished.", 5.4),
    ("p", "Three scheduling decisions are worth explaining. The agent started before the detection "
          "pipeline was complete, because its constraints (no runtime, Windows 7 support) could invalidate "
          "design choices late and expensively. The console started before remediation was finished, "
          "because building screens against a real API exposes missing fields earlier than a mock does. "
          "And hardening was given two months rather than two weeks, because the defects that matter here "
          "appear only when the system is exercised end to end."),

    ("h2", "2.6 Risk management"),
    ("p", "The risk register was maintained throughout. The table lists the risks that mattered, the "
          "mitigation planned and what actually happened."),
    ("tab", "Principal risks and outcomes.",
     ["Risk", "Impact", "Mitigation", "Outcome"],
     [
         ["Legacy hosts cannot run a modern agent", "Fleet coverage incomplete", "Compile a legacy Go 1.20 build with an identical action vocabulary", "Mitigated; the Windows 7 flavour exists and is built by an operator script"],
         ["Dual database divergence", "Windows and Docker behave differently", "One accessor for JSON columns, dialect-aware comparison, parity tests", "Mitigated; a parity test fails the build on JSON-text comparisons"],
         ["Automation causes an outage", "Production incident", "Two approvals, windows, freeze, rings, pre-checks and rollback", "Mitigated; gates are enforced server-side, not by the UI"],
         ["Tampered intelligence imported offline", "False negatives or poisoned data", "Ed25519 signature over the bundle, verified before write", "Mitigated; unsigned bundles are refused in production"],
         ["Tests pass without testing", "False confidence", "Revert proof for every new test, skip ratchet, execution counts", "Partially mitigated; see section 4.10"],
     ], [22, 18, 38, 22]),

    ("h2", "2.7 Technical environment"),
    ("p", "The development environment was Windows-native, which is unusual for this class of platform and "
          "is the reason the SQLite variant exists at all. The same repository builds and runs on Linux "
          "through Docker, and the agent cross-compiles for both."),
    ("tab", "Tools and versions.",
     ["Tool", "Version", "Role"],
     [
         ["Node.js", ">= 22.19.0", "Runtime floor for backend, frontend and tooling (undici requires it)"],
         ["TypeScript / Express", "5.9 / 4.x", "Language and HTTP API"],
         ["Prisma", "5.22", "ORM and migrations, two schema variants"],
         ["Next.js / React", "16.3.4 / 19", "Console application (App Router, proxy-based auth gate)"],
         ["HeroUI / Tailwind", "v3 / v4", "Component library and design tokens"],
         ["Go", "1.27 (module authority)", "Agent; a 1.20 toolchain builds the Windows 7 flavour"],
         ["SQLite / PostgreSQL", "bundled / 16", "Windows-native and container persistence"],
         ["Vitest / Playwright / Pester", "4.1.11 / 1.63 / 4.10.1", "Test runners, browser smoke, contract suites"],
     ], [18, 22, 60]),

    ("h2", "2.8 Installation and configuration"),
    ("p", "There are two supported installation paths and they share one philosophy: do the work in a "
          "script that can be read, refuse to start when a precondition is missing, and print the reason. "
          "The default Windows launcher is a development launcher and says so on every start; the "
          "production flag refuses to start unless the deployment is actually secure."),

    ("h3", "2.8.1 Windows-native installation"),
    ("p", "The launcher verifies Node, installs workspace dependencies from the root lockfile, prepares "
          "SQLite (generate client, apply migrations, seed), builds backend and frontend, then starts both "
          "processes. It backs up the database before migrating and keeps the last seven copies. "
          "Development mode uses production builds but does not set `NODE_ENV=production`, which gives "
          "realistic performance without pretending that a loopback HTTP deployment is a security "
          "boundary."),
    ("code", "powershell -ExecutionPolicy Bypass -File .\\run-windows.ps1\n"
             "# production: refuses without an https origin, strong secrets and TLS files\n"
             "powershell -ExecutionPolicy Bypass -File .\\run-windows.ps1 -Production"),

    ("h3", "2.8.2 Container installation and configuration"),
    ("p", "The Compose stack runs a migration job before the backend, so the API never starts against a "
          "schema it does not understand. A default `docker compose up` brings up PostgreSQL, the "
          "migration job, the backend and the frontend; Redis, MinIO and NATS sit behind the `full` "
          "profile, AWX behind `awx`, and the TLS terminator behind `tls`. NATS is present in that profile "
          "but is not wired to the application, which is stated so that a reader does not infer a message "
          "bus that does not exist."),
    ("code", "# development stack\n"
             "docker compose up --build\n\n"
             "# production: one public https origin, secrets generated, TLS provisioned\n"
             "sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh\n"
             "docker compose --profile full --profile tls up -d --build"),
    ("p", "Configuration is environment-first, then `backend/.env`, and a pre-set variable is never "
          "overwritten. The production rules are enforced, not recommended: `VMR_PUBLIC_URL` must be an "
          "absolute HTTPS bare origin, the JWT and enrolment secrets must be non-default and at least "
          "sixteen characters, the TLS files must exist and match, and the trust directory must hold the "
          "CA and command key material. The complete variable reference is in Appendix B."),

    ("h2", "2.9 Quality environment"),
    ("p", "Continuous integration is organised by workspace and by runtime, because the suites have "
          "genuinely different requirements. The backend job provisions a migrated SQLite database, "
          "generates the client, typechecks and runs Vitest. The frontend job typechecks, lints, runs its "
          "Node-only tests and builds. The agent job runs `go vet`, `go test` and cross-compiles for Linux "
          "and Windows. The `e2e-contract` job runs the five PowerShell suites, which need Windows and "
          "exclusive access to two ports. The `deployment-contract` job runs the root-level checks: "
          "Compose healthchecks, migration drift, chain verification and the documentation contract."),
    ("p", "Two details cost time to discover and will cost time again. Backend tests must run with "
          "`fileParallelism: false`: parallel workers share the audit chain and produce the same "
          "`prevHash`, which corrupts it and flakes the suite. And a test file must locate the repository "
          "from `import.meta.url`, never from `process.cwd()`, because the same file is collected by both "
          "the root and the workspace configuration, so a cwd-derived path has two different answers "
          "depending on which one ran it."),

    ("h2", "2.10 Conclusion"),
    ("p", "The environment was ordinary and the constraints were not: a Windows development machine, a "
          "fleet that includes unsupported operating systems, and a requirement that the platform work "
          "with every outbound connection closed. The method compensated with explicit gates: specify the "
          "refusal, keep one implementation per rule, prove every test by reverting the fix, and verify in "
          "the running system rather than in the build log."),
]
