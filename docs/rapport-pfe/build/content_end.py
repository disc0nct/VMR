BLOCKS = [
    ("h1", "General Conclusion"),

    ("p", "This report set out to build the machine that turns a vulnerability queue into decisions, and "
          "decisions into evidence. The result is VMR, an on-premise platform that discovers hosts, "
          "inventories their software, detects vulnerabilities offline, orders them by a risk model "
          "explicit enough to argue with, remediates them through a governed pipeline, and proves what "
          "happened in a hash-chained audit trail."),
    ("p", "The work is best judged against the six objectives stated in the introduction. The table states "
          "what was achieved, what it cost, and where the boundary of the claim lies."),
    ("tab", "Objectives and outcomes.",
     ["Objective", "Outcome", "Evidence", "Boundary"],
     [
         ["Discover and inventory without a runtime", "Single static Go agent for Windows 10/11/Server, Windows 7 (legacy build) and Linux deb/rpm", "T01, T02, agent suites", "Agent-managed hosts only; no agentless discovery without an adapter"],
         ["Detect offline, including patch level", "Local Trivy database plus KB and MSRC resolution", "T01, T02, correlation suites", "Package and KB level; no network-service scanning in the core"],
         ["Prioritise with a defensible model", "One weighted formula, one implementation, deterministic ordering, derived SLA", "T03, risk property tests", "Weights are a documented judgement, not a fitted model"],
         ["Remediate through enforceable governance", "Approval, two-approval rule, window, freeze, ring, blast radius, pre-check, verification, rollback", "T04 to T10, gate suites", "One process, one database; no horizontal scaling"],
         ["Prove every action", "Pre/post evidence with per-file hashes, hash-chained audit, independent verifier", "T06, chain suites, restore contract", "No external anchoring of the chain head"],
         ["Operate on-premise and air-gapped", "Windows-native SQLite, Compose with PostgreSQL, signed offline bundles and mirrors", "Deployment contracts, bundle tests", "Intelligence freshness is bounded by the last import"],
     ], [22, 34, 22, 22]),

    ("h2", "What the project demonstrates"),
    ("p", "**Governance has to be executable.** Every control that mattered is a refusal in code: a "
          "dispatch that returns 423 during a freeze, an approval that does not count twice, a "
          "verification that does not trust an exit code, an audit append that rolls the mutation back "
          "when it fails. A policy document that describes these controls is not a control; it is a "
          "statement of intent that survives as long as the person who wrote it is in the room."),
    ("p", "**The unglamorous parts are the product.** Detection is a solved problem in the open-source "
          "ecosystem, and this platform uses a good open-source detector rather than writing one. What was "
          "not solved, in the environments this project targets, was the distance between a finding and a "
          "provable remediation. That distance is made of prioritisation, approval, windows, evidence and "
          "audit, and it is where almost all of the engineering effort went."),
    ("p", "**Verification is a design activity.** The most valuable defects found during this work were "
          "found by tests that were made to fail on purpose, and the most expensive ones by tests that had "
          "been passing for the wrong reason. A suite is not evidence until someone has tried to break it."),

    ("h2", "What was difficult"),
    ("p", "The dual-database strategy was more expensive than expected. SQLite and PostgreSQL differ in "
          "ways that do not appear in a schema diff: JSON columns, relative path resolution, migration "
          "behaviour and the semantics of a text comparison. Each difference produced at least one defect "
          "whose symptom appeared far from its cause, and the conclusion is not that the strategy was "
          "wrong but that it needs a parity test per difference rather than a paragraph of documentation. "
          "The agent was the second surprise: the constraint that produced it (a fleet including Windows 7) "
          "also constrained every later decision, from the wire format to the build pipeline."),
    ("p", "The third was the test suite itself. Building a suite that can be trusted took longer than "
          "building the features it verifies, because every mechanism that makes a test convenient (mocks, "
          "parallel workers, relative paths, conditional skips) turned out to have a failure mode that "
          "produces green."),

    ("h2", "Personal assessment"),
    ("p", "The internship produced a platform I would be willing to operate on a small estate, with the "
          "limitations of section 3.15.1 stated to whoever operates it. It is not a commercial product: only "
          "one of its deployment shapes scales beyond a single host, it has no high-availability story, and "
          "its detection scope is deliberately narrower than a commercial scanner's. What it does have is a "
          "governance model that is enforced rather than described, and an audit trail that can be checked by "
          "someone who does not trust the application that wrote it."),
    ("p", "The most transferable lesson is about boundaries. Almost every serious defect in this project "
          "came from a rule that existed in two places, a path that had two answers, or a failure that had "
          "two representations. The fixes were rarely clever; they were usually the removal of a second "
          "implementation."),

    ("h2", "Future work"),
    ("p", "The following work is ordered by the value it would add to the platform as it stands, not by "
          "the interest of the engineering."),
    ("tab", "Future work.",
     ["Area", "Work", "Why it matters"],
     [
         ["Audit", "Anchor the chain head to an external timestamp authority or a second system", "Closes the gap between tamper-evident and externally witnessed"],
         ["Scale", "Separate the workers from the API with a durable claim protocol; add high availability", "Allows horizontal scaling without breaking the single-writer audit sequence"],
         ["Detection", "First-class network scanning, and container image scanning at scale", "Covers appliances, unmanaged hosts and the container estate under the same governance"],
         ["Intelligence", "Signed delta bundles for air-gapped sites", "Reduces the staleness window without requiring connectivity"],
         ["Remediation", "Package-manager-native rollback snapshots and a tested downgrade per ecosystem", "Makes rollback reliable beyond the cases exercised today"],
         ["Console", "Visual-regression baselines and a full WCAG 2.2 AA audit", "Playwright now gates behaviour and axe checks; pixels and full conformance are not yet gated"],
     ], [16, 48, 36]),


    ("h1", "References"),

    ("p", "Sources are cited in the text by name where they are used (CISA KEV, EPSS, NVD, MSRC, RFC 6238, "
          "RFC 7519, and so on). This list gathers the standards, specifications and project documentation "
          "that the design depends on, with the canonical location of each. Vendor documentation was "
          "consulted for the versions pinned in section 2.7."),
    ("ol", [
        "NIST, *SP 800-40 Rev. 4: Guide to Enterprise Patch Management Planning*, 2022. https://csrc.nist.gov/pubs/sp/800/40/r4/final",
        "NIST, *SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations*, 2020. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        "ISO/IEC, *ISO/IEC 27001:2022 — Information security management systems — Requirements*, 2022.",
        "Center for Internet Security, *CIS Critical Security Controls v8.1*, 2024. https://www.cisecurity.org/controls",
        "FIRST, *Common Vulnerability Scoring System v3.1: Specification Document*, 2019. https://www.first.org/cvss/v3-1/specification-document",
        "CISA, *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "FIRST, *Exploit Prediction Scoring System (EPSS)*. https://www.first.org/epss/",
        "NIST, *National Vulnerability Database*. https://nvd.nist.gov/",
        "Microsoft, *Security Update Guide and the Microsoft Security Response Center*. https://msrc.microsoft.com/update-guide",
        "IETF, *RFC 7519: JSON Web Token (JWT)*, 2015. https://www.rfc-editor.org/rfc/rfc7519",
        "IETF, *RFC 6238: TOTP — Time-Based One-Time Password Algorithm*, 2011. https://www.rfc-editor.org/rfc/rfc6238",
        "IETF, *RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile*, 2008. https://www.rfc-editor.org/rfc/rfc5280",
        "IETF, *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3*, 2018. https://www.rfc-editor.org/rfc/rfc8446",
        "OWASP, *Application Security Verification Standard 4.0.3*, 2021. https://owasp.org/www-project-application-security-verification-standard/",
        "OWASP, *Top 10 (2021)*. https://owasp.org/www-project-top-ten/",
        "Aqua Security, *Trivy documentation*. https://trivy.dev/latest/docs/",
        "Prisma, *Prisma ORM documentation (version 5)*. https://www.prisma.io/docs",
        "Vercel, *Next.js documentation (version 16)*. https://nextjs.org/docs",
        "HeroUI, *HeroUI v3 documentation*. https://www.heroui.com/docs",
        "Tailwind Labs, *Tailwind CSS v4 documentation*. https://tailwindcss.com/docs",
        "OpenJS Foundation, *Express documentation*. https://expressjs.com/",
        "The Go Authors, *The Go Programming Language Specification*. https://go.dev/ref/spec",
        "Red Hat, *Ansible Automation Platform and AWX Project documentation*. https://ansible.readthedocs.io/projects/awx/en/latest/",
        "osquery, *osquery documentation*. https://osquery.readthedocs.io/",
        "CIS, *Lynis — Security auditing tool for Linux, macOS and Unix*. https://cisofy.com/lynis/",
        "Vitest, *Vitest documentation*. https://vitest.dev/",
    ]),


    ("h1", "Appendix A: API Surface"),

    ("p", "All routes are mounted under `/api/v1`. Reads require authentication unless "
          "`VMR_PUBLIC_READ=true`; writes require a write role. Agent routes additionally accept device "
          "identity through the pinned certificate fingerprint. The table lists representative endpoints, "
          "not every alias."),
    ("tab", "Representative API endpoints.",
     ["Base path", "Method and path", "Purpose"],
     [
         ["/auth", "POST /login, POST /mfa/setup, POST /mfa/enable", "Password and TOTP; returns an eight-hour session token"],
         ["/auth", "POST /enroll-token, POST /enroll", "Mint a single-use fifteen-minute token; submit a CSR and receive the certificate"],
         ["/devices", "GET /", "List devices with check-in state and finding counts"],
         ["/devices", "POST /:id/inventory, POST /:id/heartbeat", "Ingest an inventory (25 MB pre-parser); record liveness and agent version"],
         ["/devices", "POST /:id/posture", "Ingest a posture audit result"],
         ["/findings", "GET /", "Query findings with filters and deterministic ordering"],
         ["/findings", "POST /:id/triage, POST /bulk", "Set status, assignee and justification; bulk triage with per-row results"],
         ["/remediations", "POST /", "Create a task; evaluates approval and gate preview"],
         ["/remediations", "POST /:id/approve, POST /:id/schedule", "Record an approval; schedule a task explicitly"],
         ["/remediations", "POST /:id/result, POST /:id/verify", "Ingest the agent result; run the post-check against reported state"],
         ["/remediations", "POST /:id/rollback, GET /counts, GET /breaker", "Execute the reversal recipe; queue counts and breaker state"],
         ["/policies", "GET /, POST /, PATCH /:id, DELETE /:id", "Policy administration"],
         ["/scans", "POST /trigger", "Request a scan for a device or group"],
         ["/reports", "GET /compliance, GET /compliance/pdf", "Period compliance report in JSON and PDF"],
         ["/reports", "GET /evidence/bundle.zip, GET /export/csv, GET /trends", "Evidence bundle, exports and aggregates"],
         ["/reports", "GET /schedule, PUT /schedule, POST /schedule/run", "Per-tenant daily or weekly report delivery over SMTP"],
         ["/audit", "GET /, GET /verify, GET /checkpoints, POST /checkpoints/run", "Event query, full-chain verification and signed checkpoint attestation"],
         ["/integrations", "GET /providers, POST /awx/dispatch, POST /tickets/:findingId", "Adapter discovery, delegated execution and Jira/ServiceNow ticket links"],
         ["/intel", "POST /import, GET /status", "Signed offline bundle import and freshness"],
         ["/agent", "GET /install.ps1, GET /download/:file", "Installers and signed artefacts"],
         ["/agent", "GET /trivy/db, GET /msu/:kb", "Offline detection and patch mirrors"],
         ["/posture", "GET /findings, POST /devices/:id/audit-request", "Posture findings and audit requests"],
         ["/users", "GET /, POST /, PATCH /:id", "User administration and role changes"],
         ["/settings", "GET /, PUT /, POST /reset", "Platform settings and the destructive reset"],
         ["/settings", "GET /integrations, PUT /integrations/:provider, POST /vault/rotate", "Vault-backed integration credentials and key-ring rotation"],
         ["/ai", "GET/PUT /config, GET/PUT/DELETE /credentials, POST /chat, POST /test", "Read-only Ask AI assistant: tenant flags, encrypted provider credentials, SSE answers over a record pointer"],
         ["/ai", "GET /models, GET /context-preview, GET/POST/DELETE /threads, GET/PUT/DELETE /pricing, GET /usage", "Model discovery, field-name context preview, opt-in encrypted threads, aggregate usage and administrator-set rates"],
     ], [16, 42, 42]),

    ("h1", "Appendix B: Configuration Reference"),

    ("p", "Configuration is read from the environment first, then from `backend/.env`; a variable already "
          "set in the environment is never overwritten. The production column states the rule enforced at "
          "boot, not a recommendation."),
    ("tab", "Deployment, identity and evidence.",
     ["Variable", "Default", "Production rule"],
     [
         ["NODE_ENV / VMR_DEPLOY_MODE", "development", "Must be exactly production; near-misses refused"],
         ["VMR_PUBLIC_URL", "http://localhost:3001 in development", "Absolute https bare origin, no credentials, path or query"],
         ["CORS_ORIGIN", "loopback only", "Adds remote origins; a disallowed origin receives 403"],
         ["JWT_SECRET, ENROLL_TOKEN_SECRET", "development placeholders", "Non-default, at least 16 characters"],
         ["VAULT_MASTER_KEY", "—", "64 hex characters; never derived from JWT_SECRET"],
         ["VAULT_KEYS, VAULT_ACTIVE_KEY_ID", "—", "Versioned AES-256-GCM ring; when set it is authoritative and every entry is validated"],
         ["TLS_CERT_PATH, TLS_KEY_PATH", "—", "Files must exist, match, be unexpired and cover the host"],
         ["VMR_CA_DIR", "<backend>/data/pki", "Must contain ca.crt, ca.key and commands.ed25519.json"],
         ["VMR_PUBLIC_READ / TRUST_PROXY", "false / false", "Public reads unset or false; trust proxy only behind a rewriting proxy"],
         ["DATABASE_URL", "SQLite file in development", "PostgreSQL connection string in production"],
         ["EVIDENCE_ROOT, S3_ENDPOINT, S3_BUCKET", "local path / — / —", "Local tree is authoritative; S3 is an optional mirror"],
     ], [28, 30, 42]),
    ("tab", "Detection, intelligence and cadence.",
     ["Variable", "Default", "Notes"],
     [
         ["REDIS_URL", "redis://redis:6379", "Realtime fan-out only; not required for correctness"],
         ["INTEL_PUBLIC_KEY", "trust material", "Verifies offline bundle signatures"],
         ["VMR_ALLOW_UNSIGNED_BUNDLES", "unset", "Only the exact string 1 opens the bypass; development only"],
         ["MSRC_DISABLED", "unset", "Disables the Microsoft patch metadata refresh"],
         ["EPSS_REFRESH, EPSS_REFRESH_INTERVAL_MS", "enabled, 86400000", "Daily backfill; bounded to 60000 to 2592000000"],
         ["SLA_CHECK_INTERVAL_MS", "3600000", "Set 60000 for production freshness; off disables"],
         ["RISK_MODEL_V2", "off", "Only 1 or true enables exposure-aware scoring; read at call time"],
         ["AUDIT_CHECKPOINT_INTERVAL_MS", "900000", "Signs contiguous UTC audit windows; off disables"],
         ["REPORT_SCHEDULER_INTERVAL_MS", "300000", "Delivers due per-tenant reports; off disables"],
         ["TICKETING_WEBHOOK_SECRET, JIRA_*, SERVICENOW_*", "—", "Inbound ticket webhooks and outbound links; credentials are vault-backed"],
         ["AWX_URL, AWX_TOKEN, AWX_TEMPLATE_ID", "—", "Delegated execution; unset falls back to agent push"],
         ["WEBHOOK_SECRET", "—", "Outbound webhook HMAC; required when a webhook is configured"],
         ["VMR_AI_DISABLED", "unset", "Operator kill switch for Ask AI chat/test and visibility; the tenant flags cannot override it"],
         ["VMR_AI_EGRESS_ALLOWLIST, VMR_AI_LOCAL_ORIGINS", "—", "Exact hostnames / scheme-host-port origins the pinned egress guard may dial"],
         ["VMR_AI_ALLOW_LOCAL_EGRESS", "unset", "Only the exact string 1 permits a local provider endpoint, with an allowlisted origin"],
         ["VMR_AI_* (provider fallback)", "—", "Optional deployment-managed provider/model/key fallback; never persisted by the AI module"],
         ["REMEDIATION_BREAKER_*", "0.3, 10, 3, 1800000", "Rate (a fraction, not a percentage), sample, consecutive failures, auto-reset"],
     ], [30, 28, 42]),

    ("h1", "Appendix C: Action Catalogue"),

    ("p", "The action vocabulary is closed at twenty actions, and each one is implemented on both sides of "
          "the wire, validated against a schema and covered by a contract test. The table details six "
          "representative actions with the parameters, checks and reversal shown in the canonical form "
          "used by the command envelope."),
    ("tab", "Representative actions: parameters, checks and reversal.",
     ["Action", "Parameters", "Pre-check", "Post-check", "Rollback"],
     [
         ["pkg_update", "package, targetVersion, ecosystem", "Disk, manager availability, package present, package mutex", "Installed version at or above target", "Downgrade to the observed pre-remediation version"],
         ["patch_install", "kb, rebootRequired", "Disk, KB absent, KB catalogued", "KB present in the installed patch list", "`wusa /uninstall` for the recorded KB"],
         ["software_remove", "package, purge", "Installed, not the running kernel unless explicitly allowed", "Package absent from inventory", "`snap revert` for a snap; no automated inverse for a native removal"],
         ["service_disable", "service", "Service exists and is running", "Stopped, start type disabled", "`rollback: true` restores the start type and starts it"],
         ["config_hardening", "script or registry key, expectedHash", "Target exists and the hash matches the baseline", "Content or value hash equals the expected value", "No typed inverse; parameters recorded for manual recovery"],
         ["system_reboot", "delaySeconds, message", "No conflicting task, approval and window present", "Boot identifier changed and the host checks in", "None; refused by the rollback route"],
     ], [16, 24, 22, 20, 18]),

    ("h1", "Appendix D: Operational Commands"),

    ("p", "The commands below are the ones an operator uses in normal operation. Every one is exercised by "
          "a contract suite or by the documentation contract, which executes the shipped script rather "
          "than searching its source."),
    ("tab", "Lifecycle and verification commands.",
     ["Task", "Command"],
     [
         ["Start (development)", "powershell -ExecutionPolicy Bypass -File .\\run-windows.ps1"],
         ["Start (production)", "powershell -ExecutionPolicy Bypass -File .\\run-windows.ps1 -Production"],
         ["Stop", ".\\stop-windows.ps1"],
         ["Rebuild both sides", "powershell -File .\\scripts\\rebuild.ps1"],
         ["Build without restarting", "powershell -File .\\scripts\\rebuild.ps1 -BuildOnly"],
         ["Docker production stack", "sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh"],
         ["Verify the audit chain", "npx tsx backend/scripts/chain-check.ts"],
         ["Back up (full zip)", "powershell -ExecutionPolicy Bypass -File backend/scripts/backup-windows.ps1"],
         ["Restore (dry run)", "powershell -ExecutionPolicy Bypass -File backend/scripts/restore-windows.ps1 -BackupZip <zip> -DryRun"],
         ["Provision the test database", "npm run test:provision"],
         ["Run the acceptance gate", "npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose"],
         ["Run the live smoke", "powershell -ExecutionPolicy Bypass -File backend/e2e-test.ps1"],
     ], [30, 70]),
    ("tab", "Agent, mirror and CLI commands.",
     ["Task", "Command"],
     [
         ["Build the agent", "cd agent/supervisor; go build -o vmr-agent.exe ."],
         ["Build the Windows 7 flavour", "use the Go 1.20 toolchain at C:\\tools\\go-1.20.14 (see run-windows.ps1)"],
         ["Enrol a host", "./vmr-agent -server https://vmr.local -tokenEnv VMR_ENROLL_TOKEN"],
         ["Sync the Trivy mirror", "powershell -File .\\scripts\\sync-trivy.ps1"],
         ["Sync posture tooling", "powershell -File .\\scripts\\sync-posture.ps1"],
         ["Build all agent artefacts", "powershell -File .\\scripts\\build-agents.ps1"],
         ["CLI smoke", "node vmrctl.js login admin@vmr.local Admin123!  then  node vmrctl.js status"],
     ], [30, 70]),

    ("p", "A reader who wants to challenge the report should start with section 4.8 (proving that a test "
          "can fail) and section 4.10 (threats to validity). Those two sections state where the evidence "
          "is weakest, which is the most useful thing a report can tell its reviewer."),
]
