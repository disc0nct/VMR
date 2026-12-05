BLOCKS = [
    ("h1", "Chapter 4: Testing and Validation"),

    ("h2", "4.1 Introduction"),
    ("p", "This chapter answers a single question: how would a reader know that the claims in Chapter 3 "
          "are true? It describes the verification strategy, the suites that implement it, the acceptance "
          "gate, the measurements taken and the limits of the verification itself. A report that lists "
          "only passing tests is a report that has not looked for the ways a test can pass without "
          "testing anything."),

    ("h2", "4.2 Verification strategy"),
    ("p", "The strategy has four levels, each answering a different question. Unit tests: is the rule "
          "correct? Integration: do the modules compose against a real database and HTTP surface? "
          "End-to-end: does the workflow complete? Contract: does the script an operator runs behave the "
          "way the documentation says it does?"),
    ("fig", "pyra", "The verification pyramid as implemented: unit and property tests at the base, integration and behavioural suites above, the PowerShell contract suites, and the ten end-to-end scenarios as the acceptance gate.", 4.5),
    ("p", "Two properties of this pyramid are unusual. The base is broad in file count but narrow in "
          "mocking: the backend suites run against a provisioned SQLite database rather than an in-memory "
          "fake, because most of the defects this project actually produced were database-shaped. And the "
          "top is not a browser suite: the acceptance gate drives the real API and the real database, "
          "while browser behaviour is covered by seven Playwright specifications (including axe "
          "accessibility checks and a guarded-fixture Ask AI panel smoke) and by manual review."),

    ("h2", "4.3 Inventory and tooling"),
    ("tab", "Test inventory.",
     ["Suite", "Size", "Runner", "What it covers"],
     [
         ["Backend unit and integration", "460 files", "Vitest 4.1.11 (Node)", "Domain modules, routes, workers, libraries, database behaviour"],
         ["Frontend behavioural", "109 files", "Vitest with a React hook host (no DOM)", "Components, hooks, state machines, rendering output"],
         ["Agent", "84 files", "go test", "Collectors, executor, redaction, dispatch table, wire format, OpenAPI contract"],
         ["End-to-end acceptance", "10 scenarios", "Vitest", "T01 to T10 against a provisioned database"],
         ["Browser", "7 specifications", "Playwright", "Console smoke, audit paging, posture and responsive actions, axe WCAG checks, Ask AI panel"],
         ["Live smoke", "1 script", "PowerShell", "A booted backend on port 3001, real HTTP, real devices"],
         ["Contract suites", "5 scripts", "Pester 4.10.1", "Backup/restore, agent build, Trivy sync, lifecycle, smoke contract"],
         ["Deployment contracts", "4 files", "Vitest and node --test", "Compose healthchecks, migration drift, chain check, documentation"],
         ["Browser smoke", "2 specs", "Playwright 1.63", "The console loads and authenticates; audit paging reaches the server"],
     ], [22, 12, 26, 40]),
    ("p", "The counts are file counts, not assertion counts: a rough proxy for surface area. What matters "
          "is whether the suite fails when the behaviour is removed, which is the subject of section 4.8."),

    ("h2", "4.4 What the suites prove"),
    ("p", "The base concentrates on the modules where a defect is both easy to introduce and expensive to "
          "discover in production: risk scoring and SLA derivation, version comparison across Debian, RPM "
          "and npm orderings, approval triggers, cron and time-zone window parsing, freeze intervals, "
          "rollout rings, blast-radius counting, the status vocabulary, the audit payload and package "
          "identity. Version comparison and window evaluation are also tested with generated inputs, "
          "because the failure modes live in the corners: an epoch separator, a revision suffix, a window "
          "that starts at 23:30 and ends at 02:30."),
    ("p", "Several of those tests exist because the same rule once existed twice. Risk scoring, package "
          "identity, evidence verdicts, the status vocabulary and the mirror directory resolver each had "
          "multiple implementations whose disagreements looked like data corruption, so the tests assert "
          "agreement between call sites, not only correctness of one function."),
    ("p", "Integration tests run against a database provisioned for the run. It is not a copy of `dev.db` "
          "and it is not created with `db push`: the provisioner applies the SQLite migration history to a "
          "throwaway file, seeds the rows the suites require and publishes an absolute `DATABASE_URL` to "
          "every worker. The absolute URL matters because Prisma resolves a relative `file:` URL against the "
          "schema path baked into the generated client, so the database would depend on which checkout "
          "generated the client, and the failure is quiet: `migrate deploy` reports migrations applied and "
          "the run then fails with `no such table: _prisma_migrations`."),

    ("h3", "4.4.1 The frontend hook host"),
    ("p", "The frontend suite runs in Node with no jsdom and no testing library. A small hook host mounts "
          "the real component, runs its state, effects, refs, memos, callbacks and cleanups, and returns "
          "the rendered element tree, so assertions on rendered text are behavioural. Two rules cost real "
          "debugging time. With fake timers the component must be rendered first, microtasks drained, then "
          "rendered again, because draining before the first render waits on a chain that has not started "
          "and every polling assertion passes vacuously. And the drain must count operations rather than "
          "wait a duration."),

    ("h3", "4.4.2 Browser smoke"),
    ("p", "Seven Playwright specifications are collected, named in an explicit list in the Playwright "
          "configuration rather than by glob, and a meta-test fails the frontend suite if a specification "
          "exists that the list does not name: the deferred list is empty, so no authored specification is "
          "allowed to exist without a runner. The first is the shallow smoke: load the console, "
          "authenticate, reach the findings queue, open a finding, and end with a valid audit chain. Its "
          "purpose is the class of defect no Node test can catch: a bundling error, a cookie attribute, a "
          "redirect loop. The second is the audit page's paging contract, which asserts that the total on "
          "screen is the server's own total rather than a count of what arrived. The remaining four drive "
          "posture actions through the real console, exercise the responsive tabs, and run axe accessibility "
          "checks over the finding actions and the console shell. The seventh is the Ask AI panel smoke: it "
          "drives the assistant against the guarded fixture transport, so the panel, its context preview and "
          "its action chips are exercised end to end without contacting a provider. The run is serial with no retries, "
          "because a retry would hide a deterministic selector defect behind a flaky label; the honest "
          "boundary is that seven specifications are still not a visual-regression "
          "suite — there are no screenshot baselines, only failure diagnostics."),

    ("h2", "4.5 The T01 to T10 acceptance gate"),
    ("p", "The acceptance gate is ten end-to-end scenarios that exercise the platform's promise from "
          "detection to rollback. They run against a provisioned database and the real API, and the gate "
          "is a required ten out of ten: a skipped scenario is a failure, not a pass."),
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
    ("code", "npx vitest run backend/tests/e2e/t01-t10.e2e.test.ts --reporter=verbose"),
    ("p", "Three scenarios encode design decisions rather than features. T07 proves the absence resolver: "
          "a finding must close when the package disappears, not only when a scanner reports it fixed. T08 "
          "proves that a refusal is an outcome with evidence, not a silent skip. T09 proves the "
          "two-approval rule end to end, including the intermediate state that a single-approval "
          "implementation would never produce."),

    ("h2", "4.6 Operational and documentation contracts"),
    ("p", "Operational scripts are code, and in this project they have historically been the least-tested "
          "code. A backup script that prints \"backup complete\" without writing a file, a restore that "
          "silently skips the chain check, an agent build for the wrong architecture: none is caught by a "
          "unit test. Five PowerShell suites address this; they do not read the scripts, they execute them "
          "against disposable fixtures and assert the outcome, including the failure paths."),
    ("p", "The **live smoke "
          "contract** (20 tests) copies the smoke script into a fake repository root, starts a stub backend "
          "and asserts the exit codes, the counted failures and the cleanup invariants; the **backup and "
          "restore contract** (20 tests) runs the real scripts against fixture databases, including a "
          "deliberately corrupted chain; the **agent build** and **Trivy sync contracts** run against "
          "byte-forged fixtures, the sync suite shadowing the network call so its assertions are "
          "behavioural rather than a grep; and the **Windows lifecycle contract** (13 tests) asserts that "
          "each fixture owns its ports exclusively, which is why it runs last and alone."),
    ("p", "The live smoke script is the most important of these, and its result is not a printed line a "
          "human interprets: it is a process exit code, zero only when failures, errors and missing steps "
          "are all zero, one when a step or assertion failed, and two when the script aborted before it "
          "could judge. A declared step that never ran is counted as missing, so the script cannot print "
          "\"N passed, 0 failed\" over a failure. Releasing the test port once took 197.7 seconds because "
          "the implementation probed every node process; after the fix it takes about 0.1 seconds, and the "
          "counter is published so a regression shows up as a number rather than only as a slow run."),
    ("p", "One suite does not test code at all; it tests the prose. It runs `git check-ignore` for the "
          "rules the documentation claims, executes the shipped production launcher in a temporary root to "
          "prove the refusal happens before any install, parses the PowerShell parameter blocks behind "
          "every documented flag, and exercises the real CLI dispatch behind every documented command."),
    ("p", "A separate workflow covers the dependencies themselves, because an advisory feed is not the "
          "application and an outage there must not look like a regression. Production `npm audit` blocks "
          "only on critical advisories and always uploads the complete JSON, `govulncheck` runs against the "
          "Go floor declared in `go.mod`, and the SBOMs stay separate scoped inventories: npm's CycloneDX "
          "output, the Trivy filesystem report and each image report are not merged into one fleet claim. "
          "The image gate fails only on a critical OS finding that has a fixed version, because an unfixed "
          "critical finding is reported and triaged, not hidden behind a red build."),
    ("p", "Two further contracts are generated rather than written by hand. The HTTP surface is published "
          "as a generated OpenAPI document produced from the mounted routes, a check gate fails the build "
          "when the document drifts from the routes, and the agent carries a contract test against the same "
          "document — so the wire format has one machine-readable source instead of three restatements. And "
          "because the second database dialect otherwise rests on static parity tests, a local PostgreSQL "
          "harness applies the migration history to a real server and exercises it end to end."),

    ("h2", "4.7 Isolation and the destructive gate"),
    ("p", "Three mechanisms keep the suite honest about what it is touching. **Per-run databases are "
          "reaped by age**: one checkout accumulated 106 files and 368 megabytes before a setup step began "
          "sweeping test-database-shaped files older than twenty-four hours, with an allowlist by shape and "
          "an unreadable directory reported rather than treated as \"nothing to do\". **Destructive suites "
          "refuse rather than skip**: the settings reset test derives its target from the provisioner, "
          "throws on an unrecognised one including any `dev.db`, and asserts that every destructive case it "
          "declared executed, because a silent skip is how a green run once lost the wipe. And **test input "
          "is redirected, never written into the operator's tree**: mirror content points at a temporary "
          "directory under the test environment only, while the agent binaries stay pinned to the real "
          "distribution directory through a narrower seam."),

    ("h2", "4.8 Proving that a test can fail"),
    ("p", "This is the part that matters most, because the most expensive defect class here has not been a "
          "bug in the product. It has been a test that passes with the fix absent. The rule is mechanical: "
          "revert the fix, run the suite, observe the failure, then restore — byte-exact, because a shell "
          "redirection once corrupted a file and silently invalidated the proof."),
    ("tab", "Ways a test passes without testing, and the countermeasure used.",
     ["Failure mode", "Why it passes", "Countermeasure"],
     [
         ["Negative claim with no positive control", "\"No poller ran\" is true if the poller never started", "Establish the thing exists, then assert its absence"],
         ["Assertion on source text", "The substring exists even if the behaviour does not", "Assert on rendered output or on an executed effect"],
         ["Removed hook", "A teardown wired to a hook the runner no longer calls is green forever", "Assert the teardown ran, not that it was registered"],
         ["Mocked failure injection", "An error from a mocked module is reported as a test error even when production catches it", "Inject with a spy at the call the production code makes"],
         ["Spy on a static import", "The spy does not reach the binding the module actually uses", "Inject at the boundary the code calls, or use a real dependency"],
         ["Vacuous polling assertion", "Draining timers before the first render waits on nothing", "Render, drain a count, render again, unmount"],
         ["Zero discovered tests", "A suite that aborts its own preflight reports success with no tests", "Assert count greater than zero and skipped equals zero"],
         ["Conditional skip", "A guard that returns early reports the file as passed", "Refuse instead of skip; ratchet the pre-existing skip count"],
     ], [26, 46, 28]),
    ("p", "The backend contains a population of pre-existing conditional skips, most of them guards for "
          "optional external services. A ratchet records that population and fails when it grows; it does "
          "not pretend the skips are good. A new guard that reaches for `isDbAvailable()` is expected to "
          "migrate to `requireDb()` instead, because a test that quietly declines to run is "
          "indistinguishable from a test that passed."),
    ("p", "Timeouts are treated the same way. No Vitest configuration sets a global `testTimeout`, "
          "deliberately: a hung test must fail, and a raised ceiling hides the handler that occupies a "
          "request for twenty seconds. Files that do real I/O in a loop declare their own budget with the "
          "measured number in the comment."),

    ("h2", "4.9 Field validation and measurements"),
    ("p", "Laboratory tests use fixtures the author controls; field validation uses hosts the author does "
          "not, and it found defects no fixture had produced. The field records document iterative rounds "
          "across a Linux distribution, Windows 10 and Windows 7, at twenty-host scale per platform and "
          "then at sixty. The findings were concrete: a package manager's shim directory was not "
          "inventoried, so installed applications were invisible; a detection pass lagged behind a second "
          "software wave; an offline Windows 7 host could only be managed by the push queue."),
    ("p", "One limitation is stated with the same clarity. The latest hardening round exists as a runbook "
          "requiring Vagrant and fleet access, and it was not executed from the build machine used for this "
          "report. A checklist is not a result."),
    ("tab", "Measured behaviour.",
     ["Measurement", "Result", "Conditions and consequence"],
     [
         ["Audit verification, 50,000 events", "about 150 ms", "Quiet machine; the endpoint's ceiling is 15,000 ms"],
         ["Audit verification, 106,000 events", "about 3.4 s", "Loaded box; the reason a budget is reported rather than assumed"],
         ["Inventory payload", "about 23 MB", "A real Trivy scan on Windows; the reason for the 25 MB pre-parser"],
         ["Port release after the smoke test", "about 0.1 s", "Quiet machine; 197.7 s before the per-process probing was replaced"],
         ["End-to-end acceptance suite", "10 of 10", "Required gate; a skip counts as a failure"],
     ], [30, 20, 50]),
    ("p", "The audit chain is therefore cheap enough to verify on demand, which is what makes the "
          "\"verify before restore\" gate practical; and the expensive parts of the suite are expensive "
          "because they exercise the real thing."),

    ("h2", "4.10 Threats to validity"),
    ("ul", [
        "**Construct validity.** The tests assert the behaviour the design intended. If the design "
        "misunderstood the domain, the tests confirm the misunderstanding.",
        "**Fixture and environment bias.** The end-to-end scenarios use synthetic CVEs, and the primary "
        "environment is Windows with SQLite: PostgreSQL is exercised by migration and parity tests, not by "
        "a full end-to-end run.",
        "**Browser and field coverage.** Seven Playwright specifications are not a "
        "visual-regression suite, and the fleet rounds cover tens of hosts, not thousands or an adversary "
        "evading the agent.",
        "**Tests that cannot fail.** The countermeasures in section 4.8 reduce this class but do not "
        "eliminate it; the only reliable detection is the revert proof, applied honestly.",
    ]),

    ("h2", "4.11 Conclusion"),
    ("p", "The verification strategy is broad at the bottom, honest at the top and mechanical about its "
          "own failure modes. The important result is not the count of passing tests but that the suite has "
          "been made to fail on purpose, and that the failures changed the design: the absence resolver, "
          "the append-only audit gate, the two-approval intermediate state and the refusal semantics all "
          "exist because something was observed to be wrong."),
]
