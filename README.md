# VMR

**Find what's exposed. Fix what matters. Prove it stayed fixed.**

VMR is a self-hosted vulnerability management and remediation platform for Windows and Linux fleets. It keeps a current inventory of every managed host, turns scanner output and Microsoft patch data into prioritised findings, and gives operators a guarded workflow for fixing them: approve, schedule, execute, verify, and roll back.

Everything runs on infrastructure you control. There is no cloud control plane and no inbound connection to managed hosts. Vulnerability intelligence, package mirrors, auditor payloads and remediation playbooks can all be supplied locally, including signed intelligence bundles, so the platform is designed to run on networks that never reach the internet.

---

## Why VMR

- **One queue instead of five spreadsheets.** Inventory, vulnerabilities, end-of-life software, hardening failures and remediation tasks all point back to the host they belong to.
- **Prioritisation you can defend.** A finding's risk reflects known exploitation, exploit prediction, and whether the vulnerable service is actually reachable, not just its CVSS number.
- **Fixes happen on the host, with guardrails.** Patch, update, remove, harden, reboot or roll back through signed commands that the agent verifies before anything runs.
- **Evidence over assurances.** Execution results are signed by the device, changes land in a hash-chained audit log, and the console says plainly what was proven versus what an operator merely reported.
- **Built for constrained networks.** No external fonts, scripts or CSS in the console, no mandatory third-party service, and offline update paths for the pieces that need fresh data.

---

## What the platform does

### Inventory you can trust

The VMR agent runs on each managed host and reports its operating system and build, installed packages, listening ports, running services, and pending reboot state. Hosts appear in the console as soon as they enrol. The device page brings the whole picture together: hardware, software, exposed services, vulnerability history, posture audits, and recent actions.

Operators can add context the machine cannot know: owner, environment, and whether the asset is internet-facing. That context feeds risk scoring and reporting.

### Detection across the whole host

- **Operating system packages** are scanned with Trivy, which the agent provisions and keeps current through the platform's signed mirror.
- **Language dependencies** (npm, pip, gem) are scanned alongside system packages.
- **Windows patch state** is correlated with the Microsoft Security Response Centre catalogue and the host's installed KBs, so a missing update is reported as a real gap rather than a generic CVE.
- **Network scanners can contribute too.** Greenbone/OpenVAS findings can be imported and mapped onto the same hosts.
- **Rescans close the loop.** A fresh inventory removes findings that no longer apply, and can automatically verify a remediation that has already taken effect.

### Prioritisation that reflects reality

Risk combines CVSS severity with CISA's Known Exploited Vulnerabilities catalogue, EPSS exploit prediction, asset criticality, and internet exposure. A critical CVE on an isolated host is not treated the same as one on an internet-facing server.

Policies assign SLA windows and due dates. The findings queue is ordered by KEV status, risk and SLA, and can be filtered by group, device, severity, status, risk or KEV, with bulk actions for working a set together. Every finding carries a lifecycle state from open through triage, approval, in progress, and verified, with explicit operator outcomes such as false positive or accepted risk.

### Remediation with guardrails

Every change is a task: approve it, schedule it, watch it execute, verify it, and roll it back if needed. Supported actions include package updates, Windows updates, software removal, service disabling, registry and firewall changes, configuration hardening, sandboxed scripts, snapshots, and reboots.

What keeps that safe:

- **Prechecks can refuse a change before it starts.** For example, insufficient free disk space blocks a patch instead of failing halfway through.
- **High-risk work can require two people.** KEV findings and critical assets can require a second approval, and the same person can never count twice.
- **Change controls are enforced at dispatch.** Maintenance windows, change freezes, exclusions, and duplicate-task suppression all apply before a command is minted.
- **Commands are signed.** The agent rejects any instruction whose Ed25519 signature, action or nonce cannot be verified.
- **Results are signed by the device.** The console distinguishes machine-attested evidence from an operator-typed claim, and only the former counts as proof.
- **Post-checks and subsequent scans confirm the outcome.** A fresh inventory can close a task that is already fixed.
- **Rollback is part of the workflow**, not a manual afterthought.

### Configuration posture

Hardening is audited alongside vulnerabilities. Lynis runs on Linux hosts daily and on demand; Apotrope scores CIS controls on Windows 10 21H2 and Windows 11. Both tools run read-only, their machine-readable reports are ingested into the console, and the platform never executes their suggested fix commands. Unsupported operating system builds report an explicit skip instead of a misleading pass.

### End-of-life tracking

The Lifecycle view tracks operating systems and software through end of life, including approaching dates, grace periods, extended support, and approved exceptions. An unsupported system stays visible as accepted risk rather than quietly disappearing from the report.

### Reporting and compliance

The Reports area produces executive summaries with compliance, SLA, CIS, MTTR, automation and recurrence metrics; per-period compliance records with a hash for each report; downloadable PDF reports; and evidence bundles for a device. Daily and weekly report emails can be scheduled through your own SMTP relay.

### Integrations and automation

- **SIEM and webhooks:** HMAC-signed deliveries, with CEF formatting for SIEM consumers.
- **Ecosystem connectors:** Wazuh, Grafana, OCS Inventory, GLPI, Greenbone/OpenVAS, and Tactical RMM.
- **Ticketing:** Jira and ServiceNow ticket links, plus GLPI ticket creation. Inbound ticket status is recorded, but it never closes a finding on its own; the findings lifecycle stays authoritative.
- **Orchestration:** signed Ansible playbooks with dry-run support, and an optional AWX bridge for existing automation estates.
- **Automation:** scheduled scanning, automatic remediation policies, and a command-line client (`vmrctl`) for scripting and smoke checks.

### A tamper-evident audit trail

Changes are recorded as append-only audit events, each hashing the previous one. The chain can be verified from the console, after a restore, or from the command line, and the verifier checks both content and linkage. If the trail behind a verdict is incomplete, the console says so instead of reporting a clean chain.

### Operations

The Status page shows live process, worker, queue and scan telemetry. Command delivery is long-poll based, so a command typically reaches an online agent within about a second; an offline host simply picks its work up when it reconnects. Multiple API replicas can run behind a reverse proxy with PostgreSQL as the source of truth, and Redis and S3-compatible storage are optional additions for shared realtime state and evidence.

### A read-only assistant

An optional assistant answers questions about the finding or device in front of you and explains how to use the platform. It is deliberately read-only: it cannot create tasks, change findings, policies or scans, or send commands to an agent.

History is off by default and stays in the browser. A tenant admin can enable it, after which each user opts in per conversation to encrypted, owner-only threads retained for 30 days. There is no admin-browsable transcript.

The assistant works with hosted and local models: OpenAI, Anthropic, Gemini, OpenRouter, NVIDIA NIM, OpenCode, Ollama, vLLM, LM Studio, or a custom OpenAI-compatible endpoint. Admins choose the provider, key, endpoint, feature toggles, context policy and monthly token cap. Context can be off, metadata-only or full; off sends no record data, though the user's message still reaches the provider. `VMR_AI_DISABLED=1` turns the assistant off for the whole deployment.

---

## How it fits together

| Component | Role | Where it runs |
|---|---|---|
| **Console** | The browser interface: dashboards, findings, approvals, reports, audit | Server, port 3000 |
| **Platform server** | API, workers, policy engine, audit chain, database | Server, port 3001 |
| **Agent** | Inventory, posture audits, signed command execution | Every managed host |
| **Optional services** | Redis for shared realtime state, MinIO/S3 for evidence, SMTP for reports | Your infrastructure |

Agents only make outbound connections. They enrol with a one-time token, receive an X.509 identity, long-poll for work, and keep results on disk through a network outage so nothing is lost between retries. A legacy agent build covers Windows 7 and Server 2008 R2 fleets from the same source.

---

## Deployment options

- **Windows-native.** One launcher installs, migrates, builds and starts the console and server with SQLite. No WSL, Linux or Docker required.
- **Docker Compose.** PostgreSQL, the API and the console, with optional profiles for Redis/MinIO, TLS termination, and a local AWX instance.
- **Linux installer.** `setup-onprem.sh` provisions a production deployment with generated secrets, TLS material and health checks on Ubuntu, Debian and Linux Mint.

Windows deployments use SQLite. Docker and multi-instance deployments use PostgreSQL.

## Boot modes: development and production

The Windows launcher has two modes. The default is a local development deployment: compiled production builds, but plain HTTP on loopback and seeded development passwords. It is not a security boundary.

`-Production` sets `NODE_ENV=production` and refuses to launch until the deployment is real. It requires:

- `VMR_PUBLIC_URL`: the absolute https origin agents connect to. `SERVER_URL` is accepted as an alias and promoted to it.
- `JWT_SECRET` and `ENROLL_TOKEN_SECRET`: unique secrets, at least 16 characters, never a default or placeholder.
- `TLS_KEY_PATH` and `TLS_CERT_PATH`: paths to an existing certificate and its private key.
- Trust material in the PKI directory: `ca.crt`, `ca.key` and `commands.ed25519.json`.

Docker has the same split. `VMR_DEPLOY_MODE` defaults to `development`; a production deployment needs `VMR_DEPLOY_MODE=production` plus generated secrets and TLS material, which `setup-onprem.sh` provisions for you. The API applies a fuller deployment check before it listens, covering the vault keys, webhook secrets, public API base, and TLS certificate names; see [Deployment](docs/deployment.md) for the complete list.

---

## Get started

### On Windows

Requires Node.js 22.19 or newer and PowerShell 5.1 or newer.

```powershell
powershell -ExecutionPolicy Bypass -File .\run-windows.ps1
```

This installs dependencies, prepares the database, builds both applications, and serves the console at <http://localhost:3000> and the API at <http://localhost:3001>. Stop everything with `.\stop-windows.ps1`.

> The default Windows launcher runs a **local development** deployment. It is convenient, but it is not a production security boundary. Production requires HTTPS and real secrets; see [Deployment](docs/deployment.md).

### With Docker

```bash
printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env
VMR_DEPLOY_MODE=development docker compose up --build
```

Then open <http://localhost:3000>. For a real production install, run `sudo VMR_PUBLIC_HOST=vmr.example.com bash setup-onprem.sh`. It generates secrets, provisions TLS, starts the stack, and verifies the public endpoint.

### Sign in

Development deployments seed five accounts. Production deployments have no default password: the seed prints a unique password per account once, on first start.

| Account | Role | Password |
|---|---|---|
| `admin@vmr.local` | SuperAdmin | `Admin123!` |
| `analyst@vmr.local` | Analyst | `Analyst123!` |
| `operator@vmr.local` | Operator | `Operator123!` |
| `auditor@vmr.local` | Auditor | `Auditor123!` |
| `viewer@vmr.local` | Viewer | `Viewer123!` |

### Enrol your first host

Open **Devices** and use the enrolment wizard. It mints a short-lived token and gives you a ready-to-run install command for Windows, Windows 7 or Linux. The installer places the agent, enrols it with the one-time token, and starts it as a system service on boot.

The wizard lists the addresses this server is reachable on, so a host on another subnet can still enrol.

---

## Roles and access

| Role | Typical use |
|---|---|
| **SuperAdmin** | Platform administration, user management, all tenants |
| **TenantAdmin** | Full administration inside one tenant |
| **Analyst** | Triage, approve, dispatch, verify, roll back |
| **Operator** | Day-to-day remediation and policy operation |
| **Auditor** | Read-only access to findings, policies, reports and the audit trail |
| **Viewer** | Read-only dashboards and findings |

Sessions can be protected with TOTP multi-factor authentication. Disabling a user, changing a role, or logging out invalidates existing sessions immediately.

---

## Security at a glance

- Device identity is pinned to the certificate issued at enrolment; agents are never dialled inbound.
- Passwords are hashed with bcrypt, sessions are short-lived and revocable, and MFA is available per account.
- Integration secrets are encrypted at rest with AES-256-GCM and a rotating key ring.
- Commands are signed with Ed25519 and verified by the agent; results are signed by the device.
- The audit trail is hash-chained and verifiable, and a failed audit write fails the operation rather than being silently dropped.
- The content security policy allows only same-origin scripts, styles and fonts.
- A production server refuses to start with default secrets, placeholder keys, or missing TLS material.

---

## Project status

VMR is at version 0.1.x and under active development. The [findings ledger](docs/audits/) records what is known to be wrong at any point in time, with a per-row status; it is the honest place to check the current state rather than assuming a clean build means a clean system.

---

## Documentation

| Topic | Where to go |
|---|---|
| Installation and first run | [docs/install.md](docs/install.md) |
| Deployment, boot modes and production preflight | [docs/deployment.md](docs/deployment.md) |
| Architecture, data flows and invariants | [docs/architecture.md](docs/architecture.md) |
| Security model: auth, PKI, mTLS, vault, CSP | [docs/security.md](docs/security.md) |
| API and wire contracts | [docs/api/](docs/api/) |
| Database operations and PostgreSQL parity | [docs/database.md](docs/database.md) |
| Operations runbook | [docs/runbook.md](docs/runbook.md) |
| Verification and test strategy | [docs/testing.md](docs/testing.md) |
| Decisions and the tests that guard them | [docs/decisions/](docs/decisions/) |
| Agent internals | [docs/agent/](docs/agent/) |
| AI assistant: providers, context policy and threads | [docs/modules/ai.md](docs/modules/ai.md), [docs/flows/ai-ask.md](docs/flows/ai-ask.md) |
| Full documentation index | [docs/README.md](docs/README.md) |
