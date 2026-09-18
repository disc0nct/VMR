# Field Test — Round 7 Runbook (agent hardening + tenant-guard validation)

Status: READY TO EXECUTE (needs Vagrant/fleet access — not runnable from the build machine, which has no Vagrant).
Scope: validate everything that changed since Round 6 — agent build `ebab13b`+`31d3a8e`
(pinned mirror TLS, rollback gates, re-hashed self-update, heartbeat backoff, drain-queue
seq), backend guards (`25f4622`+`8ae0c28`), worker race fix, frontend cookie sessions —
against the live fleet (Lubuntu 22.04, Win10 1507, Win7 SP1) plus the Vagrant fixtures.

Prereqs: `vagrant up` per `lab/Vagrantfile` (host-only 192.168.56.0/24, isolated);
backend+frontend rebuilt (`scripts\rebuild.ps1`, both UP); agent binaries freshly built
(`cd agent/supervisor; go build -o vmr-agent(.exe) .`, Win7 artifact via
`C:\tools\go-1.20.14`); admin token via `node vmrctl.js login`.

## A — Agent (each box: Lubuntu, Win10 1507, Win7 SP1)

- [ ] **A1 pinned mirror.** Enroll the new build; force a manager/trivy manifest refresh.
  Expected: refresh succeeds against the server (private-CA/fingerprint path), KEV public
  fallback still refreshes. Failure mode proving the fix: point the box at a MITM proxy
  with a forged manifest+binary pair → agent MUST refuse (hash/pin failure in logs).
- [ ] **A2 rollback gates.** Dispatch a rollback task with `kb: "123';evil;#"` and one with
  a spaced `pkg`. Expected: agent refuses both with a clean validation error, task result
  reports refusal (never executes). Then dispatch a legit rollback → succeeds.
- [ ] **A3 self-update TOCTOU.** Stage an update, tamper `vmr-agent.update` bytes before
  the swap window. Expected: `verifyStagedUpdate` refuses, running binary untouched, no
  `.bak` restore needed. Then stage a genuine (older, runnable) build → swap succeeds,
  `vmr-agent.bak-<nano>` kept (max 2), agent reports new version on heartbeat.
- [ ] **A4 heartbeat backoff.** Give the box a bad fingerprint (lab only). Expected: 401s
  back off (no 5s hot-poll in logs); 404×3 still triggers re-enroll.
- [ ] **A5 drain-queue.** Queue several results, kill the agent mid-queue, restart.
  Expected: every queued result replays exactly once (seq-suffixed files, no overwrites).
- [ ] **A6 Win7 legacy.** Legacy-Go artifact enrolls and heartbeats; build family <10240
  takes the legacy manager path (numeric routing — no UBR string compare).

## B — Backend guards (live, throwaway tenant B; delete after)

- [ ] **B1 cross-tenant IDOR.** Tenant-A Operator GETs tenant-B task/finding →
  Expected: 404 everywhere (GET, approve, schedule, result, rollback, triage, bulk);
  SuperAdmin reads still succeed (no over-blocking).
- [ ] **B2 SSRF.** `POST /n8n/test` with `169.254.169.254` and `http://localhost:3001/x` →
  Expected: 400 PRIVATE_TARGET, no outbound fetch in logs.
- [ ] **B3 enroll pinning.** Tenant-A Operator mints enroll-token for tenant B →
  Expected: token pinned to tenant A (device lands in A).
- [ ] **B4 anon surface.** Anon `server-urls` → 401; anon `install.ps1` → 200 (bootstrap open).

## C — Worker + frontend

- [ ] **C1 timeout race (observe).** Dispatch a task with a short timeout, post the agent
  success inside the window. Expected: success stands (no sweep overwrite), at most one
  retry ever appears on timeouts.
- [ ] **C2 cookie-only session.** Login, clear `localStorage`, keep the `vmr_token` cookie,
  reload findings. Expected: data loads (fetchApi `credentials:include`), no dead
  "Failed to load"; expired cookie → clean bounce to `/login?next=`.
- [ ] **C3 single-flight.** Double-click Remediate on a finding. Expected: exactly one task.

## Rollback (if anything bricks)

- Agent: stop service, restore newest `vmr-agent.bak-*` over the binary, restart.
  Backend/frontend: `git log` → previous commit → `scripts\rebuild.ps1 [-Backend|-Frontend]`.
  Fleet DTO: `vagrant destroy -f` for fixtures only; never touch prod hosts.

## Sign-off

| Box / area | Validator | Result | Notes |
|---|---|---|---|
| Lubuntu 22.04 (A1–A5) | | | |
| Win10 1507 (A1–A5) | | | |
| Win7 SP1 (A1–A6) | | | |
| Backend B1–B4 (+tenant cleanup) | | | |
| Worker/frontend C1–C3 | | | |

Close-out: append results as `docs/field-test-round7-YYYY-MM-DD.md` (Results per item,
bugs found → fix + lock test, same as rounds 1–6) and link it from this runbook.
