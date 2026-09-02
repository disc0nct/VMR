# Pre-check Playbook — `precheck.yml` (F05)

- **Purpose:** F05 gate before any remediation — disk, connectivity, version, optional Windows restore point. Fail-closed: `freeDiskMb < 500` → `423 precheck.failed` + `audit remediation.precheck_failed`.
- **Hosts:** `{{ vmr_limit | default('all') }}` via dynamic inventory `vmr_inventory.py`.
- **Role:** `ansible/roles/vmr_precheck/tasks/main.yml` + `backend/src/modules/remediation/precheck.ts:runPrecheck()` (pure func, tested in `precheck.test.ts`).
- **Checks (idempotent, read-only):**
  1. **Disk:** `df -m` (Linux) / `Get-PSDrive` + `win_shell` (Windows) → `freeDiskMb >= minDiskMb(500)`. `failed_when: disk_free < minDiskMb`.
  2. **Connectivity:** `uri: url={{ server_url }}/health` (no-op in check_mode, `failed_when: false` if air-gapped lab).
  3. **Version:** `package_facts` / `win_package` present? `version != ''`.
  4. **Restore point (Windows optional):** `powershell Checkpoint-Computer` with `failed_when: false` (no-op in CI/test).
- **Idempotence proof:**
  - All tasks `check_mode: no` but read-only (`shell`/`win_shell` with `changed_when: false`). Rerun → `changed=false`, `ok=true` if conditions still met.
  - `runPrecheck` is pure: `disk: {ok: freeDiskMb >= need}`, `connectivity:{ok}`, `version:{ok}` → `ok = every(check.ok)`. Second call with same input → same output, no side effect.
  - `dryRun` respected: `when: not vmr_dry_run` for snapshot task, but checks always run.
- **Backend wiring:** `POST /remediations/:id/schedule` calls `runPrecheck({deviceId, freeDiskMb, connectivity, version}, {minDiskMb:500})` before `window` check. `freeDiskMb` injected via `Device` extension or `req.body.freeDiskMb` (test T08 forces `10` → `423`). On fail: `status=failed`, `resultJson={precheck, reason:'precheck.failed'}`, `audit remediation.precheck_failed`, `dispatch remediation.precheck_failed` (CEF if SIEM).
- **Agent:** `agent/supervisor/main.go:execute("precheck")` → `Statfs` for disk, `ping serverUrl` for connectivity.
- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/precheck.yml -e "vmr_limit=ubuntu-vuln minDiskMb=500"
  ansible-playbook ansible/playbooks/precheck.yml -e "vmr_limit=WKS-012 dryRun=true" --check
  ```
- **Signature:** `ansible/scripts/sign_playbooks.py precheck.yml → precheck.yml.sig` (Ed25519, `verifyPlaybookSignature` in `awx.test.ts`).
- **Tests:** `backend/src/modules/remediation/precheck.test.ts` (disk <500 fails, all green passes) + `T06`/`T08` in `t01-t10.e2e.test.ts`.
