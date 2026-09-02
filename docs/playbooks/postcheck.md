# Post-check & Validation Playbook — `postcheck.yml` + `validation.yml` (F08 §21)

- **Purpose:** Verify remediation succeeded (version bump / software removed) and capture SHA attestation for evidence diff.
- **Hosts:** `{{ vmr_limit }}`.
- **Roles:** `vmr_postcheck` + `vmr_common`; backend `postcheck.ts:runPostCheck()` + `validation.ts:validateRemediation()` + `scan/validation.ts:validateRescan()`.
- **Tasks:**
  1. `package_facts` / `win_package_facts` → `installedVersion`.
  2. Version compare via `isVersionLess` (tokenized `3.0.2 < 3.0.12` semantic, not lexicographic) — `isVersionFixed(installed, targetVersion) = !isVersionLess(installed, target)`.
  3. If `software not found` and `evidenceJson.software.name == searched` → `verified_fixed` via `software-removed` method (only if evidence matches, per F08 spec).
  4. Compute `preHash = sha256(JSON(preState))`, `postHash = sha256(JSON(postState))`, `changed = preHash != postHash`, store via `report/evidence.ts:storeEvidence()` (local `data/evidence/<device>/<finding>/pre|post|diff.json` + S3 `PutObject` if `S3_ENDPOINT` set, probe 1500ms timeout).
  5. Callback `POST /remediations/:id/result {preHash, postHash, attestationSig, exitCode, stdout}` converges for agent and AWX.
  6. `validation.yml` triggers targeted rescan: `POST /scans/trigger {deviceId}` → `pushCommands run_scan` → agent `collectInventory()` → `doInventory()` → server correlation → `GET /evidence/:device/:finding/diff`.
- **Idempotence proof:**
  - `changed_when: installedVersion != targetVersion` (or `removed`). Rerun after success → `changed=false`, `verified=true` still, `diff.changed=false`? Actually `diff.changed` stays true (pre vs post differed at time of remediation), but task `changed` flag false because version already matches.
  - `check_mode: "{{ vmr_dry_run | bool }}"` → dryRun reports `would change` but never writes `post.json`.
  - Semantic compare prevents false positive `3.0.2 >= 3.0.12` lexicographic bug (covered in `verify.test.ts`).
- **Backend wiring:** `POST /remediations/:id/verify` uses `isVersionLess` correctly (not `sw.version >= target`). Handles `fixedVersion` and `software-removed` case. Persists `ComplianceReport` via `persistComplianceSnapshot` and evidence bundle (`pre.json`/`post.json`/`diff.json` with `changed/verified/attestationSig`).
- **Frontend:** `evidence-diff.tsx` renders side-by-side `preHash → postHash ✓ sig` with `EvidenceDiff` component (monospace, truncation 16).
- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/postcheck.yml -e "vmr_limit=ubuntu-vuln pkg=openssl targetVersion=3.0.14"
  ansible-playbook ansible/playbooks/validation.yml -e "vmr_limit=ubuntu-vuln"
  ```
- **Signature:** Ed25519 `.sig` via `sign_playbooks.py`; `awx.test.ts` verifies roundtrip.
- **Tests:** `verify.test.ts` (3 cases: version >= fixed passes, version < fixed fails semantic, software removed with evidence), `T06`/`T07` in `t01-t10.e2e.test.ts`, `scan/validation` unit.
