# Rollback Playbook — `rollback.yml` (F09)

- **Purpose:** Inverse of `windows_patch` / `linux_patch` / `app_update` — `wusa /uninstall /kb:XXXX /quiet /norestart` | `yum history undo last` | `apt install pkg=oldVersion` | `snap revert`.
- **Hosts:** `{{ vmr_limit }}`
- **Idempotence:**
  - `failed_when: false` — if history missing or KB not installed, next run not failed.
  - `changed_when: rc == 0` — only reports changed when revert actually occurred.
  - `check_mode` respected via `vmr_dry_run`.
  - Windows: `win_shell` `wusa /uninstall`; fallback idempotent. Linux: `yum history undo || dnf history undo || echo 'no history'`; Debian: `apt allow_downgrade`; Snap: `snap revert`.

- **Pre/Post:** `vmr_precheck` before revert, `vmr_postcheck` after (captures version, hash).

- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/rollback.yml -e "vmr_limit=WKS-012 kb=KB5034441"
  ansible-playbook ansible/playbooks/rollback.yml -e "vmr_limit=ubuntu-web01 pkg=openssl targetVersion=3.0.2"
  ```

- **Backend wiring:** `POST /remediations/:id/rollback` checks `rollbackJson.preState` else 422, creates new `RemediationTask` with inverse `params` (`pkg/targetVersion rollback:true`, `kb rollback:true`), `payloadHash` + `signCommand` + `pushCommands` (or AWX if `orchestrator==="awx"`). Agent `main.go` `handleRollback` executes real commands.

- **Signature:** `.sig` Ed25519; verification enforces audit hash-chain `h_n = sha256(h_{n-1} || event)` preserved.
