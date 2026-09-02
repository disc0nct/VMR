# Windows Patch Playbook — `windows_patch.yml`

- **Hosts:** `{{ vmr_limit }}` (VMR dynamic inventory `WKS-012`, `srv-*`, `all`)
- **Collection:** `ansible.windows >=2.0.0`
- **Idempotence proof:**
  - `win_updates` only installs missing updates (`state: installed`, whitelist `KBxxxx`). Second run with same KB → `changed=false`, `installed_update_count=0`.
  - `changed_when: upd.installed_update_count | int > 0` ensures no false positive.
  - `check_mode: "{{ vmr_dry_run | bool }}"` → `dryRun=true` runs with `--check`, never mutates.
  - `win_reboot` only `when: upd.reboot_required | default(false)` and `not vmr_dry_run`.

- **Pre/Post:** `include_role: vmr_precheck` (disk ≥500MB, connectivity `/health`, version present, optional restore point) then `vmr_postcheck` (package_facts compare, hash, callback `POST /remediations/:id/result`).

- **Reboot:** controlled, `reboot_timeout: 600`, `test_command: whoami.exe`.

- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/windows_patch.yml -e "vmr_limit=WKS-012 kb=KB5034441"
  ansible-playbook ansible/playbooks/windows_patch.yml -e "vmr_limit=WKS-012 kb=KB5034441 dryRun=true" --check
  ```

- **Signature:** `ansible/scripts/sign_playbooks.py` → `windows_patch.yml.sig` (Ed25519, base64). Verify with `--verify`.

- **AWX:** launched via `triggerAwxJob({playbook:"windows_patch.yml", limit:"WKS-012", extraVars:{kb:"KB5034441"}})` when `policy.configJson.orchestrator==="awx"` else agent `pushCommands`. Both converge on `POST /api/v1/remediations/:id/result` with `sha256:preHash/postHash`.
