# Linux Patch Playbook — `linux_patch.yml`

- **Hosts:** `{{ vmr_limit }}` (`ubuntu-web01`, `SRV-DB01`, `linux` group)
- **Managers:** `ansible.builtin.apt` (Debian) / `ansible.builtin.yum` + `dnf` (RedHat)
- **Idempotence:**
  - `state: present` + version pin `pkg=targetVersion` / `pkg-targetVersion`. If already at version → `changed=false`.
  - `allow_downgrade: true` supports rollback.
  - `changed_when: result.changed | default(false)` avoids changed on cache update.
  - `check_mode: "{{ vmr_dry_run | bool }}"` enables `dryRun` dry-run branch.

- **Pre/Post:** `vmr_precheck` (disk, connectivity, `df -m` fallback) → `vmr_postcheck` (`package_facts`, version compare, SHA).

- **Cache:** `apt update_cache` with `cache_valid_time: 3600`, `changed_when: false` (never reported as change).

- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/linux_patch.yml -e "vmr_limit=ubuntu-web01 pkg=openssl targetVersion=3.0.14"
  ansible-playbook ansible/playbooks/linux_patch.yml -e "pkg=openssl dryRun=true" --check
  ```

- **Signature:** `.sig` via `sign_playbooks.py`, verified by `ansible/tests/test_playbooks_signed.py`.

- **AWX:** `linux_patch.yml` selected automatically when `task.action==="pkg_update"` and `policy.orchestrator==="awx"`.
