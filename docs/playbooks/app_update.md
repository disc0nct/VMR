# Application Update Playbook — `application_update.yml`

- **Purpose:** F06 extension — chrome/7zip/openssl + generic apps via `win_package` / `chocolatey` / `snap` / `apt`.
- **Hosts:** `{{ vmr_limit | default('all') }}`
- **Idempotence:**
  - `win_package` `state: present` + `product_id` check; chocolatey `state: present` with pinned `version`; snap `state: present` + `channel`; apt `state: present`.
  - Each task `check_mode: "{{ vmr_dry_run | bool }}"` and `failed_when: false` so rerun after success → `changed=false`.
  - Windows tasks skipped on Linux via `when: ansible_os_family == "Windows"`; Linux tasks skipped on Windows.

- **Pre/Post:** `vmr_precheck` → per-manager install → `vmr_postcheck`.

- **Usage:**
  ```bash
  ansible-playbook ansible/playbooks/application_update.yml -e "vmr_limit=WKS-012 app_name=chrome targetVersion=120.0"
  ansible-playbook ansible/playbooks/application_update.yml -e "vmr_limit=ubuntu-web01 app_name=chromium snap_channel=latest/stable"
  ```

- **Rollback:** `rollback.yml` with `snap revert <pkg>` or `apt install <pkg>=<oldVersion>` or `wusa /uninstall`.

- **Signature:** Ed25519 `.sig` same chain as other playbooks; `python ansible/scripts/sign_playbooks.py --verify ansible/playbooks/application_update.yml`.

- **AWX:** dispatched via `triggerAwxJob({playbook:"application_update.yml", limit, extraVars:{app_name, targetVersion}})`.
