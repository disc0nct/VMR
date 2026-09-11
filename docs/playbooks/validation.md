# Validation playbook — rescan trigger + software diff (F08)

`ansible/playbooks/validation.yml` closes the remediation loop: it triggers a
targeted rescan through the VMR API, polls for completion, then runs the
postcheck role to diff software state before/after.

- **Idempotent** — the rescan is safe to re-run; the compare step is read-only.
- **Signature** — `validation.yml.sig` (Ed25519, same signing flow as the other
  playbooks; see `ansible/scripts/sign_playbooks.py`).

## Usage

```bash
ansible-playbook playbooks/validation.yml -e "vmr_limit=ubuntu-web01 vmr_api=http://localhost:3001/api/v1 vmr_token=xxx"
```

Variables:
| Var | Default | Purpose |
|---|---|---|
| `vmr_api` | `http://localhost:3001/api/v1` | VMR backend API base |
| `vmr_token` | `lookup('env', VMR_TOKEN)` | Bearer token (write role) |
| `vmr_device_id` | `inventory_hostname` | Target device for the rescan |
| `vmr_dry_run` | `false` | Dry-run mode for the precheck role |

Flow: `vmr_precheck` role → `POST /scans/trigger` → poll scan status →
`vmr_postcheck` role (software before/after diff → verification evidence).
