# Integration — webhooks, SIEM, ticketing, AWX, provider dispatch, n8n

**Router:** `backend/src/modules/integration/routes.ts`
**Mount:** `/api/v1/integrations`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | Provider tiles + endpoint list (discoverable root) | any authenticated role |
| GET | /webhooks | List webhooks (tenant-scoped; global seeds) | any authenticated role |
| POST | /webhooks | Register webhook (SuperAdmin for `global:true`; else tenant-stamped) | any authenticated role |
| POST | /webhooks/:id/test | Test delivery (dispatch + receipt classification; CEF support) | any authenticated role |
| POST | /ticketing/jira | Create a Jira ticket from findingId/cve | any authenticated role |
| GET | /siem/test | Wazuh/SIEM connection check | any authenticated role |
| GET | /ticketing/test | Ticketing endpoint check (Jira/GLPI) | any authenticated role |
| GET | /dispatches | Last dispatches (tenant-scoped) | any authenticated role |
| GET | /logs | Dispatch log alias | any authenticated role |
| GET | /providers | Static provider list | any authenticated role |
| GET | /:provider/test | Per-provider connection check (wazuh/siem, glpi, grafana, ocs, greenbone, tactical) | any authenticated role |
| POST | /awx/dispatch | Forward a remediation task to AWX (tenant-scoped; adapter receipt) | any authenticated role |
| POST | /:provider/dispatch | Per-provider dispatch test/fanout (grafana, wazuh, glpi, ocs, tactical) | any authenticated role |
| GET | /n8n/workflow | Downloadable n8n workflow JSON | any authenticated role |
| POST | /n8n/test | Send a real/synthetic finding probe to a webhook URL | any authenticated role |

## Main flows

- **Webhook dispatch:** `modules/integration/dispatcher.ts` — HMAC-signed payloads (X-VMR-Signature), tenant-scoped matcher (`global:true` rows are fleet-wide).
- **Provider dispatch:** `provider-receipt.ts` classifies every adapter result (delivered/not-delivered/stub) through one vocabulary; adapters in `modules/integration/adapters/*` (wazuh, glpi, grafana, ocs, greenbone, tactical).
- **AWX launch:** `awx.ts` adapter + `awx-receipt.ts` classify (accepted/refused/simulated).
- **Credential source (F-14):** `lib/integration-credentials.ts` is the one provider/field registry. Adapters read the encrypted `SecretVault` row first (`integration:<provider>:<field>`) and fall back to the documented environment variable only when no row exists. `GET/PUT /api/v1/settings/integrations[/:provider]` exposes status and audited writes to SuperAdmin without returning secret plaintext; `POST /api/v1/settings/vault/rotate` is the authenticated key-ring rewrap entry point.

## Production notes

- Jira (`url`, `email`, `apiToken`, `project`), ServiceNow (`url`, `user`, `pass`, `token`), AWX (`url`, `token`), Wazuh/SIEM (`url`, `user`, `pass`, `token`), Tactical (`url`, `token`), OCS (`url`, `user`, `pass`, `token`), GLPI (`url`, `appToken`, `userToken`), Grafana (`url`, `apiKey`), and the outbound webhook signing secret are vault-backed when set through settings.
- The environment fallback remains for deployment-managed credentials and existing installations. Clearing a vault value with `""` restores that fallback.
- Production preflight still requires `WEBHOOK_SECRET` in the environment when `N8N_WEBHOOK_URL` is set, even if the signing secret is also stored in the vault: the preflight runs before the database is available. Keep the environment value in production; the vault copy is read first at dispatch time but does not replace the boot check.
- A configured database/vault read failure is fail-closed; adapters do not silently substitute a stale environment credential when a durable row exists.

## Related files

- `backend/src/modules/integration/dispatcher.ts`, `backend/src/modules/integration/provider-receipt.ts`, `backend/src/modules/integration/awx.ts`, `backend/src/modules/integration/awx-receipt.ts`, `backend/src/modules/integration/adapters/*`, `backend/src/lib/public-destination.ts` (SSRF guard).
