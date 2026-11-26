# Auth — user authentication, MFA, device enrollment

**Router:** `backend/src/modules/auth/routes.ts` (also exports `enrollRouter`, mounted at `/api/v1/enroll`)

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| POST | /login | Password login; brute-force limit 5 attempts / 5 min per IP+email; issues 8h JWT + `vmr_token` cookie; returns `{token, user}` | none |
| POST | /logout | Revokes the presented credential (Bearer or cookie) and clears the session cookie | none |
| POST | /mfa/setup | Disabled account: generates an MFA secret + otpauth URL. Enabled account: requires password/current TOTP and stages only `mfaPendingSecret` (DB required) | session |
| POST | /mfa/enable | Verifies the pending or active TOTP seed and conditionally promotes it | session |
| POST | /mfa/disable | Requires the current password + DB; clears active and pending seeds and reads back persisted state (never optimistic) | session |
| GET | /me | Returns id/email/role/tenantId of the current session | session |
| POST | /enroll-token | Mints a 15m `scope:'enroll'` JWT + result-key challenge; SuperAdmin may target any tenant via body | authRequired + requireRole(SuperAdmin, TenantAdmin, Operator) |
| POST | /enroll | One-time enrollment claim: CSR validation, tenant resolution, cert issuance, atomic claim transaction | none (IP-guarded: 10/5min) |
| POST | /enroll/validate | Validates an enroll token (no-store) | none |
| POST | /verify-cert | Device cert verification: fingerprint format + stored match + expiry + CRL | none (IP-guarded) |

`enrollRouter` (the `/api/v1/enroll` alias): POST `/`, POST `/enroll`, POST `/enroll/validate` — same handlers as the canonical `/api/v1/auth` mount, deliberately enrollment-only.

## Main flows

- **Login:** `findUserReal` → constant-time bcrypt compare against a stored/dummy hash → optional TOTP check → sign JWT (sub/email/role/tenantId/ver) → set HttpOnly `vmr_token` cookie + return token.
- **MFA lifecycle:** setup generates `generateMfaSecret()`/`otpauthUrl`; for an enabled account it requires the password or a current TOTP and stages only `mfaPendingSecret`, leaving the active seed untouched. Enable verifies `verifyTotp` against the pending seed (or the active seed for first enrollment) and conditionally promotes it; disable clears both seeds and re-reads the persisted row, refusing to answer optimistic `ok:true`.
- **Enrollment:** `enrollIpGuard` (10/5min per IP) → `enrollDevice`: verify `scope:'enroll'` token, `resolveEnrollmentTenant`, strict CSR validation (`validateDeviceCsr`), `issueDeviceCert` → `commitEnrollment` — claim row + device upsert + agent upsert + `device.enrolled` audit in ONE transaction; replays of the same token+device return the committed device (retry), other reuse answers 409.

## Related files

- `backend/src/lib/pki.ts` (CSR/cert issuance), `backend/src/lib/vault.ts` (secrets), `backend/src/lib/totp.ts`, `backend/src/lib/result-proof.ts`, `backend/src/lib/session.ts`, `backend/src/lib/demo-users.ts`, `backend/src/lib/liveness.ts` (markAlive on enroll), `backend/src/middleware/auth.ts`, `backend/src/middleware/rateLimit.ts`, `backend/src/modules/audit/routes.ts` (`appendAuditDurable`), `backend/src/modules/agent/est.ts` (shares the enroll limiter).
