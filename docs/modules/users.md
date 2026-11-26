# Users — user management (SuperAdmin)

**Router:** `backend/src/modules/users/routes.ts`
**Mount:** `/api/v1/users`

## Key routes

Router-wide guard (travels with the routes): `usersRouter.use('/', asyncHandler(authRequired), requireRole('SuperAdmin'))` — every route on this router is SuperAdmin-only.

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | / | List users (`id`, `email`, `role`, `mfaEnabled`, `tenantId`, `createdAt`; roles enum: SuperAdmin, TenantAdmin, Analyst, Operator, Auditor, Viewer) | SuperAdmin |
| POST | / | Create user (email + password ≥8 + role) | SuperAdmin |
| PATCH | /:id | Update role / password / `disabled` (soft-disable via `DISABLED__` prefix; identity changes bump `sessionVersion` and revoke live sessions) | SuperAdmin |
| DELETE | /:id | Delete user (self-delete refused; last-SuperAdmin guard; `user.deleted` audit names the identity) | SuperAdmin |

## Main flows

- **Create:** `bcrypt.hashSync(password, 10)` before the transaction; `user.created` audit in the same `withDurableWrite`.
- **Last-SuperAdmin invariant (BE-018):** decided twice — fast path before the write and authoritative inside the transaction, before AND after the write, so two admins demoting/deleting each other can never end with zero SuperAdmins.
- **Identity changes:** role/password/disable + `sessionVersion` bump in one atomic update (BE-005).

## Related files

- `backend/src/middleware/auth.ts`, `backend/src/middleware/async-handler.ts`, `backend/src/lib/db.ts`.
