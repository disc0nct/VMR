# VMR Agent — Enrollment Flow

Two enrollment paths ship: **auto-enroll** (token-based, `POST /api/v1/enroll`)
and **EST** (mTLS, `POST /api/v1/agent/est/simpleenroll`). Server side:
`backend/src/modules/auth/routes.ts` (`enrollDevice`) and `est.ts`.

## Identity files (all in `DataDir`, 0700/0600)

| File | Content |
|---|---|
| `device.key` | PKCS#1 RSA-2048 private key (device identity) |
| `device.crt` / `ca.crt` | Issued cert + CA chain |
| `device_fingerprint` | Cert fingerprint (stored for operator readability) |
| `result.key` | Ed25519 result-key seed (AG-003 — **generated on device**) |
| `result_key_fingerprint` | sha256 of the raw 32 public-key bytes |
| `config.json` | Server URL(s), enroll token, server public key, server key fingerprint, stable display `hostId` |
| `device_id` | Server-issued device id (CUID; the auth identity and URL key) |

The identity set is persisted **atomically** (result key last); a partial set
fails enrollment closed.

## Auto-enroll (`enroll()`, main.go:7801)

1. Generate the RSA-2048 keypair and the CSR (CN=hostname, O=VMR, OU=device).
2. **AG-003**: `loadResultIdentity(cfg.DataDir)` — generate + stage the Ed25519
   result key **before** the request leaves.
3. `POST /api/v1/enroll` — body `{ enrollToken, csr, ...basicSystemInfo() }`.
   - 10 enrolls / 5 min per IP (enroll-IP limiter, 429 with `Retry-After`).
4. Parse `{ deviceId, hostId, deviceCert, caChain, serverPublicKey, certFingerprint, resultKeyChallenge }`.
5. Persist the atomic identity set (device key, cert, chain, fingerprint, result key + fingerprint).
6. Derive a leaf SPKI pin from `caChain[0]` if `CaPin` is empty (`enrollPinForChainPEM`);
   persist `CaPin` to `config.json` for next boots.
7. **Redeem the result-key challenge** (only when `resultKeyChallenge` is non-empty):
   `registerResultKey(cfg, deviceId, challenge, privateKey, publicKey)` →
   `POST /api/v1/agent/result-key` with `{ deviceId, challenge, resultKeyId, resultPublicKeyB64, resultKeyProof }`.
   - The proof message is `enroll-result-key-v1|<challenge>|<deviceId>|<tenantId>`
     (`resultKeyTenantHint` extracts the tenant the server bound the challenge to,
     so device and server derive the SAME message).
   - On `RESULT_KEY_ALREADY_BOUND` (a cloned VM image carries the source host's
     result key): `registerResultKeyWithRotation` generates a fresh key and retries
     once — the clone self-heals, and the original host keeps its key.
   - Failure here is NOT fatal: the device is enrolled, but cannot claim a
     successful result until it succeeds (fail-closed).
8. Return `(deviceId, serverPublicKey, certFingerprint)`. The stable `hostId` is
   persisted to `config.json` for the startup banner; it is display-only and
   never used for authentication or URLs.

### Auto-enroll trigger (`main`, main.go:10843)

When there is no `device_id` file but an enroll token is configured
(`-server URL -token TOKEN`, or `VMR_ENROLL_TOKEN` with `-tokenEnv`), the agent
enrolls at startup, persists `device_id` + the server public key, and
`os.Exit(1)` if the identity is a stub so the supervisor restarts with backoff
(`enrollRetryDelay`: 30s + jitter for HTTP 429/5xx/transport errors).

## EST enroll (`est.go`)

- Enabled by setting `VMR_EST_URL` (see `isEstEnabled`); used for initial
  enrollment and renewal.
- `doEstEnroll(cfg, deviceID, enrollToken)` — `POST /api/v1/agent/est/simpleenroll`
  with `{ enrollToken, deviceID, csr }` and a client cert presented by the TLS
  transport (`buildEstEnrollRequest`).
- Response is parsed strictly (`parseEstEnrollResponse`; `estReplyCarriesPrivateMaterial`
  refuses replies that carry private material back).
- The same result-key proof-of-possession handshake runs afterwards
  (`ensureResultKeyRegistered`) against a fresh device-bound challenge.
- Renewal (`doEstRenew`) issues a new cert with the existing device cert
  credential; the rotated fingerprint is persisted as the new pin (two-party
  transition: the row still pins the OLD cert until the new pair is persisted —
  `maybeRenewDeviceCert` is advisory and never breaks the heartbeat loop).

## Server side (auth module)

- `POST /api/v1/enroll` — `enrollDevice`: validates the enroll token against the
  enrollment address list (`enrollmentAddresses`), verifies the CSR shape, issues
  the cert + fingerprint + server public key + result-key challenge.
- `POST /api/v1/enroll/validate` — validates a token (device-visible status).
- `POST /api/v1/auth/verify-cert` — operator-facing pin verification against
  the enrolled fingerprint.

See [../api/auth.md](../api/auth.md) for the routes and semantics.
