# Runbook — Lab mTLS CA (Task 1 of the enforce rollout plan)

Parent plan: `docs/superpowers/plans/2026-09-18-mtls-enforce-rollout.md`.
Scope: stand up the LAB CA only. Production gets its own offline root +
intermediate (never copy lab keys to prod).

## What was minted (2026-09-18, evidence)

- Algorithm: RSA-3072 / SHA-256 (chosen for max compat, incl. Win7 SChannel).
- Root `CN=VMR Lab mTLS Root CA` — valid 2026-09-18 → 2036-09-15 (10y),
  `BasicConstraints CA:TRUE pathlen 1`, keyCertSign+cRLSign only.
- Intermediate `CN=VMR Lab mTLS Intermediate CA` — valid 2026-09-18 → 2031-09-17
  (5y), `CA:TRUE pathlen 0`, SKID+AKID linked.
- Chain cryptographically verified at mint time (intermediate signature checks
  against the root key): `CHAIN-VERIFY: OK`.
- Bundle for `MTLS_CA_PATH`: `C:\Users\disc0nect\.vmr-lab-ca\ca-bundle.pem`
  (intermediate + root, 2 certs). Private keys live beside it and MUST stay
  outside the git repo (`.gitignore` covers `.env`, not key material — the lab
  dir is deliberately outside the worktree).

## Reproduce (exact commands)

Requires Python with `cryptography` (>= 40). No openssl needed.

```powershell
python C:\Users\DISC0N~1\AppData\Local\Temp\opencode\mk-lab-ca.py C:\Users\disc0nect\.vmr-lab-ca
# expected: CHAIN-VERIFY: OK + validity dates + file list
```

Linux equivalent (openssl, for the TLS-terminating host later):

```bash
umask 077 && mkdir -p lab-ca && cd lab-ca
openssl genrsa -out root-ca.key.pem 3072
openssl req -x509 -new -key root-ca.key.pem -days 3650 -sha256 \
  -subj "/O=VMR Lab/OU=mTLS rollout (lab only)/CN=VMR Lab mTLS Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out root-ca.cert.pem
openssl genrsa -out intermediate-ca.key.pem 3072
openssl req -new -key intermediate-ca.key.pem \
  -subj "/O=VMR Lab/OU=mTLS rollout (lab only)/CN=VMR Lab mTLS Intermediate CA" \
  -out intermediate-ca.csr.pem
openssl x509 -req -in intermediate-ca.csr.pem -CA root-ca.cert.pem \
  -CAkey root-ca.key.pem -CAcreateserial -days 1825 -sha256 \
  -extfile <(printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid") \
  -out intermediate-ca.cert.pem
cat intermediate-ca.cert.pem root-ca.cert.pem > ca-bundle.pem
```

## Wire-up (migration-mode, default-off preserved)

```powershell
Add-Content backend/.env "MTLS_CA_PATH=C:\Users\disc0nect\.vmr-lab-ca\ca-bundle.pem"
powershell -ExecutionPolicy Bypass -File .\scripts\rebuild.ps1 -Backend
```

Code contract (`backend/src/lib/mtls.ts`): blank/unset → `mtlsServerOptions`
returns `{}` (byte-identical behavior); set+readable → `requestCert: true,
rejectUnauthorized: false` inside the HTTPS block only. The dev stack runs
plain HTTP, so on this host migration-mode is a verified no-op by construction
(full handshake proof belongs on the TLS-terminating host, Task 4 gate).
Rollback = delete the line + rebuild backend (no data migration involved).

## Verification (2026-09-18 evidence)

- `npx vitest run tests/mtls.test.ts tests/agent-surface.test.ts` (backend/) — PASS
  (default-off gate contract 403/404/401/503 unchanged).
- Live after wiring: `node vmrctl.js status` OK; anon `server-urls` → 401;
  anon `install.ps1` → 200. Identical to pre-wire behavior.

## Rotation calendar

- Device certs (once EST lands, Task 2): 1y validity, renew at 80% lifetime,
  alert at 90% unrenewed.
- Lab intermediate expires 2031-09-17 — rotate NLT 2031-06-01 (re-issue from
  root, redistribute bundle, restart backends).
- Lab root expires 2036-09-15 — full re-mint NLT 2036-06-01.
- Prod CA (when created): same ladder minus 1y (intermediate 5y, root 10y),
  dates recorded here at creation time.
