# WK-025 TEST-ONLY THROWAWAY PKI — NOT A ROOT OF TRUST

Every `*.key.pem` in this directory is a **throwaway test key whose private half is public**. They
exist so `backend/src/worker/wk-025-signature.test.ts` can verify real ECDSA P-256 X.509
certificates, real certificate chains, and real DSSE / hashedrekord signatures against the
verifier in `backend/src/worker/trivy-release.ts`.

**No deployment may configure these as a trust store.** `VMR_TRIVY_SIGSTORE_ROOTS` must point at a
real CA's certificate. The point of committing the private keys is that the "rogue CA" case is only
meaningful if anyone *could* mint a certificate that chains to them.

| file | what it is |
|---|---|
| `wk025-test-root.crt.pem` | the trusted root for the positive control |
| `wk025-test-signer.crt.pem` / `.key.pem` | leaf issued by that root, carrying the fixture identity SAN |
| `wk025-rogue-root.crt.pem` / `.key.pem` | a SECOND root that is deliberately not in the trust store |
| `wk025-rogue-signer.crt.pem` / `.key.pem` | leaf issued by the rogue root, carrying the **same identity SAN** |

The rogue pair is the load-bearing fixture: its identity matches and its signature is valid under
its own key, so only the chain check can refuse it. A verifier that checked the identity string
alone would install it.

## Why a generator rather than hand-written fixtures

The verifier parses DER, walks a chain, and checks an ECDSA signature. A hand-written fake of that
would prove nothing about the code that has to survive a real bundle, and **node cannot mint an
X.509 certificate at all** — so the CA implementation has to come from outside. The vendored
`node-forge` in this repository is RSA-only, hence Go's `crypto/x509`.

## Regenerating

There is no Go module here — the only Go module in this repository is `agent/supervisor` — so run it
in file mode:

```
cd backend/src/worker/fixtures/wk-025-sigstore
go run ./pki-gen/main.go .
```

This overwrites all eight PEM files. New keys mean new signatures, which the test builds at runtime
from the new `.key.pem`, so no other fixture needs regenerating.

The signing identity is a deliberately FAKE owner (`wk025-fixture`) on a realistic URI shape. This
lane did not verify which identity upstream aquasecurity/trivy actually signs releases with, and the
pin is an operator-supplied value — so a reader must not mistake this string for upstream's.
