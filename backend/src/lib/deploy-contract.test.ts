/**
 * P1 Task 33 — production deployment contract (BE/ops).
 *
 * BEHAVIOURAL tests only. Nothing here asserts on the text of a source file:
 * every assertion runs the real derivation (`resolveDeploymentContract`) against
 * a real environment, real generated X.509 certificates written to a real temp
 * directory, and the real Node X.509 parser. A regression in the contract, the
 * certificate coverage rule, the CORS admission list, or the development/
 * production split shows up here as a behavioural difference.
 *
 * The deployment contract is the ONE place that answers "which public origin,
 * which scheme, which TLS, which mode" for Compose, the installer, the backend
 * CORS/health surface, the baked frontend API URL, and the agent origin
 * advertisement. See src/lib/deploy-contract.ts.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate, randomBytes } from 'node:crypto';
import forge from 'node-forge';
import {
  resolveDeploymentContract,
  deploymentBlocked,
  enforceDeploymentContract,
  corsOriginAllowed,
  certificateCoversHost,
  formatPreflightReport,
  deploymentHealth,
  type DeployEnv,
  type DeploymentContract,
} from './deploy-contract.js';

let dir = '';
let tls: { certPath: string; keyPath: string };

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'vmr-t33-'));
  tls = writeCertPair(dir, 'server', { cn: 'vmr.example.com', dns: ['vmr.example.com'] });
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** Real self-signed cert+key written to disk, so the X.509 checks are real. */
function writeCertPair(
  into: string,
  name: string,
  opts: { cn: string; dns?: string[]; ips?: string[]; notAfter?: Date; notBefore?: Date; foreignKey?: boolean },
): { certPath: string; keyPath: string } {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = opts.notBefore ?? new Date(Date.now() - 60_000);
  cert.validity.notAfter = opts.notAfter ?? new Date(Date.now() + 86_400_000);
  const subject = [{ name: 'commonName', value: opts.cn }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  const altNames = [
    ...(opts.dns ?? []).map((value) => ({ type: 2, value })),
    ...(opts.ips ?? []).map((ip) => ({ type: 7, ip })),
  ];
  cert.setExtensions([
    { name: 'basicConstraints', cA: true },
    ...(altNames.length ? [{ name: 'subjectAltName', altNames }] : []),
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const other = opts.foreignKey ? forge.pki.rsa.generateKeyPair(2048).privateKey : keys.privateKey;
  const certPath = join(into, `${name}.crt`);
  const keyPath = join(into, `${name}.key`);
  writeFileSync(certPath, forge.pki.certificateToPem(cert), 'utf8');
  writeFileSync(keyPath, forge.pki.privateKeyToPem(other), 'utf8');
  return { certPath, keyPath };
}

const SECRET_JWT = '2f4c1d9a8b7e6f5a3c2d1e0b9a8f7e6d5c4b3a2918f7e6d5c4b3a29183746f5e';
const SECRET_ENROLL = '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c';
const SECRET_VAULT = randomBytes(32).toString('hex');
const SECRET_VAULT_RING_1 = randomBytes(32).toString('hex');
const SECRET_VAULT_RING_2 = randomBytes(32).toString('hex');
const SECRET_WEBHOOK = '3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d';

/** A complete, valid PRODUCTION deployment: everything an operator must set. */
function prodEnv(overrides: DeployEnv = {}): DeployEnv {
  return {
    NODE_ENV: 'production',
    VMR_PUBLIC_URL: 'https://vmr.example.com:3001',
    VMR_CONSOLE_URL: 'https://vmr.example.com:3000',
    VMR_PUBLIC_API_URL: 'https://vmr.example.com:3001/api/v1',
    JWT_SECRET: SECRET_JWT,
    ENROLL_TOKEN_SECRET: SECRET_ENROLL,
    VAULT_MASTER_KEY: SECRET_VAULT,
    WEBHOOK_SECRET: SECRET_WEBHOOK,
    TLS_CERT_PATH: tls.certPath,
    TLS_KEY_PATH: tls.keyPath,
    ...overrides,
  };
}

function codes(contract: DeploymentContract): string[] {
  return contract.problems.map((p) => p.code);
}

describe('deployment contract — a complete production deployment', () => {
  it('resolves one public origin, one console origin, one agent origin and no problems', () => {
    const c = resolveDeploymentContract(prodEnv());
    expect(c.problems).toEqual([]);
    expect(deploymentBlocked(c)).toBe(false);
    expect(c.production).toBe(true);
    expect(c.publicUrl).toBe('https://vmr.example.com:3001');
    expect(c.consoleUrl).toBe('https://vmr.example.com:3000');
    expect(c.apiBase).toBe('https://vmr.example.com:3001/api/v1');
    expect(c.agentServerUrl).toBe('https://vmr.example.com:3001');
    expect(c.tls.enabled).toBe(true);
    expect(c.tls.coversPublicHost).toBe(true);
    expect(c.tls.coversConsoleHost).toBe(true);
  });

  it('accepts SERVER_URL as the legacy alias for the public origin', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_PUBLIC_URL: undefined, SERVER_URL: 'https://vmr.example.com:3001' }));
    expect(c.problems).toEqual([]);
    expect(c.publicUrl).toBe('https://vmr.example.com:3001');
  });

  it('admit the configured console origin through CORS and still keep loopback', () => {
    const c = resolveDeploymentContract(prodEnv());
    expect(corsOriginAllowed(c, 'https://vmr.example.com:3000')).toBe(true);
    expect(corsOriginAllowed(c, 'http://localhost:3000')).toBe(true);
    expect(corsOriginAllowed(c, 'http://127.0.0.1:3000')).toBe(true);
    expect(corsOriginAllowed(c, 'https://evil.example.com')).toBe(false);
    expect(corsOriginAllowed(c, '')).toBe(false);
  });

  it('reports the contract on /health so an operator can see what is deployed', () => {
    const health = deploymentHealth(resolveDeploymentContract(prodEnv()));
    expect(health.mode).toBe('production');
    expect(health.publicUrl).toBe('https://vmr.example.com:3001');
    expect(health.consoleUrl).toBe('https://vmr.example.com:3000');
    expect(health.apiBase).toBe('https://vmr.example.com:3001/api/v1');
    expect(health.tls).toEqual({ enabled: true, coversPublicHost: true, coversConsoleHost: true });
  });
});

describe('deployment contract — production refuses an incomplete deployment', () => {
  it('no public origin at all', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_PUBLIC_URL: undefined }));
    expect(codes(c)).toContain('PUBLIC_URL_MISSING');
    expect(deploymentBlocked(c)).toBe(true);
  });

  it('a plain-http public origin (TLS deployment must not hand out plaintext)', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_PUBLIC_URL: 'http://vmr.example.com:3001' }));
    expect(codes(c)).toContain('PUBLIC_URL_NOT_HTTPS');
  });

  it('a public origin carrying a path (installer origins are authorization)', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_PUBLIC_URL: 'https://vmr.example.com:3001/api' }));
    expect(codes(c)).toContain('PUBLIC_URL_NOT_ORIGIN');
  });

  it('no console origin (the console would be refused by CORS on every request)', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_CONSOLE_URL: undefined }));
    expect(codes(c)).toContain('CONSOLE_URL_MISSING');
  });

  it('a plain-http console origin (mixed content against an https API)', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_CONSOLE_URL: 'http://vmr.example.com:3000' }));
    expect(codes(c)).toContain('CONSOLE_URL_NOT_HTTPS');
  });

  it('a console origin whose scheme differs from the API origin', () => {
    const c = resolveDeploymentContract(
      prodEnv({ VMR_CONSOLE_URL: 'http://console.example.com', VMR_PUBLIC_URL: 'https://vmr.example.com:3001' }),
    );
    expect(codes(c)).toContain('PUBLIC_SCHEME_MISMATCH');
  });

  it('a baked frontend API URL that does not match the public origin', () => {
    const c = resolveDeploymentContract(prodEnv({ VMR_PUBLIC_API_URL: 'http://vmr.example.com:3001/api/v1' }));
    expect(codes(c)).toContain('API_BASE_MISMATCH');
  });

  it('no secret at all', () => {
    const c = resolveDeploymentContract(prodEnv({ JWT_SECRET: undefined }));
    expect(codes(c)).toContain('SECRET_MISSING');
  });

  it('the shipped development JWT secret', () => {
    const c = resolveDeploymentContract(prodEnv({ JWT_SECRET: 'dev_only_change_me_32_chars_min' }));
    expect(codes(c)).toContain('SECRET_DEFAULT');
  });

  it('the shipped development enroll secret', () => {
    const c = resolveDeploymentContract(prodEnv({ ENROLL_TOKEN_SECRET: 'dev_enroll_secret_change_me' }));
    expect(codes(c)).toContain('SECRET_DEFAULT');
  });

  it('an unfilled change_me placeholder', () => {
    const c = resolveDeploymentContract(prodEnv({ ENROLL_TOKEN_SECRET: 'change_me_generate_with_openssl_rand_hex_32' }));
    expect(codes(c)).toContain('SECRET_PLACEHOLDER');
  });

  it('a too-short secret', () => {
    const c = resolveDeploymentContract(prodEnv({ JWT_SECRET: 'short' }));
    expect(codes(c)).toContain('SECRET_TOO_SHORT');
  });

  it('no TLS at all', () => {
    const c = resolveDeploymentContract(prodEnv({ TLS_CERT_PATH: undefined, TLS_KEY_PATH: undefined }));
    expect(codes(c)).toContain('TLS_NOT_CONFIGURED');
  });

  it('a TLS path that does not exist', () => {
    const c = resolveDeploymentContract(prodEnv({ TLS_KEY_PATH: join(dir, 'absent.key') }));
    expect(codes(c)).toContain('TLS_FILE_MISSING');
  });

  it('a certificate and key that do not match', () => {
    const p = writeCertPair(dir, 'mismatched', { cn: 'vmr.example.com', dns: ['vmr.example.com'], foreignKey: true });
    const c = resolveDeploymentContract(prodEnv({ TLS_CERT_PATH: p.certPath, TLS_KEY_PATH: p.keyPath }));
    expect(codes(c)).toContain('TLS_KEYPAIR_MISMATCH');
  });

  it('an expired certificate', () => {
    const p = writeCertPair(dir, 'expired', {
      cn: 'vmr.example.com',
      dns: ['vmr.example.com'],
      notAfter: new Date(Date.now() - 86_400_000),
    });
    const c = resolveDeploymentContract(prodEnv({ TLS_CERT_PATH: p.certPath, TLS_KEY_PATH: p.keyPath }));
    expect(codes(c)).toContain('TLS_CERT_EXPIRED');
  });

  it('a certificate that does not cover the public host (browser + agent hostname validation fails)', () => {
    const p = writeCertPair(dir, 'wronghost', { cn: 'other.example.com', dns: ['other.example.com'] });
    const c = resolveDeploymentContract(prodEnv({ TLS_CERT_PATH: p.certPath, TLS_KEY_PATH: p.keyPath }));
    expect(codes(c)).toContain('TLS_SAN_MISSING');
    expect(formatPreflightReport(c)).toContain('vmr.example.com');
  });

  it('a certificate that covers the API host but not the console host', () => {
    const p = writeCertPair(dir, 'apionly', { cn: 'api.example.com', dns: ['api.example.com'] });
    const c = resolveDeploymentContract(
      prodEnv({
        VMR_PUBLIC_URL: 'https://api.example.com:3001',
        VMR_PUBLIC_API_URL: 'https://api.example.com:3001/api/v1',
        VMR_CONSOLE_URL: 'https://console.example.com:3000',
        TLS_CERT_PATH: p.certPath,
        TLS_KEY_PATH: p.keyPath,
      }),
    );
    expect(codes(c)).toContain('TLS_SAN_MISSING');
    expect(formatPreflightReport(c)).toContain('console.example.com');
  });

  it('a production boot with no vault master key', () => {
    const c = resolveDeploymentContract(prodEnv({ VAULT_MASTER_KEY: undefined }));
    expect(codes(c)).toContain('VAULT_KEY_MISSING');
  });

  it.each(['00', '11', 'a5', 'ff'])('refuses a production ring entry made from repeated byte %s even with a strong ignored master key', (byte) => {
    const lowEntropy = byte.repeat(32);
    const c = resolveDeploymentContract(prodEnv({
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1},2:${lowEntropy}`,
      VAULT_ACTIVE_KEY_ID: '1',
      VAULT_MASTER_KEY: SECRET_VAULT_RING_2,
    }));

    expect(codes(c)).toContain('VAULT_KEY_INVALID');
    expect(deploymentBlocked(c)).toBe(true);
    expect(formatPreflightReport(c)).not.toContain(lowEntropy);
    expect(formatPreflightReport(c)).not.toContain(SECRET_VAULT_RING_1);
    expect(formatPreflightReport(c)).not.toContain(SECRET_VAULT_RING_2);
  });

  it('validates the whole ring rather than only checking that VAULT_MASTER_KEY exists', () => {
    const c = resolveDeploymentContract(prodEnv({
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1}`,
      VAULT_ACTIVE_KEY_ID: 'missing',
      VAULT_MASTER_KEY: SECRET_VAULT_RING_2,
    }));

    expect(codes(c)).toContain('VAULT_KEY_INVALID');
    expect(deploymentBlocked(c)).toBe(true);
  });

  it('applies production ring validation when NODE_ENV is a case variant', () => {
    const c = resolveDeploymentContract(prodEnv({
      NODE_ENV: 'PRODUCTION',
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1},2:${'00'.repeat(32)}`,
      VAULT_ACTIVE_KEY_ID: '1',
      VAULT_MASTER_KEY: SECRET_VAULT_RING_2,
    }));

    expect(c.production).toBe(true);
    expect(codes(c)).toContain('VAULT_KEY_INVALID');
    expect(deploymentBlocked(c)).toBe(true);
  });

  it('accepts a valid random production ring with the legacy key still present', () => {
    const c = resolveDeploymentContract(prodEnv({
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1},2:${SECRET_VAULT_RING_2}`,
      VAULT_ACTIVE_KEY_ID: '2',
      VAULT_MASTER_KEY: SECRET_VAULT,
    }));

    expect(c.problems).toEqual([]);
    expect(deploymentBlocked(c)).toBe(false);
  });

  it('keeps the documented legacy-key requirement while a production ring is configured', () => {
    const c = resolveDeploymentContract(prodEnv({
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1},2:${SECRET_VAULT_RING_2}`,
      VAULT_ACTIVE_KEY_ID: '2',
      VAULT_MASTER_KEY: undefined,
    }));

    expect(codes(c)).toContain('VAULT_KEY_MISSING');
    expect(codes(c)).not.toContain('VAULT_KEY_INVALID');
  });

  it('the boot gate refuses an invalid ring even when the ignored legacy key is strong', () => {
    expect(() => enforceDeploymentContract(prodEnv({
      VAULT_KEYS: `1:${SECRET_VAULT_RING_1},2:${'00'.repeat(32)}`,
      VAULT_ACTIVE_KEY_ID: '1',
      VAULT_MASTER_KEY: SECRET_VAULT_RING_2,
    }))).toThrow(/VAULT_KEY_INVALID/);
  });

  it('an enabled n8n automation webhook with no signing secret', () => {
    const c = resolveDeploymentContract(prodEnv({ WEBHOOK_SECRET: undefined, N8N_WEBHOOK_URL: 'https://n8n.example.com/webhook/vmr' }));
    expect(codes(c)).toContain('WEBHOOK_SECRET_MISSING');
  });

  it('collects every problem in one pass, and the report names them', () => {
    const c = resolveDeploymentContract({
      NODE_ENV: 'production',
      VMR_PUBLIC_URL: 'http://vmr.example.com:3001',
      JWT_SECRET: 'dev_only_change_me_32_chars_min',
    });
    const found = codes(c);
    expect(found).toContain('PUBLIC_URL_NOT_HTTPS');
    expect(found).toContain('CONSOLE_URL_MISSING');
    expect(found).toContain('SECRET_DEFAULT');
    expect(found).toContain('TLS_NOT_CONFIGURED');
    const report = formatPreflightReport(c);
    expect(report).toContain('PUBLIC_URL_NOT_HTTPS');
    expect(report).toContain('SECRET_DEFAULT');
  });
});

describe('deployment contract — the gate refuses to start production', () => {
  it('enforceDeploymentContract throws with the full report instead of booting', () => {
    expect(() => enforceDeploymentContract(prodEnv({ JWT_SECRET: 'dev_only_change_me_32_chars_min' }))).toThrow(
      /SECRET_DEFAULT/,
    );
  });

  it('enforceDeploymentContract returns the contract for a valid production deployment', () => {
    const c = enforceDeploymentContract(prodEnv());
    expect(c.publicUrl).toBe('https://vmr.example.com:3001');
  });
});

describe('deployment contract — development is explicit and never a security boundary', () => {
  const devEnv: DeployEnv = {
    NODE_ENV: 'development',
    VMR_PUBLIC_URL: 'http://localhost:3001',
    VMR_CONSOLE_URL: 'http://localhost:3000',
    VMR_PUBLIC_API_URL: 'http://localhost:3001/api/v1',
    JWT_SECRET: 'dev_only_change_me_32_chars_min',
    ENROLL_TOKEN_SECRET: 'dev_enroll_secret_change_me',
  };

  it('never blocks, and says out loud that it is not a production boundary', () => {
    const c = resolveDeploymentContract(devEnv);
    expect(c.problems).toEqual([]);
    expect(deploymentBlocked(c)).toBe(false);
    expect(c.production).toBe(false);
    expect(c.warnings.length).toBeGreaterThan(0);
    expect(formatPreflightReport(c)).toContain('NOT A PRODUCTION SECURITY BOUNDARY');
  });

  it('an unset NODE_ENV is development, not an accidental production claim', () => {
    const c = resolveDeploymentContract({ ...devEnv, NODE_ENV: undefined });
    expect(c.production).toBe(false);
    expect(deploymentBlocked(c)).toBe(false);
  });

  it('refuses a near-miss production mode that silently disables every fail-closed guard', () => {
    // 'prod' is not the exact string every guard in this codebase is keyed on,
    // so an operator who believes they are deploying in production would get
    // NONE of the production boundary: dev secrets, no TLS check, no pinned
    // origin. That is refused rather than downgraded.
    for (const nodeEnv of ['prod', 'Prod', 'PROD', 'production-ish']) {
      const c = resolveDeploymentContract({ ...devEnv, NODE_ENV: nodeEnv });
      expect(codes(c), nodeEnv).toContain('DEPLOY_MODE_AMBIGUOUS');
      expect(deploymentBlocked(c), nodeEnv).toBe(true);
    }
  });

  it('a case-variant of production is still treated as production', () => {
    for (const nodeEnv of ['Production', 'PRODUCTION']) {
      const c = resolveDeploymentContract({ ...devEnv, NODE_ENV: nodeEnv });
      expect(c.production, nodeEnv).toBe(true);
      expect(deploymentBlocked(c), nodeEnv).toBe(true);
    }
  });

  it('any other mode is development, and says so', () => {
    for (const nodeEnv of ['staging', 'dev', '', undefined, 'test']) {
      const c = resolveDeploymentContract({ ...devEnv, NODE_ENV: nodeEnv });
      expect(c.production, String(nodeEnv)).toBe(false);
      expect(deploymentBlocked(c), String(nodeEnv)).toBe(false);
      expect(formatPreflightReport(c), String(nodeEnv)).toContain('NOT A PRODUCTION SECURITY BOUNDARY');
    }
  });

  it('advertises the configured public origin to agents and admits its console', () => {
    const c = resolveDeploymentContract(devEnv);
    expect(c.agentServerUrl).toBe('http://localhost:3001');
    expect(corsOriginAllowed(c, 'http://localhost:3000')).toBe(true);
  });
});

describe('certificate host coverage', () => {
  const certOf = (name: string, opts: Parameters<typeof writeCertPair>[2]) =>
    new X509Certificate(readFileSync(writeCertPair(dir, name, opts).certPath, 'utf8'));

  it('matches a DNS SAN', () => {
    const cert = certOf('cover-dns', { cn: 'vmr.example.com', dns: ['vmr.example.com', 'alt.example.com'] });
    expect(certificateCoversHost(cert, 'vmr.example.com')).toBe(true);
    expect(certificateCoversHost(cert, 'ALT.example.com')).toBe(true);
    expect(certificateCoversHost(cert, 'other.example.com')).toBe(false);
  });

  it('matches an IP SAN and an IP common name', () => {
    const cert = certOf('cover-ip', { cn: '192.168.10.20', ips: ['192.168.10.20'] });
    expect(certificateCoversHost(cert, '192.168.10.20')).toBe(true);
    expect(certificateCoversHost(cert, '192.168.10.21')).toBe(false);
  });

  it('matches a wildcard DNS SAN but not a bare label', () => {
    const cert = certOf('cover-wild', { cn: '*.example.com', dns: ['*.example.com'] });
    expect(certificateCoversHost(cert, 'vmr.example.com')).toBe(true);
    expect(certificateCoversHost(cert, 'example.com')).toBe(false);
  });

  it('never matches an empty or absent host', () => {
    const cert = certOf('cover-none', { cn: 'vmr.example.com', dns: ['vmr.example.com'] });
    expect(certificateCoversHost(cert, '')).toBe(false);
    expect(certificateCoversHost(cert, '   ')).toBe(false);
  });
});
