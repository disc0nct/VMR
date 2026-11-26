/**
 * P1 Task 33 — the ONE deployment contract.
 *
 * Every surface that has to answer "which public origin, which scheme, which
 * TLS, and is this a production deployment?" derives it from here:
 *
 *   - docker-compose.yml / setup-onprem.sh feed it ONE public origin and ONE
 *     deployment mode; they never invent a second scheme.
 *   - `main.ts` refuses to boot a production deployment that violates it, before
 *     it opens a socket, and reports it on /health.
 *   - CORS admits the contract's console origin, so an operator does not have to
 *     restate the deployment in a second variable.
 *   - The agent origin advertisement and the installer bake read the same value
 *     (lib/net.ts `configuredPublicUrl`).
 *
 * Everything here is PURE over `(env, files)`: no clocks other than "now", no
 * network, no process.exit. That is what makes the production gate testable
 * (deploy-contract.test.ts) and lets the Compose/installer contract test run the
 * real module in a child process.
 *
 * Fail-closed in production, honest in development: a development deployment is
 * never blocked (it is a local dev launcher, not a security boundary) but it
 * always says so.
 */
import fs from 'node:fs';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { normalizePublicOrigin } from './net.js';
import { loadVaultKeyRing } from './secret-box.js';

export type DeployEnv = Record<string, string | undefined>;

export type PreflightCode =
  | 'DEPLOY_MODE_AMBIGUOUS'
  | 'PUBLIC_URL_MISSING'
  | 'PUBLIC_URL_MALFORMED'
  | 'PUBLIC_URL_NOT_HTTPS'
  | 'PUBLIC_URL_NOT_ORIGIN'
  | 'CONSOLE_URL_MISSING'
  | 'CONSOLE_URL_MALFORMED'
  | 'CONSOLE_URL_NOT_HTTPS'
  | 'PUBLIC_SCHEME_MISMATCH'
  | 'API_BASE_MISMATCH'
  | 'SECRET_MISSING'
  | 'SECRET_DEFAULT'
  | 'SECRET_PLACEHOLDER'
  | 'SECRET_TOO_SHORT'
  | 'TLS_NOT_CONFIGURED'
  | 'TLS_FILE_MISSING'
  | 'TLS_CERT_MISSING'
  | 'TLS_CERT_UNREADABLE'
  | 'TLS_KEYPAIR_MISMATCH'
  | 'TLS_CERT_EXPIRED'
  | 'TLS_CERT_NOT_YET_VALID'
  | 'TLS_SAN_MISSING'
  | 'VAULT_KEY_MISSING'
  | 'VAULT_KEY_INVALID'
  | 'WEBHOOK_SECRET_MISSING';

export type WarningCode =
  | 'NOT_A_PRODUCTION_SECURITY_BOUNDARY'
  | 'PUBLIC_URL_UNPINNED'
  | 'TLS_DISABLED'
  | 'DEV_DEFAULT_SECRETS';

export interface PreflightProblem {
  code: PreflightCode;
  message: string;
  hint?: string;
}

export interface DeploymentTls {
  enabled: boolean;
  certPath: string | null;
  keyPath: string | null;
  coversPublicHost: boolean | null;
  coversConsoleHost: boolean | null;
}

export interface DeploymentContract {
  /** 'production' | 'development' | 'test' — the resolved deployment mode. */
  mode: 'production' | 'development' | 'test';
  /** True only for an unambiguous NODE_ENV=production. */
  production: boolean;
  /** True when the production boundary is applied (production, or a near miss). */
  enforced: boolean;
  /** The ONE public API origin (exact origin, no path). */
  publicUrl: string | null;
  /** The browser-facing console origin. */
  consoleUrl: string | null;
  /** The API base the console bakes at build time (publicUrl + /api/v1). */
  apiBase: string | null;
  /** The origin handed to agents and baked into installers. */
  agentServerUrl: string | null;
  /** Every origin the CORS layer admits, loopback consoles included. */
  corsOrigins: string[];
  /** Loopback console origins are always admitted (same-machine console). */
  loopbackConsoleOrigins: string[];
  tls: DeploymentTls;
  problems: PreflightProblem[];
  warnings: { code: WarningCode; message: string }[];
}

/** Shipped secrets that must never reach a production deployment. */
const FORBIDDEN_SECRETS = new Set([
  'dev_only_change_me_32_chars_min',
  'dev_enroll_secret_change_me',
  'dev_webhook_secret',
  'change_me_to_32+_chars_random_in_production',
  'change_me_enroll_secret_32_chars',
  'vmr_local_only',
  'awx_local_only',
]);
const SECRET_PLACEHOLDER_RE = /change[_ -]?me/i;
const SECRET_MIN_LENGTH = 16;

const LOOPBACK_CONSOLE_ORIGINS = ['http://localhost:3000', 'http://127.0.0.1:3000', 'http://[::1]:3000'];
const API_BASE_SUFFIX = '/api/v1';

const value = (env: DeployEnv, ...keys: string[]): string => {
  for (const key of keys) {
    const raw = env[key];
    if (typeof raw === 'string' && raw.trim()) return raw.trim();
  }
  return '';
};

const hostOf = (origin: string | null): string => {
  if (!origin) return '';
  try {
    return new URL(origin).hostname.replace(/^\[|\]$/g, '');
  } catch {
    return '';
  }
};

const schemeOf = (origin: string | null): string => {
  if (!origin) return '';
  try {
    return new URL(origin).protocol.replace(':', '');
  } catch {
    return '';
  }
};

const isIpLiteral = (host: string): boolean =>
  /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? host.split('.').every((o) => Number(o) <= 255) : host.includes(':');

/**
 * Does this certificate cover `host`?
 *
 * DNS names go through Node's RFC 6125 matcher (SAN + common name, wildcards
 * included). IP literals are compared explicitly: on-prem deployments are
 * routinely addressed by IP, and a certificate whose SANs never mention the
 * address the operators type is the hostname-validation failure this exists to
 * catch.
 */
export function certificateCoversHost(cert: X509Certificate, host: string): boolean {
  const h = (host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (!isIpLiteral(h)) {
    try {
      return Boolean(cert.checkHost(h));
    } catch {
      return false;
    }
  }
  const sans = (cert.subjectAltName || '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.toLowerCase().startsWith('ip address:'))
    .map((entry) => entry.slice('ip address:'.length).trim().toLowerCase());
  if (sans.includes(h)) return true;
  return (cert.subject || '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.toUpperCase().startsWith('CN='))
    .some((line) => line.slice(3).trim().toLowerCase() === h);
}

function resolveOrigin(
  raw: string,
  kind: 'PUBLIC' | 'CONSOLE',
  problems: PreflightProblem[],
): string | null {
  if (!raw) {
    problems.push({
      code: kind === 'PUBLIC' ? 'PUBLIC_URL_MISSING' : 'CONSOLE_URL_MISSING',
      message:
        kind === 'PUBLIC'
          ? 'the public origin is not set (VMR_PUBLIC_URL, or SERVER_URL as the legacy alias)'
          : 'the console origin is not set (VMR_CONSOLE_URL)',
      hint:
        kind === 'PUBLIC'
          ? 'set VMR_PUBLIC_URL=https://<host>:<port> — agents, installers, CORS and /health all read it'
          : 'set VMR_CONSOLE_URL=https://<host>:<port> — the browser origin the CORS layer must admit',
    });
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    problems.push({
      code: kind === 'PUBLIC' ? 'PUBLIC_URL_MALFORMED' : 'CONSOLE_URL_MALFORMED',
      message: `the ${kind.toLowerCase()} origin is not an absolute URL (got '${raw}')`,
    });
    return null;
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash || parsed.username || parsed.password) {
    problems.push({
      code: kind === 'PUBLIC' ? 'PUBLIC_URL_NOT_ORIGIN' : 'CONSOLE_URL_MALFORMED',
      message: `the ${kind.toLowerCase()} origin must be a bare origin with no path, query, fragment or credentials (got '${raw}')`,
    });
    return null;
  }
  const origin = normalizePublicOrigin(raw);
  if (!origin) {
    problems.push({
      code: kind === 'PUBLIC' ? 'PUBLIC_URL_MALFORMED' : 'CONSOLE_URL_MALFORMED',
      message: `the ${kind.toLowerCase()} origin must be an absolute http(s) URL (got '${raw}')`,
    });
    return null;
  }
  return origin;
}

function checkSecret(env: DeployEnv, name: string, problems: PreflightProblem[]): boolean {
  const raw = value(env, name);
  if (!raw) {
    problems.push({
      code: 'SECRET_MISSING',
      message: `${name} is not set`,
      hint: `generate one: openssl rand -hex 32`,
    });
    return false;
  }
  if (FORBIDDEN_SECRETS.has(raw)) {
    problems.push({ code: 'SECRET_DEFAULT', message: `${name} is still a shipped development default`, hint: `generate one: openssl rand -hex 32` });
    return false;
  }
  if (SECRET_PLACEHOLDER_RE.test(raw)) {
    problems.push({ code: 'SECRET_PLACEHOLDER', message: `${name} still looks like an unfilled change_me placeholder`, hint: 'generate one: openssl rand -hex 32' });
    return false;
  }
  if (raw.length < SECRET_MIN_LENGTH) {
    problems.push({ code: 'SECRET_TOO_SHORT', message: `${name} is only ${raw.length} characters (minimum ${SECRET_MIN_LENGTH})`, hint: 'generate one: openssl rand -hex 32' });
    return false;
  }
  return true;
}

/**
 * Resolve the whole deployment contract from an environment.
 *
 * `problems` is what makes a PRODUCTION deployment unbootable; `warnings` is
 * what makes a development deployment honest. A development deployment never
 * collects problems — refusing to start a local dev launcher would be a bug, and
 * calling it a security boundary would be a lie.
 */
export function resolveDeploymentContract(env: DeployEnv = process.env, now: Date = new Date()): DeploymentContract {
  const problems: PreflightProblem[] = [];
  const warnings: { code: WarningCode; message: string }[] = [];

  // --- mode -----------------------------------------------------------------
  const rawMode = value(env, 'NODE_ENV').toLowerCase();
  const production = rawMode === 'production';
  // Every fail-closed guard in this codebase is keyed on the exact string
  // 'production'. A near miss (prod, Production, PRODUCTION) silently disables
  // all of them, so an operator who believes they are deploying in production
  // gets none of the production boundary. That is refused, not downgraded.
  const modeAmbiguous = !production && /^prod/.test(rawMode);
  if (modeAmbiguous) {
    problems.push({
      code: 'DEPLOY_MODE_AMBIGUOUS',
      message: `NODE_ENV='${value(env, 'NODE_ENV')}' is not the exact string 'production', so every production fail-closed guard (secrets, TLS, public origin, trust material) is disabled`,
      hint: "set NODE_ENV=production (or VMR_DEPLOY_MODE=production, which the compose file maps to it)",
    });
  }
  const mode: DeploymentContract['mode'] = production || modeAmbiguous ? 'production' : rawMode === 'test' ? 'test' : 'development';
  const enforce = production || modeAmbiguous;
  // --- origins --------------------------------------------------------------
  const publicUrl = resolveOrigin(value(env, 'VMR_PUBLIC_URL', 'SERVER_URL'), 'PUBLIC', problems);
  // CORS_ORIGIN is the historical home of the console origin; a single entry is
  // still read as one so an existing production .env keeps working.
  const corsEntries = value(env, 'CORS_ORIGIN')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const consoleRaw = value(env, 'VMR_CONSOLE_URL') || (corsEntries.length === 1 ? corsEntries[0] : '');
  const consoleUrl = resolveOrigin(consoleRaw, 'CONSOLE', problems);

  if (enforce && publicUrl && schemeOf(publicUrl) !== 'https') {
    problems.push({
      code: 'PUBLIC_URL_NOT_HTTPS',
      message: `the public origin must be https in production (got '${publicUrl}') — plain http hands plaintext origins to the fleet and the console`,
      hint: 'provision TLS (setup-onprem.sh, or TLS_CERT_PATH/TLS_KEY_PATH) and set an https public origin',
    });
  }
  if (enforce && consoleUrl && schemeOf(consoleUrl) !== 'https') {
    problems.push({
      code: 'CONSOLE_URL_NOT_HTTPS',
      message: `the console origin must be https in production (got '${consoleUrl}') — a console served over plain http exposes its session to the network`,
      hint: 'publish the console behind a TLS terminator and set VMR_CONSOLE_URL to that https origin',
    });
  }
  if (enforce && publicUrl && consoleUrl && schemeOf(publicUrl) !== schemeOf(consoleUrl)) {
    problems.push({
      code: 'PUBLIC_SCHEME_MISMATCH',
      message: `the console (${schemeOf(consoleUrl)}) and the API (${schemeOf(publicUrl)}) origins use different schemes — the browser will block the call as mixed content`,
      hint: 'publish both over the same scheme',
    });
  }

  // --- baked frontend API base ---------------------------------------------
  const rawApiBase = value(env, 'VMR_PUBLIC_API_URL');
  const apiBase = rawApiBase ? rawApiBase.replace(/\/+$/, '') : publicUrl ? `${publicUrl}${API_BASE_SUFFIX}` : null;
  if (enforce && rawApiBase && publicUrl && apiBase !== `${publicUrl}${API_BASE_SUFFIX}`) {
    problems.push({
      code: 'API_BASE_MISMATCH',
      message: `VMR_PUBLIC_API_URL ('${rawApiBase}') is not the public origin plus ${API_BASE_SUFFIX} ('${publicUrl}${API_BASE_SUFFIX}') — the console would call a different server than the one that pinned it`,
      hint: 'set VMR_PUBLIC_API_URL to exactly <VMR_PUBLIC_URL>/api/v1 and rebuild the console',
    });
  }

  // --- TLS ------------------------------------------------------------------
  const certPath = value(env, 'TLS_CERT_PATH') || null;
  const keyPath = value(env, 'TLS_KEY_PATH') || null;
  const tls: DeploymentTls = { enabled: false, certPath, keyPath, coversPublicHost: null, coversConsoleHost: null };
  if (!certPath || !keyPath) {
    if (enforce) {
      problems.push({
        code: 'TLS_NOT_CONFIGURED',
        message: 'TLS_CERT_PATH and TLS_KEY_PATH must both point at PEM files in production — plain http exposes JWTs, enroll tokens and device identity on the wire',
        hint: 'run setup-onprem.sh (it provisions ./tls and wires both paths) or point the two variables at your own certificate',
      });
    }
  } else {
    const keyFile = fs.existsSync(keyPath);
    const certFile = fs.existsSync(certPath);
    tls.enabled = keyFile && certFile;
    if (!keyFile) problems.push({ code: 'TLS_FILE_MISSING', message: `TLS_KEY_PATH does not exist: ${keyPath}` });
    if (!certFile) problems.push({ code: 'TLS_CERT_MISSING', message: `TLS_CERT_PATH does not exist: ${certPath}` });
    if (keyFile && certFile) {
      let cert: X509Certificate | null = null;
      try {
        cert = new X509Certificate(fs.readFileSync(certPath));
      } catch (e) {
        problems.push({
          code: 'TLS_CERT_UNREADABLE',
          message: `TLS_CERT_PATH is not a readable PEM certificate: ${certPath} (${String((e as Error)?.message || e).slice(0, 80)})`,
        });
      }
      if (cert) {
        try {
          if (!cert.checkPrivateKey(createPrivateKey(fs.readFileSync(keyPath)))) {
            problems.push({
              code: 'TLS_KEYPAIR_MISMATCH',
              message: 'the TLS certificate and private key are not a pair — the handshake would fail after the deployment is already running',
              hint: 'point TLS_CERT_PATH/TLS_KEY_PATH at the matching certificate and key',
            });
          }
        } catch (e) {
          problems.push({
            code: 'TLS_KEYPAIR_MISMATCH',
            message: `the TLS private key is unreadable: ${keyPath} (${String((e as Error)?.message || e).slice(0, 80)})`,
          });
        }
        if (now.getTime() < new Date(cert.validFrom).getTime()) {
          problems.push({ code: 'TLS_CERT_NOT_YET_VALID', message: `the TLS certificate is not valid before ${cert.validFrom}` });
        }
        if (now.getTime() > new Date(cert.validTo).getTime()) {
          problems.push({ code: 'TLS_CERT_EXPIRED', message: `the TLS certificate expired on ${cert.validTo}`, hint: 'reissue it (setup-onprem.sh reissues an expired certificate on the next run)' });
        }
        const publicHost = hostOf(publicUrl);
        const consoleHost = hostOf(consoleUrl);
        if (publicHost) {
          tls.coversPublicHost = certificateCoversHost(cert, publicHost);
          if (!tls.coversPublicHost) {
            problems.push({
              code: 'TLS_SAN_MISSING',
              message: `the TLS certificate does not cover the public host '${publicHost}' (SANs: ${cert.subjectAltName || 'none'}) — browsers and agents will refuse the hostname`,
              hint: 'reissue the certificate with the operator host in its subjectAltName, or point the public origin at a host it already covers',
            });
          }
        }
        if (consoleHost && consoleHost !== publicHost) {
          tls.coversConsoleHost = certificateCoversHost(cert, consoleHost);
          if (!tls.coversConsoleHost) {
            problems.push({
              code: 'TLS_SAN_MISSING',
              message: `the TLS certificate does not cover the console host '${consoleHost}' (SANs: ${cert.subjectAltName || 'none'})`,
              hint: 'reissue the certificate with the console host in its subjectAltName',
            });
          }
        } else {
          tls.coversConsoleHost = tls.coversPublicHost;
        }
      }
    }
  }

  // --- secrets --------------------------------------------------------------
  if (enforce) {
    checkSecret(env, 'JWT_SECRET', problems);
    checkSecret(env, 'ENROLL_TOKEN_SECRET', problems);
    const vaultMasterKey = value(env, 'VAULT_MASTER_KEY');
    const vaultKeys = value(env, 'VAULT_KEYS');
    if (!vaultMasterKey) {
      problems.push({
        code: 'VAULT_KEY_MISSING',
        message: 'VAULT_MASTER_KEY is required in production — the at-rest vault key is otherwise derived from JWT_SECRET (or refused at import time)',
        hint: 'generate one: openssl rand -hex 32',
      });
    }
    // VAULT_KEYS is authoritative at runtime. Validate that same ring here so a
    // strong but ignored VAULT_MASTER_KEY cannot hide an unsafe active/retired
    // entry, a malformed id, or low-entropy production material.
    if (vaultMasterKey || vaultKeys) {
      try {
        // The contract resolves case variants such as PRODUCTION as production,
        // while the runtime loader intentionally keys off the exact string.
        // Normalize here so preflight applies the same production validation.
        loadVaultKeyRing({ ...env, NODE_ENV: 'production' });
      } catch (error) {
        problems.push({
          code: 'VAULT_KEY_INVALID',
          message: `the configured vault key ring is invalid: ${String((error as Error)?.message || error)}`,
          hint: 'set every VAULT_KEYS entry to random 64-hex material and VAULT_ACTIVE_KEY_ID to an existing entry',
        });
      }
    }
    // Webhooks are enabled by configuring an n8n automation URL. When they are,
    // the HMAC signing secret is required: without it every dispatch is
    // refused (or, worse, signed with a shipped default).
    const webhookEnabled = Boolean(value(env, 'N8N_WEBHOOK_URL'));
    const webhookSecret = value(env, 'WEBHOOK_SECRET');
    if (webhookEnabled || FORBIDDEN_SECRETS.has(webhookSecret)) {
      if (!webhookSecret || FORBIDDEN_SECRETS.has(webhookSecret)) {
        problems.push({
          code: 'WEBHOOK_SECRET_MISSING',
          message: `WEBHOOK_SECRET is required in production${webhookEnabled ? ' (N8N_WEBHOOK_URL is configured)' : ''} — outbound webhooks would be refused or signed with a shipped default`,
          hint: 'generate one: openssl rand -hex 32',
        });
      }
    }
  } else {
    if (FORBIDDEN_SECRETS.has(value(env, 'JWT_SECRET')) || FORBIDDEN_SECRETS.has(value(env, 'ENROLL_TOKEN_SECRET'))) {
      warnings.push({ code: 'DEV_DEFAULT_SECRETS', message: 'a shipped development secret is in use' });
    }
  }

  // --- CORS -----------------------------------------------------------------
  const extraOrigins = corsEntries
    .map((entry) => normalizePublicOrigin(entry))
    .filter((entry): entry is string => Boolean(entry));
  const corsOrigins = [...new Set([...(consoleUrl ? [consoleUrl] : []), ...extraOrigins, ...LOOPBACK_CONSOLE_ORIGINS])];

  if (!enforce) {
    warnings.push({
      code: 'NOT_A_PRODUCTION_SECURITY_BOUNDARY',
      message: 'this deployment is not a production security boundary: secrets may be defaults and traffic may be plain HTTP',
    });
    if (!publicUrl) {
      warnings.push({ code: 'PUBLIC_URL_UNPINNED', message: 'no public origin is pinned — installer and agent origins fall back to discovery' });
    }
    if (!tls.enabled) {
      warnings.push({ code: 'TLS_DISABLED', message: 'no TLS certificate/key pair is configured — traffic is plain HTTP' });
    }
  }

  return {
    mode,
    production,
    enforced: enforce,
    publicUrl,
    consoleUrl,
    apiBase,
    agentServerUrl: publicUrl,
    corsOrigins,
    loopbackConsoleOrigins: [...LOOPBACK_CONSOLE_ORIGINS],
    tls,
    problems,
    warnings,
  };
}

/** A production deployment with any problem must not start. */
export function deploymentBlocked(contract: DeploymentContract): boolean {
  return contract.enforced && contract.problems.length > 0;
}

/** Exact-origin CORS admission (the browser sends Origin, never with a slash). */
export function corsOriginAllowed(contract: DeploymentContract, origin: string): boolean {
  const candidate = (origin || '').trim().replace(/\/+$/, '');
  if (!candidate) return false;
  return contract.corsOrigins.includes(candidate);
}

/**
 * The deployment as /health reports it, so an operator can see what is deployed.
 * Deliberately WITHOUT the certificate paths: /health is unauthenticated.
 */
export function deploymentHealth(contract: DeploymentContract): {
  mode: DeploymentContract['mode'];
  publicUrl: string | null;
  consoleUrl: string | null;
  apiBase: string | null;
  tls: Pick<DeploymentTls, 'enabled' | 'coversPublicHost' | 'coversConsoleHost'>;
} {
  return {
    mode: contract.mode,
    publicUrl: contract.publicUrl,
    consoleUrl: contract.consoleUrl,
    apiBase: contract.apiBase,
    tls: {
      enabled: contract.tls.enabled,
      coversPublicHost: contract.tls.coversPublicHost,
      coversConsoleHost: contract.tls.coversConsoleHost,
    },
  };
}

export function formatPreflightReport(contract: DeploymentContract): string {
  if (deploymentBlocked(contract)) {
    const lines = contract.problems.map((p) => `  - ${p.code}: ${p.message}${p.hint ? `\n      hint: ${p.hint}` : ''}`);
    return [
      `VMR deployment preflight FAILED (${contract.problems.length} problem(s)). Refusing to start.`,
      ...lines,
    ].join('\n');
  }
  const lines = contract.warnings.map((w) => `  - ${w.code}: ${w.message}`);
  if (!lines.length) return `VMR deployment preflight passed (${contract.mode}).`;
  return [`VMR is running in ${contract.mode.toUpperCase()} mode — NOT A PRODUCTION SECURITY BOUNDARY.`, ...lines].join('\n');
}

/** Error thrown by {@link enforceDeploymentContract}; carries the full report. */
export class DeploymentContractError extends Error {
  readonly code = 'DEPLOYMENT_CONTRACT_INVALID';
  readonly contract: DeploymentContract;
  readonly report: string;

  constructor(contract: DeploymentContract, report: string) {
    super(report);
    this.name = 'DeploymentContractError';
    this.contract = contract;
    this.report = report;
  }
}

/**
 * The boot gate: return the contract, or throw with an actionable report when a
 * production deployment is not safe to start.
 */
export function enforceDeploymentContract(env: DeployEnv = process.env): DeploymentContract {
  const contract = resolveDeploymentContract(env);
  if (deploymentBlocked(contract)) throw new DeploymentContractError(contract, formatPreflightReport(contract));
  return contract;
}
