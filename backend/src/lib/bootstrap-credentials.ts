/**
 * P1 Task 34 — the bootstrap credentials a seed is allowed to create.
 *
 * The seed used to create five accounts with passwords that are printed in this
 * repository (admin@vmr.local / Admin123! and friends). That is fine for a local
 * development launcher and catastrophic for an on-prem install: the same
 * credential is in every README, every install transcript and every container
 * image, on a deployment whose whole point is that it is not reachable from the
 * internet. An attacker does not need a vulnerability to log in as SuperAdmin.
 *
 * The rule, in one place so no writer can restate it:
 *
 *   development / test   the documented development accounts, unchanged. The
 *                        Windows launcher, the Playwright smoke and the vitest
 *                        suites all log in with them, and a development
 *                        deployment is not a security boundary.
 *   production            never a published value. Each account gets its own
 *                        unique random password, printed ONCE by the seeder, or
 *                        the operator's own VMR_BOOTSTRAP_PASSWORD when it is
 *                        strong enough to accept. A weak supplied value is
 *                        REFUSED rather than quietly used.
 *
 * Pure and side-effect free apart from the CSPRNG: `bootstrapCredentials` takes
 * an environment, returns the credentials, and is what the seed, the installer
 * contract test and any future writer must go through.
 */
import { randomBytes } from 'node:crypto';

/** The RBAC accounts a seed creates. No password lives here. */
export const SEED_ACCOUNTS: ReadonlyArray<{ email: string; role: string }> = [
  { email: 'admin@vmr.local', role: 'SuperAdmin' },
  { email: 'analyst@vmr.local', role: 'Analyst' },
  { email: 'operator@vmr.local', role: 'Operator' },
  { email: 'auditor@vmr.local', role: 'Auditor' },
  { email: 'viewer@vmr.local', role: 'Viewer' },
];

/** Development-only passwords. NEVER valid in a production deployment. */
export const DEV_SEED_PASSWORDS: Readonly<Record<string, string>> = {
  'admin@vmr.local': 'Admin123!',
  'analyst@vmr.local': 'Analyst123!',
  'operator@vmr.local': 'Operator123!',
  'auditor@vmr.local': 'Auditor123!',
  'viewer@vmr.local': 'Viewer123!',
};

/** A value that must never be accepted as a production password. */
const PUBLISHED_PASSWORD_RE = /change[_ -]?me|Admin123!|Analyst123!|Operator123!|Auditor123!|Viewer123!/i;
export const BOOTSTRAP_PASSWORD_MIN_LENGTH = 16;

export interface SeedCredential {
  email: string;
  role: string;
  password: string;
}

export interface BootstrapCredentials {
  /** True when this is an unambiguous production deployment. */
  production: boolean;
  /** True when the passwords were minted for this run (print them once). */
  generated: boolean;
  users: SeedCredential[];
}

export type SeedEnv = Record<string, string | undefined>;

/** NODE_ENV=production, or the deployment-contract mode, means production. */
export function isProductionSeed(env: SeedEnv): boolean {
  return env.NODE_ENV === 'production' || env.VMR_DEPLOY_MODE === 'production';
}

/** 24 characters, URL/CLI-safe, from the OS CSPRNG. */
export function generateBootstrapPassword(): string {
  return randomBytes(18).toString('base64url');
}

export class WeakBootstrapPasswordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WeakBootstrapPasswordError';
  }
}

/**
 * The credentials a seed run must use.
 *
 * Throws WeakBootstrapPasswordError when an operator-supplied production
 * password is too short or is one of the published values: refusing is the only
 * honest outcome, because the alternative is a deployment seeded with a
 * credential the attacker already has.
 */
export function bootstrapCredentials(env: SeedEnv = process.env): BootstrapCredentials {
  const production = isProductionSeed(env);
  if (!production) {
    return {
      production: false,
      generated: false,
      users: SEED_ACCOUNTS.map((a) => ({ ...a, password: DEV_SEED_PASSWORDS[a.email] })),
    };
  }

  const supplied = (env.VMR_BOOTSTRAP_PASSWORD || env.VMR_BOOTSTRAP_ADMIN_PASSWORD || '').trim();
  if (supplied) {
    if (supplied.length < BOOTSTRAP_PASSWORD_MIN_LENGTH) {
      throw new WeakBootstrapPasswordError(
        `VMR_BOOTSTRAP_PASSWORD is ${supplied.length} characters; use at least ${BOOTSTRAP_PASSWORD_MIN_LENGTH}. A production deployment is never seeded with a short password.`,
      );
    }
    if (PUBLISHED_PASSWORD_RE.test(supplied)) {
      throw new WeakBootstrapPasswordError(
        'VMR_BOOTSTRAP_PASSWORD is a published/placeholder value. Choose your own — a password that appears in a README is not a password.',
      );
    }
    return {
      production: true,
      generated: false,
      users: SEED_ACCOUNTS.map((a) => ({ ...a, password: supplied })),
    };
  }

  // One unique password per account, per run. Two runs never agree, and no two
  // accounts share one.
  return {
    production: true,
    generated: true,
    users: SEED_ACCOUNTS.map((a) => ({ ...a, password: generateBootstrapPassword() })),
  };
}

/** The one-time block an operator reads to sign in for the first time. */
export function formatBootstrapCredentials(creds: BootstrapCredentials): string {
  if (!creds.production) {
    const rows = creds.users.map((u) => `  ${u.email.padEnd(24)}/ ${u.password}`);
    return [
      '[seed] DEVELOPMENT logins (development mode only — not a security boundary):',
      ...rows,
    ].join('\n');
  }
  return [
    '[seed] ============================================================',
    '[seed] ONE-TIME BOOTSTRAP CREDENTIALS — change every one at first login.',
    creds.generated
      ? '[seed] These were generated for this run and are shown ONCE. They are not stored anywhere in plain text.'
      : '[seed] These came from VMR_BOOTSTRAP_PASSWORD. Change them at first login.',
    '[seed] ============================================================',
    ...creds.users.map((u) => `  ${u.email.padEnd(24)}/ ${u.password}`),
  ].join('\n');
}
