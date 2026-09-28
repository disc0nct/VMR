import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isVaultConfigured, open, seal } from './vault.js';

/**
 * OP-009 — the production secret dependency set, and the documented contract
 * that describes it.
 *
 * THE DEFECTS, as found in the code and the shipped example:
 *
 *  1. `getVaultKey()` accepted ANY non-empty `VAULT_MASTER_KEY`. Its siblings in
 *     the same file — `getJwtSecret`, `getEnrollSecret`, `getWebhookSecret` —
 *     each refuse their shipped placeholders in production. The master key was
 *     the one exception, and it is the one that encrypts every other secret at
 *     rest. `backend/.env.example` ships
 *     `VAULT_MASTER_KEY=change_me_generate_with_openssl_rand_hex_32`, so a
 *     deployment that copied the example and started for real sealed its entire
 *     SecretVault under a string published in this repository, with nothing to
 *     say so.
 *  2. `isVaultConfigured()` reported that same placeholder as a working vault,
 *     so the installer and the settings surface could offer vault-backed secrets
 *     against a key that was never chosen.
 *  3. `backend/.env.example:137` described the master key as
 *     "(falls back to JWT_SECRET)" — contradicting `lib/vault.ts`, which has
 *     refused that fallback in production since the fail-closed change, AND
 *     contradicting lines 31-33 of the same file. The row names exactly this:
 *     "documentation retained the old lab fallback contract". An operator
 *     reading the summary would believe the fallback is available in production,
 *     which is precisely the belief that leads them to weaken key separation to
 *     work around a runtime failure.
 *
 * EVERY NEGATIVE CLAIM HAS ITS POSITIVE CONTROL: a GENERATED key of the shape
 * `setup-onprem.sh` produces must still work, or "refuses placeholders" would
 * just be "refuses everything".
 */

const BACKEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ENV_EXAMPLE = path.join(BACKEND_DIR, '.env.example');

const saved = { NODE_ENV: process.env.NODE_ENV, VAULT_MASTER_KEY: process.env.VAULT_MASTER_KEY };

afterEach(() => {
  if (saved.NODE_ENV === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = saved.NODE_ENV;
  if (saved.VAULT_MASTER_KEY === undefined) delete process.env.VAULT_MASTER_KEY;
  else process.env.VAULT_MASTER_KEY = saved.VAULT_MASTER_KEY;
});

/** The exact string the shipped example tells an operator to put here. */
const SHIPPED_PLACEHOLDER = 'change_me_generate_with_openssl_rand_hex_32';

describe('OP-009a — a shipped placeholder is not a vault master key', () => {
  it('POSITIVE CONTROL: a generated 64-hex key seals and opens in production', async () => {
    process.env.NODE_ENV = 'production';
    process.env.VAULT_MASTER_KEY = crypto.randomBytes(32).toString('hex');

    expect(isVaultConfigured(), 'a real key must report the vault configured').toBe(true);
    const sealed = await seal('a-webhook-signing-secret');
    expect(sealed).not.toContain('a-webhook-signing-secret');
    expect(await open(sealed)).toBe('a-webhook-signing-secret');
  });

  it('the placeholder the example ships is REFUSED in production', async () => {
    process.env.NODE_ENV = 'production';
    process.env.VAULT_MASTER_KEY = SHIPPED_PLACEHOLDER;

    expect(isVaultConfigured(), 'a placeholder must not be reported as a working vault').toBe(false);
    // Driven through `seal`, the real surface: every seal/open goes through the
    // key derivation, so refusing here refuses everywhere without widening the
    // module's API for a test.
    await expect(seal('anything')).rejects.toThrow(/placeholder/i);
  });

  it.each([
    ['change_me prefix', 'change_me_anything_at_all'],
    ['dev_ prefix', 'dev_vault_key_for_local'],
    ['dev_only prefix', 'dev_only_change_me_32_chars_min'],
    ['the dry-run token the installer prints', '(dry-run)'],
    ['bare whitespace', '   '],
  ])('refuses %s in production', async (_label, value) => {
    process.env.NODE_ENV = 'production';
    process.env.VAULT_MASTER_KEY = value;
    await expect(seal('anything')).rejects.toThrow(/placeholder|required/i);
  });

  it('POSITIVE CONTROL: the SAME placeholder is still fine outside production', async () => {
    // The lab contract is unchanged on purpose: the fail-closed rules for
    // JWT_SECRET and ENROLL_TOKEN_SECRET are production-only, and a developer
    // running from a copied example must still be able to work.
    process.env.NODE_ENV = 'development';
    process.env.VAULT_MASTER_KEY = SHIPPED_PLACEHOLDER;
    expect(isVaultConfigured()).toBe(true);
    const sealed = await seal('lab-secret');
    expect(await open(sealed)).toBe('lab-secret');
  });

  it('refuses to derive the key from JWT_SECRET in production, unchanged', async () => {
    process.env.NODE_ENV = 'production';
    delete process.env.VAULT_MASTER_KEY;
    process.env.JWT_SECRET = 'x'.repeat(40);
    await expect(seal('anything')).rejects.toThrow(/VAULT_MASTER_KEY is required in production/);
    delete process.env.JWT_SECRET;
  });
});

describe('OP-009b — the shipped example tells the truth', () => {
  const example = fs.readFileSync(ENV_EXAMPLE, 'utf8');

  it('does not describe the production key as falling back to JWT_SECRET', () => {
    // Read the SHIPPED FILE, not a copy of it in the test: an assertion over a
    // restated string would pass while the file said the opposite.
    const claimsFallback = example
      .split('\n')
      .filter((line) => /VAULT_MASTER_KEY/.test(line) && /falls?\s*back/i.test(line));
    expect(
      claimsFallback,
      `backend/.env.example must not tell an operator the production vault key falls back to JWT_SECRET; found: ${JSON.stringify(claimsFallback)}`,
    ).toEqual([]);
  });

  it('states that the key is required in production', () => {
    expect(example).toMatch(/VAULT_MASTER_KEY[\s\S]{0,200}REQUIRED in production/i);
  });

  it('does not ship an UNCOMMENTED placeholder for the master key', () => {
    // `JWT_SECRET` and `ENROLL_TOKEN_SECRET` are shipped uncommented on purpose:
    // the production gate refuses them by value, so an operator sees the shape
    // of what is missing. The master key is the same shape — and the point of
    // this lane is that a shipped placeholder is REFUSED, not accepted.
    const uncommented = example
      .split('\n')
      .filter((line) => /^VAULT_MASTER_KEY\s*=/.test(line) && !line.trim().startsWith('#'));
    expect(
      uncommented,
      `VAULT_MASTER_KEY must not be shipped as a live assignment; found: ${JSON.stringify(uncommented)}`,
    ).toEqual([]);
  });
});
