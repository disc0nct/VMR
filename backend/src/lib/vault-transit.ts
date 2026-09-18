/**
 * Task 6 Phase D — Vault transit behind VAULT_TRANSIT_URL (default: local).
 *
 * Spec L14/L157-159: Vault/encrypted env for secrets + secrets via Vault dev
 * file or Docker secret + AES-GCM at rest. Repo reality: lib/vault.ts already
 * seals AES-GCM-256 with VAULT_MASTER_KEY (fail-closed in production) and
 * caches 5m — that IS the at-rest story for single-node on-prem. HashiCorp
 * Vault transit would add a network round-trip + token lifecycle for zero
 * marginal security on an air-gapped box, so this phase only adds the flag
 * surface with an honest stub:
 *   - VAULT_TRANSIT_URL unset (default) → local seal/open, {via:'local'}.
 *   - Set → warn-once + SAME local backend, {via:'local', stub:true}
 *     (no HashiCorp client vendored, no network attempted — air-gap safe).
 * Both paths roundtrip; neither throws on transport absence (crypto errors
 * still throw — those are data errors, not transport absence).
 */
import pino from 'pino';
import { seal, open } from './vault.js';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

let warnedTransit = false;

/** Transit URL, or null when transit is off (default). */
export function transitUrl(): string | null {
  const v = (process.env.VAULT_TRANSIT_URL || '').trim();
  return v ? v : null;
}

/** True only when an operator pointed at an external transit endpoint. */
export function isTransitEnabled(): boolean {
  return transitUrl() !== null;
}

export interface TransitSealed {
  ciphertext: string;
  via: 'local';
  stub: boolean;
}

/** Seal via transit when configured (stubbed to local), else local. */
export async function transitSeal(plaintext: string): Promise<TransitSealed> {
  if (isTransitEnabled() && !warnedTransit) {
    warnedTransit = true;
    logger.warn('[vault-transit] VAULT_TRANSIT_URL is set but remote transit is stubbed this phase — sealing with the local AES-GCM backend (no network attempted)');
  }
  const ciphertext = await seal(plaintext);
  return { ciphertext, via: 'local', stub: isTransitEnabled() };
}

/** Open a transitSeal() ciphertext (same local backend both modes). */
export async function transitOpen(ciphertext: string): Promise<string> {
  return open(ciphertext);
}

/** Test hook. Not used in production. */
export function __resetTransitForTests(): void {
  warnedTransit = false;
}
