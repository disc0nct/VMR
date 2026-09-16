import { describe, it, expect } from 'vitest';
import { CATALOG_VERSION, POSTURE_CATALOG, postureCatalogFor, scriptSha } from './posture-catalog.js';

// Lock-test for the posture remediation catalog: this file is the safety
// boundary (auditor text is NEVER executed - only these reviewed scripts
// run as root on fleet hosts), so the documented contract is enforced
// mechanically: ASCII-only, idempotent/grep-guarded writes, small size, no
// destructive or interactive primitives, valid actions, unique IDs.

const KNOWN_IDS = [
  'KRNL-5820',
  'BANN-7126',
  'BANN-7130',
  'AUTH-9328',
  'USB-1000',
  'FINT-4350',
  'ACCT-9622',
  'ACCT-9626',
  'AUTH-9230',
  'AUTH-9262',
];

// Mirrors the remediation route action enum
// (backend/src/modules/remediation/routes.ts) for script-bearing actions.
const SCRIPT_ACTIONS = new Set([
  'patch_install',
  'pkg_update',
  'software_remove',
  'service_disable',
  'registry_set',
  'firewall_rule',
  'config_hardening',
  'script_run_sandboxed',
  'wua_update',
  'pip_update',
  'npm_update',
]);

const MAX_SCRIPT_CHARS = 2000;

// Primitives that must never appear in an unattended root script: destructive
// (rm -rf/mkfs/dd), interactive secrets (passwd/chage password sets),
// reboot/poweroff, firewall policy (host-specific), pipe-to-shell.
const FORBIDDEN = [
  /rm\s+-rf?\b/,
  /\bmkfs\b/,
  /\bdd\s+[^|]*\bof=/,
  /\bpasswd\b/,
  /\bchage\b/,
  /\busermod\b/,
  /\buseradd\b/,
  /\bshutdown\b/,
  /\breboot\b/,
  /\biptables\b/,
  /\bnft\b/,
  /\|\s*(ba)?sh\b/,
  /\bcurl\b.*\|\s*sh/,
  /\bwget\b.*\|\s*sh/,
];

describe('posture-catalog contract', () => {
  it('every known check ID resolves (case-insensitive)', () => {
    for (const id of KNOWN_IDS) {
      expect(postureCatalogFor(id)?.checkId, id).toBe(id);
      expect(postureCatalogFor(id.toLowerCase())?.checkId, id.toLowerCase()).toBe(id);
    }
    expect(postureCatalogFor('NOPE-0000')).toBeNull();
    expect(postureCatalogFor('')).toBeNull();
  });

  it('checkIds are unique and entries are complete', () => {
    const ids = POSTURE_CATALOG.map((e) => e.checkId);
    expect(new Set(ids).size).toBe(ids.length);
    for (const e of POSTURE_CATALOG) {
      expect(e.checkId.trim().length, 'checkId').toBeGreaterThan(0);
      expect(e.title.trim().length, 'title').toBeGreaterThan(0);
      expect(e.os, 'os').toBe('linux');
      expect(SCRIPT_ACTIONS.has(e.action), `action ${e.action}`).toBe(true);
      expect(e.script.trim().length, 'script').toBeGreaterThan(0);
      expect(e.verifyHint.trim().length, 'verifyHint').toBeGreaterThan(0);
      expect(e.rationale.trim().length, 'rationale').toBeGreaterThan(0);
    }
  });

  it('scripts are ASCII-only and small', () => {
    for (const e of POSTURE_CATALOG) {
      // eslint-disable-next-line no-control-regex
      expect(/^[\x00-\x7F]*$/.test(e.script), `${e.checkId} ascii`).toBe(true);
      expect(e.script.length, `${e.checkId} size`).toBeLessThan(MAX_SCRIPT_CHARS);
    }
  });

  it('appends and in-place seds are grep-guarded (idempotent on re-run)', () => {
    for (const e of POSTURE_CATALOG) {
      // Plain `>` overwrites with constant content are idempotent by
      // construction (BANN entries); only `>>` appends and `sed -i` edits
      // can duplicate or drift on re-run, so only those require guards.
      const needsGuard = />>/.test(e.script) || /sed\s+-i/.test(e.script);
      if (needsGuard) {
        const guarded = /grep\s+-q/.test(e.script) || /\bif\b/.test(e.script);
        expect(guarded, `${e.checkId} guard`).toBe(true);
      }
    }
  });

  it('no destructive, interactive, or pipe-to-shell primitives', () => {
    for (const e of POSTURE_CATALOG) {
      for (const re of FORBIDDEN) {
        expect(re.test(e.script), `${e.checkId} forbids ${re}`).toBe(false);
      }
    }
  });

  it('catalog version is a non-empty string', () => {
    expect(typeof CATALOG_VERSION).toBe('string');
    expect(CATALOG_VERSION.trim().length).toBeGreaterThan(0);
  });

  it('scriptSha is stable, 64-hex, and discriminates scripts', () => {
    const shas = new Set<string>();
    for (const e of POSTURE_CATALOG) {
      const a = scriptSha(e.script);
      const b = scriptSha(e.script);
      expect(a, `${e.checkId} sha stable`).toBe(b);
      // eslint-disable-next-line no-control-regex
      expect(/^[0-9a-f]{64}$/.test(a), `${e.checkId} sha format`).toBe(true);
      shas.add(a);
    }
    // Distinct scripts get distinct shas (BANN-7126/BANN-7130 intentionally
    // share one script covering both files, so compare against the distinct
    // script count, not the entry count).
    expect(shas.size).toBe(new Set(POSTURE_CATALOG.map((e) => e.script)).size);
    expect(scriptSha('a')).not.toBe(scriptSha('b'));
  });

  it('titles, verifyHints, and rationales are ASCII-only', () => {
    for (const e of POSTURE_CATALOG) {
      for (const field of ['title', 'verifyHint', 'rationale'] as const) {
        // eslint-disable-next-line no-control-regex
        expect(/^[\x00-\x7F]*$/.test(e[field]), `${e.checkId} ${field} ascii`).toBe(true);
      }
    }
  });

  it('every apt-get install entry carries an apt-get update guard', () => {
    for (const e of POSTURE_CATALOG) {
      if (/apt-get install/.test(e.script)) {
        expect(/apt-get update/.test(e.script), `${e.checkId} update guard`).toBe(true);
      }
    }
  });

  it('every entry has non-empty verifyHint + rationale and action config_hardening', () => {
    for (const e of POSTURE_CATALOG) {
      expect(e.verifyHint.trim().length, `${e.checkId} verifyHint`).toBeGreaterThan(0);
      expect(e.rationale.trim().length, `${e.checkId} rationale`).toBeGreaterThan(0);
      expect(e.action, `${e.checkId} action`).toBe('config_hardening');
    }
  });
});
