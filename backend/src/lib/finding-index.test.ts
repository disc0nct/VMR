import { describe, it, expect } from 'vitest';
import { classifyFindingEvidence, extractEvidenceKb, taskIndexFields } from './finding-index.js';

// Round-6 (pg-parity): JSON columns are String on sqlite and Json on postgres -
// substring `contains` on them is sqlite-only. Structured, indexed,
// dialect-safe columns replace every such filter.

describe('classifyFindingEvidence', () => {
  it('maps evidence shapes to kinds', () => {
    expect(classifyFindingEvidence({ scanner: 'trivy', pkg: 'libssl1.1' })).toBe('trivy');
    expect(classifyFindingEvidence({ software: { name: 'x' }, matchedAlias: true })).toBe('correlation');
    expect(classifyFindingEvidence({ os: { product: 'windows', release: '7' }, pkg: 'Windows 7 (7601)' })).toBe('windows-os');
    expect(classifyFindingEvidence({ lifecycle: { state: 'eol' }, pkg: 'Microsoft Windows 7 (OS)' })).toBe('eol');
    expect(classifyFindingEvidence({ missingKb: 'KB4493471' })).toBeNull();
    expect(classifyFindingEvidence(null)).toBeNull();
    expect(classifyFindingEvidence('{"scanner":"trivy"}')).toBe('trivy'); // sqlite string form
    expect(classifyFindingEvidence('garbage')).toBeNull();
    // resolved shapes keep their origin kind
    expect(classifyFindingEvidence({ scanner: 'trivy', verified: true, method: 'scanner-absent', priorEvidence: { pkg: 'curl' } })).toBe('trivy');
    expect(classifyFindingEvidence({ matchedAlias: true, verified: true, priorEvidence: { software: { name: 'jinja2' } } })).toBe('correlation');
  });
  it('prioritizes os/lifecycle over stray scanner keys', () => {
    expect(classifyFindingEvidence({ os: { product: 'windows' }, scanner: 'trivy' })).toBe('windows-os');
  });
});

describe('extractEvidenceKb', () => {
  it('harvests KB numbers ONLY from kb-ish keys/values (no bare digit runs)', () => {
    expect(extractEvidenceKb({ missingKb: 'KB4493471' })).toBe('4493471');
    expect(extractEvidenceKb({ kb: '4499164' })).toBe('4499164');
    expect(extractEvidenceKb({ os: { fixedBuild: '10.0.10240.18967' } })).toBe(''); // NOT a KB
    expect(extractEvidenceKb({ scanner: 'trivy', fixed: '1.26.18' })).toBe('');
    expect(extractEvidenceKb('{"kb":"KB1234567"}')).toBe('1234567');
    expect(extractEvidenceKb({ missingKb: 'KB5040442 installed, reboot required' })).toBe('5040442');
    expect(extractEvidenceKb({ kbHint: 'see KB 5031354 for details' })).toBe('5031354');
    expect(extractEvidenceKb({ kb: '10.0.10240.18967' })).toBe(''); // KB-prefixed form required when embedded
  });
});

describe('taskIndexFields', () => {
  it('extracts cve + pkg from action params', () => {
    expect(taskIndexFields({ pkg: 'openssl', targetVersion: '3.0.14', cve: 'cve-2024-1234' })).toEqual({ targetCve: 'CVE-2024-1234', targetPkg: 'openssl' });
    expect(taskIndexFields({ name: 'docutils', cve: 'CVE-2026-1' })).toEqual({ targetCve: 'CVE-2026-1', targetPkg: 'docutils' });
    expect(taskIndexFields({ kb: '5031354', pkg: 'Windows 7 (7601)' })).toEqual({ targetCve: null, targetPkg: 'Windows 7 (7601)' });
    expect(taskIndexFields('{"cve":"CVE-2099-7","pkg":"x"}')).toEqual({ targetCve: 'CVE-2099-7', targetPkg: 'x' });
    expect(taskIndexFields(null)).toEqual({ targetCve: null, targetPkg: null });
    const capped = taskIndexFields({ cve: 'CVE-2099-' + '9'.repeat(500) });
    expect((capped.targetCve ?? '').length).toBeLessThanOrEqual(64);
  });
});
