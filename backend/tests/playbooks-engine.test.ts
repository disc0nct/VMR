import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Task 6 Phase D — playbooks engine + connectors + auth + hardening.
// Hermetic: no network (provider env unset => stub-deliver paths only),
// no DB writes (approval engine is pure; playbook dir is read-only).
// Contract under test:
//  - YAML `trigger: kev_added` loader over the ansible/playbooks/*.yml shape;
//  - dry-run / check-mode gate (a dryRun task needs check_mode support);
//  - KEV 2-approval enforcement (existing approval.ts, locked here);
//  - SIEM CEF + Jira/ServiceNow connectors stub-deliver when unset;
//  - OIDC/SAML+SCIM behind AUTH_OIDC_* (default off, local JWT unchanged);
//  - Vault transit behind VAULT_TRANSIT_URL (default: local AES-GCM).

const here = path.dirname(fileURLToPath(import.meta.url)); // backend/tests
const ANSIBLE_DIR = path.join(here, '..', '..', 'ansible', 'playbooks');
const FIXTURES = path.join(here, 'fixtures', 'playbooks');

const CONN_ENV = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'SNOW_URL', 'SERVICENOW_URL', 'SNOW_USER', 'SNOW_PASS', 'SNOW_TOKEN', 'WAZUH_URL', 'SIEM_CEF_URL', 'AUTH_OIDC_ISSUER', 'AUTH_OIDC_CLIENT_ID', 'VAULT_TRANSIT_URL'];
const savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  vi.resetModules();
  for (const k of CONN_ENV) {
    savedEnv[k] = process.env[k];
    delete process.env[k];
  }
});

afterEach(() => {
  for (const k of CONN_ENV) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k] as string;
  }
  vi.resetModules();
});

describe('playbooks loader (kev_added trigger)', () => {
  it('lists fixture playbooks with parsed triggers', async () => {
    const { listPlaybooks, findByTrigger } = await import('../src/lib/playbooks.js');
    const defs = listPlaybooks(FIXTURES);
    expect(defs.length).toBeGreaterThanOrEqual(2);
    const kev = findByTrigger(defs, 'kev_added');
    expect(kev.length).toBe(1);
    expect(kev[0].file).toMatch(/kev-notify/);
  });

  it('reads the real ansible/playbooks dir without crashing (triggers optional)', async () => {
    const { listPlaybooks } = await import('../src/lib/playbooks.js');
    const defs = listPlaybooks(ANSIBLE_DIR);
    expect(defs.length).toBeGreaterThanOrEqual(7);
    const linux = defs.find((d: any) => d.file === 'linux_patch.yml');
    expect(linux).toBeDefined();
    // Existing F06 playbooks carry check_mode dry-run branches (no vmr trigger yet).
    expect(linux?.hasCheckMode).toBe(true);
  });

  it('missing dir is an empty list, never a throw', async () => {
    const { listPlaybooks } = await import('../src/lib/playbooks.js');
    expect(listPlaybooks(path.join(here, 'does-not-exist'))).toEqual([]);
  });

  it('parses `# trigger:` comment headers (real playbooks) alongside list items', async () => {
    const { parsePlaybookYaml } = await import('../src/lib/playbooks.js');
    // Real ansible/playbooks/*.yml carry the trigger as a YAML comment so the
    // file stays a pure list of valid Ansible plays; fixtures keep list items.
    const viaComment = parsePlaybookYaml('# trigger: kev_added\n- name: unit\n  hosts: all\n', 'unit.yml');
    expect(viaComment.trigger).toBe('kev_added');
    const viaListItem = parsePlaybookYaml('- trigger: kev_added\n  condition: risk > 90\n- name: unit\n  hosts: all\n', 'unit.yml');
    expect(viaListItem.trigger).toBe('kev_added');
  });

  it('every real playbook resolves its trigger from the comment header ALONE', async () => {
    const { listPlaybooks, findByTrigger, parsePlaybookYaml } = await import('../src/lib/playbooks.js');
    const defs = listPlaybooks(ANSIBLE_DIR);
    expect(defs.length).toBeGreaterThanOrEqual(7);
    // The loader's trigger vocabulary (spec L145-150) is `kev_added`: patch
    // playbooks are KEV-remediation entry points, helpers run as stages of
    // the same KEV-driven remediation — none may be trigger-less.
    const kev = findByTrigger(defs, 'kev_added');
    expect(kev.length).toBeGreaterThanOrEqual(1);
    for (const f of ['windows_patch.yml', 'linux_patch.yml', 'application_update.yml', 'precheck.yml', 'postcheck.yml', 'validation.yml', 'rollback.yml']) {
      const d = defs.find((d: any) => d.file === f);
      expect(d, f).toBeDefined();
      expect(d?.trigger, f).toBe('kev_added');
    }

    // WAS TWO REGEXES OVER THE FILE'S BYTES:
    //   expect(raw).toMatch(/^\s*#\s*trigger\s*:\s*kev_added\s*$/m)
    //   expect(raw).not.toMatch(/^\s*-\s*trigger\s*:/m)
    // Both are spellings, and together they are a proxy for one real claim: the
    // trigger lives in a YAML COMMENT and nowhere else, which is what keeps the
    // file a valid Ansible play (a `- trigger:` list item has no `hosts` and
    // `ansible-playbook playbooks/<file>.yml` rejects it).
    //
    // Stated instead as a DIFFERENTIAL between two runs of the real loader: with
    // the header removed, the loader must find NO trigger. A file carrying both
    // shapes still resolves after the removal and fails here — which the two
    // regexes could only catch if their spellings happened to line up.
    const files = fs.readdirSync(ANSIBLE_DIR).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
    expect(files.length, 'no ansible playbooks found — this sweep is looking at nothing').toBeGreaterThanOrEqual(7);
    for (const f of files) {
      const raw = fs.readFileSync(path.join(ANSIBLE_DIR, f), 'utf8');
      // POSITIVE CONTROL, in the same loop as the differential: the shipped file
      // really does resolve its trigger, so "removing the header changes nothing"
      // cannot be satisfied by a file that never had one.
      expect(parsePlaybookYaml(raw, f).trigger, `${f} resolves no trigger at all — the positive control is vacuous`).toBe('kev_added');
      const withoutHeader = raw.split('\n').filter((l) => !/^\s*#\s*trigger\s*:/.test(l)).join('\n');
      expect(
        parsePlaybookYaml(withoutHeader, f).trigger,
        `${f} still resolves a trigger with the comment header removed, so it also carries a '- trigger:' list item — which is not a valid Ansible play`,
      ).toBeNull();
    }
  });
});

describe('dry-run / check-mode gate', () => {
  it('dryRun tasks require check_mode support in the playbook', async () => {
    const { listPlaybooks, findByTrigger, assertDryRunGate } = await import('../src/lib/playbooks.js');
    const defs = listPlaybooks(FIXTURES);
    const kev = findByTrigger(defs, 'kev_added')[0];
    expect(assertDryRunGate({ dryRun: true }, kev).ok).toBe(true);
    const plain = defs.find((d: any) => d.file === 'plain.yml');
    const gate: any = assertDryRunGate({ dryRun: true }, plain);
    expect(gate.ok).toBe(false);
    expect(String(gate.error)).toMatch(/check-mode|dry-run/i);
    expect(assertDryRunGate({ dryRun: false }, plain).ok).toBe(true);
  });
});

describe('KEV 2-approval enforcement (lock on approval.ts)', () => {
  it('kev finding + kevRequiresTwoApprovals needs two distinct humans', async () => {
    const { evaluateApproval } = await import('../src/modules/remediation/approval.js');
    const policy = { kevRequiresTwoApprovals: true, riskThreshold: 90 };
    const finding = { vulnerability: { kev: true, cveId: 'CVE-2024-3094' }, riskScore: 95 };
    const r1 = evaluateApproval({ approvals: [], status: 'pending_approval', finding, policyConfig: policy, approverId: 'alice' });
    expect(r1.needsTwo).toBe(true);
    expect(r1.newStatus).toBe('pending_approval');
    const r2 = evaluateApproval({ approvals: r1.approvals, status: r1.newStatus, finding, policyConfig: policy, approverId: 'bob' });
    expect(r2.approvals.length).toBe(2);
    expect(r2.newStatus).toBe('scheduled');
  });
});

describe('connectors (stub-deliver when unset)', () => {
  it('deliverSIEM emits CEF as a stub without network', async () => {
    const { deliverSIEM } = await import('../src/lib/connectors.js');
    const r = await deliverSIEM('finding.created', { cve: 'CVE-2024-3094', risk: 95, host: 'srv01' });
    expect(r.stub).toBe(true);
    expect(String(r.cef || '')).toMatch(/^CEF:0\|VMR/);
  });

  it('deliverTicket stubs Jira/ServiceNow without credentials', async () => {
    const { deliverTicket } = await import('../src/lib/connectors.js');
    const r = await deliverTicket({ cve: 'CVE-2024-3094', risk: 95, host: 'srv01' });
    expect(r.stub).toBe(true);
    expect(r.provider === 'jira' || r.provider === 'servicenow').toBe(true);
  });
});

describe('OIDC/SAML+SCIM (default off, local JWT unchanged)', () => {
  it('disabled without AUTH_OIDC_*; nothing mounted', async () => {
    const { isOidcEnabled, oidcStatus, oidcRoutes } = await import('../src/lib/oidc.js');
    expect(isOidcEnabled()).toBe(false);
    expect(oidcStatus().localJwt).toBe('unchanged');
    expect(oidcRoutes()).toEqual([]);
  });

  it('enabled flag reports stub mode (IdP exchange not yet wired)', async () => {
    process.env.AUTH_OIDC_ISSUER = 'https://idp.local/realms/vmr';
    process.env.AUTH_OIDC_CLIENT_ID = 'vmr-console';
    const { isOidcEnabled, oidcStatus } = await import('../src/lib/oidc.js');
    expect(isOidcEnabled()).toBe(true);
    expect(oidcStatus().localJwt).toBe('unchanged');
    expect(String(oidcStatus().mode)).toMatch(/stub/i);
  });
});

describe('vault transit (default: local AES-GCM)', () => {
  it('disabled by default; local seal/open roundtrips', async () => {
    const { isTransitEnabled, transitSeal, transitOpen } = await import('../src/lib/vault-transit.js');
    expect(isTransitEnabled()).toBe(false);
    const s = await transitSeal('phase-d-secret');
    expect(s.via).toBe('local');
    expect(s.stub).toBe(false);
    expect(await transitOpen(s.ciphertext)).toBe('phase-d-secret');
  });

  it('VAULT_TRANSIT_URL set still roundtrips via stubbed local backend (no network)', async () => {
    process.env.VAULT_TRANSIT_URL = 'https://vault.local:8200';
    const { isTransitEnabled, transitSeal, transitOpen } = await import('../src/lib/vault-transit.js');
    expect(isTransitEnabled()).toBe(true);
    const s = await transitSeal('phase-d-secret-2');
    expect(s.stub).toBe(true);
    expect(await transitOpen(s.ciphertext)).toBe('phase-d-secret-2');
  });
});
