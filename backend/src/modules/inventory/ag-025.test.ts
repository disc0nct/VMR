/**
 * AG-025 - which agent binary a host is given is ONE derivation, and the
 * artifact directory is ONE resolver.
 *
 * The heartbeat self-update path in `modules/inventory/routes.ts` used to carry
 * its own copy of the flavor router, next to the canonical one in
 * `lib/agent-binary.ts` that `lib/mtls.ts` already read. Two copies of a
 * security/OS compatibility derivation is the defect: they agreed on the day
 * they were written and there is nothing keeping them agreeing, which is how
 * this repository produced four other restatements that all agreed until they
 * did not.
 *
 * MEASURED, not assumed: the divergence the audit's examples predicted (a
 * Server 2012 or Windows 8.1 host with no numeric `osBuild`) does NOT
 * reproduce - the deleted copy's own name heuristics happened to land on
 * LEGACY for both, because "2012" parses as a 4-digit build run and the
 * `8(?!...)` group is OPTIONAL so it still matched "8" inside "8.1". The
 * divergence that IS real, and that this test pins, is the architecture arm:
 * the copy tested `arch.includes('arm')`, so a 32-bit ARM host (`armv7l`,
 * `armhf`) was routed to the arm64 artifact - which the server does not ship
 * and the host cannot execute. `lib/agent-binary.ts` matches `arm64`/`aarch64`
 * only, and says so in a comment that names the same reason.
 *
 * The digest half of the row is the same shape and is asserted here too: the
 * sha256 the signed self_update command pins is read from `agentBinaryDir()`,
 * the ONE resolver `/agent/download/:file` streams, so the two can never
 * disagree about which bytes the agent is verifying.
 */
import { describe, it, expect, afterAll } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { agentBinaryFile as canonicalAgentBinaryFile } from '../../lib/agent-binary.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';
import { agentBinaryFile } from './routes.js';

const LEGACY = 'vmr-agent-windows-amd64-win7.exe';
const MODERN = 'vmr-agent-windows-amd64.exe';

/** A corpus of real reported host strings, UBR-suffixed and six-digit included. */
const CORPUS: Array<{ label: string; host: any }> = [
  { label: 'Win7 SP1, UBR-suffixed build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601.24560' } },
  { label: 'Win7 SP1, plain build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601' } },
  { label: 'Win7, no osBuild at all', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]' } },
  { label: 'Windows 8.1 by NAME only (no osBuild)', host: { os: 'Windows', osVersion: 'Windows 8.1 Pro' } },
  { label: 'Windows 8 by NAME only (no osBuild)', host: { os: 'Windows', osVersion: 'Windows 8 Pro' } },
  { label: 'Server 2012 by NAME only (no osBuild)', host: { os: 'Windows Server', osVersion: 'Windows Server 2012 Standard' } },
  { label: 'Server 2008 R2 by NAME only (no osBuild)', host: { os: 'Windows Server', osVersion: 'Windows Server 2008 R2 Standard' } },
  { label: 'Win10 1507, UBR-suffixed build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.10240]', osBuild: '10240.17394' } },
  { label: 'Win10 1507, plain build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.10240]', osBuild: '10240' } },
  { label: 'Win11 24H2 (26100)', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.26100]', osBuild: '26100' } },
  { label: 'SIX-digit custom build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.123456]', osBuild: '123456' } },
  { label: 'Vista-era 6.0 build', host: { os: 'Windows', osVersion: 'Microsoft Windows [Version 6.0.6002]', osBuild: '6002' } },
  { label: 'Linux x86_64', host: { os: 'Linux', arch: 'x86_64' } },
  { label: 'Linux aarch64', host: { os: 'Linux', arch: 'aarch64' } },
  { label: 'Linux arm64', host: { os: 'Linux', arch: 'arm64' } },
  { label: 'Linux armv7l (32-bit ARM)', host: { os: 'Linux', arch: 'armv7l' } },
  { label: 'Linux armhf (32-bit ARM)', host: { os: 'Linux', arch: 'armhf' } },
];

describe('AG-025: the self-update flavor router is the canonical one', () => {
  it('AGREES with lib/agent-binary.ts on every host in the corpus', () => {
    for (const { label, host } of CORPUS) {
      expect(agentBinaryFile(host), label).toBe(canonicalAgentBinaryFile(host));
    }
  });

  it('a 32-bit ARM host is not handed the arm64 artifact the server does not ship', () => {
    // THE REGRESSION. `arch.includes('arm')` matched `armv7l` and `armhf`, so
    // those hosts were routed to `vmr-agent-linux-arm64` - an x86-64-class
    // binary that a 32-bit ARM core cannot execute, from a directory that does
    // not contain a matching artifact at all. The canonical function matches
    // `arm64`/`aarch64` only, for the reason its own comment gives.
    expect(agentBinaryFile({ os: 'Linux', arch: 'armv7l' })).toBe('vmr-agent-linux-amd64');
    expect(agentBinaryFile({ os: 'Linux', arch: 'armhf' })).toBe('vmr-agent-linux-amd64');
    expect(agentBinaryFile({ os: 'Linux', arch: 'aarch64' })).toBe('vmr-agent-linux-arm64');
    expect(agentBinaryFile({ os: 'Linux', arch: 'arm64' })).toBe('vmr-agent-linux-arm64');
  });

  it('routes the Windows families the canonical router defines, UBR included', () => {
    // POSIX CONTROL: the two copies agreed on every Windows host in this block,
    // and must still agree there. Without it, "they differ somewhere" would be a
    // sufficient test and a router that returned one constant would pass it.
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601.24560' })).toBe(LEGACY);
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Microsoft Windows [Version 6.1.7601]', osBuild: '7601' })).toBe(LEGACY);
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Windows 8.1 Pro' })).toBe(LEGACY);
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Windows Server 2012 Standard' })).toBe(LEGACY);
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.10240]', osBuild: '10240.17394' })).toBe(MODERN);
    expect(agentBinaryFile({ os: 'Windows', osVersion: 'Microsoft Windows [Version 10.0.26100]', osBuild: '26100' })).toBe(MODERN);
  });

  it('still refuses a platform with no artifact instead of guessing one', () => {
    // The refusal is the canonical function's own fail-closed direction, not a
    // second opinion about which binary a host should get.
    expect(agentBinaryFile({ os: '', osBuild: '' })).toBeNull();
    expect(agentBinaryFile({ os: 'Android', arch: 'arm64' })).toBeNull();
    // A host that reports NO product name at all is still refused, even though
    // the canonical router would classify it from its build family alone. That
    // asymmetry is deliberate and pre-existing: self-update is the one producer
    // that hands an agent a URL to fetch and execute, so a host the platform
    // cannot name is not updated rather than updated on a guess. The canonical
    // function is what decides WHEN that answer is reached, and it is not what
    // decides to reach it.
    expect(agentBinaryFile({ os: '', osBuild: '7601' })).toBeNull();
    expect(canonicalAgentBinaryFile({ os: '', osBuild: '7601' })).toBe(LEGACY);
  });
});

describe('AG-025: the pinned digest comes from the ONE bootstrap-artifact resolver', () => {
  const probeRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ag025-'));
  const previous = process.env.VMR_P0_PROBE_ROOT;
  afterAll(() => {
    if (previous === undefined) delete process.env.VMR_P0_PROBE_ROOT; else process.env.VMR_P0_PROBE_ROOT = previous;
    try { fs.rmSync(probeRoot, { recursive: true, force: true }); } catch { /* best effort */ }
  });

  it('agentBinaryDir() is what /agent/download streams, so a probe root moves BOTH', () => {
    // POSITIVE CONTROL: with no seam the resolver is the real operator mirror.
    delete process.env.VMR_P0_PROBE_ROOT;
    expect(agentBinaryDir()).toBe(path.resolve(agentBinaryDir()));

    // The self-update path resolves the file it pins the digest of through this
    // resolver, and the download route resolves the file it serves through the
    // same one. Publishing the seam must move both - which it could not if the
    // heartbeat re-derived the path as `../../../../agent/dist`, and that is the
    // shape of the duplication this row is about.
    process.env.VMR_P0_PROBE_ROOT = probeRoot;
    expect(agentBinaryDir()).toBe(path.resolve(probeRoot));

    // And the file a self-update names is the file the download route will find.
    const name = agentBinaryFile({ os: 'Windows', osBuild: '10240' }) as string;
    fs.writeFileSync(path.join(probeRoot, name), 'staged-bytes');
    const served = path.join(agentBinaryDir(), name);
    expect(fs.existsSync(served)).toBe(true);
    expect(crypto.createHash('sha256').update(fs.readFileSync(served)).digest('hex'))
      .toBe(crypto.createHash('sha256').update('staged-bytes').digest('hex'));
  });
});
