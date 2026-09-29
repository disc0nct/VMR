import { describe, it, expect, beforeEach, vi } from 'vitest';
import { requireDb } from './require-db.js';

// Task 6 Phase C — agentless devices (SSH key / WinRM negotiate).
// Hermetic except one guarded test.db roundtrip (isolated copy, uid keys).
// Contract under test:
//  - device kind "agentless" with strict target validation (no plaintext
//    secrets — key material lives in SecretVault via credentialRef);
//  - task params reuse finding-index stamping (taskIndexFields) and the SAME
//    dispatchTaskCore gates — never a second dispatch path.

beforeEach(() => {
  vi.resetModules();
});

describe('agentless target validation', () => {
  it('accepts ssh (key-based) and winrm (negotiate) transports only', async () => {
    const { validateAgentlessTarget } = await import('../src/lib/agentless.js');
    expect(validateAgentlessTarget({ transport: 'ssh', host: 'srv01', username: 'vmr', credentialRef: 'agentless:srv01:key' }).ok).toBe(true);
    expect(validateAgentlessTarget({ transport: 'winrm', host: 'winhost01', username: 'svc_vmr', credentialRef: 'agentless:winhost01:cred' }).ok).toBe(true);
    const bad: any = validateAgentlessTarget({ transport: 'telnet', host: 'x', username: 'u' });
    expect(bad.ok).toBe(false);
    expect(String(bad.error)).toMatch(/transport/i);
  });

  it('rejects plaintext key material — credentialRef (SecretVault) is required', async () => {
    const { validateAgentlessTarget } = await import('../src/lib/agentless.js');
    for (const secret of [{ password: 'hunter2' }, { privateKey: '-----BEGIN' }, { passphrase: 's3cret' }]) {
      const r: any = validateAgentlessTarget({ transport: 'ssh', host: 'srv01', username: 'vmr', ...secret });
      expect(r.ok).toBe(false);
      expect(String(r.error)).toMatch(/credentialRef|SecretVault/i);
    }
    const missing: any = validateAgentlessTarget({ transport: 'ssh', host: 'srv01', username: 'vmr' });
    expect(missing.ok).toBe(false);
  });

  it('rejects bad hosts and ports', async () => {
    const { validateAgentlessTarget } = await import('../src/lib/agentless.js');
    expect((await import('../src/lib/agentless.js')).validateAgentlessTarget({ transport: 'ssh', host: '', username: 'u', credentialRef: 'k' }).ok).toBe(false);
    const scheme: any = validateAgentlessTarget({ transport: 'ssh', host: 'ssh://srv01', username: 'u', credentialRef: 'k' });
    expect(scheme.ok).toBe(false);
    const port: any = validateAgentlessTarget({ transport: 'ssh', host: 'srv01', username: 'u', credentialRef: 'k', port: 99999 });
    expect(port.ok).toBe(false);
    const long: any = validateAgentlessTarget({ transport: 'ssh', host: 'a'.repeat(300), username: 'u', credentialRef: 'k' });
    expect(long.ok).toBe(false);
  });

  it('default ports: ssh 22, winrm 5985 (5986 with tls)', async () => {
    const { defaultAgentlessPort } = await import('../src/lib/agentless.js');
    expect(defaultAgentlessPort('ssh')).toBe(22);
    expect(defaultAgentlessPort('winrm')).toBe(5985);
    expect(defaultAgentlessPort('winrm', true)).toBe(5986);
  });
});

describe('agentless task params (same dispatch path)', () => {
  it('stamps targetCve/targetPkg via finding-index and preserves the action', async () => {
    const { buildAgentlessTaskParams } = await import('../src/lib/agentless.js');
    const target = { transport: 'ssh', host: 'srv01', username: 'vmr', credentialRef: 'k', port: 22 };
    const built = buildAgentlessTaskParams(target as any, 'pkg_update', { pkg: 'openssl', cve: 'CVE-2024-3094' });
    expect(built.params.agentless).toBe(true);
    expect(built.params.transport).toBe('ssh');
    expect(built.action).toBe('pkg_update');
    // finding-index stamping reused (round-6 indexed columns, no JSON grep).
    expect(built.index.targetCve).toBe('CVE-2024-3094');
    expect(built.index.targetPkg).toBe('openssl');
    // No secret material leaks into task params.
    expect(JSON.stringify(built.params)).not.toContain('hunter2');
  });
});

describe('agentless registry (PlatformSetting-backed, tenant-scoped)', () => {
  it('memory roundtrip: register/get/remove with tenant isolation', async () => {
    const { createAgentlessRegistry } = await import('../src/lib/agentless.js');
    const reg = createAgentlessRegistry(null);
    const target = { transport: 'ssh', host: 'srv01', username: 'vmr', credentialRef: 'k' };
    await reg.register('dev_1', 't_a', target as any);
    expect((await reg.get('dev_1', 't_a'))?.host).toBe('srv01');
    expect(await reg.get('dev_1', 't_b')).toBeNull();
    await reg.remove('dev_1', 't_a');
    expect(await reg.get('dev_1', 't_a')).toBeNull();
  });

  it('rejects invalid targets at registration (never persists bad rows)', async () => {
    const { createAgentlessRegistry } = await import('../src/lib/agentless.js');
    const reg = createAgentlessRegistry(null);
    await expect(reg.register('dev_2', 't_a', { transport: 'ssh', host: '', username: 'u' } as any)).rejects.toThrow();
    expect(await reg.get('dev_2', 't_a')).toBeNull();
  });

  it('test.db roundtrip (isolated copy, uid keys)', async () => {
    const { prisma } = await import('../src/lib/prisma.js');
    await requireDb('agentless registry roundtrip');
    const { createAgentlessRegistry, agentlessSettingKey } = await import('../src/lib/agentless.js');
    const reg = createAgentlessRegistry(prisma as any);
    const devId = `dev_agentless_${Date.now().toString(36)}`;
    try {
      await reg.register(devId, 't_default', { transport: 'winrm', host: 'w01', username: 'svc', credentialRef: 'k' } as any);
      expect((await reg.get(devId, 't_default'))?.transport).toBe('winrm');
    } finally {
      try { await (prisma as any).platformSetting.delete({ where: { key: agentlessSettingKey(devId) } }); } catch {}
    }
  });
});
