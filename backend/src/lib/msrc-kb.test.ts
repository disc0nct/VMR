import { describe, it, expect } from 'vitest';
import { msrcFamilyForProduct, kbNamesFromInstalledSoftware, kbCoversFinding } from './msrc-kb.js';

// Round-6: MSRC CVE->KB auto-close. These are the pure primitives; the worker
// persists Patch rows (source 'msrc', fixedVersion 'KB<number>') and
// evaluateWindowsOs consults them against the device's installed KB set
// (Software vendor windows-kb rows collected by the agent).

describe('msrcFamilyForProduct', () => {
  it('maps MSRC product names to catalog CPE families', () => {
    expect(msrcFamilyForProduct('Windows 7')).toBe('windows_7');
    expect(msrcFamilyForProduct('Windows Server 2008 R2')).toBe('windows_7'); // same servicing branch/kernel 6.1
    expect(msrcFamilyForProduct('Windows 8')).toBe('windows_8');
    expect(msrcFamilyForProduct('Windows 8.1')).toBe('windows_8.1');
    expect(msrcFamilyForProduct('Windows Server 2012')).toBe('windows_server_2012');
    expect(msrcFamilyForProduct('Windows 10 Version 1607')).toBe('windows_10_1607');
    expect(msrcFamilyForProduct('Windows 10 Version 1507')).toBe('windows_10_1507'); // live fleet runs 10240/1507
    expect(msrcFamilyForProduct('Windows 10 build 10240')).toBeNull(); // build-form name without release token: not mappable
    expect(msrcFamilyForProduct('Windows 10 Version 2004')).toBe('windows_10_2004');
    expect(msrcFamilyForProduct('Windows 11 version 23H2')).toBe('windows_11_23h2');
    expect(msrcFamilyForProduct('Microsoft Office')).toBeNull();
    expect(msrcFamilyForProduct('Windows RT 8.1')).toBeNull();
    // Real MSRC display names carry arch/SP/edition noise:
    expect(msrcFamilyForProduct('Windows 7 for x64-based Systems Service Pack 1')).toBe('windows_7');
    expect(msrcFamilyForProduct('Windows Server 2008 R2 (Server Core installation)')).toBe('windows_7');
    expect(msrcFamilyForProduct('Windows 10 Version 1511 (x86)')).toBe('windows_10_1511');
    expect(msrcFamilyForProduct('Windows 8.1 (x64)')).toBe('windows_8.1');
    expect(msrcFamilyForProduct('Windows Embedded Standard 7')).toBeNull();
  });
});

describe('kbNamesFromInstalledSoftware', () => {
  it('normalizes KB rows to digit sets, tolerates mixed sources', () => {
    const set = kbNamesFromInstalledSoftware([
      { name: 'KB4500327', vendor: 'windows-kb' },
      { name: 'KB2919469', vendor: 'windows-kb' },
      { name: '4575903', vendor: 'windows-kb' },
      { name: 'openssl', vendor: 'debian' },
      { name: 'KB-not-a-number', vendor: 'windows-kb' },
    ]);
    expect(set.has('4500327')).toBe(true);
    expect(set.has('2919469')).toBe(true);
    expect(set.has('4575903')).toBe(true);
    expect(set.size).toBe(3);
  });
});

describe('kbCoversFinding', () => {
  const kbs = ['4500327', '4500331']; // either patch resolves the CVE
  it('covered when an installed KB is one of the mapped fix KBs', () => {
    expect(kbCoversFinding(kbs, new Set(['4500327']))).toBe(true);
    expect(kbCoversFinding(kbs, new Set(['9999999']))).toBe(false);
    expect(kbCoversFinding([], new Set(['4500327']))).toBe(false); // no MSRC data -> never claim covered
    expect(kbCoversFinding(kbs, new Set())).toBe(false);
  });
});
