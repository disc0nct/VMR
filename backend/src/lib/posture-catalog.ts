/**
 * Posture remediation catalog: maps auditor check IDs (Lynis test ids) to
 * PLATFORM-REVIEWED remediation actions. This is the safety boundary of the
 * posture workflow - auditor suggestion text is advisory and is NEVER
 * executed; only scripts in this file (reviewed as code, idempotent, guarded)
 * ever run. Windows/Apotrope checks are phase-later (the fleet's Windows
 * boxes are below Apotrope's build floor anyway).
 *
 * Every script MUST be: ASCII-only, idempotent (safe on re-run), guarded
 * (grep-before-write), and small (script_run_sandboxed caps size).
 */

export interface PostureCatalogEntry {
  checkId: string;
  title: string;
  os: 'linux';
  action: string; // agent action executed
  script: string; // the exact change - visible to the approving operator
  verifyHint: string; // how the next audit proves this fixed
  rationale: string; // Lynis suggestion text (advisory context)
}

export const POSTURE_CATALOG: PostureCatalogEntry[] = [
  {
    checkId: 'KRNL-5820',
    title: 'Disable core dumps (limits, systemd coredump, profile ulimit)',
    os: 'linux',
    // root execution - /etc changes require it (script_run_sandboxed drops
    // to nobody on Linux; live: permission denied on every /etc write).
    action: 'config_hardening',
    // Lynis KRNL-5820 checks THREE subsystems - all must be disabled for the
    // test to pass (live-verified on the fleet: limits.conf alone left the
    // check flagged):
    //   1. /etc/security/limits.conf  -> "* hard/soft core 0"
    //   2. /etc/systemd/coredump.conf.d -> ProcessSizeMax=0 + Storage=none
    //   3. /etc/profile.d -> "ulimit -c 0" (Lynis greps exactly "ulimit -c ")
    script: [
      '# VMR posture remediation - KRNL-5820: disable core dumps everywhere Lynis looks',
      // Anchored guard: the unanchored pattern false-matches Ubuntu's
      // COMMENTED example "#* soft core 0" and skips the write (live bug).
      'grep -qE "^\\*[[:space:]]+(-|soft|hard)[[:space:]]+core[[:space:]]+0" /etc/security/limits.conf 2>/dev/null || printf "\\n# VMR: disable core dumps (KRNL-5820)\\n* hard core 0\\n* soft core 0\\n" >> /etc/security/limits.conf',
      'sysctl -w fs.suid_dumpable=0',
      'grep -q "^fs.suid_dumpable" /etc/sysctl.d/99-vmr-hardening.conf 2>/dev/null || printf "fs.suid_dumpable=0\\n" >> /etc/sysctl.d/99-vmr-hardening.conf',
      'mkdir -p /etc/systemd/coredump.conf.d',
      'printf "ProcessSizeMax=0\\nStorage=none\\n" > /etc/systemd/coredump.conf.d/vmr-disable-coredumps.conf',
      'printf "# VMR: disable core dumps (KRNL-5820)\\nulimit -c 0\\n" > /etc/profile.d/vmr-disable-coredumps.sh',
    ].join('\n'),
    verifyHint: 'Next audit reports KRNL-5820 as passed or no longer flags it.',
    rationale: 'If not required, consider explicit disabling of core dump in /etc/security/limits.conf file',
  },
  {
    checkId: 'BANN-7126',
    title: 'Add legal banner to /etc/issue and /etc/issue.net',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    // One script covers BANN-7126 + BANN-7130 (same two files); each check
    // gets its own catalog entry so either finding is individually actionable.
    script: [
      '# VMR posture remediation - BANN-7126/BANN-7130: legal login banners',
      'printf "Authorized access only. All activity on this system is monitored and reported.\\n" > /etc/issue',
      'printf "Authorized access only. All activity on this system is monitored and reported.\\n" > /etc/issue.net',
    ].join('\n'),
    verifyHint: 'Next audit reports BANN-7126/BANN-7130 as passed or no longer flags them.',
    rationale: 'Add a legal banner to /etc/issue, to warn unauthorized users',
  },
  {
    checkId: 'BANN-7130',
    title: 'Add legal banner to /etc/issue.net',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    script: [
      '# VMR posture remediation - BANN-7126/BANN-7130: legal login banners',
      'printf "Authorized access only. All activity on this system is monitored and reported.\\n" > /etc/issue',
      'printf "Authorized access only. All activity on this system is monitored and reported.\\n" > /etc/issue.net',
    ].join('\n'),
    verifyHint: 'Next audit reports BANN-7130 as passed or no longer flags it.',
    rationale: 'Add legal banner to /etc/issue.net, to warn unauthorized users',
  },
  {
    checkId: 'AUTH-9328',
    title: 'Tighten default umask in /etc/login.defs to 027',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    script: [
      '# VMR posture remediation - AUTH-9328: default umask 027',
      'if grep -qE "^UMASK" /etc/login.defs 2>/dev/null; then sed -i "s/^UMASK.*/UMASK 027/" /etc/login.defs; else printf "UMASK 027\\n" >> /etc/login.defs; fi',
    ].join('\n'),
    verifyHint: 'Next audit reports AUTH-9328 as passed or no longer flags it.',
    rationale: 'Default umask in /etc/login.defs could be more strict like 027',
  },
  {
    checkId: 'USB-1000',
    title: 'Disable the usb-storage driver',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    script: [
      '# VMR posture remediation - USB-1000: blacklist usb-storage',
      'printf "install usb-storage /bin/true\\nblacklist usb-storage\\n" > /etc/modprobe.d/vmr-blacklist-usb-storage.conf',
    ].join('\n'),
    verifyHint: 'Next audit reports USB-1000 as passed or no longer flags it.',
    rationale: 'Disable drivers like USB storage when not used, to prevent unauthorized storage or data theft',
  },
  {
    checkId: 'FINT-4350',
    title: 'Install a file integrity monitoring tool (auditd)',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    script: [
      '# VMR posture remediation - FINT-4350: install + enable auditd',
      'DEBIAN_FRONTEND=noninteractive apt-get install -y auditd',
      'systemctl enable --now auditd',
    ].join('\n'),
    verifyHint: 'Next audit reports FINT-4350 as passed or no longer flags it.',
    rationale: 'Install a file integrity tool to monitor changes to critical and sensitive files',
  },
];

const catalogByCheck = new Map(POSTURE_CATALOG.map((e) => [e.checkId, e]));

export function postureCatalogFor(checkId: string): PostureCatalogEntry | null {
  return catalogByCheck.get(String(checkId || '').trim().toUpperCase()) || null;
}
