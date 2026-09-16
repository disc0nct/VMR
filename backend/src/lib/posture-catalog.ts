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

import crypto from 'node:crypto';

// Bump CATALOG_VERSION on every catalog edit so approvals and fleet clients
// can detect a stale reviewed set (approvals pin version + per-script sha).
export const CATALOG_VERSION = '2';

// sha256 hex of a catalog script, for approval pinning and drift detection.
export function scriptSha(script: string): string {
  return crypto.createHash('sha256').update(script, 'utf8').digest('hex');
}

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
      '(apt-get update -qq || true)',
      'DEBIAN_FRONTEND=noninteractive apt-get install -y auditd',
      'systemctl enable --now auditd',
    ].join('\n'),
    verifyHint: 'Next audit reports FINT-4350 as passed or no longer flags it.',
    rationale: 'Install a file integrity tool to monitor changes to critical and sensitive files',
  },
  {
    checkId: 'ACCT-9622',
    title: 'Enable process accounting (acct)',
    os: 'linux',
    action: 'config_hardening', // root execution - service enablement requires it (script_run_sandboxed drops to nobody on Linux)
    // Lynis ACCT-9622 passes on the EXISTENCE of an accounting file
    // (/var/account/pacct, /var/log/account/pacct or /var/log/pacct) - the
    // acct service creates /var/log/account/pacct on start (live-verified
    // shape on Ubuntu: no config edits needed, install + enable suffices).
    script: [
      '# VMR posture remediation - ACCT-9622: process accounting via acct',
      '(apt-get update -qq || true)',
      'DEBIAN_FRONTEND=noninteractive apt-get install -y acct',
      'systemctl enable --now acct',
    ].join('\n'),
    verifyHint: 'Next audit reports ACCT-9622 as passed once /var/log/account/pacct exists.',
    rationale: 'Enable process accounting',
  },
  {
    checkId: 'ACCT-9626',
    title: 'Enable sysstat accounting collection',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    // Lynis ACCT-9626 passes when /etc/default/sysstat carries ENABLED=true
    // (first branch it checks) - same grep-before-write shape as AUTH-9328.
    script: [
      '# VMR posture remediation - ACCT-9626: sysstat collection',
      '(apt-get update -qq || true)',
      'DEBIAN_FRONTEND=noninteractive apt-get install -y sysstat',
      'if grep -qE "^ENABLED=" /etc/default/sysstat 2>/dev/null; then sed -i "s/^ENABLED=.*/ENABLED=\\"true\\"/" /etc/default/sysstat; else printf "ENABLED=\\"true\\"\n" >> /etc/default/sysstat; fi',
      'systemctl enable --now sysstat',
    ].join('\n'),
    verifyHint: 'Next audit reports ACCT-9626 as passed once sysstat is enabled (data appears after the first collection cycle).',
    rationale: 'Enable sysstat to collect accounting',
  },
  {
    checkId: 'AUTH-9230',
    title: 'Configure password hashing rounds in /etc/login.defs',
    os: 'linux',
    action: 'config_hardening', // root execution - /etc changes require it (script_run_sandboxed drops to nobody on Linux)
    // Lynis AUTH-9230: skipped entirely when ENCRYPT_METHOD is YESCRYPT, else
    // the effective rounds are min(MIN,MAX) and must be >= 5000. Never
    // downgrade an existing YESCRYPT method; only ADD missing keys and RAISE
    // sub-5000 values (existing >= 5000 values are left alone). New passwords
    // only - cannot lock anyone out.
    script: [
      '# VMR posture remediation - AUTH-9230: password hashing rounds (never downgrades YESCRYPT)',
      'if ! grep -qiE "^ENCRYPT_METHOD[[:space:]]+yescrypt" /etc/login.defs 2>/dev/null; then if grep -qE "^ENCRYPT_METHOD" /etc/login.defs 2>/dev/null; then sed -i "s/^ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/" /etc/login.defs; else printf "ENCRYPT_METHOD SHA512\\n" >> /etc/login.defs; fi; fi',
      'for K in SHA_CRYPT_MIN_ROUNDS SHA_CRYPT_MAX_ROUNDS; do if grep -qE "^${K}[[:space:]]" /etc/login.defs 2>/dev/null; then V=$(grep -E "^${K}[[:space:]]" /etc/login.defs | awk "{print \\$2}"); case "$V" in ""|*[!0-9]*) V=0;; esac; [ "$V" -ge 5000 ] 2>/dev/null || sed -i "s/^${K}[[:space:]].*/${K} 5000/" /etc/login.defs; else printf "${K} 5000\\n" >> /etc/login.defs; fi; done',
    ].join('\n'),
    verifyHint: 'Next audit reports AUTH-9230 as configured (rounds >= 5000).',
    rationale: 'Configure password hashing rounds in /etc/login.defs',
  },
  {
    checkId: 'AUTH-9262',
    title: 'Install password-strength module (libpam-pwquality)',
    os: 'linux',
    action: 'config_hardening', // root execution - package install requires it (script_run_sandboxed drops to nobody on Linux)
    // Lynis AUTH-9262 checks for the PRESENCE of pam_cracklib.so /
    // pam_passwdqc.so / pam_pwquality.so in the PAM module directories - no
    // PAM-stack configuration involved (verified against upstream
    // include/tests_authentication). Install-only therefore flips the check;
    // enabling the module in common-password stays a manual step on purpose
    // (a malformed password stack breaks password changes).
    script: [
      '# VMR posture remediation - AUTH-9262: password-strength module present (PAM stack edits stay manual)',
      '(apt-get update -qq || true)',
      'DEBIAN_FRONTEND=noninteractive apt-get install -y libpam-pwquality',
    ].join('\n'),
    verifyHint: 'Next audit reports AUTH-9262 as passed once pam_pwquality.so exists in the PAM module directories. Enabling it in common-password stays manual.',
    rationale: 'Install a PAM module for password strength testing like pam_cracklib or pam_passwdqc or libpam-passwdqc',
  },
];

const catalogByCheck = new Map(POSTURE_CATALOG.map((e) => [e.checkId, e]));

export function postureCatalogFor(checkId: string): PostureCatalogEntry | null {
  return catalogByCheck.get(String(checkId || '').trim().toUpperCase()) || null;
}
