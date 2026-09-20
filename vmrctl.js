#!/usr/bin/env node
/**
 * vmrctl — VMR on-prem CLI
 * Usage:
 *   node vmrctl.js login <email> <password> [--json]   # stores token in .vmr-token
 *   node vmrctl.js status                              # platform summary
 *   node vmrctl.js devices                             # list hosts
 *   node vmrctl.js findings [--kev] [--risk-min 90]    # list findings
 *   node vmrctl.js enroll-token                        # generate 15m agent enrollment token
 *   node vmrctl.js scan <deviceId>                     # request a scan (agent runs on next heartbeat)
 *   node vmrctl.js remediate <deviceId> <findingId>    # create remediation task (pending approval)
  *   node vmrctl.js approve <taskId>                    # approve
  *   node vmrctl.js dispatch <taskId>                   # schedule/immediate dispatch
  *   node vmrctl.js cancel <taskId> <reason>            # stop a scheduled/dispatched task (queued work never starts)
 *   node vmrctl.js fallback-resolve <taskId>           # resolve offline bundle for a failed locate/version task
 *   node vmrctl.js create-offline <taskId>            # resolve bundle + create offline_pkg_install task (pending approval)
 *   node vmrctl.js audit [n]                           # last n audit events (chain-verified)
 *   node vmrctl.js users                               # list users (SuperAdmin)
 *   node vmrctl.js intel-import <bundle.json> [sig]    # import offline CVE bundle
 */
const fs = require('node:fs');
const path = require('node:path');

const API = process.env.VMR_API_URL || 'http://localhost:3001/api/v1';
const TOKEN_FILE = process.env.VMR_TOKEN_FILE || path.join(process.cwd(), '.vmr-token');

function token() { return process.env.VMR_TOKEN || (fs.existsSync(TOKEN_FILE) ? fs.readFileSync(TOKEN_FILE, 'utf8').trim() : ''); }
function headers() { const t = token(); return { 'Content-Type': 'application/json', ...(t ? { Authorization: `Bearer ${t}` } : {}) }; }
async function req(method, p, body) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 15000);
  try {
    const r = await fetch(`${API}${p}`, { method, headers: headers(), body: body ? JSON.stringify(body) : undefined, signal: ctrl.signal });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { console.error(`✗ ${r.status}:`, JSON.stringify(j.error || j).slice(0, 300)); process.exit(1); }
    return j;
  } catch (e) {
    if (e.name === 'AbortError') { console.error('✗ request timed out after 15s:', method, p); process.exit(1); }
    throw e;
  } finally { clearTimeout(t); }
}
const j = (o) => JSON.stringify(o, null, 2);

// --- Remediation-action routing (JS mirror of frontend
// components/format.ts pickRemediationAction + lib/finding-package.ts
// derivePackageForAction/firstFixed + isKernelPinnedName). Keep in step:
// trivy language-package evidence (target "Python"/site-packages, or an
// npm target) routes to the language managers; version-pinned kernel
// packages route to software_remove+purge (the CLI refuses those with
// guidance — kernel removal stays a console decision); everything else
// keeps the OS manager (pkg_update). Previously this CLI hardcoded
// pkg_update, which minted doomed apt tasks for pip/npm findings (the
// API INVALID_PKG gate refused them).
function ctlFirstFixed(raw) {
  const first = String(raw ?? '').split(',')[0].trim();
  return !first || /^none$/i.test(first) ? 'latest' : first;
}
function ctlDerivePackageForAction(raw) {
  let ev = raw;
  if (typeof ev === 'string') { try { ev = JSON.parse(ev); } catch { return ''; } }
  if (!ev || typeof ev !== 'object') return '';
  const s = (v) => String(v ?? '').trim();
  const sw = ev.software && typeof ev.software === 'object' ? s(ev.software.name) : '';
  if (sw) return sw;
  const rawPkg = s(ev.pkg);
  if (rawPkg && rawPkg !== s(ev.target) && !ev.os && !ev.lifecycle) return rawPkg;
  if (s(ev.package)) return s(ev.package);
  const prior = ev.priorEvidence && typeof ev.priorEvidence === 'object'
    ? s(ev.priorEvidence.software?.name) || s(ev.priorEvidence.pkg)
    : '';
  return prior;
}
function ctlIsKernelPinnedName(pkg) {
  const s = String(pkg || '');
  if (!s.startsWith('linux-')) return false;
  let rest = s.slice(6);
  const hm = /^hwe-\d+\.\d+-(.*)$/.exec(rest);
  if (hm) rest = hm[1];
  return ['headers-', 'image-', 'modules-extra-', 'modules-'].some(
    (fam) => rest.startsWith(fam) && rest.length > fam.length && rest[fam.length] >= '0' && rest[fam.length] <= '9',
  );
}
function ctlPickRemediationAction(f) {
  const ev = f?.evidenceJson || {};
  const target = String(ev.target || '');
  const pkg = ctlDerivePackageForAction(ev);
  if (!pkg) return null;
  if (ctlIsKernelPinnedName(pkg)) return { action: 'software_remove', pkg, targetVersion: 'latest', purge: true };
  const pinned = ctlFirstFixed(f?.vulnerability?.fixedVersion ?? 'latest');
  // Vendor routing mirrors the console/backend (bulk-create + auto-dispatch):
  // correlation findings carry software.vendor but no trivy target path.
  const vendor = String(ev.software?.vendor || '').toLowerCase();
  if (vendor === 'pip' || /python|pip|site-packages|dist-packages/i.test(target)) return { action: 'pip_update', pkg, targetVersion: pinned };
  if (vendor === 'npm' || /npm|node\.js|javascript/i.test(target)) return { action: 'npm_update', pkg, targetVersion: pinned };
  return { action: 'pkg_update', pkg, targetVersion: pinned };
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  switch (cmd) {
    case 'login': {
      // --json prints the raw login response (token included) for scripting:
      //   node vmrctl.js login admin@vmr.local 'Admin123!' --json | jq -r .token
      // SECURITY: --json echoes the bearer token to stdout/shell history. Prefer
      // VMR_TOKEN env or .vmr-token file (0600) for scripting.
      const jsonMode = args.includes('--json');
      const creds = args.filter(a => a !== '--json');
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), 15000);
      let r, d;
      try {
        r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: creds[0], password: creds[1] }), signal: ctrl.signal });
        d = await r.json();
      } finally { clearTimeout(to); }
      if (!r.ok) { console.error('✗ login failed:', d.error); process.exit(1); }
      fs.writeFileSync(TOKEN_FILE, d.token, { mode: 0o600 });
      try { fs.chmodSync(TOKEN_FILE, 0o600); } catch {}
      if (jsonMode) { console.error('! warning: token printed to stdout — prefer VMR_TOKEN env'); console.log(j(d)); }
      else console.log(`✓ logged in as ${d.user.email} (${d.user.role}) — token saved to ${TOKEN_FILE} (0600)`);
      break;
    }
    case 'status': {
      const s = await req('GET', '/reports/summary');
      console.log(`VMR on-prem — source: ${s.source}`);
      console.log(`  hosts: ${s.devices.total}  findings: ${s.findings.total} (KEV ${s.findings.kev}, overdue ${s.findings.overdue})`);
      console.log(`  risk score: ${s.riskScore}  SLA: ${s.compliance.slaCompliance}%  CIS: ${s.compliance.cisScore}`);
      console.log(`  remediation: ${s.remediation.pendingApproval} pending, ${s.remediation.scheduled} scheduled, ${s.remediation.success} ok, ${s.remediation.failed} failed`);
      break;
    }
    case 'devices': {
      const d = await req('GET', '/devices');
      console.log(`Devices (${d.total}):`);
      for (const x of d.devices) console.log(`  ${x.hostname.padEnd(20)} ${x.os} ${x.osVersion}  tier ${x.criticality}  ${x.group}`);
      break;
    }
    case 'findings': {
      const kev = args.includes('--kev') ? '&kev=true' : '';
      const rm = args.includes('--risk-min') ? `&risk_min=${args[args.indexOf('--risk-min') + 1]}` : '';
      const d = await req('GET', `/findings?${kev}${rm}`);
      console.log(`Findings (${d.stats.total} total, ${d.stats.kevCount} KEV):`);
      // padEnd never truncates (long statuses just widen the column) — safe by design.
      for (const f of d.findings) console.log(`  ${f.vulnerability.cveId.padEnd(16)} risk ${String(f.riskScore).padEnd(4)} ${f.vulnerability.kev ? 'KEV ' : '    '} ${f.status.padEnd(12)} ${f.deviceId}`);
      break;
    }
    case 'enroll-token': {
      const d = await req('POST', '/auth/enroll-token', { tenantId: 't_default' });
      console.log(`Enrollment token (15m, single-use recommended):`);
      console.log(d.enrollToken);
      console.log(`\nAgent enroll (token via env/file, NOT URL — URLs leak to shell history/proxy logs):`);
      console.log(`  $env:VMR_ENROLL_TOKEN='${d.enrollToken.slice(0,12)}…'`);
      console.log(`  Windows: $env:VMR_ENROLL_TOKEN='<token>'; .\\vmr-agent -server ${API.replace('/api/v1','')} -tokenEnv VMR_ENROLL_TOKEN`);
      console.log(`  Linux:   VMR_ENROLL_TOKEN='<token>' ./vmr-agent -server ${API.replace('/api/v1','')} -tokenEnv VMR_ENROLL_TOKEN`);
      console.log(`\nLegacy URL one-liners (avoid — token in process list/history):`);
      console.log(`  powershell -ExecutionPolicy Bypass -Command "iwr -Uri ${API.replace('/api/v1','')}/api/v1/agent/install.ps1 -Headers @{Authorization='Bearer <token>'} -OutFile install.ps1; .\\install.ps1"`);
      break;
    }
    case 'scan': {
      const d = await req('POST', '/scans/trigger', { deviceId: args[0] });
      console.log(`✓ ${d.message}`); d.scans.forEach(s => console.log(`  ${s.id} ${s.status}`));
      break;
    }
    case 'remediate': {
      const f = await req('GET', `/findings/${args[1]}`);
      const finding = f.finding;
      const isKb = (finding.vulnerability.fixedVersion || '').startsWith('KB');
      if (isKb) {
        const d = await req('POST', '/remediations', { deviceId: args[0], findingId: args[1], action: 'patch_install', params: { kb: finding.vulnerability.fixedVersion, cve: finding.vulnerability.cveId } });
        console.log(`✓ task ${d.task.id} (${d.task.status}) — Ed25519 signed; approve with: node vmrctl.js approve ${d.task.id}`);
        break;
      }
      // Ecosystem routing (mirror of the console Remediate button): pip/npm
      // findings route to their language managers instead of apt/dpkg.
      const lang = ctlPickRemediationAction(finding);
      if (!lang) {
        console.error('✗ cannot remediate: finding has no package name (no software/pkg identity in evidence). Inspect finding evidence and pass explicit pkg via API.');
        process.exit(1);
      }
      // Kernel-pinned and OS-label rows mint doomed tasks (the API
      // INVALID_PKG gate would refuse them): fail here with guidance instead.
      if (lang.action === 'software_remove' || /^linux-(headers|image|modules)-/i.test(lang.pkg) || /windows.+os|\(os\)/i.test(lang.pkg) || /\.msu$/i.test(lang.pkg)) {
        console.error(`✗ cannot remediate '${lang.pkg}' via CLI (kernel-pinned/OS-label — use the console Remediate button which routes purge/KB correctly).`);
        process.exit(1);
      }
      const d = await req('POST', '/remediations', { deviceId: args[0], findingId: args[1], action: lang.action, params: { pkg: lang.pkg, targetVersion: lang.targetVersion, cve: finding.vulnerability.cveId } });
      console.log(`✓ task ${d.task.id} (${d.task.status}, ${lang.action} ${lang.pkg}) — Ed25519 signed; approve with: node vmrctl.js approve ${d.task.id}`);
      break;
    }
    case 'approve': {
      const d = await req('POST', `/remediations/${args[0]}/approve`);
      console.log(`✓ approved → ${d.task.status} (approval ${d.task.approvalId})`);
      console.log(`  dispatch: node vmrctl.js dispatch ${args[0]}`);
      break;
    }
    case 'dispatch': {
      const d = await req('POST', `/remediations/${args[0]}/schedule`, { windowId: 'immediate' });
      console.log(`✓ dispatched → ${d.task.status} — agent executes on next heartbeat (60s)`);
      break;
    }
    case 'cancel': {
      const reason = args.slice(1).join(' ').trim();
      if (!args[0] || reason.length < 5) { console.error('Usage: node vmrctl.js cancel <taskId> <reason, min 5 chars>'); process.exit(1); }
      const d = await req('POST', `/remediations/${args[0]}/cancel`, { reason });
      console.log(`✓ cancelled → ${d.task.status} — queued work will not start; work already on the host runs out (no remote abort)`);
      break;
    }
    case 'fallback-resolve': {
      if (!args[0]) { console.error('Usage: node vmrctl.js fallback-resolve <taskId>'); process.exit(1); }
      const d = await req('POST', `/remediations/${args[0]}/fallback-resolve`, {});
      // Track C shape: { taskId, params: {pkg,kind,sha256,url,targetVersion},
      // bundle: {sha256,size,origin,url,upstreamUrl} } - merged for one view.
      const b = { ...(d.params || {}), ...(d.bundle || {}) };
      console.log(`Fallback bundle for task ${args[0]}:`);
      console.log(`  pkg: ${b.pkg || '-'}`);
      console.log(`  kind: ${b.kind || '-'}`);
      console.log(`  origin: ${b.origin || '-'}`);
      console.log(`  url: ${b.url || '-'}`);
      console.log(`  sha256: ${b.sha256 || '-'}`);
      console.log(`  target version: ${b.targetVersion || '-'}`);
      console.log(`Next steps (third-party bytes - tenant opt-in required):`);
      console.log(`  1. Verify the origin/URL/SHA256 above before installing anything.`);
      console.log(`  2. Create the offline install task (console Resolve fallback), then approve + dispatch.`);
      console.log(`  3. Dispatch needs tenant opt-in: auto_remediate allowActions must include 'offline_pkg_install' and allowThirdPartyFallback must be true.`);
      break;
    }
    case 'create-offline': {
      if (!args[0]) { console.error('Usage: node vmrctl.js create-offline <taskId>'); process.exit(1); }
      // Track C shape: { taskId, params: {pkg,kind,sha256,url,targetVersion},
      // bundle: {sha256,size,origin,url,upstreamUrl} } - resolve first, then
      // mint the offline_pkg_install task from the resolved params.
      const r = await req('POST', `/remediations/${args[0]}/fallback-resolve`, {});
      const params = r.params || {};
      const bundle = r.bundle || {};
      const targetVersion = String(params.targetVersion || '').trim();
      if (!targetVersion || targetVersion === 'latest') {
        console.error(`x cannot create offline task: resolved bundle has no pinned targetVersion (server requires an exact upstream version, not 'latest').`);
        process.exit(1);
      }
      // Source task carries the device/finding linkage for the new task.
      const t = await req('GET', `/remediations/${args[0]}`);
      const src = t.task || {};
      if (!src.deviceId) { console.error('x cannot create offline task: source task has no deviceId.'); process.exit(1); }
      const body = { deviceId: src.deviceId, action: 'offline_pkg_install', params: { pkg: params.pkg, kind: params.kind, sha256: params.sha256, url: params.url, targetVersion } };
      if (src.findingId) body.findingId = src.findingId;
      const d = await req('POST', '/remediations', body);
      console.log(`Fallback bundle for task ${args[0]} (origin: ${bundle.origin || '-'}, sha256: ${params.sha256 || '-'}):`);
      console.log(`  pkg: ${params.pkg || '-'}  kind: ${params.kind || '-'}  version: ${targetVersion}`);
      console.log(`  url: ${params.url || '-'}`);
      console.log(`✓ offline task ${d.task.id} (${d.task.status}) — Ed25519 signed; approve with: node vmrctl.js approve ${d.task.id}`);
      console.log(`  dispatch: node vmrctl.js dispatch ${d.task.id}`);
      console.log(`  note: dispatch needs tenant opt-in (allowActions must include 'offline_pkg_install' and allowThirdPartyFallback must be true).`);
      break;
    }
    case 'audit': {
      const n = args[0] || 20;
      const d = await req('GET', '/audit');
      console.log(`Audit chain (${d.total} events, chainValid: ${d.chainValid}):`);
      d.events.slice(0, n).forEach(e => console.log(`  ${e.createdAt}  ${e.action.padEnd(26)} ${e.targetType}/${e.targetId || '-'}  ${String(e.hashChain).slice(0, 12)}…`));
      break;
    }
    case 'users': {
      const d = await req('GET', '/users');
      console.log(`Users (${d.total}):`); d.users.forEach(u => console.log(`  ${u.email.padEnd(28)} ${u.role.padEnd(12)} MFA ${u.mfaEnabled ? '✓' : '—'}`));
      break;
    }
    case 'intel-import': {
      const f = fs.readFileSync(args[0]);
      const fd = new FormData();
      fd.append('bundle', new Blob([f]), path.basename(args[0]));
      if (args[1]) fd.append('signature', fs.readFileSync(args[1], 'utf8'));
      const t = token();
      const r = await fetch(`${API}/intel/import`, { method: 'POST', headers: t ? { Authorization: `Bearer ${t}` } : {}, body: fd });
      const d = await r.json();
      if (!r.ok) { console.error('✗ import failed:', d.error); process.exit(1); }
      console.log(`✓ ${d.message}`);
      break;
    }
    default:
      console.log(fs.readFileSync(__filename, 'utf8').split('*/')[0].split('/**')[1]);
  }
}
main().catch(e => { console.error('✗', e.message); process.exit(1); });
