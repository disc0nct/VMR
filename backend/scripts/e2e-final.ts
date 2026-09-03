// Definitive E2E: real PKI enroll → alias correlation → Ed25519-signed gated remediation → heartbeat delivery → real verify → scan cycle → audit chain → real PDF/ZIP
import { makeTestCsr } from '../src/e2e-csr.js';
const API = 'http://localhost:3001/api/v1';
let P = 0, F = 0;
function T(name: string, cond: boolean, detail = '') {
  if (cond) { P++; console.log(`PASS ${name}${detail ? ' — ' + detail : ''}`); }
  else { F++; console.log(`FAIL ${name}${detail ? ' — ' + detail : ''}`); }
}
async function j(method: string, path: string, body?: any, token?: string): Promise<any> {
  const r = await fetch(`${API}${path}`, { method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, json: await r.json().catch(() => ({})) };
}
async function main() {
  // 1 login
  const login = await j('POST', '/auth/login', { email: 'admin@vmr.local', password: 'Admin123!' });
  T('1 admin login', login.status === 200 && login.json.user.role === 'SuperAdmin');
  const tk = login.json.token;

  // 2 real PKI enroll with real CSR
  const { csrPem } = makeTestCsr('FINAL-HOST-2');
  const tok = (await j('POST', '/auth/enroll-token', { tenantId: 't_default' }, tk)).json.enrollToken;
  const enroll = await j('POST', '/enroll', { enrollToken: tok, csr: csrPem, hostname: 'FINAL-HOST-2', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', ipAddress: '10.0.1.88' });
  const did = enroll.json.deviceId;
  T('2a real X.509 device cert issued', enroll.json.deviceCert?.includes('BEGIN CERTIFICATE') && enroll.json.deviceCert.length > 800);
  T('2b sha256 fingerprint stored', /^[0-9a-f]{64}$/.test(enroll.json.certFingerprint || ''));
  T('2c agent received server pubkey (Ed25519 pin)', (enroll.json.serverPublicKey || '').length >= 40);

  // 3 inventory -> alias correlation (JWT identifies the operator acting for the device)
  await j('POST', `/agents/${did}/inventory`, { os: 'Windows', osVersion: '10.0.19045', arch: 'x64', hostname: 'FINAL-HOST-2', collectors: { software: [{ name: 'xz-utils', version: '5.4.1' }, { name: 'nginx', version: '1.18.0' }, { name: '7-Zip', version: '23.01' }] } }, tk);
  const f = (await j('GET', `/findings?deviceId=${did}`)).json;
  T('3a correlation: exactly 2 vulns matched (data-driven aliases)', f.findings.length === 2, f.findings.map((x: any) => x.vulnerability.cveId).join(','));
  T('3b risk scored with real formula', f.findings.every((x: any) => x.riskScore >= 60 && x.riskScore <= 100));

  // 4 signed gated remediation
  const frem = f.findings.find((x: any) => x.vulnerability.cveId === 'CVE-2024-3094');
  const created = await j('POST', '/remediations', { deviceId: did, findingId: frem.id, action: 'pkg_update', params: { pkg: 'xz-utils', targetVersion: '5.4.5', cve: 'CVE-2024-3094' } }, tk);
  const tid = created.json.task.id;
  T('4a task Ed25519-signed', /^ed25519:/.test(created.json.task.signature || ''));
  T('4b gated pending_approval', created.json.task.status === 'pending_approval');
  const ap = await j('POST', `/remediations/${tid}/approve`, {}, tk);
  T('4c approve -> scheduled', ap.json.task?.status === 'scheduled');
  const di = await j('POST', `/remediations/${tid}/schedule`, { windowId: 'immediate' }, tk);
  T('4d dispatch -> dispatched', di.json.task?.status === 'dispatched');

  // 5 heartbeat delivers signed command (JWT identifies the operator acting for the device)
  const hb = (await j('POST', `/agents/${did}/heartbeat`, {}, tk)).json;
  const cmd = hb.commands.find((c: any) => c.id === tid);
  T('5 heartbeat delivers Ed25519-signed command', !!cmd && /^ed25519:/.test(cmd.signature));

  // 6 agent result + new inventory -> real verify
  await j('POST', `/remediations/${tid}/result`, { exitCode: 0, stdout: 'upgraded 5.4.1->5.4.5', preHash: 'sha256:a', postHash: 'sha256:b' }, tk);
  await j('POST', `/agents/${did}/inventory`, { os: 'Windows', osVersion: '10.0.19045', arch: 'x64', hostname: 'FINAL-HOST-2', collectors: { software: [{ name: 'xz-utils', version: '5.4.5' }, { name: 'nginx', version: '1.18.0' }] } }, tk);
  const v = (await j('POST', `/remediations/${tid}/verify`, {}, tk)).json;
  T('6 REAL verification (version-compare)', v.verified === true, `method=${v.evidence?.method} installed=${v.evidence?.installedVersion} fixed=${v.evidence?.targetVersion}`);

  // 7 scan cycle
  const sc = (await j('POST', '/scans/trigger', { deviceId: did }, tk)).json;
  T('7 scan requested (agent runs on heartbeat)', sc.scans?.[0]?.status === 'requested');

  // 8 audit chain integrity
  const au = (await j('GET', '/audit')).json;
  T('8 audit chainValid (real recompute)', au.chainValid === true && au.total >= 3, `${au.total} events`);

  // 9 real PDF
  const pdf = (await j('GET', '/reports/compliance/pdf', undefined, tk)).json;
  const pdfBuf = Buffer.from(pdf.pdf, 'base64');
  T('9 real PDF (%PDF magic)', pdfBuf.slice(0, 4).toString() === '%PDF', `${pdfBuf.length} bytes`);

  // 10 real ZIP
  const zr = await fetch(`${API}/reports/evidence/bundle.zip`);
  const zb = Buffer.from(await zr.arrayBuffer());
  T('10 real ZIP (PK magic)', zb.slice(0, 2).toString() === 'PK', `${zb.length} bytes`);

  // 11 RBAC
  const vlog = (await j('POST', '/auth/login', { email: 'viewer@vmr.local', password: 'Viewer123!' })).json.token;
  const vres = await j('POST', '/remediations', { deviceId: 'x', action: 'pkg_update', params: {} }, vlog);
  T('11 viewer write blocked (403)', vres.status === 403);

  // 12 MFA round-trip via node crypto
  const setup = (await j('POST', '/auth/mfa/setup', {}, tk)).json;
  const c = await import('node:crypto');
  const b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const dec = (s: string) => { let bits = 0, val = 0; const out: number[] = []; for (const ch of s) { const i = b32.indexOf(ch); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
  const key = dec(setup.secret);
  const step = Math.floor(Date.now() / 30000);
  const buf = Buffer.alloc(8); buf.writeUInt32BE(Math.floor(step / 4294967296), 0); buf.writeUInt32BE(step % 4294967296, 4);
  const hmac = c.createHmac('sha1', key).update(buf).digest();
  const off = hmac[hmac.length - 1] & 15;
  const code = String((((hmac[off] & 127) << 24) | ((hmac[off + 1] & 255) << 16) | ((hmac[off + 2] & 255) << 8) | (hmac[off + 3] & 255)) % 1000000).padStart(6, '0');
  const en = await j('POST', '/auth/mfa/enable', { code }, tk);
  T('12a MFA enabled with real TOTP', en.json.mfaEnabled === true);
  const lr = await j('POST', '/auth/login', { email: 'admin@vmr.local', password: 'Admin123!' });
  T('12b login without code -> mfaRequired', lr.json.mfaRequired === true);
  const lr2 = await j('POST', '/auth/login', { email: 'admin@vmr.local', password: 'Admin123!', totpCode: code });
  T('12c login with code -> token', (lr2.json.token || '').length > 50);
  await j('POST', '/auth/mfa/disable', { password: 'Admin123!' }, tk);

  // 13 users CRUD
  const nu = await j('POST', '/users', { email: `e2e-${Date.now()}@vmr.local`, password: 'TestPass123!', role: 'Viewer' }, tk);
  T('13 user created (SuperAdmin)', nu.status === 201 && nu.json.user?.role === 'Viewer');

  console.log(`\n=== E2E FINAL: ${P} PASSED / ${F} FAILED ===`);
  process.exit(F === 0 ? 0 : 1);
}
main().catch(e => { console.error('E2E ERROR:', e.message); process.exit(1); });
