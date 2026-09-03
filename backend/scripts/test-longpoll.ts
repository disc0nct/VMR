// Long-poll push test: agent holds heartbeat open; dispatch must deliver command in <3s (vs old 60s worst case)
const API = 'http://localhost:3001/api/v1';
async function j(method: string, path: string, body?: any, token?: string, timeoutMs = 40000) {
  const r = await fetch(`${API}${path}`, { method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(timeoutMs) });
  return { status: r.status, json: await r.json().catch(() => ({})) };
}
async function main() {
  const login = (await j('POST', '/auth/login', { email: 'admin@vmr.local', password: 'Admin123!' })).json;
  const tk = login.token;
  // enroll a device
  const { makeTestCsr } = await import('../src/e2e-csr.js');
  const { csrPem } = makeTestCsr('LP-HOST');
  const tok = (await j('POST', '/auth/enroll-token', { tenantId: 't_default' }, tk)).json.enrollToken;
  const did = (await j('POST', '/enroll', { enrollToken: tok, csr: csrPem, hostname: 'LP-HOST', os: 'Windows', osVersion: '10.0.19045', arch: 'x64' })).json.deviceId;
  console.log('enrolled', did);
  // agent: start long-poll heartbeat (25s wait) in background (JWT identifies the operator acting for the device)
  const hbPromise = j('POST', `/agents/${did}/heartbeat?wait=25000`, {}, tk, 40000);
  // give the agent heartbeat time to register its waiter
  await new Promise(r => setTimeout(r, 1500));
  // operator creates + approves + dispatches a task
  const f = (await j('GET', `/findings?deviceId=${did}`)).json;
  const t0 = Date.now();
  const created = await j('POST', '/remediations', { deviceId: did, action: 'pkg_update', params: { pkg: 'longpoll-test', targetVersion: '1.2.3' } }, tk);
  const tid = created.json.task.id;
  await j('POST', `/remediations/${tid}/approve`, {}, tk);
  const disp = await j('POST', `/remediations/${tid}/schedule`, { windowId: 'immediate' }, tk);
  const dispatchDone = Date.now();
  // wait for the heartbeat to return with the pushed command
  const hb = await hbPromise;
  const receivedAt = Date.now();
  const cmd = (hb.json.commands || []).find((c: any) => c.id === tid);
  const latency = receivedAt - dispatchDone;
  if (cmd && cmd.action === 'pkg_update') {
    console.log(`PASS long-poll push: command delivered ${latency}ms after dispatch (sub-second target, old worst case 60s)`);
    console.log(`  sig: ${cmd.signature?.slice(0, 24)}…`);
    process.exit(latency < 3000 ? 0 : 1);
  } else {
    console.log(`FAIL long-poll push: no command after ${latency}ms (got ${JSON.stringify(hb.json.commands)?.slice(0, 120)})`);
    process.exit(1);
  }
}
main().catch(e => { console.error('ERROR:', e.message); process.exit(1); });
