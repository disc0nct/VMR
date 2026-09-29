import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import {
  pickPortsSnapshot,
  pickServicesSnapshot,
  parseSnapshotJson,
  MAX_PORTS_SNAPSHOT,
  MAX_SERVICES_SNAPSHOT,
} from './routes.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  return `Bearer ${jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

// Ports/services persistence: the agent sends collectors.ports/services (+
// osquery enrichment) every cycle; the backend now persists the LATEST
// snapshot on the Device row (latest-only, no history) and exposes it in the
// device detail payload.
describe('inventory ports/services snapshots', () => {
  it('unit: collectors win over osquery, snapshots are capped, parsing never throws', () => {
    expect(pickPortsSnapshot(null)).toBeNull();
    expect(pickPortsSnapshot({})).toBeNull();
    expect(pickServicesSnapshot({ osquery: {} })).toBeNull();
    const viaCollectors = pickPortsSnapshot({ ports: [{ port: 443 }], osquery: { ports: [{ port: 80 }] } });
    expect(viaCollectors).toEqual([{ port: 443 }]);
    const viaOsquery = pickPortsSnapshot({ osquery: { ports: [{ port: 80 }] } });
    expect(viaOsquery).toEqual([{ port: 80 }]);
    const viaServices = pickServicesSnapshot({ osquery: { services: [{ name: 'cron' }] } });
    expect(viaServices).toEqual([{ name: 'cron' }]);
    const big = Array.from({ length: MAX_PORTS_SNAPSHOT + 50 }, (_, i) => ({ port: 1000 + i }));
    expect(pickPortsSnapshot({ ports: big })!.length).toBe(MAX_PORTS_SNAPSHOT);
    const bigSvc = Array.from({ length: MAX_SERVICES_SNAPSHOT + 10 }, (_, i) => ({ name: `svc${i}` }));
    expect(pickServicesSnapshot({ services: bigSvc })!.length).toBe(MAX_SERVICES_SNAPSHOT);
    expect(parseSnapshotJson(null)).toEqual([]);
    expect(parseSnapshotJson(undefined)).toEqual([]);
    expect(parseSnapshotJson('not-json{')).toEqual([]);
    expect(parseSnapshotJson('{"a":1}')).toEqual([]);
    expect(parseSnapshotJson(JSON.stringify([{ port: 22 }]))).toEqual([{ port: 22 }]);
    expect(parseSnapshotJson([{ port: 22 }])).toEqual([{ port: 22 }]);
  });

  const devId = 'dev_ports_' + Math.random().toString(36).slice(2, 6);
  const swName = 'portsprobevloopxqy';

  async function postInventory(collectors: any) {
    return request(app)
      .post(`/api/v1/agents/${devId}/inventory`)
      .set('Authorization', bearer('Analyst'))
      .send({ hostname: 'ports-host', os: 'Linux', osVersion: '1.0', arch: 'x64', collectors });
  }

  async function deviceDetail() {
    const r = await request(app).get(`/api/v1/devices/${devId}`).set('Authorization', bearer('Analyst'));
    expect(r.status).toBe(200);
    return r.body.device;
  }

  it('persists collectors.ports/services and exposes them in device detail', async () => {
        await requireDb('ports-services');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'ports-host', os: 'Linux', osVersion: '1.0', arch: 'x64', group: 'servers', criticality: 2 } as any }).catch(() => null);

    const r = await postInventory({
      software: [{ name: swName, version: '1.0' }],
      ports: [{ port: 443, protocol: 'tcp', state: 'LISTEN' }],
      services: [{ name: 'w3svc', status: 'RUNNING' }],
    });
    expect(r.status).toBe(200);

    const d = await deviceDetail();
    expect(d.ports).toEqual([{ port: 443, protocol: 'tcp', state: 'LISTEN' }]);
    expect(d.services).toEqual([{ name: 'w3svc', status: 'RUNNING' }]);
  });

  it('latest-only: a cycle without the collectors keeps the previous snapshot; a new one overwrites', async () => {
        await requireDb('ports-services');
    const keep = await postInventory({ software: [{ name: swName, version: '1.0' }] });
    expect(keep.status).toBe(200);
    let d = await deviceDetail();
    expect(d.ports).toEqual([{ port: 443, protocol: 'tcp', state: 'LISTEN' }]);
    expect(d.services).toEqual([{ name: 'w3svc', status: 'RUNNING' }]);

    const over = await postInventory({
      software: [{ name: swName, version: '1.0' }],
      ports: [{ port: 22, protocol: 'tcp', state: 'LISTEN' }],
      services: [{ name: 'sshd', status: 'RUNNING' }],
    });
    expect(over.status).toBe(200);
    d = await deviceDetail();
    expect(d.ports).toEqual([{ port: 22, protocol: 'tcp', state: 'LISTEN' }]);
    expect(d.services).toEqual([{ name: 'sshd', status: 'RUNNING' }]);
  });

  it('falls back to osquery enrichment and caps oversized snapshots', async () => {
        await requireDb('ports-services');
    const r = await postInventory({
      software: [{ name: swName, version: '1.0' }],
      osquery: { ports: [{ port: 53 }], services: [{ name: 'dns' }] },
    });
    expect(r.status).toBe(200);
    let d = await deviceDetail();
    expect(d.ports).toEqual([{ port: 53 }]);
    expect(d.services).toEqual([{ name: 'dns' }]);

    const big = Array.from({ length: MAX_PORTS_SNAPSHOT + 100 }, (_, i) => ({ port: 2000 + i }));
    const capped = await postInventory({ software: [{ name: swName, version: '1.0' }], ports: big });
    expect(capped.status).toBe(200);
    d = await deviceDetail();
    expect(d.ports.length).toBe(MAX_PORTS_SNAPSHOT);
  });

  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    await prisma.software.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.finding.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.scan.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.device.delete({ where: { id: devId } }).catch(() => {});
  });
});
