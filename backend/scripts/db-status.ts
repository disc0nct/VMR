import { PrismaClient } from '@prisma/client';
const p = new PrismaClient();
Promise.all([p.device.count(), p.auditEvent.count(), p.finding.count(), p.tenant.findMany(), p.user.count()])
  .then(([d, a, f, t, u]: any[]) => {
    console.log('devices:', d, '| audit:', a, '| findings:', f, '| tenants:', t.map((x: any) => x.id + ':' + x.name).join(','), '| users:', u);
    return p.$disconnect();
  })
  .catch((e: any) => { console.error('ERR', String(e).slice(0, 300)); process.exit(1); });
