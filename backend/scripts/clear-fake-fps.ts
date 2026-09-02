import { PrismaClient } from '@prisma/client';
const p = new PrismaClient();
p.device.updateMany({ data: { certFingerprint: null }, where: { certFingerprint: { startsWith: 'fp_' } } })
  .then((r: any) => { console.log('cleared fake fingerprints:', r.count); return p.$disconnect(); })
  .catch((e: any) => { console.error(String(e).slice(0, 200)); process.exit(1); });
