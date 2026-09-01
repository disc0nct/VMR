// audit cleanup helper (avoids shell escaping issues)
import { prisma } from '../src/lib/prisma.js';
async function main() {
  const mode = process.argv[2] || 'clear';
  if (mode === 'clear') {
    await prisma.auditEvent.deleteMany({});
    console.log('audit cleared');
  } else if (mode === 'tamper') {
    const e = await prisma.auditEvent.findFirst({ orderBy: { createdAt: 'asc' } });
    if (e) { await prisma.auditEvent.update({ where: { id: e.id }, data: { action: 'TAMPERED' } }); console.log('tampered first event'); }
  } else if (mode === 'count') {
    console.log('audit events:', await prisma.auditEvent.count());
  }
  await prisma.$disconnect();
}
main();
