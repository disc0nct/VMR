// one-shot: disable MFA for admin (was enabled during E2E test) + clean test data
import { prisma } from '../src/lib/prisma.js';
async function main() {
  await prisma.user.update({ where: { email: 'admin@vmr.local' }, data: { mfaEnabled: false, mfaSecret: null } });
  console.log('admin MFA disabled (reset for tests)');
  await prisma.auditEvent.deleteMany({});
  console.log('audit cleared');
  await prisma.$disconnect();
}
main();
