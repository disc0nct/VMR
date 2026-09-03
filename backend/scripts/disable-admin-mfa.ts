// Ops tool: disable MFA for an account WITHOUT wiping anything else.
// Use when locked out after E2E tests (e2e-test.ps1 step 12 enables MFA on admin).
// Safer than reset-admin.ts (which also clears the audit table).
// Usage: npx tsx scripts/disable-admin-mfa.ts [email]
import { prisma } from '../src/lib/prisma.js';
async function main() {
  const email = process.argv[2] || 'admin@vmr.local';
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) {
    console.error(`No such user: ${email}`);
    process.exit(1);
  }
  await prisma.user.update({ where: { email }, data: { mfaEnabled: false, mfaSecret: null } });
  console.log(`MFA disabled for ${email} (audit log untouched)`);
  await prisma.$disconnect();
}
main().catch((e) => { console.error(String(e).slice(0, 200)); process.exit(1); });
