import bcrypt from 'bcryptjs';

// Hardcoded demo identities — NON-PRODUCTION ONLY.
//
// These exist for the first-boot path where the database has not been created
// or seeded yet (`npm run dev` before `prisma migrate` + `seed`). They are a
// CONVENIENCE, not an identity system: there is no User row behind them, so no
// current-state session check can ever be performed against one.
//
// Production guard (unchanged from the original in routes.ts): a DB outage in
// production is a fail-closed event, never a downgrade to demo users.
//
// Lives in its own module so BOTH the login path (modules/auth/routes.ts) and
// the session check (lib/session.ts) resolve the same list from one place,
// instead of the session check growing a second, private copy of the bypass.

export function isDemoFallbackEnabled(): boolean {
  return process.env.NODE_ENV !== 'production' && process.env.VMR_ALLOW_DEMO_USERS !== 'false';
}

export interface DemoUser {
  id: string;
  email: string;
  passwordHash: string;
  role: string;
  tenantId: string;
}

let cached: DemoUser[] | null = null;
export function demoUsers(): DemoUser[] {
  if (!isDemoFallbackEnabled()) return [];
  if (cached) return cached;
  // Lazily computed once to avoid blocking import; sync hash is startup-only.
  cached = [
    { id: 'u_admin', email: 'admin@vmr.local', passwordHash: bcrypt.hashSync('Admin123!', 10), role: 'SuperAdmin', tenantId: 't_default' },
    { id: 'u_analyst', email: 'analyst@vmr.local', passwordHash: bcrypt.hashSync('Analyst123!', 10), role: 'Analyst', tenantId: 't_default' },
    { id: 'u_operator', email: 'operator@vmr.local', passwordHash: bcrypt.hashSync('Operator123!', 10), role: 'Operator', tenantId: 't_default' },
    { id: 'u_auditor', email: 'auditor@vmr.local', passwordHash: bcrypt.hashSync('Auditor123!', 10), role: 'Auditor', tenantId: 't_default' },
    { id: 'u_viewer', email: 'viewer@vmr.local', passwordHash: bcrypt.hashSync('Viewer123!', 10), role: 'Viewer', tenantId: 't_default' },
  ];
  return cached;
}

export function findDemoUserById(id: string): DemoUser | null {
  if (!isDemoFallbackEnabled()) return null;
  return demoUsers().find((u) => u.id === id) || null;
}
