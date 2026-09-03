import { PrismaClient } from '@prisma/client';
import pino from 'pino';

const logger = pino({ level: process.env.LOG_LEVEL || 'info' });

// Graceful fallback: if DATABASE_URL missing or connection fails, operate in-memory (demo)
// This keeps on-prem air-gapped demos working without DB, while production uses Postgres.
let prisma: PrismaClient;
let dbAvailable = false;

try {
  prisma = new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });
  // Test connection lazily — don't block startup; flag will be set on first successful $connect
  prisma.$connect()
    .then(() => {
      dbAvailable = true;
      // debug, not info: keeps `npx tsx src/seed.ts` and boot output clean (set LOG_LEVEL=debug to see)
      logger.debug('Prisma connected');
    })
    .catch((e) => {
      logger.warn({ err: String(e).slice(0, 200) }, 'Prisma connect failed — falling back to in-memory stores (set DATABASE_URL and run migrations for production)');
      dbAvailable = false;
    });
} catch (e) {
  logger.warn({ err: String(e) }, 'Prisma init failed — in-memory fallback');
  // Create a dummy client that throws on use but keeps import working
  prisma = new PrismaClient();
  dbAvailable = false;
}

export { prisma, dbAvailable };

export async function isDbAvailable(): Promise<boolean> {
  if (!process.env.DATABASE_URL) return false;
  try {
    await prisma.$queryRaw`SELECT 1`;
    dbAvailable = true;
    return true;
  } catch {
    dbAvailable = false;
    return false;
  }
}

export function requireDb() {
  if (!dbAvailable) throw Object.assign(new Error('Database not available — run docker compose up and set DATABASE_URL'), { status: 503 });
}
