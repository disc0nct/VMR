import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { authRequired, requireRole } from '../../middleware/auth.js';

export const settingsRouter = Router();

export const SETTING_KEYS = [
  'auto_remediation_enabled',
  'scan_frequency_hours',
  'default_scan_group',
  'max_findings_per_scan',
] as const;

async function getSetting(key: string): Promise<string | null> {
  if (!(await isDbAvailable())) return null;
  const s = await prisma.platformSetting.findUnique({ where: { key } });
  return s?.value ?? null;
}

/** Check if auto-remediation is globally enabled. Defaults to false (safe). */
export async function isAutoRemediationEnabled(): Promise<boolean> {
  const v = await getSetting('auto_remediation_enabled');
  return v === 'true';
}

// All settings reads require auth, writes require SuperAdmin
settingsRouter.use('/', authRequired);

settingsRouter.get('/', async (_req: any, res) => {
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB' });
  const rows = await prisma.platformSetting.findMany();
  const map: Record<string, string> = {};
  for (const r of rows) map[r.key] = r.value;
  if (!('auto_remediation_enabled' in map)) map['auto_remediation_enabled'] = 'false';
  res.json({ settings: map, keys: SETTING_KEYS, source: 'db' });
});

const updateSchema = z.object({
  key: z.enum(['auto_remediation_enabled', 'scan_frequency_hours', 'default_scan_group', 'max_findings_per_scan'] as [string, ...string[]]),
  value: z.string(),
});

settingsRouter.put('/', requireRole('SuperAdmin'), async (req: any, res) => {
  const parsed = updateSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues });
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB' });
  const { key, value } = parsed.data;
  if (key === 'auto_remediation_enabled' && !['true', 'false'].includes(value)) {
    return res.status(400).json({ error: 'auto_remediation_enabled must be "true" or "false"' });
  }
  await prisma.platformSetting.upsert({ where: { key }, update: { value }, create: { key, value } });
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'setting.updated', targetType: 'setting', targetId: key, afterJson: { key, value } });
  } catch {}
  res.json({ ok: true, key, value });
});

settingsRouter.get('/auto-remediation', async (_req: any, res) => {
  const enabled = await isAutoRemediationEnabled();
  res.json({ auto_remediation_enabled: enabled });
});
