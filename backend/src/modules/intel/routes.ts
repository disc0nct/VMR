import { Router } from 'express';
import multer from 'multer';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
// Disk storage (not memory): 100MB intel bundles × concurrent agents must never sit in Node heap (OOM).
const upload = multer({ storage: multer.diskStorage({ destination: (_req, _file, cb) => { try { fs.mkdirSync(path.join(os.tmpdir(), 'vmr-intel'), { recursive: true }); } catch {} cb(null, path.join(os.tmpdir(), 'vmr-intel')); }, filename: (_req, file, cb) => cb(null, `bundle-${Date.now()}-${Math.random().toString(36).slice(2,8)}-${file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0,60)}`) }), limits: { fileSize: 100 * 1024 * 1024, files: 2 } });
import { ingestBundle } from './ingestor.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, withDbWrite } from '../../lib/db.js';
import { asyncHandler } from '../../middleware/async-handler.js';
export const intelRouter = Router();

const INTEL_SOURCES = ['NVD 2.0', 'CISA KEV', 'MSRC', 'RHSA', 'Ubuntu OVAL'];
const CISA_KEV_FEED_DEFAULT = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
// Persisted marker: set on every successful import/refresh. Status falls back to a
// DB-derived signal (latest finding activity) when no import has happened yet — never fake numbers.
let lastImportMarker: string | null = null;

function kevRow(v: any) {
  const aliases = typeof v.aliases === 'string'
    ? v.aliases.split(',').map((s: string) => s.trim()).filter(Boolean)
    : Array.isArray(v.aliases) ? v.aliases.map((s: any) => String(s)) : [];
  return {
    cve: v.cveId,
    product: aliases[0] || '',
    dueDate: v.kevDueDate ? new Date(v.kevDueDate).toISOString().slice(0, 10) : null,
    notes: String(v.description || '').slice(0, 300),
    cvss: v.cvss ?? null,
    fixedVersion: v.fixedVersion || null,
  };
}

async function currentStatus() {
  return withDb(async () => {
    const [cveCount, kevCount] = await Promise.all([
      prisma.vulnerability.count(),
      prisma.vulnerability.count({ where: { kev: true } }),
    ]);
    let lastImport: string | null = lastImportMarker;
    // BE-065: this derivation sat inside `catch { lastImport = null; }`, so an
    // unreadable store reported "no intel import has ever happened" on
    // GET /intel/status. `null` is still the honest answer when the newest
    // finding genuinely does not exist; only a store that could not be asked
    // changes shape, and it now reaches the `withDb` boundary this read already
    // sits behind as a retryable 503 DB_UNAVAILABLE.
    if (!lastImport) {
      const latest = await prisma.finding.findFirst({ orderBy: { firstSeen: 'desc' }, select: { firstSeen: true } });
      lastImport = latest ? latest.firstSeen.toISOString() : null;
    }
    return { lastImport, cveCount, kevCount, sources: INTEL_SOURCES, source: 'db' };
  }, async () => {
    try {
      const mod: any = await import('../vuln/routes.js');
      const vulns: any[] = mod.vulns || [];
      return { lastImport: lastImportMarker, cveCount: vulns.length, kevCount: vulns.filter((v: any) => v.kev).length, sources: INTEL_SOURCES, source: 'fallback' };
    } catch {
      return { lastImport: lastImportMarker, cveCount: 0, kevCount: 0, sources: INTEL_SOURCES, source: 'fallback' };
    }
  });
}

intelRouter.get('/status', asyncHandler(async (_req, res) => res.json(await currentStatus())));

intelRouter.post('/import', upload.fields([{ name: 'bundle', maxCount: 1 }, { name: 'signature', maxCount: 1 }]), asyncHandler(async (req: any, res) => {
  const bundleFile = req.files?.bundle?.[0] || req.file;
  if (!bundleFile) return res.status(400).json({ error: 'bundle file required (field: bundle)' });
  // signature can be field or file (disk or memory)
  let sig: string | undefined = req.body?.signature;
  try {
    const sigFile = req.files?.signature?.[0];
    if (sigFile) {
      if (sigFile.buffer) sig = sigFile.buffer.toString('utf8').trim();
      else if (sigFile.path) sig = fs.readFileSync(sigFile.path, 'utf8').trim();
    }
  } catch {}
  // Also support header X-VMR-Bundle-Signature
  if (!sig && req.headers['x-vmr-bundle-signature']) sig = String(req.headers['x-vmr-bundle-signature']);
  // Resolve bundle bytes: disk storage → read + unlink; memory → buffer directly.
  let bundleBytes: Buffer | null = null;
  try {
    if (bundleFile.buffer) bundleBytes = bundleFile.buffer;
    else if (bundleFile.path) bundleBytes = fs.readFileSync(bundleFile.path);
  } catch (e: any) {
    return res.status(400).json({ error: 'bundle unreadable: ' + String(e?.message || e).slice(0,120) });
  }
  if (!bundleBytes) { try { if (bundleFile.path) fs.unlinkSync(bundleFile.path); } catch {} return res.status(400).json({ error: 'bundle unreadable' }); }
  try {
    // S2: the import's risk recompute is tenant-scoped — SuperAdmin imports
    // recompute platform-wide, every other caller recomputes only their own
    // tenant (unresolved tenant fails closed inside recomputeFindingRisks).
    const role = (req as any)?.user?.role;
    let scope: { tenantId?: string | null } | undefined;
    if (role === 'SuperAdmin') {
      scope = undefined;
    } else {
      try {
        const { currentTenantId } = await import('../../lib/tenant.js');
        scope = { tenantId: await currentTenantId(req) };
      } catch {
        scope = { tenantId: null };
      }
    }
    const result = await ingestBundle(bundleBytes, bundleFile.originalname, sig, scope);
    lastImportMarker = result.lastImport;
    const status = { lastImport: result.lastImport, cveCount: result.cveCount, kevCount: result.kevCount, sources: INTEL_SOURCES };
    // BE-058: the response carries the NAMED state, not only the boolean, so a
    // caller can tell "signed and checked" from "imported through the dev
    // opt-in with nothing verified" without parsing the English message. The
    // boolean is `verified`, and the message says which of the two it is.
    res.json({ ok: true, imported: bundleFile.originalname, size: bundleFile.size, upserted: result.upserted, skipped: result.skipped, recomputed: result.recomputed, verified: result.verified, verifiedReason: result.verifiedReason, status, message: `Bundle ingested ${result.upserted} vulns, ${result.recomputed} findings recomputed, signature=${result.verifiedReason}` });
  } catch (e: any) {
    const status = e.status || 500;
    // P1 Task 8: carry the stable code so the console maps the answer by code
    // rather than by English prose (a store outage is 503 DB_UNAVAILABLE, not a
    // generic 500 the UI can only describe).
    res.status(status).json({ error: e.message || 'ingest failed', code: e.code || (status >= 500 ? 'INTERNAL' : 'VALIDATION') });
  } finally {
    // Always cleanup temp files (success AND failure) — prevents 100MB leak per rejected bundle
    try { if (bundleFile.path) fs.unlinkSync(bundleFile.path); } catch {}
    try { const sf = req.files?.signature?.[0]; if (sf?.path) fs.unlinkSync(sf.path); } catch {}
  }
}));

// Refresh from the live CISA KEV feed (60s timeout, offline-safe: any failure
// keeps existing data and returns { refreshed: false, reason }).
async function refreshKevFeed(): Promise<{ refreshed: boolean; reason?: string; upserted?: number }> {
  const feedUrl = process.env.CISA_KEV_URL || CISA_KEV_FEED_DEFAULT;
  let resp: Response;
  try {
    resp = await fetch(feedUrl, {
      headers: { Accept: 'application/json', 'User-Agent': 'VMR-Intel/0.1.0' },
      signal: AbortSignal.timeout(60000),
    } as any);
  } catch (e: any) {
    const why = e?.name === 'TimeoutError' ? 'timeout after 60s' : String(e?.message || e).slice(0, 150);
    return { refreshed: false, reason: `KEV feed unreachable (${why}); kept existing data` };
  }
  if (!resp.ok) return { refreshed: false, reason: `KEV feed HTTP ${resp.status}; kept existing data` };
  let json: any;
  try {
    json = await resp.json();
  } catch {
    return { refreshed: false, reason: 'KEV feed returned invalid JSON; kept existing data' };
  }
  const items = Array.isArray(json?.vulnerabilities) ? json.vulnerabilities : null;
  if (!items) return { refreshed: false, reason: 'KEV feed shape unrecognized (missing vulnerabilities[]); kept existing data' };
  let upserted = 0;
  const applyItem = (existing: any, it: any) => {
    const due = it.dueDate ? new Date(it.dueDate) : undefined;
    const desc = it.shortDescription ? String(it.shortDescription).slice(0, 2000) : undefined;
    const extra = [it.vendorProject, it.product].map((s: any) => String(s || '').trim().toLowerCase()).filter(Boolean);
    const aliasSet = new Set(
      (typeof existing?.aliases === 'string' ? existing.aliases.split(',') : Array.isArray(existing?.aliases) ? existing.aliases : [])
        .map((s: string) => String(s).trim().toLowerCase()).filter(Boolean),
    );
    for (const a of extra) aliasSet.add(a);
    return {
      kev: true,
      kevDueDate: due && !isNaN(due.getTime()) ? due : existing?.kevDueDate,
      description: desc || existing?.description,
      aliases: [...aliasSet].join(',') || existing?.aliases,
    };
  };
  // P1 Task 8: the KEV upsert loop is a WRITE, so it goes through the fail-closed
  // boundary. It used `withDb`, so a primary outage quietly upserted the
  // in-memory catalog and the route answered `{ok:true, refreshed:true,
  // upserted:N}` — a successful intelligence refresh of a database that learned
  // nothing. The offline-safe contract (feed unreachable / bad shape) is
  // untouched and still answers 200 `{refreshed:false, reason}`; only the
  // durability failure is now a retryable 503.
  await withDbWrite(async () => {
    for (const it of items) {
      const cveId = String(it.cveID || it.cveId || '').toUpperCase();
      if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) continue;
      try {
        const existing: any = await prisma.vulnerability.findUnique({ where: { cveId } });
        const data = applyItem(existing, it);
        if (existing) {
          await prisma.vulnerability.update({ where: { cveId }, data });
        } else {
          await prisma.vulnerability.create({ data: { cveId, cvss: null, ...data } as any });
        }
        upserted++;
      } catch (e) {
        // One bad row must not fail the whole refresh, but a genuine
        // store-wide failure must: rethrow anything that is not a row-level
        // constraint rejection so the boundary can turn it into a 503 instead of
        // a "successful" refresh that stored nothing.
        const msg = String((e as any)?.message ?? e ?? '');
        if (/Unique constraint|UNIQUE constraint/i.test(msg)) continue;
        throw e;
      }
    }
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    const mod: any = await import('../vuln/routes.js');
    const vulns: any[] = mod.vulns || [];
    for (const it of items) {
      const cveId = String(it.cveID || it.cveId || '').toUpperCase();
      if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) continue;
      const existing = vulns.find((x: any) => x.cveId === cveId);
      const data = applyItem(existing, it);
      if (existing) {
        Object.assign(existing, { ...data, kevDueDate: data.kevDueDate ? new Date(data.kevDueDate).toISOString() : existing.kevDueDate });
      } else {
        vulns.push({ id: 'v_' + Math.random().toString(36).slice(2, 6), cveId, cvss: null, kev: true, description: data.description || '', fixedVersion: undefined, aliases: data.aliases });
      }
      upserted++;
    }
  });
  return { refreshed: true, upserted };
}

intelRouter.post('/refresh', asyncHandler(async (_req, res) => {
  const outcome = await refreshKevFeed();
  if (!outcome.refreshed) {
    return res.json({ ok: true, refreshed: false, reason: outcome.reason, status: await currentStatus() });
  }
  lastImportMarker = new Date().toISOString();
  res.json({ ok: true, refreshed: true, upserted: outcome.upserted, status: await currentStatus(), message: `CISA KEV refresh applied (${outcome.upserted} entries)` });
}));

intelRouter.get('/kev', asyncHandler(async (req, res) => {
  const limit = Math.min(500, Math.max(1, parseInt(String(req.query.limit || '100'), 10) || 100));
  const offset = Math.max(0, parseInt(String(req.query.offset || '0'), 10) || 0);
  const data = await withDb(async () => {
    const [total, rows] = await Promise.all([
      prisma.vulnerability.count({ where: { kev: true } }),
      prisma.vulnerability.findMany({ where: { kev: true }, orderBy: { cveId: 'asc' }, take: limit, skip: offset }),
    ]);
    return { kev: rows.map(kevRow), total, limit, offset, source: 'db' };
  }, async () => {
    try {
      const mod: any = await import('../vuln/routes.js');
      const all: any[] = (mod.vulns || []).filter((v: any) => v.kev);
      return { kev: all.slice(offset, offset + limit).map(kevRow), total: all.length, limit, offset, source: 'fallback' };
    } catch {
      return { kev: [], total: 0, limit, offset, source: 'fallback' };
    }
  });
  res.json(data);
}));
