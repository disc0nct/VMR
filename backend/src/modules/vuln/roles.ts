// Request actor resolution and the triage role ladder. One derivation shared
// by the list/assignee doors and the triage handlers.
import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../../lib/vault.js';

export function getRoleFromReq(req: any): { role: string | null; actorId: string | null } {
  // P3: prefer the gate-verified req.user (revocation-checked by authRequired
  // before any route runs). The old header-only read denied valid cookie-only
  // sessions with spurious 403s while GET detail on the same session worked.
  // Header re-verify retained as fallback for un-gated callers (none today).
  const u = (req as any)?.user;
  if (u && (u.role || u.id || u.sub)) return { role: u.role || null, actorId: u.id || u.sub || null };
  const h = req.headers.authorization as string | undefined;
  if (!h?.startsWith('Bearer ')) return { role: null, actorId: null };
  try {
    const payload: any = jwt.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
    return { role: payload.role || null, actorId: payload.sub || null };
  } catch {
    return { role: null, actorId: null };
  }
}

export const TRIAGE_ROLE_ORDER: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };
