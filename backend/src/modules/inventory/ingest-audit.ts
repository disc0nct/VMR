// Audit helpers shared by the ingest stages. Audit writes must never break
// the ingest/heartbeat path.
export async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

export async function auditDevice(action: string, targetId: string, afterJson?: any) {
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action, targetType: 'device', targetId, afterJson });
  } catch {}
}
