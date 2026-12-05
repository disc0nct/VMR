// Device-level ingest writes: package-manager facts, the pending-reboot
// signal and the latest ports/services snapshots.
import { isSqliteUrl } from '../../lib/db.js';
import { prisma } from '../../lib/prisma.js';
import { pickPortsSnapshot, pickServicesSnapshot } from './ingest-snapshots.js';
import type { IngestState } from './ingest-state.js';

export async function applyDeviceCollectors(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;

    // Package-manager capability facts: merged into the Agent row so the
    // pkg_update gate can refuse doomed Windows tasks (no winget/choco) the
    // way the KB gate refuses uncached MSUs. Partial maps merge with stored
    // facts (agents report incrementally); explicit false clears a stale true.
    try {
      const incoming = (parsed.data.collectors as any)?.managers;
      if (incoming && typeof incoming === 'object' && !Array.isArray(incoming)) {
        const stored: Record<string, boolean> = {};
        try {
          const dev = await prisma.device.findUnique({ where: { id: updated.id }, include: { agent: true } });
          const prev = (dev as any)?.agent?.managersJson;
          Object.assign(stored, typeof prev === 'string' ? JSON.parse(prev) : (prev || {}));
        } catch {}
        for (const [k, v] of Object.entries(incoming)) {
          if (typeof v === 'boolean' && /^[A-Za-z0-9._-]{1,32}$/.test(k)) stored[k] = v;
        }
        await prisma.agent.upsert({
          where: { deviceId: updated.id },
          update: { managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
          create: { deviceId: updated.id, version: '0.1.0', status: 'active', managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
        });
      }
    } catch (e) {
      console.warn('[inventory] managers merge failed', String(e).slice(0, 150));
    }
    // Agent-collector pending-reboot signal: persisted on the Device so the
    // UI can distinguish OS-level "reboot pending" (collector keys) from
    // task-derived 3010 evidence. Absent collector -> null (no signal this
    // cycle; the task-derived path still applies).
    const agentReboot = (parsed.data.collectors as any)?.pendingReboot;
    const rebootPersist = (() => {
      if (!agentReboot || typeof agentReboot !== 'object') return {};
      const flag = agentReboot.pending === true;
      const reasons = Array.isArray(agentReboot.reasons) ? agentReboot.reasons.map(String).slice(0, 10) : [];
      const since = typeof agentReboot.since === 'string' ? agentReboot.since : new Date().toISOString();
      const value = isSqliteUrl() ? JSON.stringify({ flag, since, source: 'agent-collector', reasons }) : { flag, since, source: 'agent-collector', reasons };
      return { pendingRebootJson: value as any };
    })();
    await prisma.device.update({ where: { id: updated.id }, data: rebootPersist }).catch(() => {});
    // Ports/services latest-snapshot persistence (see helpers above). Only
    // cycles that actually carry the collectors overwrite the snapshot.
    try {
      const collectorsBag = (parsed.data.collectors as any) || {};
      const portsSnap = pickPortsSnapshot(collectorsBag);
      const servicesSnap = pickServicesSnapshot(collectorsBag);
      const netPersist: any = {};
      if (portsSnap !== null) {
        netPersist.portsJson = isSqliteUrl() ? JSON.stringify(portsSnap) : portsSnap;
        netPersist.portsAt = new Date();
      }
      if (servicesSnap !== null) netPersist.servicesJson = isSqliteUrl() ? JSON.stringify(servicesSnap) : servicesSnap;
      if (Object.keys(netPersist).length) {
        await prisma.device.update({ where: { id: updated.id }, data: netPersist });
        // The same ingest's finding derivations must see the snapshot that just
        // committed; otherwise a fresh port report scores as stale until next cycle.
        if (netPersist.portsJson !== undefined) updated.portsJson = netPersist.portsJson;
        if (netPersist.portsAt !== undefined) updated.portsAt = netPersist.portsAt;
        if (netPersist.servicesJson !== undefined) updated.servicesJson = netPersist.servicesJson;
      }
    } catch (e) {
      console.warn('[inventory] ports/services snapshot failed', String(e).slice(0, 150));
    }
}
