/**
 * ONE derivation of the human-readable host identity.
 *
 * The CUID `Device.id` remains the primary key: every URL, task, finding and
 * agent config keeps using it. This value is for humans to read and quote, and
 * is persisted once at enrollment so a hostname rename does not change it.
 *
 * Format: HOST-<hostname-slug>-<last 8 of the device id, uppercased>
 * Example: HOST-debian-WYGM1Z1C
 *
 * The suffix comes from the CUID rather than a random draw so the migration
 * backfill and the runtime writer agree without coordinating, and so the agent
 * can derive the same fallback label before it has fetched its stored hostId.
 */
export function hostSlug(hostname: string): string {
  const slug = String(hostname ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24)
    .replace(/-+$/g, '');
  return slug || 'host';
}

export function deriveHostId(hostname: string, deviceId: string): string {
  const compact = String(deviceId ?? '').replace(/[^a-z0-9]/gi, '');
  const suffix = (compact.slice(-8) || '00000000')
    .toUpperCase()
    .padStart(8, '0');
  return `HOST-${hostSlug(hostname)}-${suffix}`;
}
