// Canonical severity bands. The UI dropdown uses the same cutoffs.
// Canonical severity bands (same cutoffs the UI dropdown uses). Keys are
// lowercase; normalizeSeverityBand lowercases + trims the raw query value so
// `?severity=high`, `?severity=High`, `?severity=HIGH` (and surrounding
// whitespace) all resolve identically. `all`/empty/unknown → null (no filter).
export const SEVERITY_BANDS: Record<string, { gte: number; lte?: number }> = {
  critical: { gte: 90 },
  high: { gte: 70, lte: 89 },
  medium: { gte: 40, lte: 69 },
  low: { gte: 0, lte: 39 },
};

export function normalizeSeverityBand(raw: unknown): { gte: number; lte?: number } | null {
  const key = String(raw ?? '').trim().toLowerCase();
  if (!key || key === 'all') return null;
  return SEVERITY_BANDS[key] ?? null;
}
